#!/usr/bin/env bun
// ============================================================================
// DOCSIS Event Log Harvester - XB10 / CGM601TCOM (RDK-B, Vantiva)
// ============================================================================
// Contract is taken from upstream, not guessed:
//   rdkcentral/webui            source/Styles/xb3/jst/check.jst
//                               source/Styles/xb3/jst/troubleshooting_logs.jst
//                               source/Styles/xb3/jst/actionHandler/ajax_troubleshooting_logs.jst
//   kattakath/nix-config        docs/rdkb-gateway-contract.md  (auth, lockout, CSRF)
//   MagitekZed/lag-lens         laglens/collectors/docsis.py   (event classes)
//
// Hard rules baked in:
//   * ONE login attempt per path. check.jst has a server-side lockout counter
//     (Device.UserInterface.PasswordLockout*), so no retry loop.
//   * Session is verified via the logout marker, not by HTTP status.
//   * `timef` must be one of Today/Yesterday/Last week/Last month/Last 90 days;
//     lowercase leaves $mintime undefined and the handler answers 500.
//   * .jsp twins are only tried when the .jst page 404s.
// ============================================================================

import { $ } from "bun";

const GATEWAY_IP = "10.0.0.1";
const SNMP_PORT = 161;
const COMMUNITY_FILE = process.argv[2] ?? "/tmp/snmp_all.txt";
const GATEWAY_USER = process.env.XB10_USER ?? "admin";
const GATEWAY_PASS = process.env.XB10_PASS ?? "19900612";

// check.jst (current) / check.jsp (pre-jst firmware)
const LOGIN_PATHS = ["/check.jst", "/check.jsp"];
const LOG_PAGE = "/troubleshooting_logs.jst";
const LOG_ENDPOINT = "/actionHandler/ajax_troubleshooting_logs.jst";
const LOGOUT_MARKER = "home_loggedout.jst";
const TIMEFRAMES = ["Today", "Yesterday", "Last week", "Last month", "Last 90 days"] as const;
const LOG_MODES = ["event", "system", "firewall"] as const;

// Event classes per lag-lens docsis.py
const EVENT_CLASSES: Record<string, string> = {
	t3: "T3_TIMEOUT", t4: "T4_TIMEOUT", drw: "DRW", ranging: "RANGING",
	partial: "PARTIAL_SERVICE", ofdma: "OFDMA", dcc: "DCC",
};

const FALLBACK_COMMUNITIES = [
	"public", "private", "admin", "password", "cablemodem", "xfinity", "comcast",
	"arris", "docsis", "cmts", "cable", "technicolor", "hitron", "sbg", "mta",
];

const OIDS = {
	sysDescr: ".1.3.6.1.2.1.1.1.0",
	docsDevEvIndex: "1.3.6.1.2.1.69.1.5.8.1.1",
	docsDevEvText: "1.3.6.1.2.1.69.1.5.8.1.7",
} as const;

type SnmpHit = { community: string; tool: "onesixtyone" | "braa" };
type LogRow = { time?: string; Level?: string; Des?: string };
type LogEvent = { source: string; time: string; level: string; event: string; cls: string };
type Session = { cookie: string; csrf: string };
type Report = {
	gateway: string;
	timestamp: string;
	communities_tested: number;
	snmp: { hits: SnmpHit[]; events: LogEvent[] };
	login: { path: string; ok: boolean }[];
	logs: Record<string, number>;
	log_lines_seen: number;
	events: LogEvent[];
	classes: Record<string, number>;
	notes: string[];
};

function hasTool(name: string): boolean {
	return Bun.which(name) !== null;
}

async function readCommunities(path: string): Promise<string[]> {
	const file = Bun.file(path);
	const raw = (await file.exists()) ? await file.text() : "";
	const pool = raw.length > 0 ? raw.split("\n") : FALLBACK_COMMUNITIES;
	const seen = new Set<string>();
	const out: string[] = [];
	for (const line of pool) {
		const community = line.trim();
		if (community.length === 0 || community.startsWith("#") || community.startsWith("!")) continue;
		if (/[@\s]/.test(community)) continue;
		if (seen.has(community)) continue;
		seen.add(community);
		out.push(community);
	}
	return out;
}

// --- SNMP SWEEP ---
async function sweepCommunities(communities: string[]): Promise<SnmpHit[]> {
	const hits: SnmpHit[] = [];
	const listFile = `/tmp/snmp_communities_${process.pid}.txt`;
	const queryFile = `/tmp/braa_queries_${process.pid}.txt`;

	if (hasTool("onesixtyone")) {
		await Bun.write(listFile, communities.join("\n") + "\n");
		const scan = await $`onesixtyone -c ${listFile} -w 10 ${GATEWAY_IP}`.quiet().nothrow().text();
		for (const match of scan.matchAll(/\[([^\]]+)\]/g)) {
			const community = match[1] ?? "";
			if (communities.includes(community)) hits.push({ community, tool: "onesixtyone" });
		}
	}
	if (hasTool("braa")) {
		await Bun.write(queryFile, communities.map(c => `${c}@${GATEWAY_IP}:${SNMP_PORT}:${OIDS.sysDescr}`).join("\n") + "\n");
		const scan = await $`braa -2 -t 2 -r 1 -a 60 -f ${queryFile}`.quiet().nothrow().text();
		for (const line of scan.split("\n")) {
			const community = line.split("@")[0]?.trim() ?? "";
			if (communities.includes(community)) hits.push({ community, tool: "braa" });
		}
	}
	return hits;
}

async function snmpWalk(community: string, oid: string): Promise<string[]> {
	const walk = await $`snmpwalk -v2c -c ${community} -On -Oqv -t 2 -r 1 ${GATEWAY_IP} ${oid}`
		.quiet().nothrow().text();
	return walk.trim().split("\n").filter((line: string) => line.length > 0);
}

async function snmpEvents(community: string): Promise<LogEvent[]> {
	const rows: LogEvent[] = [];
	for (const idxLine of await snmpWalk(community, OIDS.docsDevEvIndex)) {
		const idx = idxLine.trim();
		const get = await $`snmpget -v2c -c ${community} -On -Oqv -t 2 -r 1 ${GATEWAY_IP} ${OIDS.docsDevEvText}.${idx}`
			.quiet().nothrow().text();
		const text = get.trim();
		if (text.length > 0) rows.push({ source: `snmp:${community}`, time: "", level: "", event: text, cls: classify(text) });
	}
	return rows;
}

// --- CLASSIFY (lag-lens event classes) ---
function classify(text: string): string {
	const lower = text.toLowerCase();
	for (const [needle, label] of Object.entries(EVENT_CLASSES)) {
		if (lower.includes(needle)) return label;
	}
	if (lower.includes("onewifi") || lower.includes("wifi")) return "WIFI";
	if (lower.includes("password")) return "AUTH";
	if (lower.includes("port mapping")) return "UPNP";
	return "OTHER";
}

// --- AUTH: one attempt per path, lockout-safe ---
async function authenticate(attempts: { path: string; ok: boolean }[]): Promise<{ session: Session; path: string } | null> {
	for (const path of LOGIN_PATHS) {
		const login = await fetch(`http://${GATEWAY_IP}${path}`, {
			method: "POST",
			body: new URLSearchParams({ username: GATEWAY_USER, password: GATEWAY_PASS, locale: "false" }),
			redirect: "manual",
			signal: AbortSignal.timeout(8000),
		}).catch(() => null);
		const cookie = login?.headers.getSetCookie()[0]?.split(";")[0] ?? "";
		if (!cookie) { attempts.push({ path, ok: false }); continue; }

		const page = await fetch(`http://${GATEWAY_IP}${LOG_PAGE}`, {
			headers: { Cookie: cookie },
			signal: AbortSignal.timeout(8000),
		}).then(r => r.text()).catch(() => "");
		// Session proof is the logout marker, not the status code.
		const csrf = page.includes(LOGOUT_MARKER) ? (page.match(/var token = "([^"]+)"/)?.[1] ?? "") : "";
		attempts.push({ path, ok: csrf.length > 0 });
		if (csrf.length === 0) continue;
		return { session: { cookie, csrf }, path };
	}
	return null;
}

async function pullLog(session: Session, mode: string, timef: string): Promise<LogRow[]> {
	const url = `http://${GATEWAY_IP}${LOG_ENDPOINT}?mode=${mode}&timef=${encodeURIComponent(timef)}`;
	const res = await fetch(url, {
		headers: { Cookie: session.cookie, csrfp_token: session.csrf },
		signal: AbortSignal.timeout(15000),
	}).catch(() => null);
	if (!res || !res.ok) return [];
	const body = await res.text();
	if (!body.trimStart().startsWith("[")) return [];
	const parsed: unknown = JSON.parse(body);
	if (!Array.isArray(parsed)) return [];
	return parsed.filter((row): row is LogRow => typeof row === "object" && row !== null && "time" in row);
}

// --- MAIN ---
const report: Report = {
	gateway: GATEWAY_IP,
	timestamp: new Date().toISOString(),
	communities_tested: 0,
	snmp: { hits: [], events: [] },
	login: [],
	logs: {},
	log_lines_seen: 0,
	events: [],
	classes: {},
	notes: [],
};

console.log("============================================================");
console.log("DOCSIS EVENT LOG HARVESTER - RDK-B (XB10/CGM601TCOM)");
console.log(`Target: ${GATEWAY_IP} | communities: ${COMMUNITY_FILE}`);
console.log("============================================================\n");

const communities = await readCommunities(COMMUNITY_FILE);
report.communities_tested = communities.length;
console.log(`[*] Phase 1: SNMP sweep (${communities.length} communities)`);
report.snmp.hits = await sweepCommunities(communities);
console.log(report.snmp.hits.length === 0
	? "    [-] udp/161 silent (filtered or no daemon)."
	: `    [+] hits: ${report.snmp.hits.map(h => h.community).join(", ")}`);
for (const hit of report.snmp.hits) report.snmp.events.push(...await snmpEvents(hit.community));

console.log("\n[*] Phase 2: Authenticated log pull");
const auth = await authenticate(report.login);
if (!auth) {
	console.log("    [!] login rejected on every path (lockout counter is server-side — not retried)");
	report.notes.push("LOGIN_FAILED");
} else {
	console.log(`    [+] ${auth.path} ok, csrfp_token=${auth.session.csrf}`);
	for (const mode of LOG_MODES) {
		for (const timef of TIMEFRAMES) {
			const rows = await pullLog(auth.session, mode, timef);
			report.logs[`${mode}/${timef}`] = rows.length;
			if (rows.length === 0) continue;
			console.log(`    [+] ${mode}/${timef}: ${rows.length} rows`);
			for (const row of rows) {
				const event = (row.Des ?? "").trim();
				report.events.push({
					source: `${mode}/${timef}`,
					time: (row.time ?? "").trim(),
					level: (row.Level ?? "").trim(),
					event,
					cls: classify(event),
				});
			}
			break;
		}
	}
}

report.log_lines_seen = report.events.length;
console.log("\n[*] Phase 3: Classification");
for (const ev of report.events) report.classes[ev.cls] = (report.classes[ev.cls] ?? 0) + 1;
for (const [cls, n] of Object.entries(report.classes).sort((a, b) => b[1] - a[1])) {
	console.log(`    ${cls.padEnd(16)} ${n}`);
}
if (report.log_lines_seen === 0) {
	console.log("    [!] 0 log lines: this firmware hides the DOCSIS event buffer.");
	report.notes.push("NO_DOCSIS_EVENT_BUFFER");
}

console.log("\n============================================================");
console.log("FORENSIC REPORT (JSON)");
console.log("============================================================");
console.log(JSON.stringify(report, null, 2));