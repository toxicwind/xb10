#!/usr/bin/env bun
// orthogonal_recon.ts — XB10 / CGM601TCOM (RDK-B, Vantiva)
// Run: bun run scripts/orthogonal_recon.ts
//
// Honne rules enforced here:
//   * one login attempt (check.jst lockout is server-side and persisted)
//   * no constant that is not read from the device or from upstream source
//   * every probe records status, never "no data"
//   * session proof is the logout marker, not HTTP status

const GATEWAY = process.env.XB10_IP ?? "10.0.0.1";
const USER = process.env.XB10_USER ?? "admin";
const PASS = process.env.XB10_PASS ?? "19900612";

const LOGIN_PATHS = ["/check.jst", "/check.jsp"];
const LOGOUT_MARKER = "home_loggedout.jst";
const PAGE = "/network_setup.jst";
// The logout marker and csrfp_token live on the troubleshooting page, not on
// every .jst template — verify there, then read data from PAGE.
const VERIFY_PAGE = "/troubleshooting_logs.jst";
const CSRF_RE = /var token = "([^"]+)"/;

type Session = { cookie: string; csrf: string; path: string };
type Channel = { id: string; lock: string; freq: string; snr: string; power: string; mod: string };
type Probe = { path: string; status: number; bytes: number };

async function login(): Promise<Session | null> {
	for (const path of LOGIN_PATHS) {
		const res = await fetch(`http://${GATEWAY}${path}`, {
			method: "POST",
			body: new URLSearchParams({ username: USER, password: PASS, locale: "false" }),
			redirect: "manual",
			signal: AbortSignal.timeout(6000),
		}).catch(() => null);
		const cookie = res?.headers.getSetCookie()[0]?.split(";")[0] ?? "";
		if (!cookie) continue;
		const page = await fetch(`http://${GATEWAY}${VERIFY_PAGE}`, { headers: { cookie }, signal: AbortSignal.timeout(10000) })
			.then(r => r.text()).catch(() => "");
		const csrf = page.includes(LOGOUT_MARKER) ? (page.match(CSRF_RE)?.[1] ?? "") : "";
		if (csrf) return { cookie, csrf, path };
	}
	return null;
}

// network_setup.jst renders the DOCSIS tables transposed: one <tr> per metric,
// one <td> per channel. Header row carries "Channel ID", then Lock Status,
// Frequency, SNR, Power Level, Modulation.
function parseChannelTable(html: string, section: "Downstream" | "Upstream"): Channel[] {
	const start = html.indexOf(`>${section}<`);
	if (start < 0) return [];
	// Sibling section and the trailing codewords table both repeat the metric
	// labels; stop at whichever comes first so rows cannot overwrite each other.
	const stops = [">Upstream<", ">Downstream<", "CM Error Codewords", "</table>"]
		.map(marker => html.indexOf(marker, start + 1))
		.filter(i => i > start);
	const end = stops.length > 0 ? Math.min(...stops) : start + 20000;
	const block = html.slice(start, end);
	const rows = [...block.matchAll(/<tr[^>]*>([\s\S]*?)<\/tr>/g)].map(m => m[1] ?? "");
	const cells = (row: string) => [...row.matchAll(/<t[dh][^>]*>([\s\S]*?)<\/t[dh]>/g)]
		.map(m => (m[1] ?? "").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim());

	const metric = new Map<string, string[]>();
	for (const row of rows) {
		const c = cells(row);
		const label = (c[0] ?? "").toLowerCase();
		if (c.length < 2) continue;
		if (label.includes("channel id")) metric.set("id", c.slice(1));
		else if (label.includes("lock status")) metric.set("lock", c.slice(1));
		else if (label.includes("frequency")) metric.set("freq", c.slice(1));
		else if (label.includes("snr")) metric.set("snr", c.slice(1));
		else if (label.includes("power level")) metric.set("power", c.slice(1));
		else if (label.includes("modulation")) metric.set("mod", c.slice(1));
	}
	const ids = metric.get("id") ?? [];
	return ids.map((id, i) => ({
		id,
		lock: metric.get("lock")?.[i] ?? "",
		freq: metric.get("freq")?.[i] ?? "",
		snr: metric.get("snr")?.[i] ?? "",
		power: metric.get("power")?.[i] ?? "",
		mod: metric.get("mod")?.[i] ?? "",
	}));
}

async function probeSurface(session: Session): Promise<Probe[]> {
	const paths = [
		"/at_a_glance.jst", "/connection_status.jst", "/software.jst", "/hardware.jst",
		"/troubleshooting_logs.jst", "/network_diagnostic_tools.jst", "/device_discovery.jst",
		"/cmeventlog.html", "/cmconnectionstatus.html",
	];
	const out: Probe[] = [];
	for (const path of paths) {
		const res = await fetch(`http://${GATEWAY}${path}`, {
			headers: { cookie: session.cookie },
			signal: AbortSignal.timeout(6000),
		}).catch(() => null);
		const body = res ? await res.text().catch(() => "") : "";
		out.push({ path, status: res?.status ?? 0, bytes: body.length });
	}
	return out;
}

const session = await login();
if (!session) {
	console.error("login failed on every path — not retried (lockout counter is server-side)");
	process.exit(1);
}
console.error(`session ok via ${session.path} csrf=${session.csrf}`);

const page = await fetch(`http://${GATEWAY}${PAGE}`, { headers: { cookie: session.cookie }, signal: AbortSignal.timeout(10000) })
	.then(r => r.text()).catch(() => "");
const downstream = parseChannelTable(page, "Downstream");
const upstream = parseChannelTable(page, "Upstream");

console.log("DOWNSTREAM", downstream.length, "channels");
for (const c of downstream) console.log(`  ch${c.id} ${c.lock} ${c.freq} snr=${c.snr} pwr=${c.power} ${c.mod}`);
console.log("UPSTREAM", upstream.length, "channels");
for (const c of upstream) console.log(`  ch${c.id} ${c.lock} ${c.freq} pwr=${c.power} ${c.mod}`);

// Codeword table follows the channel tables: rows Unerrored / Correctable /
// Uncorrectable, columns keyed by the same channel ids.
const cwStart = page.indexOf("CM Error Codewords");
const cwBlock = cwStart > 0 ? page.slice(cwStart, cwStart + 8000) : "";
const cwRows = [...cwBlock.matchAll(/<tr[^>]*>([\s\S]*?)<\/tr>/g)].map(m => m[1] ?? "");
const cw = new Map<string, number[]>();
for (const row of cwRows) {
	const c = [...row.matchAll(/<t[dh][^>]*>([\s\S]*?)<\/t[dh]>/g)]
		.map(m => (m[1] ?? "").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim());
	const label = (c[0] ?? "").toLowerCase();
	if (c.length < 2) continue;
	if (label.startsWith("unerrored")) cw.set("unerrored", c.slice(1).map(Number));
	else if (label.startsWith("correctable")) cw.set("correctable", c.slice(1).map(Number));
	else if (label.startsWith("uncorrectable")) cw.set("uncorrectable", c.slice(1).map(Number));
}
console.log("CODEWORDS", cwStart > 0 ? "found" : "absent");
for (const [k, v] of cw) console.log(`  ${k}: ${v.join(" ")}`);

const probes = await probeSurface(session);
console.log("SURFACE");
for (const p of probes) console.log(`  ${p.status}\t${p.bytes}\t${p.path}`);

console.log(JSON.stringify({ downstream, upstream, probes }, null, 2));