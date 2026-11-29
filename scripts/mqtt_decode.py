import json,sys
def varint(b,i):
    r=0;s=0
    while True:
        x=b[i]; i+=1; r|=(x&0x7f)<<s; s+=7
        if not x&0x80: return r,i
def parse(b,depth=0,maxd=4):
    out=[];i=0
    while i<len(b):
        try: key,i=varint(b,i)
        except IndexError: break
        f,w=key>>3,key&7
        if w==0:
            v,i=varint(b,i); out.append((f,"varint",v,None))
        elif w==2:
            n,i=varint(b,i); chunk=b[i:i+n]; i+=n
            sub=None
            if depth<maxd and n>1:
                try: sub=parse(chunk,depth+1,maxd)
                except Exception: sub=None
            txt=chunk.decode("utf-8","replace")
            printable=all(32<=ord(c)<127 for c in txt) and len(txt)>0
            out.append((f,"bytes",txt if printable else chunk.hex(),sub))
        elif w==5: out.append((f,"i32",b[i:i+4].hex(),None)); i+=4
        elif w==1: out.append((f,"i64",b[i:i+8].hex(),None)); i+=8
        else: break
    return out
def show(rows,ind=0):
    for f,t,v,sub in rows:
        print(" "*ind+f"f{f} {t} {v if t!='bytes' else repr(v)[:120]}")
        if sub: show(sub,ind+2)
if __name__=="__main__":
    data=json.load(open(sys.argv[1]))
    for r in data:
        if r["topic"].startswith("$SYS"): continue
        print("==",r["t"],r["topic"])
        show(parse(bytes.fromhex(r["payload_hex"])))
