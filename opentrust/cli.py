"""CLI client for a running OpenTrust API."""
import argparse,json,os,sys
from urllib.error import HTTPError,URLError
from urllib.parse import quote
from urllib.request import Request,urlopen
def call(method,path,payload=None):
    base=os.getenv("OPENTRUST_URL","http://127.0.0.1:8000").rstrip("/")
    headers={"Content-Type":"application/json"}
    if os.getenv("OPENTRUST_API_KEY"): headers["X-API-Key"]=os.environ["OPENTRUST_API_KEY"]
    data=json.dumps(payload).encode() if payload is not None else None
    try:
        with urlopen(Request(base+path,data=data,headers=headers,method=method),timeout=10) as r: return json.loads(r.read())
    except (HTTPError,URLError) as exc:
        print(f"OpenTrust request failed: {exc}",file=sys.stderr); raise SystemExit(2) from exc
def main():
    p=argparse.ArgumentParser(prog="opentrust"); sub=p.add_subparsers(dest="cmd",required=True)
    a=sub.add_parser("add"); a.add_argument("type",choices=["domain","url","ipv4","ipv6","email","sha256"]); a.add_argument("value"); a.add_argument("--source",default="cli"); a.add_argument("--confidence",type=float,default=.5); a.add_argument("--tag",action="append",default=[])
    l=sub.add_parser("lookup"); l.add_argument("type"); l.add_argument("value")
    ls=sub.add_parser("list"); ls.add_argument("--limit",type=int,default=50)
    x=p.parse_args()
    if x.cmd=="add":
        if not 0<=x.confidence<=1: p.error("--confidence must be 0..1")
        out=call("POST","/v1/indicators",{"type":x.type,"value":x.value,"source":x.source,"confidence":x.confidence,"tags":x.tag})
    elif x.cmd=="lookup": out=call("GET",f"/v1/indicators/{quote(x.type,safe='')}/{quote(x.value,safe='')}")
    else: out=call("GET",f"/v1/indicators?limit={max(1,min(x.limit,200))}")
    print(json.dumps(out,indent=2))
if __name__=="__main__": main()
