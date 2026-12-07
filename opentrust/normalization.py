"""Pure indicator validation; no DNS, HTTP or network access."""
import ipaddress,re
from urllib.parse import urlsplit,urlunsplit

def normalize(kind:str,value:str)->str:
    kind=kind.lower().strip(); value=value.strip()
    if not value or len(value)>2048: raise ValueError("value must contain 1..2048 characters")
    if kind=="domain":
        value=value.rstrip(".").encode("idna").decode("ascii").lower()
        labels=value.split(".")
        if len(value)>253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",x) for x in labels): raise ValueError("invalid domain")
        return value
    if kind in ("ipv4","ipv6"):
        ip=ipaddress.ip_address(value)
        if (kind=="ipv4") != (ip.version==4): raise ValueError(f"expected {kind}")
        return ip.compressed
    if kind=="url":
        p=urlsplit(value)
        if p.scheme.lower() not in ("http","https") or not p.hostname: raise ValueError("URL must be absolute HTTP(S)")
        if p.username or p.password: raise ValueError("URL credentials are not accepted")
        host=p.hostname.encode("idna").decode("ascii").lower()
        netloc=f"[{host}]" if ":" in host else host
        if p.port: netloc+=f":{p.port}"
        return urlunsplit((p.scheme.lower(),netloc,p.path or "/",p.query,""))
    if kind=="email":
        if value.count("@")!=1: raise ValueError("invalid email")
        local,domain=value.rsplit("@",1)
        if not local or len(local)>64: raise ValueError("invalid email")
        return f"{local}@{normalize('domain',domain)}"
    if kind=="sha256":
        if not re.fullmatch(r"[a-fA-F0-9]{64}",value): raise ValueError("SHA-256 must be 64 hex characters")
        return value.lower()
    raise ValueError("unsupported indicator type")
