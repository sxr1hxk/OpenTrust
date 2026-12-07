"""CLI client for a running OpenTrust API."""
import argparse
import json
import os
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen


def call(method: str, path: str, payload: dict | None = None):
    base = os.getenv("OPENTRUST_URL", "http://127.0.0.1:8000").rstrip("/")
    headers = {"Content-Type": "application/json"}
    credential = (os.getenv("OPENTRUST_READ_API_KEY") if method == "GET"
                  else os.getenv("OPENTRUST_API_KEY")) or os.getenv("OPENTRUST_API_KEY")
    if credential:
        headers["X-API-Key"] = credential
    data = json.dumps(payload).encode() if payload is not None else None
    try:
        with urlopen(
            Request(base + path, data=data, headers=headers, method=method), timeout=10
        ) as response:
            return json.loads(response.read())
    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError) as exc:
        print(f"OpenTrust request failed: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


def main():
    parser = argparse.ArgumentParser(prog="opentrust")
    subparsers = parser.add_subparsers(dest="cmd", required=True)
    add_parser = subparsers.add_parser("add")
    add_parser.add_argument("type", choices=["domain", "url", "ipv4", "ipv6", "email", "sha256"])
    add_parser.add_argument("value")
    add_parser.add_argument("--source", default="cli")
    add_parser.add_argument("--confidence", type=float, default=0.5)
    add_parser.add_argument("--tag", action="append", default=[])
    lookup_parser = subparsers.add_parser("lookup")
    lookup_parser.add_argument("type")
    lookup_parser.add_argument("value")
    list_parser = subparsers.add_parser("list")
    list_parser.add_argument("--limit", type=int, default=50)
    args = parser.parse_args()

    if args.cmd == "add":
        if not 0 <= args.confidence <= 1:
            parser.error("--confidence must be between 0 and 1")
        result = call("POST", "/v1/indicators", {
            "type": args.type, "value": args.value, "source": args.source,
            "confidence": args.confidence, "tags": args.tag,
        })
    elif args.cmd == "lookup":
        result = call(
            "GET",
            f"/v1/indicators/{quote(args.type, safe='')}/{quote(args.value, safe='')}",
        )
    else:
        if not 1 <= args.limit <= 200:
            parser.error("--limit must be between 1 and 200")
        result = call("GET", f"/v1/indicators?limit={args.limit}")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
