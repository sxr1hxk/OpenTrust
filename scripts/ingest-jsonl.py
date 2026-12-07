#!/usr/bin/env python3
"""Submit a newline-delimited JSON indicator feed to OpenTrust."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Iterable
from typing import TextIO
from urllib.error import URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default=os.getenv("OPENTRUST_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--source", required=True, help="feed source ID bound to the API key")
    parser.add_argument("--file", default="-", help="JSONL file, or - for standard input")
    parser.add_argument("--batch-size", type=int, default=100)
    parser.add_argument("--timeout", type=float, default=30.0)
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", args.source):
        parser.error("--source must be 1-128 letters, digits, dots, underscores or hyphens")
    if not 1 <= args.batch_size <= 100:
        parser.error("--batch-size must be between 1 and 100")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    parsed_url = urlparse(args.url)
    if parsed_url.scheme not in {"http", "https"} or not parsed_url.hostname:
        parser.error("--url must be an absolute HTTP(S) URL")
    if parsed_url.username or parsed_url.password:
        parser.error("--url must not contain embedded credentials")
    if parsed_url.query or parsed_url.fragment:
        parser.error("--url must not contain a query or fragment")
    if parsed_url.scheme == "http" and parsed_url.hostname not in {
        "localhost", "127.0.0.1", "::1"
    }:
        parser.error("HTTPS is required when sending API keys to a remote host")
    return args


def read_items(stream: TextIO, source: str) -> Iterable[dict]:
    for line_number, line in enumerate(stream, start=1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"line {line_number}: invalid JSON: {exc.msg}") from exc
        if not isinstance(item, dict):
            raise ValueError(f"line {line_number}: each JSONL record must be an object")
        supplied_source = item.get("source")
        if supplied_source not in (None, source):
            raise ValueError(
                f"line {line_number}: record source does not match --source {source!r}"
            )
        item["source"] = source
        yield item


def submit_batch(
    url: str, api_key: str, items: list[dict], timeout: float
) -> tuple[int, int, list[dict]]:
    request = Request(
        f"{url.rstrip('/')}/v1/indicators/batch",
        data=json.dumps(items, separators=(",", ":")).encode("utf-8"),
        headers={"X-API-Key": api_key, "Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(request, timeout=timeout) as response:
        result = json.loads(response.read())
    if not isinstance(result, dict):
        raise ValueError("server returned an invalid batch response")
    accepted = int(result.get("accepted", 0))
    rejected = int(result.get("rejected", 0))
    errors = result.get("errors", [])
    if not isinstance(errors, list):
        raise ValueError("server returned an invalid errors field")
    rejected = max(rejected, len(errors))
    return accepted, rejected, errors


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    api_key = os.getenv("OPENTRUST_FEED_API_KEY") or os.getenv("OPENTRUST_API_KEY")
    if not api_key:
        print(
            "Set OPENTRUST_FEED_API_KEY (recommended) or OPENTRUST_API_KEY.",
            file=sys.stderr,
        )
        return 2

    stream: TextIO
    close_stream = False
    if args.file == "-":
        stream = sys.stdin
    else:
        try:
            stream = open(args.file, encoding="utf-8")
        except OSError as exc:
            print(f"Unable to open {args.file}: {exc}", file=sys.stderr)
            return 2
        close_stream = True

    accepted_total = 0
    rejected_total = 0
    batch: list[dict] = []
    try:
        for item in read_items(stream, args.source):
            batch.append(item)
            if len(batch) == args.batch_size:
                accepted, rejected, errors = submit_batch(
                    args.url, api_key, batch, args.timeout
                )
                accepted_total += accepted
                rejected_total += rejected
                for error in errors:
                    print(f"Rejected batch item: {error}", file=sys.stderr)
                batch.clear()
        if batch:
            accepted, rejected, errors = submit_batch(
                args.url, api_key, batch, args.timeout
            )
            accepted_total += accepted
            rejected_total += rejected
            for error in errors:
                print(f"Rejected batch item: {error}", file=sys.stderr)
    except (ValueError, URLError, TimeoutError) as exc:
        print(f"Ingestion failed: {exc}", file=sys.stderr)
        return 1
    finally:
        if close_stream:
            stream.close()

    print(f"Accepted: {accepted_total}; rejected: {rejected_total}")
    return 1 if rejected_total else 0


if __name__ == "__main__":
    raise SystemExit(main())
