"""Pure indicator validation; no DNS, HTTP or network access."""
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit


def normalize_domain(value: str) -> str:
    try:
        domain = value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("invalid internationalized domain") from exc
    labels = domain.split(".")
    if not domain or len(domain) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in labels
    ):
        raise ValueError("invalid domain")
    return domain


def normalize(kind: str, value: str) -> str:
    """Validate and canonicalize a supported indicator."""
    if not isinstance(kind, str) or not isinstance(value, str):
        raise ValueError("type and value must be strings")
    kind = kind.strip().lower()
    value = value.strip()
    if not value or len(value) > 2048:
        raise ValueError("value must contain 1..2048 characters")
    if any(ord(char) < 32 for char in value):
        raise ValueError("control characters are not accepted")
    if kind == "domain":
        return normalize_domain(value)
    if kind in ("ipv4", "ipv6"):
        try:
            address = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError(f"invalid {kind} address") from exc
        if (kind == "ipv4") != (address.version == 4):
            raise ValueError(f"expected {kind}")
        return address.compressed
    if kind == "url":
        try:
            parsed = urlsplit(value)
            if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
                raise ValueError("URL must be absolute HTTP(S)")
            if parsed.username is not None or parsed.password is not None:
                raise ValueError("URL credentials are not accepted")
            port = parsed.port
            host = parsed.hostname.rstrip(".")
        except ValueError as exc:
            if str(exc) == "URL credentials are not accepted":
                raise
            raise ValueError("invalid URL or port") from exc
        try:
            address = ipaddress.ip_address(host)
            host = f"[{address.compressed}]" if address.version == 6 else address.compressed
        except ValueError:
            host = normalize_domain(host)
        scheme = parsed.scheme.lower()
        if port is not None and not (
            (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
        ):
            host = f"{host}:{port}"
        return urlunsplit((scheme, host, parsed.path or "/", parsed.query, ""))
    if kind == "email":
        if value.count("@") != 1:
            raise ValueError("invalid email")
        local, domain = value.rsplit("@", 1)
        if (
            not local or len(local) > 64 or any(char.isspace() for char in local)
            or any(char in local for char in '<>()[],;:"\\')
        ):
            raise ValueError("invalid email")
        return f"{local}@{normalize_domain(domain)}"
    if kind == "sha256":
        if not re.fullmatch(r"[a-fA-F0-9]{64}", value):
            raise ValueError("SHA-256 must be 64 hex characters")
        return value.lower()
    raise ValueError("unsupported indicator type")
