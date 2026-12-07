"""OpenTrust HTTP API."""
import hashlib
import hmac
import json
import os
import re
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .metrics import Metrics
from .normalization import normalize
from .ratelimit import RateLimiter
from .store import Store


class IndicatorIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: str = Field(min_length=1, max_length=16)
    value: str = Field(min_length=1, max_length=2048)
    source: str = Field(min_length=1, max_length=128)
    confidence: float = Field(default=0.5, ge=0, le=1)
    tags: list[Annotated[str, Field(min_length=1, max_length=64)]] = Field(default_factory=list, max_length=30)
    reference: str | None = Field(default=None, max_length=2048)
    note: str | None = Field(default=None, max_length=2000)

    @field_validator("type", "source")
    @classmethod
    def strip_required_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("must not be blank")
        return value

    @field_validator("tags")
    @classmethod
    def normalize_tags(cls, values: list[str]) -> list[str]:
        cleaned = [tag.strip() for tag in values]
        if any(not tag for tag in cleaned):
            raise ValueError("tags must not be blank")
        return cleaned


class APIKeyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    role: Literal["read", "write", "read_write", "admin", "feed"]
    source: str | None = Field(default=None, max_length=128)

    @field_validator("name")
    @classmethod
    def strip_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("name must not be blank")
        return value

    @field_validator("source")
    @classmethod
    def strip_source(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        return value or None

    @model_validator(mode="after")
    def validate_feed_source(self) -> "APIKeyCreate":
        if self.role == "feed" and not self.source:
            raise ValueError("feed API keys require a source ID")
        if self.role == "feed" and not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", self.source or ""
        ):
            raise ValueError(
                "feed source IDs must use letters, digits, dot, underscore or hyphen"
            )
        if self.role != "feed" and self.source is not None:
            raise ValueError("only feed API keys may have a source ID")
        return self


class AuditCheckpointIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: int = Field(ge=4, le=5)
    event_id: int = Field(ge=0)
    event_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    integrity: dict[str, bool | int | None]
    generated_at: str = Field(min_length=1, max_length=64)
    algorithm: str = Field(pattern="^HMAC-SHA256$")
    signature: str = Field(pattern=r"^[0-9a-f]{64}$")


def get_store(request: Request) -> Store:
    return request.app.state.store


def _production() -> bool:
    return os.getenv("OPENTRUST_ENV", "development").strip().casefold() == "production"


def _feed_keys() -> dict[str, str]:
    raw = os.getenv("OPENTRUST_FEED_KEYS", "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError("OPENTRUST_FEED_KEYS must be a JSON object") from exc
    if not isinstance(parsed, dict):
        raise TypeError("OPENTRUST_FEED_KEYS must be a JSON object")
    if len(parsed) > 100:
        raise RuntimeError("OPENTRUST_FEED_KEYS supports at most 100 feeds")
    feeds = {}
    for source, secret in parsed.items():
        if (
            not isinstance(source, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", source)
            or not isinstance(secret, str)
            or not secret
            or not secret.isascii()
            or any(char.isspace() for char in secret)
        ):
            raise RuntimeError("feed source names and secrets must be valid non-empty strings")
        if source.casefold() in {name.casefold() for name in feeds}:
            raise RuntimeError("feed source names must be unique ignoring case")
        feeds[source] = secret
    return feeds


def _validate_production_config() -> None:
    if not _production():
        return
    if os.getenv("OPENTRUST_ALLOW_INSECURE_WRITES", "").strip().casefold() in {"1", "true", "yes"}:
        raise RuntimeError("OPENTRUST_ALLOW_INSECURE_WRITES is forbidden in production")
    names = (
        "OPENTRUST_API_KEY",
        "OPENTRUST_READ_API_KEY",
        "OPENTRUST_ADMIN_KEY",
        "OPENTRUST_AUDIT_SIGNING_KEY",
    )
    values = [os.getenv(name, "") for name in names]
    if any(
        len(value) < 32
        or not value.isascii()
        or value.strip() != value
        or any(char.isspace() for char in value)
        for value in values
    ):
        raise RuntimeError(
            "production requires API, read, admin and audit-signing keys of at least 32 "
            "characters (ASCII only, no whitespace)"
        )
    placeholders = ("replace", "change", "your", "example", "placeholder")
    if any(len(set(value)) < 12 or value.casefold().startswith(placeholders) for value in values):
        raise RuntimeError("production secrets must be high-entropy values, not placeholders")
    feeds = _feed_keys()
    feed_values = list(feeds.values())
    if any(
        len(secret) < 32
        or len(set(secret)) < 12
        or secret.casefold().startswith(placeholders)
        for secret in feed_values
    ):
        raise RuntimeError("production feed secrets must be high-entropy values of at least 32 characters")
    if len(set(values + feed_values)) != len(values) + len(feed_values):
        raise RuntimeError("production API, read, admin, audit-signing and feed keys must be distinct")
    trusted_sources = {
        source.strip().casefold()
        for source in os.getenv("OPENTRUST_TRUSTED_SOURCES", "").split(",")
        if source.strip()
    }
    if any(
        not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", source)
        for source in trusted_sources
    ):
        raise RuntimeError("trusted source IDs must be valid feed source names")


def api_key(
    request: Request, x_api_key: str | None = Header(default=None)
) -> dict:
    expected = os.getenv("OPENTRUST_API_KEY")
    feeds = _feed_keys()
    if (
        expected
        and x_api_key
        and x_api_key.isascii()
        and expected.isascii()
        and hmac.compare_digest(x_api_key, expected)
    ):
        fingerprint = hashlib.sha256(x_api_key.encode("utf-8")).hexdigest()[:16]
        return {
            "actor": f"key:{fingerprint}",
            "source": None,
            "source_verified": False,
        }
    if x_api_key and x_api_key.isascii():
        for source, secret in feeds.items():
            if hmac.compare_digest(x_api_key, secret):
                return {
                    "actor": f"feed:{source}",
                    "source": source,
                    "source_verified": True,
                }
        managed = request.app.state.store.lookup_api_key(x_api_key)
        if managed:
            if managed["role"] == "read":
                raise HTTPException(status_code=403, detail="write permission required")
            if managed["role"] == "feed":
                return {
                    "actor": f"managed-feed:{managed['id']}",
                    "source": managed["source"],
                    "source_verified": True,
                }
            return {
                "actor": f"managed-api-key:{managed['id']}",
                "source": None,
                "source_verified": False,
            }
    if not x_api_key:
        if expected or feeds or request.app.state.store.has_active_api_keys():
            raise HTTPException(status_code=401, detail="invalid or missing API key")
        if os.getenv("OPENTRUST_ALLOW_INSECURE_WRITES", "").strip().casefold() in {
            "1", "true", "yes"
        }:
            return {"actor": "development-bypass", "source": None, "source_verified": False}
        raise HTTPException(
            status_code=503, detail="writes disabled: configure OPENTRUST_API_KEY"
        )
    raise HTTPException(status_code=401, detail="invalid or missing API key")


def _evidence_source(requested_source: str, identity: dict) -> str:
    authenticated_source = identity["source"]
    if authenticated_source and requested_source != authenticated_source:
        raise HTTPException(
            status_code=403,
            detail="source does not match the authenticated feed credential",
        )
    return authenticated_source or requested_source


def read_key(
    request: Request, x_api_key: str | None = Header(default=None)
) -> str:
    expected = os.getenv("OPENTRUST_READ_API_KEY")
    if (
        x_api_key
        and expected
        and x_api_key.isascii()
        and expected.isascii()
        and hmac.compare_digest(x_api_key, expected)
    ):
        return "environment-read-key"
    if x_api_key and x_api_key.isascii():
        managed = request.app.state.store.lookup_api_key(x_api_key)
        if managed:
            if managed["role"] in {"read", "read_write", "admin"}:
                return f"managed-api-key:{managed['id']}"
            raise HTTPException(status_code=403, detail="read permission required")
    if (
        not expected
        and not _production()
        and not request.app.state.store.has_active_api_keys()
    ):
        return "development-read-bypass"
    if not expected and _production():
        raise HTTPException(
            status_code=503, detail="reads disabled: configure OPENTRUST_READ_API_KEY"
        )
    raise HTTPException(status_code=401, detail="invalid or missing read API key")


def admin_key(
    request: Request, x_admin_key: str | None = Header(default=None)
) -> str:
    expected = os.getenv("OPENTRUST_ADMIN_KEY")
    if (
        expected
        and x_admin_key
        and expected.isascii()
        and x_admin_key.isascii()
        and hmac.compare_digest(x_admin_key, expected)
    ):
        fingerprint = hashlib.sha256(x_admin_key.encode("ascii")).hexdigest()[:16]
        return f"admin:environment:{fingerprint}"
    if x_admin_key and x_admin_key.isascii():
        managed = request.app.state.store.lookup_api_key(x_admin_key)
        if managed and managed["role"] == "admin":
            return f"admin:managed-key:{managed['id']}"
    raise HTTPException(status_code=403, detail="admin access not configured or denied")



@asynccontextmanager
async def lifespan(app: FastAPI):
    _validate_production_config()
    _feed_keys()
    app.state.rate_limiter = RateLimiter.from_env()
    app.state.metrics = Metrics()
    database = Store()
    app.state.store = database
    try:
        yield
    finally:
        database.close()


_docs_enabled = not _production()
app = FastAPI(title="OpenTrust API", version="0.1.0",
              description="Evidence-first threat intelligence; scores are triage signals.",
              lifespan=lifespan, docs_url="/docs" if _docs_enabled else None,
              redoc_url="/redoc" if _docs_enabled else None,
              openapi_url="/openapi.json" if _docs_enabled else None)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    started = time.perf_counter()
    response = None
    if request.url.path not in {"/healthz", "/readyz"}:
        client_id = request.client.host if request.client else "unknown"
        retry_after = request.app.state.rate_limiter.check(client_id)
        if retry_after is not None:
            response = JSONResponse(
                status_code=429,
                content={"detail": "rate limit exceeded"},
                headers={"Retry-After": str(retry_after)},
            )
    if response is None:
        response = await call_next(request)
    route = request.scope.get("route")
    route_path = getattr(route, "path", None)
    if route_path is None:
        route_path = "unmatched" if response.status_code == 404 else request.url.path
    request.app.state.metrics.record(
        request.method, route_path, response.status_code, time.perf_counter() - started
    )
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.get("/healthz")
def health():
    return {"status": "ok", "service": "opentrust", "version": "0.1.0"}


@app.get("/readyz")
def readiness(database: Store = Depends(get_store)):
    try:
        database.ping()
    except Exception as exc:
        raise HTTPException(status_code=503, detail="database unavailable") from exc
    return {"status": "ready", "database": "ok"}


@app.post("/v1/indicators", status_code=201)
def add(
    payload: IndicatorIn,
    identity: dict = Depends(api_key),
    database: Store = Depends(get_store),
):
    try:
        kind = payload.type.lower()
        value = normalize(kind, payload.value)
        source = _evidence_source(payload.source, identity)
        return database.upsert(
            kind, value, source, payload.confidence, payload.tags, payload.reference, payload.note,
            actor=identity["actor"], source_verified=identity["source_verified"],
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/v1/indicators/batch")
def batch(
    items: list[IndicatorIn],
    identity: dict = Depends(api_key),
    database: Store = Depends(get_store),
):
    if len(items) > 100:
        raise HTTPException(status_code=422, detail="batch limit is 100")
    results, errors = [], []
    for index, item in enumerate(items):
        try:
            kind = item.type.lower()
            value = normalize(kind, item.value)
            source = _evidence_source(item.source, identity)
            results.append(database.upsert(
                kind, value, source, item.confidence, item.tags, item.reference, item.note,
                actor=identity["actor"], source_verified=identity["source_verified"],
            ))
        except ValueError as exc:
            errors.append({"index": index, "error": str(exc)})
        except HTTPException as exc:
            errors.append({"index": index, "error": exc.detail})
    return {"accepted": len(results), "rejected": len(errors),
            "results": results, "errors": errors}


@app.get("/v1/indicators", dependencies=[Depends(read_key)])
def listing(kind: str | None = None, limit: int = Query(default=50, ge=1, le=200),
            database: Store = Depends(get_store)):
    if kind is not None:
        kind = kind.strip().lower()
        if kind not in {"domain", "url", "ipv4", "ipv6", "email", "sha256"}:
            raise HTTPException(status_code=422, detail="unsupported indicator type")
    return {"items": database.list(kind, limit), "limit": limit}


@app.get("/v1/indicators/{kind}/{value:path}", dependencies=[Depends(read_key)])
def lookup(kind: str, value: str, database: Store = Depends(get_store)):
    kind = kind.strip().lower()
    try:
        canonical = normalize(kind, value)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    result = database.get(kind.lower(), canonical)
    if result is None:
        raise HTTPException(status_code=404, detail="indicator not found")
    return result


@app.get("/admin/stats", dependencies=[Depends(admin_key)])
def stats(database: Store = Depends(get_store)):
    return {"indicators": database.count()}


@app.get("/admin/audit", dependencies=[Depends(admin_key)])
def audit(limit: int = Query(default=100, ge=1, le=500),
          database: Store = Depends(get_store)):
    return database.audit_log(limit)



@app.post("/admin/api-keys", status_code=201)
def create_managed_api_key(
    payload: APIKeyCreate,
    request: Request,
    actor: str = Depends(admin_key),
):
    created = request.app.state.store.create_api_key(
        payload.name, payload.role, payload.source, actor=actor
    )
    return JSONResponse(
        content=created,
        status_code=201,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


@app.get("/admin/api-keys")
def list_managed_api_keys(request: Request, _actor: str = Depends(admin_key)):
    return {"items": request.app.state.store.list_api_keys()}


@app.delete("/admin/api-keys/{key_id}")
def revoke_managed_api_key(
    key_id: int, request: Request, actor: str = Depends(admin_key)
):
    if not request.app.state.store.revoke_api_key(key_id, actor=actor):
        raise HTTPException(
            status_code=404, detail="API key not found or already revoked"
        )
    return {"id": key_id, "revoked": True}


@app.get("/metrics", dependencies=[Depends(admin_key)])
def metrics(request: Request):
    return Response(
        content=request.app.state.metrics.render(),
        media_type="text/plain; version=0.0.4",
    )



def _audit_checkpoint_bytes(payload: dict) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


@app.get("/admin/audit/checkpoint", dependencies=[Depends(admin_key)])
def create_audit_checkpoint(database: Store = Depends(get_store)):
    signing_key = os.getenv("OPENTRUST_AUDIT_SIGNING_KEY", "")
    if len(signing_key) < 32 or not signing_key.isascii():
        raise HTTPException(status_code=503, detail="audit checkpoint signing is not configured")
    checkpoint = database.audit_checkpoint()
    if not checkpoint["integrity"]["valid"]:
        raise HTTPException(status_code=409, detail="cannot checkpoint an invalid audit chain")
    payload = checkpoint | {
        "generated_at": datetime.now(UTC).isoformat(),
        "algorithm": "HMAC-SHA256",
    }
    signature = hmac.new(
        signing_key.encode("ascii"), _audit_checkpoint_bytes(payload), hashlib.sha256
    ).hexdigest()
    return payload | {"signature": signature}


@app.post("/admin/audit/checkpoint/verify", dependencies=[Depends(admin_key)])
def verify_audit_checkpoint(
    checkpoint: AuditCheckpointIn,
    database: Store = Depends(get_store),
):
    signing_key = os.getenv("OPENTRUST_AUDIT_SIGNING_KEY", "")
    if len(signing_key) < 32 or not signing_key.isascii():
        raise HTTPException(status_code=503, detail="audit checkpoint signing is not configured")
    payload = checkpoint.model_dump(exclude={"signature"})
    expected_signature = hmac.new(
        signing_key.encode("ascii"), _audit_checkpoint_bytes(payload), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(checkpoint.signature, expected_signature):
        raise HTTPException(status_code=400, detail="invalid audit checkpoint signature")
    integrity = database.verify_audit_chain()
    present = database.audit_checkpoint_matches(checkpoint.event_id, checkpoint.event_hash)
    return {
        "signature_valid": True,
        "checkpoint_present": present,
        "chain_valid": integrity["valid"],
        "matches": present and integrity["valid"],
        "integrity": integrity,
    }
