"""OpenTrust HTTP API."""
import hashlib
import hmac
import os
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .normalization import normalize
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


def get_store(request: Request) -> Store:
    return request.app.state.store


def _production() -> bool:
    return os.getenv("OPENTRUST_ENV", "development").strip().casefold() == "production"


def _validate_production_config() -> None:
    if not _production():
        return
    if os.getenv("OPENTRUST_ALLOW_INSECURE_WRITES", "").strip().casefold() in {"1", "true", "yes"}:
        raise RuntimeError("OPENTRUST_ALLOW_INSECURE_WRITES is forbidden in production")
    names = ("OPENTRUST_API_KEY", "OPENTRUST_READ_API_KEY", "OPENTRUST_ADMIN_KEY")
    values = [os.getenv(name, "") for name in names]
    if any(len(value) < 32 or value.strip() != value or any(char.isspace() for char in value) for value in values):
        raise RuntimeError("production requires API, read and admin keys of at least 32 characters with no whitespace")
    placeholders = ("replace", "change", "your", "example", "placeholder")
    if any(len(set(value)) < 12 or value.casefold().startswith(placeholders) for value in values):
        raise RuntimeError("production secrets must be high-entropy values, not placeholders")
    if len(set(values)) != len(values):
        raise RuntimeError("production API, read and admin keys must be distinct")


def api_key(x_api_key: str | None = Header(default=None)) -> str:
    expected = os.getenv("OPENTRUST_API_KEY")
    if not expected:
        if os.getenv("OPENTRUST_ALLOW_INSECURE_WRITES", "").casefold() in {"1", "true", "yes"}:
            return "development-bypass"
        raise HTTPException(status_code=503, detail="writes disabled: configure OPENTRUST_API_KEY")
    if not x_api_key or not hmac.compare_digest(x_api_key, expected):
        raise HTTPException(status_code=401, detail="invalid or missing API key")
    fingerprint = hashlib.sha256(x_api_key.encode("utf-8")).hexdigest()[:16]
    return f"key:{fingerprint}"


def read_key(x_api_key: str | None = Header(default=None)) -> None:
    expected = os.getenv("OPENTRUST_READ_API_KEY")
    if not expected and not _production():
        return
    if not expected or not x_api_key or not hmac.compare_digest(x_api_key, expected):
        raise HTTPException(status_code=401, detail="invalid or missing read API key")


def admin_key(x_admin_key: str | None = Header(default=None)) -> None:
    expected = os.getenv("OPENTRUST_ADMIN_KEY")
    if not expected or not x_admin_key or not hmac.compare_digest(x_admin_key, expected):
        raise HTTPException(status_code=403, detail="admin access not configured or denied")


@asynccontextmanager
async def lifespan(app: FastAPI):
    _validate_production_config()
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
    response = await call_next(request)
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
    actor: str = Depends(api_key),
    database: Store = Depends(get_store),
):
    try:
        kind = payload.type.lower()
        value = normalize(kind, payload.value)
        return database.upsert(kind, value, payload.source, payload.confidence,
                               payload.tags, payload.reference, payload.note, actor=actor)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/v1/indicators/batch")
def batch(
    items: list[IndicatorIn],
    actor: str = Depends(api_key),
    database: Store = Depends(get_store),
):
    if len(items) > 100:
        raise HTTPException(status_code=422, detail="batch limit is 100")
    results, errors = [], []
    for index, item in enumerate(items):
        try:
            kind = item.type.lower()
            value = normalize(kind, item.value)
            results.append(database.upsert(kind, value, item.source, item.confidence,
                                           item.tags, item.reference, item.note, actor=actor))
        except ValueError as exc:
            errors.append({"index": index, "error": str(exc)})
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
