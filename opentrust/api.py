"""OpenTrust HTTP API."""
import hmac,os
from contextlib import asynccontextmanager
from fastapi import FastAPI,Depends,Header,HTTPException,Query
from pydantic import BaseModel,Field
from .normalization import normalize
from .store import Store
store=Store()
class IndicatorIn(BaseModel):
    type:str
    value:str=Field(min_length=1,max_length=2048)
    source:str=Field(min_length=1,max_length=128)
    confidence:float=Field(default=.5,ge=0,le=1)
    tags:list[str]=Field(default_factory=list,max_length=30)
    reference:str|None=Field(default=None,max_length=2048)
    note:str|None=Field(default=None,max_length=2000)
def api_key(x_api_key:str|None=Header(default=None)):
    expected=os.getenv("OPENTRUST_API_KEY")
    if expected and (not x_api_key or not hmac.compare_digest(x_api_key,expected)):
        raise HTTPException(401,"invalid or missing API key")
def admin_key(x_admin_key:str|None=Header(default=None)):
    expected=os.getenv("OPENTRUST_ADMIN_KEY")
    if not expected or not x_admin_key or not hmac.compare_digest(x_admin_key,expected):
        raise HTTPException(403,"admin access not configured or denied")
@asynccontextmanager
async def lifespan(app): store.init(); yield
app=FastAPI(title="OpenTrust API",version="0.1.0",description="Evidence-first threat intelligence; scores are triage signals.",lifespan=lifespan)
@app.get("/healthz")
def health(): return {"status":"ok","service":"opentrust","version":"0.1.0"}
@app.post("/v1/indicators",status_code=201,dependencies=[Depends(api_key)])
def add(payload:IndicatorIn):
    try:
        kind=payload.type.lower().strip(); value=normalize(kind,payload.value)
        return store.upsert(kind,value,payload.source.strip(),payload.confidence,payload.tags,payload.reference,payload.note)
    except ValueError as exc: raise HTTPException(422,str(exc)) from exc
@app.post("/v1/indicators/batch",dependencies=[Depends(api_key)])
def batch(items:list[IndicatorIn]):
    if len(items)>100: raise HTTPException(422,"batch limit is 100")
    results=[]; errors=[]
    for i,item in enumerate(items):
        try:
            kind=item.type.lower().strip(); value=normalize(kind,item.value)
            results.append(store.upsert(kind,value,item.source.strip(),item.confidence,item.tags,item.reference,item.note))
        except ValueError as exc: errors.append({"index":i,"error":str(exc)})
    return {"accepted":len(results),"rejected":len(errors),"results":results,"errors":errors}
@app.get("/v1/indicators")
def listing(kind:str|None=None,limit:int=Query(50,ge=1,le=200)):
    return {"items":store.list(kind,limit),"limit":limit}
@app.get("/v1/indicators/{kind}/{value}")
def lookup(kind:str,value:str):
    try: canonical=normalize(kind,value)
    except ValueError as exc: raise HTTPException(422,str(exc)) from exc
    result=store.get(kind,canonical)
    if not result: raise HTTPException(404,"indicator not found")
    return result
@app.get("/admin/stats",dependencies=[Depends(admin_key)])
def stats(): return {"indicators":len(store.list(limit=200)),"count_cap":200}
