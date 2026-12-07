"""SENTINEL AI optional backend: persistence, server-side analysis and Level-2 LLM enrichment (Starlette + Pydantic + sqlite3)."""
from __future__ import annotations
import pathlib, uuid
from pydantic import BaseModel, Field, ValidationError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from . import engine as E, llm
from .store import Store

store = Store()
class AnalyzeIn(BaseModel):
    text: str = Field(min_length=1, max_length=50000); save: bool = False
class EnrichIn(BaseModel):
    text: str = Field(min_length=1, max_length=50000)
class IncidentIn(BaseModel):
    message: str = Field(min_length=5, max_length=10000); id: str | None = Field(default=None, max_length=40, pattern=r"^[A-Za-z0-9_-]+$"); date: str | None = Field(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")
class HistoryIn(BaseModel):
    id: str = Field(min_length=1, max_length=60, pattern=r"^[A-Za-z0-9_.-]+$"); text: str = Field(min_length=1, max_length=50000); result: dict = {}

async def body(request: Request, model):
    try: return model.model_validate(await request.json())
    except ValidationError as e: raise Err(422, "; ".join(f"{'.'.join(map(str, x['loc']))}: {x['msg']}" for x in e.errors()[:3]))
    except ValueError: raise Err(400, "Request body must be valid JSON")
class Err(Exception):
    def __init__(self, status: int, detail: str): self.status, self.detail = status, detail

async def health(_): return JSONResponse(dict(ok=True, engine_version=E.VERSION, llm=llm.public_config(), stored_analyses=store.count(), incidents=len(store.incidents())))
async def analyze(r: Request):
    b = await body(r, AnalyzeIn); res = E.analyze(b.text, store.incidents())
    res["id"] = "EV-" + uuid.uuid4().hex[:8].upper()
    if b.save: store.save_analysis(res["id"], b.text[:E.MAX_INPUT], res)
    return JSONResponse(res)
async def enrich(r: Request):
    b = await body(r, EnrichIn)
    try: return JSONResponse(llm.enrich(b.text, E.analyze(b.text, store.incidents())))
    except llm.LlmError as e: raise Err(e.status, str(e))
async def incidents(_): return JSONResponse(store.incidents())
async def add_incident(r: Request):
    b = await body(r, IncidentIn); return JSONResponse(store.add_incident(b.message, b.id, b.date), status_code=201)
async def history(_): return JSONResponse(store.history())
async def add_history(r: Request):
    b = await body(r, HistoryIn); store.save_client(b.id, b.text[:E.MAX_INPUT], b.result); return JSONResponse(dict(ok=True, id=b.id), status_code=201)
async def del_history(r: Request):
    n = store.delete(r.path_params.get("eid")); return JSONResponse(dict(ok=True, deleted=n))
async def err(_, exc: Err): return JSONResponse(dict(detail=exc.detail), status_code=exc.status)
async def boom(_, exc: Exception): return JSONResponse(dict(detail="Internal error"), status_code=500)

routes = [Route("/api/health", health), Route("/api/analyze", analyze, methods=["POST"]), Route("/api/llm/enrich", enrich, methods=["POST"]),
          Route("/api/incidents", incidents, methods=["GET"]), Route("/api/incidents", add_incident, methods=["POST"]),
          Route("/api/history", history, methods=["GET"]), Route("/api/history", add_history, methods=["POST"]), Route("/api/history", del_history, methods=["DELETE"]), Route("/api/history/{eid}", del_history, methods=["DELETE"])]
dist = E.ROOT / "dist"
if dist.is_dir(): routes.append(Mount("/", StaticFiles(directory=str(dist), html=True)))
app = Starlette(routes=routes, exception_handlers={Err: err, Exception: boom})
