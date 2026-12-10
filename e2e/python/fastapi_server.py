"""FastAPI on uvicorn behind the ASGI middleware (impl py-fastapi).
Run: PORT=8080 python -m uvicorn fastapi_server:app --host 127.0.0.1 --port 8080 --no-access-log"""
import json

from common import middleware_options
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from xwing_hpke.asgi import XWingHPKEMiddleware

IMPL = "py-fastapi"
app = FastAPI()


@app.get("/healthz")
async def healthz():
    return PlainTextResponse("ok")


@app.post("/echo")
async def echo(request: Request):
    body = await request.body()
    return JSONResponse({"echo": json.loads(body), "server": IMPL, "len": len(body)})


@app.get("/echo")
async def echo_get(request: Request):
    return JSONResponse({"query": dict(request.query_params), "server": IMPL})


app.add_middleware(XWingHPKEMiddleware, **middleware_options())
