"""HTTP API + static UI. Run: uvicorn backend.app:app --reload"""
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.analyzer import analyze

ROOT = Path(__file__).resolve().parent.parent
MAX_UPLOAD = 50 * 1024 * 1024

app = FastAPI(title="PCAP Analyzer")


@app.middleware("http")
async def limit_upload(request: Request, call_next):
    # reject before the body is spooled to disk; Content-Length is checked again below for chunked uploads
    if int(request.headers.get("content-length") or 0) > MAX_UPLOAD + 64 * 1024:
        return JSONResponse({"detail": "file larger than 50 MB"}, status_code=413)
    return await call_next(request)


@app.post("/api/analyze")
def analyze_upload(file: UploadFile):  # sync def: FastAPI runs it in a worker thread
    if file.size is not None and file.size > MAX_UPLOAD:
        raise HTTPException(413, "file larger than 50 MB")
    try:
        return analyze(file.file, file.filename or "upload")
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/sample")
def sample():
    with open(ROOT / "samples" / "sample.pcap", "rb") as f:
        return analyze(f, "sample.pcap")


@app.get("/healthz")
def healthz():
    return {"ok": True}


if (ROOT / "static").is_dir():  # built React app (see Dockerfile)
    app.mount("/", StaticFiles(directory=ROOT / "static", html=True), name="ui")
