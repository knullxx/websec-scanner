"""
WebSec Scanner — FastAPI REST API  (Pydantic v1 compatible)
"""
import asyncio
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import FastAPI, HTTPException, BackgroundTasks, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, validator

from config.settings import ScanConfig
from scanner.orchestrator import ScanOrchestrator
from reports.reporter import Reporter

app = FastAPI(
    title="WebSec Scanner API",
    description="Professional Web Application Security Scanner — Educational Use Only",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

_scans: dict = {}
_scan_counter = 0


class ScanRequest(BaseModel):
    target: str
    max_depth: int = 3
    max_urls: int = 200
    rate_limit: float = 5.0
    plugins: List[str] = ["headers", "cors", "redirect", "xss", "sqli", "sensitive_files"]
    concurrency: int = 5
    verify_ssl: bool = False
    proxy: Optional[str] = None

    @validator("target")
    def target_must_be_http(cls, v):
        if not v.startswith(("http://", "https://")):
            raise ValueError("target must start with http:// or https://")
        return v

    class Config:
        extra = "forbid"


async def _run_scan(scan_id: int, config: ScanConfig):
    store = _scans[scan_id]
    store["status"]     = "running"
    store["started_at"] = datetime.now(timezone.utc).isoformat()

    def on_progress(progress):
        store["phase"]   = progress.phase.value
        store["message"] = progress.message

    try:
        orchestrator = ScanOrchestrator(config, progress_callback=on_progress)
        result = await orchestrator.run()
        store["result"]       = result
        store["status"]       = "complete"
        store["phase"]        = "complete"
        store["completed_at"] = datetime.now(timezone.utc).isoformat()
        store["risk_score"]   = result.risk_score
    except Exception as e:
        store["status"]  = "error"
        store["phase"]   = "error"
        store["message"] = str(e)


@app.get("/api/health")
def health():
    return {"status": "ok", "scanner": "WebSec Scanner v1.0"}


@app.post("/api/scans", status_code=202)
async def create_scan(req: ScanRequest, background_tasks: BackgroundTasks):
    """Start a new security scan. Only scan targets you are authorized to test."""
    global _scan_counter
    _scan_counter += 1
    scan_id = _scan_counter

    config = ScanConfig(
        target=req.target,
        max_depth=req.max_depth,
        max_urls=req.max_urls,
        rate_limit=req.rate_limit,
        plugins=req.plugins,
        concurrency=req.concurrency,
        verify_ssl=req.verify_ssl,
        proxy=req.proxy,
    )

    _scans[scan_id] = {
        "id": scan_id, "target": req.target,
        "status": "queued", "phase": "idle", "message": "",
        "risk_score": 0, "result": None,
        "started_at": None, "completed_at": None, "config": config,
    }

    background_tasks.add_task(_run_scan, scan_id, config)
    return {
        "id": scan_id, "status": "queued", "target": req.target,
        "message": f"Scan #{scan_id} queued. Poll /api/scans/{scan_id} for progress.",
    }


@app.get("/api/scans")
def list_scans():
    summaries = []
    for sid, s in _scans.items():
        r = s.get("result")
        summaries.append({
            "id": sid, "target": s["target"],
            "status": s["status"], "phase": s["phase"], "message": s["message"],
            "risk_score": s["risk_score"],
            "total_findings": len(r.findings) if r else 0,
            "endpoints_discovered": len(r.endpoints) if r else 0,
            "started_at": s["started_at"], "completed_at": s["completed_at"],
        })
    return {"scans": summaries}


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: int):
    if scan_id not in _scans:
        raise HTTPException(404, "Scan not found")
    s = _scans[scan_id]
    r = s.get("result")
    data = {
        "id": scan_id, "target": s["target"],
        "status": s["status"], "phase": s["phase"], "message": s["message"],
        "risk_score": s["risk_score"],
        "started_at": s["started_at"], "completed_at": s["completed_at"],
    }
    if r:
        data["summary"] = {
            "endpoints_discovered": len(r.endpoints),
            "total_findings": len(r.findings),
            "severity_breakdown": r.severity_breakdown(),
        }
        data["technologies"] = [
            {"name": t.name, "category": t.category, "version": t.version}
            for t in r.technologies
        ]
        data["findings"]  = [f.to_dict() for f in r.findings]
        data["endpoints"] = [
            {"url": ep.url, "method": ep.method, "status_code": ep.status_code,
             "params": list(ep.params.keys()), "forms": len(ep.forms), "depth": ep.depth}
            for ep in r.endpoints[:200]
        ]
    return data


@app.get("/api/scans/{scan_id}/report")
def get_report(scan_id: int, format: str = Query("html")):
    if scan_id not in _scans:
        raise HTTPException(404, "Scan not found")
    s = _scans[scan_id]
    if s["status"] != "complete":
        raise HTTPException(400, f"Scan not complete (status: {s['status']})")
    reporter = Reporter(s["result"])
    if format == "json":
        return PlainTextResponse(reporter.to_json(), media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="scan_{scan_id}.json"'})
    elif format == "markdown":
        return PlainTextResponse(reporter.to_markdown(), media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="scan_{scan_id}.md"'})
    else:
        return HTMLResponse(reporter.to_html(),
            headers={"Content-Disposition": f'attachment; filename="scan_{scan_id}.html"'})


@app.delete("/api/scans/{scan_id}", status_code=204)
def delete_scan(scan_id: int):
    if scan_id not in _scans:
        raise HTTPException(404, "Scan not found")
    del _scans[scan_id]


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("api.app:app", host="0.0.0.0", port=8000, reload=True)
