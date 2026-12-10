"""FastAPI entrypoint for the Bubbble scan service."""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from typing import Literal, Optional

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from backend.threat_intel.scheduler import ThreatIntelScheduler
from backend.url_analysis.google_safe_browsing import GoogleSafeBrowsingChecker
from backend.url_analysis.scanner import ScanPipeline
from backend.url_analysis.virustotal import VirusTotalChecker

logger = logging.getLogger(__name__)


class ScanRequest(BaseModel):
    url: str = Field(min_length=1, max_length=4096)
    sensitivity: Literal["low", "medium", "high"] = "medium"


class ScanSignal(BaseModel):
    source: str
    contribution: int
    detail: str


class ScanCheck(BaseModel):
    name: str
    status: str
    error: Optional[str] = None


class ScanResponse(BaseModel):
    url: str
    verdict: Literal["safe", "suspicious", "malicious", "unknown"]
    safe: bool
    score: int = Field(ge=0, le=100)
    threatType: Optional[str] = None
    source: str
    reason: str
    recommendedAction: str
    redirectChain: list[str]
    signals: list[ScanSignal]
    checks: list[ScanCheck]


class ScannerRuntime:
    def __init__(
        self,
        pipeline: ScanPipeline,
        *,
        safe_browsing: Optional[GoogleSafeBrowsingChecker],
        virustotal: Optional[VirusTotalChecker],
        scheduler: Optional[ThreatIntelScheduler],
    ) -> None:
        self.pipeline = pipeline
        self.safe_browsing = safe_browsing
        self.virustotal = virustotal
        self.scheduler = scheduler

    @property
    def configured_sources(self) -> list[str]:
        sources = []
        if self.safe_browsing:
            sources.append("safe_browsing")
        if self.virustotal:
            sources.append("virustotal")
        if self.scheduler:
            sources.extend(["local_blocklist", "phishing_feeds"])
        return sources

    async def close(self) -> None:
        if self.scheduler:
            await self.scheduler.stop()
        if self.virustotal:
            await self.virustotal.__aexit__(None, None, None)
        if self.safe_browsing:
            await self.safe_browsing.__aexit__(None, None, None)


async def _create_runtime() -> ScannerRuntime:
    safe_browsing = None
    virustotal = None
    scheduler = None
    try:
        if os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY"):
            safe_browsing = GoogleSafeBrowsingChecker()
            await safe_browsing.__aenter__()

        if os.environ.get("VIRUSTOTAL_API_KEY"):
            virustotal = VirusTotalChecker()
            await virustotal.__aenter__()

        if os.environ.get("REDIS_URL"):
            scheduler = ThreatIntelScheduler()
            await scheduler.start()

        pipeline = ScanPipeline(
            safe_browsing=safe_browsing,
            virustotal=virustotal,
            blocklist=scheduler.blocklist if scheduler else None,
            phish_feed=scheduler.phish_checker if scheduler else None,
        )
        return ScannerRuntime(
            pipeline,
            safe_browsing=safe_browsing,
            virustotal=virustotal,
            scheduler=scheduler,
        )
    except Exception:
        if scheduler:
            await scheduler.stop()
        if virustotal:
            await virustotal.__aexit__(None, None, None)
        if safe_browsing:
            await safe_browsing.__aexit__(None, None, None)
        raise


@asynccontextmanager
async def lifespan(app: FastAPI):
    runtime = await _create_runtime()
    app.state.scanner_runtime = runtime
    logger.info("Bubbble scan API ready; configured sources: %s", runtime.configured_sources)
    try:
        yield
    finally:
        await runtime.close()


app = FastAPI(
    title="Bubbble Scan API",
    version="1.0.0",
    description="URL reputation scanning API for Bubbble clients.",
    lifespan=lifespan,
)


@app.get("/health")
async def health(request: Request) -> dict:
    runtime = getattr(request.app.state, "scanner_runtime", None)
    return {
        "status": "ok",
        "configuredSources": runtime.configured_sources if runtime else [],
    }


@app.post("/v1/scan", response_model=ScanResponse)
async def scan_url(body: ScanRequest, request: Request) -> ScanResponse:
    runtime = getattr(request.app.state, "scanner_runtime", None)
    if runtime is None:
        raise HTTPException(status_code=503, detail="Scan service is not ready")
    try:
        result = await runtime.pipeline.scan(body.url, body.sensitivity)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return ScanResponse(**result.as_dict())


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "backend.app:app",
        host=os.environ.get("BUBBBLE_HOST", "127.0.0.1"),
        port=int(os.environ.get("BUBBBLE_PORT", "8000")),
        reload=False,
    )
