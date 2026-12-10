"""Orchestrate the passive reputation checks used by the scan API."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from dataclasses import dataclass
from typing import Any, Optional, Protocol
from urllib.parse import urlsplit

from backend.url_analysis.risk_scorer import (
    RiskLevel,
    RiskScoreResult,
    RiskSignal,
    calculate_risk_score,
)

logger = logging.getLogger(__name__)

MAX_URL_LENGTH = 4096
LOCAL_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".home",
    ".home.arpa",
    ".lan",
)


class URLChecker(Protocol):
    async def check_url(self, url: str) -> Any: ...


def validate_scan_url(value: str) -> str:
    """Validate a URL without making a network request."""
    url = value.strip()
    if not url or len(url) > MAX_URL_LENGTH:
        raise ValueError(f"URL must be between 1 and {MAX_URL_LENGTH} characters")
    if any(ord(char) < 32 for char in url):
        raise ValueError("URL must not contain control characters")

    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        parsed.port  # Force validation of malformed ports.
    except ValueError as exc:
        raise ValueError("URL is malformed") from exc

    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Only absolute HTTP and HTTPS URLs are supported")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing user information are not supported")
    if not hostname:
        raise ValueError("URL must include a hostname")

    host = hostname.rstrip(".").lower()
    if host == "localhost" or host.endswith(LOCAL_HOST_SUFFIXES):
        raise ValueError("Local hostnames cannot be scanned")

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        try:
            host.encode("idna")
        except UnicodeError as exc:
            raise ValueError("URL hostname is invalid") from exc
    else:
        if not address.is_global:
            raise ValueError("Non-public IP addresses cannot be scanned")

    return url


@dataclass(frozen=True)
class SourceStatus:
    name: str
    status: str
    error: Optional[str] = None


@dataclass
class ScanResult:
    url: str
    verdict: str
    safe: bool
    score: int
    threat_type: Optional[str]
    source: str
    reason: str
    recommended_action: str
    redirect_chain: list[str]
    signals: list[RiskSignal]
    checks: list[SourceStatus]

    def as_dict(self) -> dict:
        return {
            "url": self.url,
            "verdict": self.verdict,
            "safe": self.safe,
            "score": self.score,
            "threatType": self.threat_type,
            "source": self.source,
            "reason": self.reason,
            "recommendedAction": self.recommended_action,
            "redirectChain": self.redirect_chain,
            "signals": [
                {
                    "source": signal.source,
                    "contribution": signal.contribution,
                    "detail": signal.detail,
                }
                for signal in self.signals
            ],
            "checks": [
                {"name": check.name, "status": check.status, "error": check.error}
                for check in self.checks
            ],
        }


class ScanPipeline:
    """Run configured reputation providers concurrently and combine results."""

    def __init__(
        self,
        *,
        safe_browsing: Optional[URLChecker] = None,
        virustotal: Optional[URLChecker] = None,
        blocklist: Optional[URLChecker] = None,
        phish_feed: Optional[URLChecker] = None,
        provider_timeout_seconds: float = 12,
    ) -> None:
        self.safe_browsing = safe_browsing
        self.virustotal = virustotal
        self.blocklist = blocklist
        self.phish_feed = phish_feed
        self.provider_timeout_seconds = provider_timeout_seconds

    async def scan(self, value: str, sensitivity: str = "medium") -> ScanResult:
        url = validate_scan_url(value)
        if sensitivity not in {"low", "medium", "high"}:
            raise ValueError("Sensitivity must be low, medium, or high")

        checks = await asyncio.gather(
            self._run_check("safe_browsing", self.safe_browsing, url),
            self._run_check("virustotal", self.virustotal, url),
            self._run_check("local_blocklist", self.blocklist, url),
            self._run_check("phishing_feeds", self.phish_feed, url),
        )
        values = {name: result for name, result, _ in checks}
        statuses = [status for _, _, status in checks if status is not None]

        score_result = calculate_risk_score(
            url,
            safe_browsing_hit=values.get("safe_browsing"),
            vt_result=values.get("virustotal"),
            phish_hit=values.get("phishing_feeds"),
        )
        blocklist_hit = values.get("local_blocklist")
        if blocklist_hit:
            score_result.signals.append(
                RiskSignal(
                    source="local_blocklist",
                    contribution=70,
                    detail=f"Listed by {blocklist_hit.source}",
                )
            )
            score_result.score = max(score_result.score, 70)
            score_result.level = RiskLevel.MALICIOUS
            score_result.recommended_action = (
                "This link matches a known threat-intelligence blocklist. "
                "Do not visit it."
            )

        verdict = self._verdict(score_result, statuses, sensitivity)
        if verdict == "unknown":
            score = 0
            threat_type = "unknown"
            reason = "Bubbble could not complete any configured threat checks."
            action = "Treat this link as unverified. Proceed only if you trust the sender."
        elif verdict == "malicious":
            score = score_result.score
            threat_type = self._threat_type(score_result) or "malicious"
            if score_result.level == RiskLevel.MALICIOUS:
                reason = score_result.recommended_action
            else:
                reason = (
                    "This link exceeded your risk threshold and has been blocked."
                )
            action = reason
        elif verdict == "suspicious":
            score = score_result.score
            threat_type = self._threat_type(score_result) or "suspicious"
            reason = (
                "This link has risk signals and should be treated with caution."
            )
            action = (
                "Proceed only if you fully trust the sender. Do not enter passwords "
                "or personal information."
            )
        else:
            score = score_result.score
            threat_type = None
            reason = "No configured threat source flagged this link."
            action = "This link passed the configured checks."

        return ScanResult(
            url=url,
            verdict=verdict,
            safe=verdict == "safe",
            score=score,
            threat_type=threat_type,
            source=(
                "cloud_api"
                if any(status.status == "ok" for status in statuses)
                else "unverified"
            ),
            reason=reason,
            recommended_action=action,
            redirect_chain=score_result.redirect_chain,
            signals=score_result.signals,
            checks=statuses,
        )

    async def _run_check(
        self,
        name: str,
        checker: Optional[URLChecker],
        url: str,
    ) -> tuple[str, Any, Optional[SourceStatus]]:
        if checker is None:
            return name, None, None

        try:
            result = await asyncio.wait_for(
                checker.check_url(url),
                timeout=self.provider_timeout_seconds,
            )
        except asyncio.TimeoutError:
            logger.warning("Threat check timed out: %s", name)
            return name, None, SourceStatus(name=name, status="error", error="timeout")
        except Exception:
            logger.error("Threat check failed: %s", name)
            return name, None, SourceStatus(
                name=name,
                status="error",
                error="provider request failed",
            )
        status = "pending" if getattr(result, "pending", False) else "ok"
        return name, result, SourceStatus(name=name, status=status)

    @staticmethod
    def _verdict(
        score_result: RiskScoreResult,
        statuses: list[SourceStatus],
        sensitivity: str,
    ) -> str:
        if not any(status.status == "ok" for status in statuses):
            return "unknown"
        if score_result.score == 0 and any(
            status.status != "ok" for status in statuses
        ):
            return "unknown"

        malicious_min = {
            "low": 80,
            "medium": 70,
            "high": 60,
        }[sensitivity]
        if any(signal.source == "local_blocklist" for signal in score_result.signals):
            return "malicious"
        if score_result.score >= malicious_min:
            return "malicious"
        if score_result.score > 0:
            return "suspicious"
        return "safe"

    @staticmethod
    def _threat_type(score_result: RiskScoreResult) -> Optional[str]:
        for signal in score_result.signals:
            if signal.source == "safe_browsing":
                return signal.detail.removeprefix("Threat type: ")
            if signal.source == "virustotal":
                return "malware"
            if signal.source in {"phishtank", "openphish"}:
                return signal.source
            if signal.source == "local_blocklist":
                return "known threat"
        return score_result.level.value if score_result.level != RiskLevel.SAFE else None
