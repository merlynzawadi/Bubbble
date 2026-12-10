import unittest

from backend.threat_intel.local_blocklist import BlocklistHit
from backend.url_analysis.scanner import ScanPipeline, validate_scan_url
from backend.url_analysis.google_safe_browsing import SafeBrowsingHit
from backend.url_analysis.virustotal import VTStats, VirusTotalResult


class EmptyChecker:
    async def check_url(self, url):
        return None


class FailingChecker:
    async def check_url(self, url):
        raise RuntimeError("provider unavailable")


class BlocklistChecker:
    async def check_url(self, url):
        return BlocklistHit(
            value="example.com",
            hit_type="domain",
            source="test-feed",
        )


class VirusTotalCheckerStub:
    async def check_url(self, url):
        return VirusTotalResult(
            url=url,
            scan_id="test",
            stats=VTStats(malicious=13),
        )


class PendingVirusTotalChecker:
    async def check_url(self, url):
        return VirusTotalResult(url=url, scan_id="pending", pending=True)


class SafeBrowsingCheckerStub:
    async def check_url(self, url):
        return SafeBrowsingHit(
            url=url,
            threat_type="MALWARE",
            platform_type="ANY_PLATFORM",
            threat_entry_type="URL",
        )


class ScanPipelineTests(unittest.IsolatedAsyncioTestCase):
    async def test_no_successful_provider_returns_unknown_not_safe(self):
        result = await ScanPipeline().scan("https://example.com")

        self.assertEqual(result.verdict, "unknown")
        self.assertFalse(result.safe)

    async def test_provider_failure_returns_unknown_not_safe(self):
        result = await ScanPipeline(safe_browsing=FailingChecker()).scan(
            "https://example.com"
        )

        self.assertEqual(result.verdict, "unknown")
        self.assertFalse(result.safe)
        self.assertEqual(result.checks[0].status, "error")

    async def test_partial_provider_failure_does_not_claim_link_is_safe(self):
        result = await ScanPipeline(
            safe_browsing=EmptyChecker(),
            virustotal=FailingChecker(),
        ).scan("https://example.com")

        self.assertEqual(result.verdict, "unknown")
        self.assertFalse(result.safe)

    async def test_clean_successful_check_returns_safe(self):
        result = await ScanPipeline(safe_browsing=EmptyChecker()).scan(
            "https://example.com"
        )

        self.assertEqual(result.verdict, "safe")
        self.assertTrue(result.safe)

    async def test_pending_provider_result_is_not_treated_as_clean(self):
        result = await ScanPipeline(virustotal=PendingVirusTotalChecker()).scan(
            "https://example.com"
        )

        self.assertEqual(result.verdict, "unknown")
        self.assertFalse(result.safe)
        self.assertEqual(result.checks[0].status, "pending")

    async def test_blocklist_match_is_malicious(self):
        result = await ScanPipeline(blocklist=BlocklistChecker()).scan(
            "https://example.com"
        )

        self.assertEqual(result.verdict, "malicious")
        self.assertGreaterEqual(result.score, 70)
        self.assertEqual(result.threat_type, "known threat")

    async def test_sensitivity_adjusts_verdict_without_changing_score(self):
        scanner = ScanPipeline(
            virustotal=VirusTotalCheckerStub(),
            safe_browsing=SafeBrowsingCheckerStub(),
        )

        medium = await scanner.scan("https://example.com", "medium")
        high = await scanner.scan("https://example.com", "high")

        self.assertEqual(medium.score, 65)
        self.assertEqual(medium.verdict, "suspicious")
        self.assertEqual(high.score, 65)
        self.assertEqual(high.verdict, "malicious")


class ScanUrlValidationTests(unittest.TestCase):
    def test_accepts_public_http_url(self):
        self.assertEqual(
            validate_scan_url(" https://example.com/login "),
            "https://example.com/login",
        )

    def test_rejects_non_http_schemes_and_local_destinations(self):
        for value in (
            "file:///etc/passwd",
            "http://localhost/admin",
            "http://127.0.0.1/",
            "http://192.168.1.1/",
            "http://service.internal/",
            "https://user:password@example.com/",
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_scan_url(value)


if __name__ == "__main__":
    unittest.main()
