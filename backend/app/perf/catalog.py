"""Thresholds and the catalog of Lighthouse audits that A4 turns into findings.

Metric thresholds are the published Core Web Vitals / Lighthouse bands ("good" / "poor" boundaries). IMPORTANT: Core Web Vitals thresholds are defined
for FIELD data (75th percentile of real users). A4 applies them to LAB measurements as indicators only and says so in every finding.
Everything else here is a convention (documented as such), never presented as a standard.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.schemas import Severity

# metric id -> (Lighthouse audit id, unit, good <=, poor >, source)
METRICS: dict[str, tuple[str, str, float, float, str]] = {
    "LCP": (
        "largest-contentful-paint",
        "ms",
        2500,
        4000,
        "web.dev Core Web Vitals (field thresholds, applied to lab data as an indicator)",
    ),
    "CLS": (
        "cumulative-layout-shift",
        "",
        0.1,
        0.25,
        "web.dev Core Web Vitals (field thresholds, applied to lab data as an indicator)",
    ),
    "TBT": (
        "total-blocking-time",
        "ms",
        200,
        600,
        "Lighthouse scoring bands for lab TBT (INP is field-only and not measurable in a lab run)",
    ),
    "FCP": ("first-contentful-paint", "ms", 1800, 3000, "web.dev / Lighthouse FCP bands"),
    "SI": ("speed-index", "ms", 3400, 5800, "Lighthouse Speed Index bands"),
    "TTI": ("interactive", "ms", 3800, 7300, "Lighthouse TTI bands"),
    "TTFB": ("server-response-time", "ms", 800, 1800, "web.dev TTFB bands (root document response time)"),
}
# metrics that become findings when beyond "good" (the others are reported but only flagged when "poor")
PRIMARY = ("LCP", "CLS", "TBT")
TOTAL_BYTES_CONVENTION = (
    1_600_000  # A4 convention (not a standard): total transfer above ~1.6 MB is flagged as heavy
)
MIN_OPPORTUNITY_MS = 100
MIN_OPPORTUNITY_BYTES = 20_000


@dataclass(frozen=True)
class Opportunity:
    audit_id: str
    wtype: str
    title: str
    metrics: tuple[str, ...]  # metrics the audit's estimated savings relate to
    repairable: bool  # a source change in a supported Node/Express or React repo (no new dependency, no binary asset) is plausible
    remediation: str
    min_ms: float = MIN_OPPORTUNITY_MS
    min_bytes: float = MIN_OPPORTUNITY_BYTES


Opp = Opportunity
OPPORTUNITIES: dict[str, Opportunity] = {
    o.audit_id: o
    for o in [
        Opp(
            "render-blocking-insight",
            "perf.opp.render_blocking",
            "Render-blocking resources delay the first paint",
            ("FCP", "LCP"),
            True,
            "Load non-critical scripts with defer/async and non-critical CSS with a non-blocking pattern; inline only the critical CSS.",
        ),
        Opp(
            "server-response-time",
            "perf.opp.server_response",
            "Slow server response for the main document",
            ("TTFB", "FCP", "LCP"),
            False,
            "Reduce server processing time for the root document (caching, cheaper queries, a faster origin or a CDN).",
        ),
        Opp(
            "document-latency-insight",
            "perf.opp.document_latency",
            "Main document is slow or uncompressed",
            ("FCP", "LCP"),
            False,
            "Enable text compression (gzip/brotli) for HTML, avoid redirects and reduce server latency for the document request.",
        ),
        Opp(
            "unused-javascript",
            "perf.opp.unused_js",
            "Unused JavaScript is downloaded",
            ("FCP", "LCP"),
            False,
            "Split bundles and load code only when needed; remove unused libraries.",
        ),
        Opp(
            "unused-css-rules",
            "perf.opp.unused_css",
            "Unused CSS is downloaded",
            ("FCP", "LCP"),
            False,
            "Remove unused rules or split stylesheets per page.",
        ),
        Opp(
            "unminified-javascript",
            "perf.opp.unminified_js",
            "JavaScript is not minified",
            ("FCP", "LCP"),
            False,
            "Minify JavaScript in the build step.",
            min_bytes=10_000,
        ),
        Opp(
            "unminified-css",
            "perf.opp.unminified_css",
            "CSS is not minified",
            ("FCP", "LCP"),
            False,
            "Minify CSS in the build step.",
            min_bytes=10_000,
        ),
        Opp(
            "image-delivery-insight",
            "perf.opp.image_delivery",
            "Images are larger than needed",
            ("LCP",),
            False,
            "Resize images to their displayed size and serve modern formats (WebP/AVIF) with appropriate compression.",
        ),
        Opp(
            "cache-insight",
            "perf.opp.caching",
            "Static resources are not cached efficiently",
            ("FCP", "LCP"),
            True,
            "Send long-lived Cache-Control headers for fingerprinted static assets.",
        ),
        Opp(
            "unsized-images",
            "perf.opp.unsized_images",
            "Images without width and height cause layout shifts",
            ("CLS",),
            True,
            "Set explicit width and height attributes (or CSS aspect-ratio) on images so space is reserved before they load.",
            min_ms=0,
            min_bytes=0,
        ),
        Opp(
            "lcp-discovery-insight",
            "perf.opp.lcp_discovery",
            "The LCP resource is discovered late",
            ("LCP",),
            True,
            "Make the LCP image discoverable in the HTML, do not lazy-load it, and consider fetchpriority=high / preload.",
            min_ms=0,
            min_bytes=0,
        ),
        Opp(
            "long-tasks",
            "perf.opp.long_tasks",
            "Long main-thread tasks block interaction",
            ("TBT",),
            False,
            "Break up long tasks, defer non-essential work and reduce JavaScript execution time.",
            min_ms=100,
        ),
    ]
}

SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

DISCLAIMER = (
    "Lab measurements from real Lighthouse runs in this environment (simulated mobile throttling by default). They are indicators, not the experience of real users: "
    "real-user (field) data is reported separately and is unavailable unless a field-data source returned it. Estimated savings are Lighthouse's simulations, not guarantees."
)
