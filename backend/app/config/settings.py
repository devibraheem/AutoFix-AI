"""Central configuration. All secrets come from environment variables / .env."""

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=(".env", "../.env"), extra="ignore")

    app_env: str = "development"
    log_level: str = "INFO"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    gemini_api_key: str = Field(default="", repr=False)
    supabase_url: str = ""
    supabase_anon_key: str = Field(default="", repr=False)
    supabase_service_role_key: str = Field(default="", repr=False)
    supabase_jwt_secret: str = Field(default="", repr=False)
    redis_url: str = "redis://localhost:6379/0"
    github_token: str = Field(default="", repr=False)

    authorized_target_hosts: str = ""
    # The orchestrator with A1, A2, A4, A5 and then A6/A7 run on every scan. ACTIVE_AGENTS_ENABLED=false switches them all off (read-only scan only).
    active_agents_enabled: bool = True
    # A3 is the PASSIVE security agent (GET only, no forms, no exploits). DEEP_SECURITY_ENABLED=false switches it off.
    deep_security_enabled: bool = True
    security_visitor_view: bool = True  # A3 reports what matters to a visitor and leaves out a site's internals (see appsec.catalog.OWNER_ONLY)
    # Development-only exact "host:port" entries (loopback benchmark servers). Ignored unless APP_ENV=development.
    dev_local_targets: str = ""
    evidence_dir: str = "data/evidence"
    reports_dir: str = "data/reports"
    # If set, /api/scans* requires header X-API-Key. Strongly recommended outside local dev.
    api_access_key: str = Field(default="", repr=False)
    max_concurrent_scans: int = 2

    # --- LLM (Phase 4). provider: "none" (heuristic planner only) | "gemini"
    llm_provider: str = "none"
    gemini_model: str = (
        "gemini-3.5-flash"  # 2.5-flash is retired for new API users (HTTP 404 seen in Phase 6B)
    )
    # comma separated models the Simple Scan crew switches to when the main model's quota is used up or the model is gone (HTTP 429 / 404)
    gemini_fallback_models: str = "gemini-3.1-flash-lite"
    llm_temperature: float = 0.2
    llm_max_output_tokens: int = 1024
    llm_request_budget: int = 40  # provider calls per run, retries included
    llm_token_budget: int = 200_000  # prompt+completion tokens per run
    llm_timeout_seconds: float = 30.0
    llm_max_retries: int = 2  # transient / rate-limit / timeout retries
    llm_max_invalid_retries: int = 1  # re-ask after an invalid structured response
    llm_send_screenshots: bool = False  # screenshots may contain personal data; off by default
    # optional, user-provided pricing (USD per 1M tokens) used ONLY to report cost; never guessed
    llm_price_input_per_mtok: float | None = None
    llm_price_output_per_mtok: float | None = None

    # --- Repair (Phase 5). Repair is on-demand and developer-approved; nothing here enables auto-merge/deploy.
    # Comma separated authorized sources. Empty = nothing may be repaired.
    repair_authorized_local_roots: str = ""  # absolute directories that may contain local repositories
    repair_authorized_github_repos: str = ""  # "owner/name" entries
    github_api_url: str = "https://api.github.com"
    github_git_base: str = "https://github.com"  # clone/push base; tests point it at a local bare repo
    repair_workspace_dir: str = "data/repair_workspaces"
    repair_backend: str = "auto"  # auto | docker | process
    # The process backend cannot isolate network/filesystem reads. It is refused unless explicitly allowed.
    repair_allow_unisolated: bool = False
    repair_docker_image: str = "node:22-bookworm-slim"
    repair_max_attempts: int = 3
    repair_patch_review: bool = True  # an independent LLM review of the diff before the expensive verification; a 'blocking' verdict rejects the attempt
    repair_cmd_timeout_seconds: int = 120
    repair_memory_mb: int = 1024
    repair_cpu_percent: int = 50
    repair_max_processes: int = 64
    repair_output_limit_bytes: int = 200_000

    # --- Security agent A3 (Phase 6B): passive scanning only. ZAP runs as a local, key-protected, loopback-bound daemon.
    zap_home: str = ""  # directory that contains zap-*.jar; empty = autodetect <repo>/tools/zap/ZAP_*
    zap_java: str = ""  # java executable; empty = autodetect <repo>/tools/jre/*/bin/java(.exe), then PATH
    zap_max_heap_mb: int = 512
    zap_startup_timeout_seconds: int = 150
    security_ownership_secret: str = Field(
        default="", repr=False
    )  # HMAC key for ownership challenges (random per process if empty)
    security_max_concurrent: int = 1
    security_scans_per_host_per_hour: int = 6
    security_scans_per_day: int = 30
    mobsf_url: str = ""  # Phase 7 (APK analysis); the adapter reports itself unavailable until then
    mobsf_api_key: str = Field(default="", repr=False)

    # --- Performance agent A4 (Phase 6C): real Lighthouse audits in a restricted worker, one at a time, exclusive of other scans.
    lighthouse_dir: str = ""  # directory with node_modules/lighthouse; empty = <repo>/tools/lighthouse
    node_path: str = ""  # node executable; empty = PATH
    chrome_path: str = (
        ""  # Chrome/Chromium for Lighthouse; empty = CHROME_PATH env, then Playwright's Chromium
    )
    perf_run_timeout_seconds: int = 150  # one Lighthouse run
    perf_audits_per_host_per_hour: int = 8
    perf_audits_per_day: int = 40
    perf_gate_wait_seconds: int = (
        120  # how long a measurement waits for other scans to finish before it is refused
    )

    # --- Android (Phase 7B): physical-device testing through an external local worker (adb + Appium + UiAutomator2).
    android_home: str = ""  # ANDROID_HOME; empty = env var, then <repo>/tools/android-sdk
    java_home: str = ""  # JAVA_HOME; empty = env var, then <repo>/tools/jdk
    appium_dir: str = ""  # directory with node_modules/.bin/appium; empty = <repo>/tools/appium
    android_data_dir: str = "data/android"  # private APK store + temporary job workspaces
    android_max_apk_mb: int = 200
    android_trusted_package_prefixes: str = (
        "com.autofix.bench."  # APKs of these packages (or with a listed SHA-256) may run on the device
    )
    android_trusted_apk_sha256: str = ""  # comma separated extra SHA-256 allow-list
    android_allow_public_uploads: bool = (
        False  # unknown APKs stay disabled until strong isolation exists (never enabled by this phase)
    )
    android_device_serial: str = ""  # pin one device; empty = the single attached device
    android_job_timeout_seconds: int = 900
    android_worker_token: str = Field(
        default="", repr=False
    )  # shared secret of the outbound worker connection

    # --- Product layer (Phase 8)
    queue_mode: str = (
        "celery"  # celery (Redis + Celery workers) | inline (threads in the API process: tests/dev only)
    )
    signed_url_ttl_seconds: int = 300
    product_scan_max_agents: int = 7

    # --- Safe Scan (read-only inspection of ANY public URL: no authorization needed because nothing is attacked or submitted)
    safe_scan_rate_per_hour: int = (
        20  # per user; the endpoint fetches third-party URLs from our server, so it must not be a free proxy
    )
    safe_scan_max_body_bytes: int = 1_500_000
    safe_scan_timeout_seconds: float = 10.0
    safe_scan_deadline_seconds: float = 40.0
    safe_scan_max_pages: int = (
        100_000  # pages one scan may read (1 = the entered page only); a crawl stops earlier, and says why, when the time or memory budget below runs out
    )
    safe_scan_max_held_mb: float = 400  # memory guard: the crawl stops when the pages it holds add up to this much HTML (about 3-5 times that in RAM)
    safe_scan_external_seconds: float = 45.0  # time budget for checking links to other sites
    safe_scan_crawl_seconds: float = 21600.0  # time budget for the crawl, link checks and probes together (6 hours; the user can stop earlier and keep what was read)
    safe_scan_workers: int = (
        5  # pages fetched at the same time (1 when the site's robots.txt asks for a crawl delay)
    )
    safe_scan_browser_pages: int = (
        25  # pages opened with JavaScript for console errors, failed files, broken images
    )
    safe_scan_verify_seconds: float = 90.0  # time budget for reading the findings' places again
    safe_scan_crew_seconds: float = (
        240.0  # time budget of the AI agent crew (planner, investigator, skeptic, reporter)
    )
    safe_scan_crew_requests: int = 30  # model calls per crew run, retries included
    safe_scan_crew_findings: int = 8  # findings the crew analyses in depth
    safe_scan_crew_steps: int = 8  # tool steps the investigator may take
    safe_scan_design_pages: int = 10  # pages the design/usability (A2) review opens in a browser
    safe_browsing_api_key: str = Field(
        default="", repr=False
    )  # optional Google Safe Browsing key; without it that check is reported as "not checked"
    urlhaus_auth_key: str = Field(
        default="", repr=False
    )  # optional abuse.ch Auth-Key (free); URLhaus refuses anonymous lookups, so without it that check is "not checked"

    @property
    def android_trusted_prefixes(self) -> list[str]:
        return [p.strip() for p in self.android_trusted_package_prefixes.split(",") if p.strip()]

    @property
    def android_trusted_hashes(self) -> set[str]:
        return {h.strip().lower() for h in self.android_trusted_apk_sha256.split(",") if h.strip()}

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def authorized_hosts(self) -> set[str]:
        return {h.strip().lower() for h in self.authorized_target_hosts.split(",") if h.strip()}


@lru_cache
def get_settings() -> Settings:
    return Settings()
