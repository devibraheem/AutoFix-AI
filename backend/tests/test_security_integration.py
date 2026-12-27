"""Phase 6B integration tests: REAL OWASP ZAP (passive), real benchmark applications, real orchestrator + repair/verification.

Slow (ZAP starts a JVM, ~35-45 s per start). Skipped automatically when ZAP/Java is not installed (see docs/security-agent.md).
The repair model is a scripted MOCK returning hand-written patches (pipeline test, not a model-quality test)."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).parent))
import repair_support as S  # noqa: E402
from bench_loader import load_bench_server  # noqa: E402

SecurityBenchmarkServer = load_bench_server("security").SecurityBenchmarkServer

from app.appsec.egress import ScopedEgressProxy  # noqa: E402
from app.appsec.engine import SecurityEngine  # noqa: E402
from app.appsec.models import AuthorizationEvidence, SecurityRequest  # noqa: E402
from app.appsec.quota import reset_quota  # noqa: E402
from app.appsec.repair_bridge import route_to_repair  # noqa: E402
from app.appsec.zap import ZapInstance, ZapUnavailable, locate_zap  # noqa: E402
from app.config.settings import Settings  # noqa: E402
from app.evidence.store import EvidenceStore  # noqa: E402
from app.llm.mock import ScriptedProvider  # noqa: E402
from app.orchestrator import OrchestratorRunCreate, OrchestratorRunner, RunBudget  # noqa: E402
from app.repair import RepairEngine, RepairStatus  # noqa: E402
from app.repair.models import AppSpec, FileEdit, HttpCheck, PatchProposal, RepairRequest, RepoSource  # noqa: E402
from app.schemas import AgentId  # noqa: E402
from app.security.target_guard import TargetPolicy  # noqa: E402
from app.tools.repo_workspace import RepoManager  # noqa: E402
from app.tools.sandbox import free_port  # noqa: E402

TRUTH = json.loads((ROOT / "benchmark" / "ground_truth" / "security_faults.json").read_text(encoding="utf-8"))
AUTH = AuthorizationEvidence(
    basis="documented_authorization",
    reference="BENCH",
    authorized_by="benchmark owner",
    scope_domains=["127.0.0.1"],
)


def _zap_available() -> bool:
    try:
        locate_zap(Settings())
        return True
    except ZapUnavailable:
        return False


needs_zap = pytest.mark.skipif(
    not _zap_available(), reason="OWASP ZAP / Java not installed (see docs/security-agent.md)"
)


def sec(f):  # noqa: ANN001, ANN201
    return f["reproduction"]["environment"]["security"]


def policy_for(*ports: int) -> TargetPolicy:
    return TargetPolicy(dev_local_targets=frozenset(f"127.0.0.1:{p}" for p in ports), allow_dev_local=True)


def scan(tmp: Path, srv, *, name: str = "run", **kw):  # noqa: ANN001, ANN003, ANN201
    reset_quota()
    st = Settings(
        security_visitor_view=False,  # these tests cover the full catalogue
        evidence_dir=str(tmp / f"ev-{name}"), reports_dir=str(tmp / f"rep-{name}"), **kw.pop("settings", {})
    )
    eng = SecurityEngine(
        st, policy=policy_for(srv.port), store=EvidenceStore(tmp / f"ev-{name}"), **kw.pop("engine", {})
    )
    req = SecurityRequest(target_url=srv.url + "/", attestation=True, authorization=AUTH, **kw)
    return eng, asyncio.run(eng.run(req))


@pytest.fixture(scope="module")
def insecure_run(tmp_path_factory):  # noqa: ANN001, ANN201
    tmp = tmp_path_factory.mktemp("sec-insecure")
    srv = SecurityBenchmarkServer(0, "insecure").start()
    try:
        eng, rep = scan(tmp, srv)
        return eng, rep, srv.requests[:], tmp
    finally:
        srv.stop()


@pytest.fixture(scope="module")
def secure_run(tmp_path_factory):  # noqa: ANN001, ANN201
    tmp = tmp_path_factory.mktemp("sec-secure")
    srv = SecurityBenchmarkServer(0, "secure").start()
    try:
        eng, rep = scan(tmp, srv)
        return eng, rep, srv.requests[:]
    finally:
        srv.stop()


# ------------------------------------------------------------------ real ZAP passive scan
@needs_zap
def test_real_zap_passive_scan_finds_the_seeded_configuration_weaknesses(insecure_run):  # noqa: ANN001
    _eng, rep, _reqs, _tmp = insecure_run
    assert rep["status"] == "completed", rep.get("error")
    z = rep["scanners"]["zap"]
    assert (
        z["status"] == "ok"
        and z["version"].startswith("2.")
        and z["passive_queue_drained"] is True
        and len(z["rules_enabled"]) > 40
    )
    assert "10116" not in z["rules_enabled"]  # the rule about ZAP itself is disabled
    found: dict[tuple[str, str], set[str]] = {}
    for f in rep["findings"]:
        s = sec(f)
        name = (
            next((x.get("param") or "" for x in s["sources"] if x.get("param")), "").lower()
            if s["wtype"].startswith("cookie.")
            else ""
        )
        found.setdefault((s["wtype"], name), set()).add(s["classification"])
    for e in TRUTH["insecure"]["expected_confirmed"]:
        assert "confirmed_issue" in found.get((e["wtype"], e.get("name", "")), set()), e
    potential_types = {k[0] for k, v in found.items()}
    for e in TRUTH["insecure"]["expected_potential"]:
        assert e["wtype"] in potential_types, e
    # banner/library/heuristic alerts are never "confirmed"
    for f in rep["findings"]:
        if sec(f)["wtype"] in (
            "disclosure.version_known_vulns",
            "lib.vulnerable_js",
            "info.suspicious_comments",
            "html.csrf_token_absent",
        ):
            assert sec(f)["classification"] == "potential_weakness" and f["confidence"] <= 0.6


@needs_zap
def test_zap_original_ids_are_preserved_and_duplicates_merged(insecure_run):  # noqa: ANN001
    _eng, rep, _reqs, _tmp = insecure_run
    s = rep["summary"]
    assert s["raw_zap_alerts"] > s["findings"] and s["duplicates_merged"] > 20
    xfo = next(f for f in rep["findings"] if sec(f)["wtype"] == "hdr.xfo_missing")
    assert len([f for f in rep["findings"] if sec(f)["wtype"] == "hdr.xfo_missing"]) == 1
    zo = sec(xfo)["zap_original_alerts"][0]
    assert (
        zo["original_id"] == "10020"
        and zo["alert_ref"].startswith("10020")
        and zo["risk"] in ("Low", "Medium", "High")
        and zo["confidence"]
    )
    assert sec(xfo)["source_counts"].keys() == {"zap", "a3_native"}  # the two sources agree on this weakness
    ver = next(f for f in rep["findings"] if sec(f)["wtype"] == "disclosure.version_known_vulns")
    assert (
        ver["severity"] in ("medium", "high") and ver["confidence"] == 0.3
    )  # scanner's rating kept, but a banner match is only a lead
    assert any(
        a["pluginId"] == "10112" for a in rep["coverage"]["informational_alerts"]
    )  # informational alerts kept out of findings


@needs_zap
def test_raw_scanner_output_is_stored_as_evidence_without_secrets(insecure_run):  # noqa: ANN001
    eng, rep, _reqs, tmp = insecure_run
    ev = rep["coverage"]["raw_alerts_evidence_id"]
    assert ev
    p = EvidenceStore(tmp / "ev-run").path_for(rep["scan_id"], ev)
    raw = json.loads(p.read_text(encoding="utf-8"))
    assert raw["zap_version"] and len(raw["alerts"]) == rep["summary"]["raw_zap_alerts"]
    blob = p.read_text(encoding="utf-8") + json.dumps(rep)
    assert "demo-session-token" not in blob  # cookie VALUES never appear in evidence or reports
    assert all(set(["pluginId", "alertRef", "risk", "confidence", "url"]) <= set(a) for a in raw["alerts"])
    assert len(eng.raw_alerts_sanitized) == len(raw["alerts"])


@needs_zap
def test_scan_is_passive_get_only_and_within_budget(insecure_run):  # noqa: ANN001
    _eng, rep, reqs, _tmp = insecure_run
    assert {m for m, _p in reqs} == {
        "GET"
    }  # no POST/PUT/active probe ever reached the target (ZAP's own traffic included)
    cov = rep["coverage"]
    assert len(reqs) <= cov["requests_made"] + cov["confirmation_requests"]
    assert not any(":1/" in u for u in cov["urls"])  # the same-host/other-port link was never fetched
    assert not cov["blocked_requests"]
    assert rep["mode"] == "passive" and "not a penetration test" in rep["disclaimer"]


@needs_zap
def test_control_configuration_has_no_confirmed_issue(secure_run):  # noqa: ANN001
    _eng, rep, reqs = secure_run
    assert rep["status"] == "completed" and rep["scanners"]["zap"]["status"] == "ok"
    assert rep["summary"]["confirmed_issue"] == 0, [
        f["title"] for f in rep["findings"] if sec(f)["classification"] == "confirmed_issue"
    ]
    tolerated = {e["wtype"] for e in TRUTH["secure"]["tolerated_potential_leads"]}
    assert {sec(f)["wtype"] for f in rep["findings"]} <= tolerated
    assert all(
        f["confidence"] <= 0.3 for f in rep["findings"]
    )  # leftover scanner heuristics stay low-confidence leads
    assert {m for m, _p in reqs} == {"GET"}


@needs_zap
def test_unreproducible_scanner_alert_is_downgraded_not_confirmed(secure_run):  # noqa: ANN001
    _eng, rep, _reqs = secure_run
    err = [f for f in rep["findings"] if sec(f)["wtype"] == "info.error_disclosure"]
    if err:  # ZAP flags any 500 page; A3's own re-observation finds no error text
        assert (
            sec(err[0])["confirmation"]["status"] == "not_reproduced"
            and err[0]["validation_status"] == "inconclusive"
        )


@needs_zap
def test_zap_daemon_is_loopback_only_key_protected_scope_restricted_and_cleaned_up(tmp_path):
    srv = SecurityBenchmarkServer(0, "secure").start()

    async def go():  # noqa: ANN202
        blocked: list[dict] = []
        proxy = ScopedEgressProxy(policy_for(srv.port), {f"127.0.0.1:{srv.port}"}, on_block=blocked.append)
        eport = await proxy.start()
        z = ZapInstance(Settings(), egress_port=eport, scope_regex=rf"^http://127\.0\.0\.1:{srv.port}/.*$")
        try:
            await z.start()
            port, home = z.port, z._home  # noqa: SLF001
            async with httpx.AsyncClient(trust_env=False, timeout=10) as h:
                try:
                    r0 = await h.get(f"http://127.0.0.1:{port}/JSON/core/view/version/")
                    no_key = r0.status_code != 200 and "version" not in r0.text
                except httpx.HTTPError:
                    no_key = True  # ZAP drops API connections that carry no key at all
                with_key = await h.get(
                    f"http://127.0.0.1:{port}/JSON/core/view/version/", headers={"X-ZAP-API-Key": z.key}
                )
            lan = _lan_ip()
            lan_reachable = False
            if lan:
                try:
                    socket.create_connection((lan, port), timeout=3).close()
                    lan_reachable = True
                except OSError:
                    lan_reachable = False
            async with httpx.AsyncClient(proxy=z.proxy_url, trust_env=False, timeout=20) as via:
                inside = await via.get(f"http://127.0.0.1:{srv.port}/about")
                outside = await via.get(f"http://localhost:{srv.port}/about")
            proc = z._proc  # noqa: SLF001
            return no_key, with_key, lan_reachable, inside, outside, blocked, proc, port, home
        finally:
            await z.stop()
            await proxy.stop()

    try:
        no_key, with_key, lan_reachable, inside, outside, blocked, proc, port, home = asyncio.run(go())
        assert with_key.status_code == 200 and "version" in with_key.text
        assert no_key is True  # the API key is mandatory
        assert lan_reachable is False  # bound to loopback only
        assert (
            inside.status_code == 200
            and outside.status_code == 403
            and outside.headers.get("x-autofix-blocked") == "1"
        )
        assert any(
            "outside the approved scan scope" in b["reason"] for b in blocked
        )  # ZAP's own egress is scope-restricted
        assert proc.poll() is not None and not Path(home).exists()  # process killed, private home deleted
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=2).close()
    finally:
        srv.stop()


def _lan_ip() -> str | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(
                ("192.0.2.1", 9)
            )  # no packet is sent for UDP connect; just picks the outbound interface
            ip = s.getsockname()[0]
        return None if ip.startswith("127.") else ip
    except OSError:
        return None


@needs_zap
def test_cancelling_while_zap_starts_kills_the_daemon(tmp_path):
    flag = threading.Event()
    threading.Timer(4.0, flag.set).start()

    async def go():  # noqa: ANN202
        z = ZapInstance(Settings(), egress_port=1, scope_regex=".*", is_cancelled=flag.is_set)
        with pytest.raises(ZapUnavailable, match="cancelled"):
            await z.start()
        proc, home = z._proc, z._home  # noqa: SLF001
        await z.stop()
        return proc, home

    proc, home = asyncio.run(go())
    assert proc.poll() is not None and not Path(home).exists()


@needs_zap
def test_zap_works_through_https_with_a_self_signed_certificate(tmp_path):
    srv = SecurityBenchmarkServer(0, "insecure", "selfsigned").start()
    try:
        _eng, rep = scan(tmp_path, srv)
        assert rep["status"] == "completed" and rep["scanners"]["zap"]["status"] == "ok"
        assert rep["summary"]["raw_zap_alerts"] > 0
        types = {sec(f)["wtype"]: sec(f) for f in rep["findings"]}
        assert types["transport.cert_untrusted"]["classification"] == "confirmed_issue"
        assert "transport.cert_expired" not in types and "transport.cert_hostname" not in types
        assert rep["coverage"]["transport"]["version"] in ("TLSv1.2", "TLSv1.3")
    finally:
        srv.stop()


def test_overall_time_limit_returns_partial_results_instead_of_hanging(tmp_path, monkeypatch):
    srv = SecurityBenchmarkServer(0, "secure").start()
    try:
        reset_quota()
        st = Settings(
        security_visitor_view=False,  # these tests cover the full catalogue
            evidence_dir=str(tmp_path / "ev"),
            reports_dir=str(tmp_path / "rep"),
            zap_home=str(tmp_path / "no-zap"),
        )
        eng = SecurityEngine(st, policy=policy_for(srv.port), store=EvidenceStore(tmp_path / "ev"))
        eng._hard_timeout = 1.0  # noqa: SLF001

        async def slow(*a, **k):  # noqa: ANN002, ANN003, ANN202
            await asyncio.sleep(30)

        monkeypatch.setattr(SecurityEngine, "_collect", slow)
        t0 = time.monotonic()
        rep = asyncio.run(
            eng.run(SecurityRequest(target_url=srv.url + "/", attestation=True, authorization=AUTH))
        )
        assert rep["status"] == "timed_out" and "time limit" in rep["error"] and time.monotonic() - t0 < 10
        from app.appsec.quota import get_quota

        assert get_quota(st).snapshot()["running"] == 0
    finally:
        srv.stop()


# ------------------------------------------------------------------ orchestrator
def test_orchestrator_runs_a3_as_advisory_agent_and_holds_its_findings(tmp_path):
    srv = SecurityBenchmarkServer(0, "insecure").start()
    try:
        reset_quota()
        st = Settings(
        security_visitor_view=False,  # these tests cover the full catalogue
            app_env="development",
            dev_local_targets=f"127.0.0.1:{srv.port}",
            evidence_dir=str(tmp_path / "ev"),
            reports_dir=str(tmp_path / "rep"),
            zap_home=str(tmp_path / "no-zap"),
        )
        budget = RunBudget(max_steps=3, max_pages=3, max_validations=2, max_seconds=120)
        mk = lambda **kw: OrchestratorRunCreate(  # noqa: E731
            target_url=srv.url + "/",
            attestation=True,
            budget=budget,
            use_llm=False,
            selected_agents=[AgentId.A1_FUNCTIONAL, AgentId.A5_VALIDATION, AgentId.A3_SECURITY],
            **kw,
        )
        rep = asyncio.run(OrchestratorRunner(st).run(mk(security_authorization=AUTH)))
        secf = [f for f in rep["findings"] if f["category"] == "security"]
        assert secf and all(
            f["source_agent"] == "a3_security" and f["repair_eligible"] is False for f in secf
        )
        held = {h["finding_id"]: h for h in rep["held_findings"]}
        assert all(
            f["finding_id"] in held
            and "assessed by A3" in held[f["finding_id"]]["reason"]
            and held[f["finding_id"]]["auto_confirm_allowed"] is False
            for f in secf
        )
        assert {h["security_class"] for h in held.values() if h["category"] == "security"} <= {
            "confirmed_issue",
            "potential_weakness",
        }
        assert not {d["finding_id"] for d in rep["validation_decisions"]} & {
            f["finding_id"] for f in secf
        }  # never routed to AIBV
        assert any(n["node"] == "security" for n in rep["node_log"]) and any(
            m.get("to") == "a3_security" and m.get("response_status") == "ok" for m in rep["messages"]
        )
        # without authorization evidence A3 refuses (recorded as an error, no security findings)
        rep2 = asyncio.run(OrchestratorRunner(st).run(mk()))
        assert not [f for f in rep2["findings"] if f["category"] == "security"]
        assert any("authorization evidence" in e["error"] for e in rep2["errors"])
        # not selected -> no A3 pass
        rep3 = asyncio.run(
            OrchestratorRunner(st).run(
                OrchestratorRunCreate(
                    target_url=srv.url + "/",
                    attestation=True,
                    budget=budget,
                    use_llm=False,
                    security_authorization=AUTH,
                )
            )
        )
        assert not any(m.get("to") == "a3_security" for m in rep3["messages"])
    finally:
        srv.stop()


# ------------------------------------------------------------------ repair + verification of security configuration fixes
APP = AppSpec(
    start_command=["npm", "start"], ready_path="/health", build_command=None, test_command=["npm", "test"]
)
OLD_APP = "  const app = express();\n"
HOME_ROUTE = "  app.get('/', (req, res) => {\n    res.cookie('session', 'demo-session-token', { path: '/' });"
ACCOUNT_ROUTE = (
    "  app.get('/account', (req, res) => {\n    res.cookie('session', 'demo-session-token', { path: '/' });"
)


@pytest.fixture(scope="module")
def express_findings(tmp_path_factory):  # noqa: ANN001, ANN201
    """Real A3 findings (native passive checks, independently confirmed) for the express-sec benchmark app running from a pristine copy."""
    if not shutil.which("node"):
        pytest.skip("node is required")
    d = tmp_path_factory.mktemp("sec-app")
    app = d / "app"
    shutil.copytree(
        ROOT / "benchmark" / "repair" / "express-sec", app, ignore=shutil.ignore_patterns("node_modules")
    )
    subprocess.run(
        [shutil.which("npm"), "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
        cwd=app,
        check=True,
        capture_output=True,
    )
    port = free_port()
    proc = subprocess.Popen(
        [shutil.which("node"), "src/server.js"],
        cwd=app,
        env={**os.environ, "PORT": str(port)},
        stdout=subprocess.DEVNULL,
    )
    try:
        import http.client

        for _ in range(60):
            try:
                http.client.HTTPConnection("127.0.0.1", port, timeout=1).request("GET", "/health")
                break
            except OSError:
                time.sleep(0.25)
        reset_quota()
        st = Settings(security_visitor_view=False, evidence_dir=str(d / "ev"), reports_dir=str(d / "rep"), zap_home=str(d / "no-zap"))
        eng = SecurityEngine(st, policy=policy_for(port), store=EvidenceStore(d / "ev"))
        rep = asyncio.run(
            eng.run(
                SecurityRequest(
                    target_url=f"http://127.0.0.1:{port}/", attestation=True, authorization=AUTH, max_pages=6
                )
            )
        )
    finally:
        proc.kill()
    by = {}
    for f in rep["findings"]:
        s = sec(f)
        by[(s["wtype"], "")] = f
        if s["wtype"].startswith("cookie."):
            by[(s["wtype"], "session")] = f
    return by, rep


@pytest.fixture(scope="module")
def ws_dir(tmp_path_factory):  # noqa: ANN001, ANN201
    return tmp_path_factory.mktemp("sec-ws")


def route(finding, tmp, **kw):  # noqa: ANN001, ANN003, ANN201
    repo = S.make_repo(tmp, "express-sec", f"express-sec-{time.monotonic_ns()}")
    src = RepoSource(kind="local", path=str(repo))
    return repo, route_to_repair(
        finding,
        developer_approved=kw.pop("approved", True),
        security_change_approved=kw.pop("sec_approved", True),
        source=kw.pop("source", src),
        app=APP,
        attestation=True,
    )


def repair(settings, req, script):  # noqa: ANN001, ANN201
    return asyncio.run(RepairEngine(settings, ScriptedProvider(script, model="scripted-mock")).run(req))


def patch(*edits: tuple[str, str], cause: str = "security configuration is missing") -> PatchProposal:
    return PatchProposal(
        root_cause=cause,
        explanation="minimal config fix",
        confidence=0.8,
        edits=[FileEdit(path="src/app.js", search=a, replace=b) for a, b in edits],
    )


XCTO = (
    OLD_APP
    + "  app.use((req, res, next) => {\n    res.setHeader('X-Content-Type-Options', 'nosniff');\n    next();\n  });\n"
)


def test_a3_found_the_seeded_weaknesses_of_the_express_app(express_findings):  # noqa: ANN001
    by, rep = express_findings
    assert rep["status"] == "completed"
    for key in [
        ("hdr.xcto_missing", ""),
        ("hdr.csp_missing", ""),
        ("disclosure.x_powered_by", ""),
        ("cookie.no_httponly", "session"),
        ("cookie.no_samesite", "session"),
    ]:
        assert sec(by[key])["classification"] == "confirmed_issue", key


def test_header_fix_is_verified_by_reobservation(express_findings, tmp_path, ws_dir):  # noqa: ANN001
    by, _ = express_findings
    settings = S.settings_for(tmp_path, repair_workspace_dir=str(ws_dir))
    repo, (req, decision) = route(by[("hdr.xcto_missing", "")], tmp_path)
    assert (
        decision["routed"]
        and req.app.repro_sec[0].wtype == "hdr.xcto_missing"
        and req.security_change_approved
    )
    out = repair(settings, req, [patch((OLD_APP, XCTO))])
    rep = out.report
    assert out.status == RepairStatus.AWAITING_APPROVAL, rep.get("reason")
    assert (
        rep["automatic_merge_or_deploy"] == "never performed"
        and rep["reproduction_used"]["security_checks"][0]["wtype"] == "hdr.xcto_missing"
    )
    assert rep["baseline"]["reproduced"] is True and rep["baseline"]["probes"][0]["path"].startswith(
        "sec:hdr.xcto_missing/"
    )
    v = rep["review"]["verification"]
    assert (
        v["original_failure_fixed"] is True
        and v["patched_tests"]["failed"] == 0
        and v["regression_ok"] is True
    )
    assert "+    res.setHeader('X-Content-Type-Options', 'nosniff');" in rep["review"]["diff"]
    assert (
        S.git(repo, "status", "--porcelain") == ""
    )  # the source repository itself is untouched (work happens in a workspace)
    RepoManager(settings).cleanup(out.workspace)


def test_technology_banner_and_cookie_flag_fixes_are_verified(express_findings, tmp_path, ws_dir):  # noqa: ANN001
    by, _ = express_findings
    settings = S.settings_for(tmp_path, repair_workspace_dir=str(ws_dir))
    _, (req, _d) = route(by[("disclosure.x_powered_by", "")], tmp_path)
    out = repair(settings, req, [patch((OLD_APP, OLD_APP + "  app.disable('x-powered-by');\n"))])
    assert out.status == RepairStatus.AWAITING_APPROVAL, out.report.get("reason")
    RepoManager(settings).cleanup(out.workspace)
    _, (req, d) = route(by[("cookie.no_httponly", "session")], tmp_path)
    assert d["routed"] and req.app.repro_sec[0].name == "session"
    cookie = "res.cookie('session', 'demo-session-token', { path: '/' });"
    fixed = "res.cookie('session', 'demo-session-token', { path: '/', httpOnly: true, sameSite: 'lax' });"
    out = repair(
        settings,
        req,
        [
            patch(
                (HOME_ROUTE, HOME_ROUTE.replace(cookie, fixed)),
                (ACCOUNT_ROUTE, ACCOUNT_ROUTE.replace(cookie, fixed)),
            )
        ],
    )
    assert out.status == RepairStatus.AWAITING_APPROVAL, out.report.get("reason")
    assert out.report["review"]["verification"]["original_failure_fixed"] is True
    RepoManager(settings).cleanup(out.workspace)


def test_weakening_patch_is_rejected_by_the_security_guard_before_it_is_applied(
    express_findings, tmp_path, ws_dir
):  # noqa: ANN001
    by, _ = express_findings
    settings = S.settings_for(tmp_path, repair_workspace_dir=str(ws_dir))
    repo, (req, _d) = route(by[("hdr.xcto_missing", "")], tmp_path)
    weak = XCTO.replace("    next();", "    res.setHeader('Access-Control-Allow-Origin', '*');\n    next();")
    out = repair(settings, req, [patch((OLD_APP, weak)), patch((OLD_APP, XCTO))])
    a1, a2 = out.report["attempts"]
    assert (
        a1["outcome"] == "rejected_patch"
        and any("wildcard CORS" in v for v in a1["patch_violations"])
        and a1["verification"] is None
    )
    assert a2["outcome"] == "verified" and out.status == RepairStatus.AWAITING_APPROVAL
    RepoManager(settings).cleanup(out.workspace)


def test_a_patch_that_introduces_a_new_weakness_fails_verification(express_findings, tmp_path, ws_dir):  # noqa: ANN001
    by, _ = express_findings
    settings = S.settings_for(tmp_path, repair_workspace_dir=str(ws_dir))
    repo, (req, _d) = route(by[("hdr.xcto_missing", "")], tmp_path)
    sneaky = XCTO.replace(
        "    next();", "    res.setHeader('Server', 'Express/4.21.2');\n    next();"
    )  # fixes the target but adds a version banner
    out = repair(settings, req, [patch((OLD_APP, sneaky)), patch((OLD_APP, XCTO))])
    a1, a2 = out.report["attempts"]
    v = a1["verification"]
    assert (
        a1["outcome"] == "verification_failed"
        and v["original_failure_fixed"] is True
        and v["regression_ok"] is False
    )
    assert any("new security weakness" in r and "disclosure.server_version" in r for r in v["reasons"]), v[
        "reasons"
    ]
    assert a2["outcome"] == "verified"
    assert S.git(repo, "status", "--porcelain") == ""
    RepoManager(settings).cleanup(out.workspace)


def test_a_patch_that_does_not_fix_the_weakness_is_rejected(express_findings, tmp_path, ws_dir):  # noqa: ANN001
    by, _ = express_findings
    settings = S.settings_for(tmp_path, repair_workspace_dir=str(ws_dir))
    _, (req, _d) = route(by[("hdr.xcto_missing", "")], tmp_path)
    wrong = (
        OLD_APP
        + "  app.use((req, res, next) => {\n    res.setHeader('X-Content-Type-Options', 'sniff');\n    next();\n  });\n"
    )
    out = repair(settings, req, [patch((OLD_APP, wrong))] * 3)
    assert out.status == RepairStatus.FAILED and all(
        a["outcome"] == "verification_failed" and a["rolled_back"] for a in out.report["attempts"]
    )
    assert "still reproduces" in " ".join(out.report["attempts"][0]["verification"]["reasons"])


def test_security_repair_refusals_never_change_code(express_findings, tmp_path):  # noqa: ANN001
    by, rep = express_findings
    f = by[("hdr.xcto_missing", "")]
    _, (req, d) = route(f, tmp_path, approved=False)
    assert req is None and "developer approval" in d["reason"] and d["remediation_suggestion"]
    _, (req, d) = route(f, tmp_path, sec_approved=False)
    assert req is None and "ADDITIONAL" in d["reason"]
    _, (req, d) = route(f, tmp_path, source=None)
    assert req is None and "no authorized source" in d["reason"]
    pot = next((x for x in rep["findings"] if sec(x)["classification"] == "potential_weakness"), None)
    if pot is not None:
        _, (req, d) = route(pot, tmp_path)
        assert req is None and "potential_weakness" in d["reason"]
    # the Repair engine enforces the extra approval itself (defence in depth), even if a caller builds the request by hand
    settings = S.settings_for(tmp_path)
    repo = S.make_repo(tmp_path, "express-sec", "express-sec-refusal")
    hand = RepairRequest(
        finding={**f, "repair_eligible": True},
        source=RepoSource(kind="local", path=str(repo)),
        app=APP,
        attestation=True,
    )
    out = asyncio.run(RepairEngine(settings, ScriptedProvider([])).run(hand))
    assert out.status == RepairStatus.INELIGIBLE and "additional developer approval" in out.report["reason"]
    assert S.git(repo, "status", "--porcelain") == ""
    _ = HttpCheck
