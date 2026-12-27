"""AutoFix external Android worker. Runs on the computer the phone is plugged into and connects OUT to the AutoFix backend.

  set AUTOFIX_BACKEND_URL=https://backend.example      (https required; plain http only for localhost)
  set AUTOFIX_WORKER_TOKEN=...                         (same value as ANDROID_WORKER_TOKEN of the backend)
  python android-worker/worker.py            # loop: heartbeat, lease one job, run it, upload the report, clean the device
  python android-worker/worker.py --once     # lease at most one job and exit
  python android-worker/worker.py --check    # only verify the Android environment and print it

Nothing listens on a network port here: adb (127.0.0.1:5037) and Appium (127.0.0.1, random port) stay local. One job at a time (a file lock guards the
single physical device); every job has a hard timeout, can be cancelled by the backend, and always ends with device cleanup and workspace removal.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import socket
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

import app.repair  # noqa: E402,F401  (import order: avoids a latent circular import in the repair/sandbox modules)
from app.android.apk import ApkStore, validate_apk  # noqa: E402
from app.android.engine import AndroidJob, AndroidScanEngine, DeviceUnavailable, select_device  # noqa: E402
from app.android.env import locate, verify_environment  # noqa: E402
from app.config.settings import Settings  # noqa: E402

POLL_SECONDS = 5
HEARTBEAT_SECONDS = 15


class DeviceLock:
    """Cross-process lock: one scan per physical device at a time."""

    def __init__(self, path: Path) -> None:
        self.path, self.fd = path, None

    def __enter__(self) -> DeviceLock:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(self.fd, str(os.getpid()).encode())
        except FileExistsError as exc:
            age = time.time() - self.path.stat().st_mtime
            if age > 3600:  # stale lock of a crashed worker
                self.path.unlink(missing_ok=True)
                return self.__enter__()
            raise DeviceUnavailable("another scan holds the device lock") from exc
        return self

    def __exit__(self, *a: object) -> None:
        if self.fd is not None:
            os.close(self.fd)
        self.path.unlink(missing_ok=True)


def check_backend_url(url: str) -> str:
    u = urlsplit(url)
    if u.scheme == "https" or (u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1")):
        return url.rstrip("/")
    raise SystemExit("AUTOFIX_BACKEND_URL must be https (http is accepted only for localhost)")


class Worker:
    def __init__(self, base: str, token: str, settings: Settings, worker_id: str | None = None) -> None:
        self.base = check_backend_url(base)
        self.http = httpx.Client(headers={"Authorization": f"Bearer {token}"}, timeout=60, verify=True)
        self.s = settings
        self.id = worker_id or f"{socket.gethostname()}-{os.getpid()}"[:64].replace(" ", "_")
        self.tc = locate(settings)
        self.store = ApkStore(Path(settings.android_data_dir))

    def info(self) -> dict:
        env = verify_environment(self.s)
        dev = dict(next(iter(env["devices"]), {}))
        if dev.get("state") == "device" and dev.get("kind") == "physical":
            try:  # the Android version of the attached phone (real adb query)
                dev["android_version"] = select_device(self.tc, self.s.android_device_serial)[1].get("android_version", "")
            except DeviceUnavailable:
                pass
        return {"worker_id": self.id, "environment": {"checks": {k: v["ok"] for k, v in env["checks"].items()}, "ready_for_device_testing": env["ready_for_device_testing"]}, "device": dev}

    def lease(self) -> dict | None:
        r = self.http.post(f"{self.base}/api/android-worker/lease", json=self.info())
        if r.status_code == 204:
            return None
        r.raise_for_status()
        return dict(r.json()["job"])

    def event(self, job_id: str, phase: str, message: str = "") -> bool:
        """Returns True when the backend asked to cancel (or the job is no longer active)."""
        r = self.http.post(f"{self.base}/api/android-worker/jobs/{job_id}/events", json={"worker_id": self.id, "phase": phase, "message": message[:300]})
        if r.status_code == 409:
            return True
        r.raise_for_status()
        return bool(r.json().get("cancel"))

    def fetch_apk(self, job: dict, ws: Path) -> Path:
        dst = ws / "app.apk"
        with self.http.stream("GET", f"{self.base}/api/android-worker/jobs/{job['job_id']}/apk", params={"worker_id": self.id}) as r:
            r.raise_for_status()
            h = hashlib.sha256()
            size = 0
            with dst.open("wb") as fh:
                for c in r.iter_bytes(1 << 20):
                    size += len(c)
                    if size > self.s.android_max_apk_mb * 1024 * 1024:
                        raise ValueError("APK larger than the configured limit")
                    h.update(c)
                    fh.write(c)
        if h.hexdigest() != job["apk_sha256"]:
            raise ValueError("downloaded APK does not match the requested SHA-256")
        return dst

    def upload_evidence(self, job_id: str, scan_id: str) -> int:
        """Sends the evidence files of the finished scan (screenshots, UI hierarchies, logcat) to the backend, which stores them in private storage."""
        import base64

        from app.evidence.store import EvidenceStore

        store = EvidenceStore(self.s.evidence_dir)
        n = 0
        for ev in store.list(scan_id):
            p = store.path_for(scan_id, ev.evidence_id)
            if p is None or p.stat().st_size > 8 * 1024 * 1024:
                continue
            body = {"worker_id": self.id, "evidence_id": ev.evidence_id, "kind": ev.kind, "sha256": ev.sha256, "metadata": ev.metadata, "data_b64": base64.b64encode(p.read_bytes()).decode()}
            r = self.http.post(f"{self.base}/api/android-worker/jobs/{job_id}/evidence", json=body)
            n += 1 if r.status_code == 200 else 0
        return n

    def result(self, job_id: str, report: dict) -> None:
        self.http.post(f"{self.base}/api/android-worker/jobs/{job_id}/result", json={"worker_id": self.id, "report": report}).raise_for_status()

    async def run_job(self, job: dict) -> dict:
        ws = self.store.workspace(job["job_id"])
        cancelled = {"v": False}
        try:
            apk = self.fetch_apk(job, ws)
            info = validate_apk(apk, self.tc, self.s)  # the worker re-validates what it received: it never trusts the transport
            if info.sha256 != job["apk_sha256"]:
                raise ValueError("APK identity mismatch")
            self.store.put(apk, info)
            engine = AndroidScanEngine(self.s, apk_store=self.store, tc=self.tc)
            j = AndroidJob(apk_sha256=job["apk_sha256"], attestation=bool(job.get("attestation")), job_id=job["job_id"], agents=job.get("agents", []), scenarios=job.get("scenarios", []), test_data=job.get("test_data", {}),
                           explore_steps=int(job.get("explore_steps", 25)), explore_seconds=float(job.get("explore_seconds", 180)), perf_runs=int(job.get("perf_runs", 3)))
            def progress(agent: str, state: str, kw: dict) -> None:
                self.event(job["job_id"], f"{agent}:{state}", ("findings=" + str(kw["findings"])) if "findings" in kw else " ".join(f"{k}={v}" for k, v in kw.items()))

            task = asyncio.create_task(engine.run(j, lambda: cancelled["v"], progress))
            deadline = time.monotonic() + int(job.get("timeout_seconds", self.s.android_job_timeout_seconds))
            while not task.done():
                await asyncio.wait({task}, timeout=HEARTBEAT_SECONDS)
                if task.done():
                    break
                if time.monotonic() > deadline:
                    cancelled["v"] = True
                    try:
                        return {**(await asyncio.wait_for(task, 60)), "status": "timed_out", "error": "job exceeded its timeout"}
                    except TimeoutError:
                        return {"status": "timed_out", "error": "job exceeded its timeout and did not stop in time", "findings": []}
                if await asyncio.to_thread(self.event, job["job_id"], "running"):
                    cancelled["v"] = True
            return task.result()
        except Exception as exc:  # noqa: BLE001
            return {"status": "failed", "error": f"{type(exc).__name__}: {str(exc)[:300]}", "findings": []}
        finally:
            ApkStore.cleanup(ws)

    def serve(self, once: bool = False) -> None:
        print(f"worker {self.id}: connected to {self.base}")
        while True:
            try:
                job = self.lease()
            except httpx.HTTPError as exc:
                print(f"backend unreachable ({type(exc).__name__}); retrying")
                job = None
                if once:
                    return
            if job:
                print(f"job {job['job_id']}: start")
                try:
                    with DeviceLock(Path(self.s.android_data_dir) / "device.lock"):
                        report = asyncio.run(self.run_job(job))
                except DeviceUnavailable as exc:
                    report = {"status": "device_unavailable", "error": str(exc), "findings": []}
                try:
                    self.upload_evidence(job["job_id"], job["job_id"])
                except httpx.HTTPError as exc:
                    print(f"evidence upload failed: {type(exc).__name__}")
                self.result(job["job_id"], report)
                print(f"job {job['job_id']}: {report.get('status')}")
                if once:
                    return
            elif once:
                print("no job queued")
                return
            time.sleep(POLL_SECONDS)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    s = Settings()
    if a.check:
        print(json.dumps(verify_environment(s), indent=2))
        try:
            _, info = select_device(locate(s), s.android_device_serial)
            print("device:", info)
        except DeviceUnavailable as exc:
            print("device: UNAVAILABLE -", exc)
        return 0
    url, token = os.environ.get("AUTOFIX_BACKEND_URL", ""), os.environ.get("AUTOFIX_WORKER_TOKEN", "")
    if not url or not token:
        print("set AUTOFIX_BACKEND_URL and AUTOFIX_WORKER_TOKEN", file=sys.stderr)
        return 2
    Worker(url, token, s).serve(once=a.once)
    return 0


if __name__ == "__main__":
    sys.exit(main())
