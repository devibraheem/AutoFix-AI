"""Policy-enforcing egress proxy for the scan browser.

Why: Playwright route handlers do not see redirect hops (Chromium follows them internally), so a
redirect to http://169.254.169.254/ would bypass a route-level check. Chromium is therefore launched
with this proxy (loopback proxying forced), which decides for EVERY connection - redirect hops, IP
literals, subresources, HTTPS CONNECT tunnels:

* destination host:port is resolved here and EVERY resolved IP must be public (or the exact
  development loopback allowlist entry), otherwise the connection is refused;
* the upstream connection is made to the validated IP (pinning), closing the DNS-rebinding window
  between check and use;
* only ports 80/443/8080/8443 are reachable for non-development targets.

Refusals return HTTP 403 with `X-AutoFix-Blocked` (CONNECT gets 403 too) and are reported to `on_block`.
This is an application-level control; production must still isolate the scanner at the network level
(see docs/security-network-isolation.md).
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Callable
from urllib.parse import urlsplit

from app.security.target_guard import TargetNotAllowed, TargetPolicy, is_public_ip

BLOCK_HEADER = "X-AutoFix-Blocked"
MAX_HEADER_BYTES = 65536
IDLE_TIMEOUT = 60


class EgressProxy:
    def __init__(self, policy: TargetPolicy, on_block: Callable[[dict], None] | None = None) -> None:
        self.policy = policy
        self.on_block = on_block
        self._server: asyncio.AbstractServer | None = None
        self.port = 0
        self._tasks: set[asyncio.Task] = set()

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self.port

    async def stop(self) -> None:
        if self._server:
            self._server.close()
        tasks = list(self._tasks)
        for t in tasks:
            t.cancel()  # in-flight (possibly hung) upstream connections must not delay shutdown
        if tasks:
            await asyncio.wait(tasks, timeout=3)

    # ------------------------------------------------------------------ policy
    async def _authorize(self, host: str, port: int) -> str:
        """Return the validated IP to connect to, or raise TargetNotAllowed."""
        host = host.strip("[]").lower()
        dev_local = self.policy.is_dev_local(host, port)
        if not dev_local and port not in self.policy.allowed_ports:
            raise TargetNotAllowed(f"port {port} is not permitted")
        loop = asyncio.get_running_loop()
        try:
            ips = await loop.run_in_executor(None, self.policy.resolver, host, port)
        except (OSError, UnicodeError) as exc:
            raise TargetNotAllowed(f"DNS resolution failed for '{host}'") from exc
        if not ips:
            raise TargetNotAllowed(f"'{host}' did not resolve")
        if dev_local:
            import ipaddress

            if not all(ipaddress.ip_address(i).is_loopback for i in ips):
                raise TargetNotAllowed("dev local target must resolve to loopback only")
            return ips[0]
        bad = [i for i in ips if not is_public_ip(i)]
        if bad:
            raise TargetNotAllowed(f"'{host}' resolves to non-public address {bad[0]}")
        return ips[0]

    def _blocked(self, host: str, port: int, reason: str, method: str) -> None:
        if self.on_block:
            self.on_block({"host": host, "port": port, "method": method, "reason": reason})

    # ------------------------------------------------------------------ connection handling
    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task:
            self._tasks.add(task)
        try:
            await asyncio.wait_for(self._serve(reader, writer), timeout=300)
        except (TimeoutError, ConnectionError, asyncio.IncompleteReadError, asyncio.CancelledError, OSError):
            pass
        finally:
            with contextlib.suppress(Exception):
                writer.close()
            if task:
                self._tasks.discard(task)

    async def _read_head(self, reader: asyncio.StreamReader) -> bytes:
        data = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=IDLE_TIMEOUT)
        if len(data) > MAX_HEADER_BYTES:
            raise ConnectionError("header too large")
        return data

    @staticmethod
    async def _deny(writer: asyncio.StreamWriter, reason: str) -> None:
        body = f"Blocked by AutoFix egress policy: {reason}".encode()
        writer.write(
            b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n"
            + f"{BLOCK_HEADER}: 1\r\nContent-Length: {len(body)}\r\n\r\n".encode()
            + body
        )
        with contextlib.suppress(Exception):
            await writer.drain()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = await self._read_head(reader)
        lines = head.decode("latin-1").split("\r\n")
        try:
            method, target, version = lines[0].split(" ", 2)
        except ValueError:
            return
        headers = [ln for ln in lines[1:] if ln]
        if method.upper() == "CONNECT":
            host, _, port_s = target.rpartition(":")
            try:
                port = int(port_s)
                ip = await self._authorize(host, port)
            except (ValueError, TargetNotAllowed) as exc:
                reason = exc.reason if isinstance(exc, TargetNotAllowed) else "bad CONNECT target"
                self._blocked(host, 0, reason, "CONNECT")
                await self._deny(writer, reason)
                return
            try:
                up_r, up_w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=15)
            except (TimeoutError, OSError):
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                return
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await self._pipe(reader, writer, up_r, up_w)
            return
        parts = urlsplit(target)
        if parts.scheme != "http" or not parts.hostname:
            await self._deny(writer, "only absolute http:// proxy requests are supported")
            return
        host, port = parts.hostname, parts.port or 80
        try:
            ip = await self._authorize(host, port)
        except TargetNotAllowed as exc:
            self._blocked(host, port, exc.reason, method)
            await self._deny(writer, exc.reason)
            return
        try:
            up_r, up_w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=15)
        except (TimeoutError, OSError):
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            return
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        fwd = [f"{method} {path} {version}"]
        clen = 0
        for h in headers:
            name = h.split(":", 1)[0].strip().lower()
            if name in ("proxy-connection", "proxy-authorization", "connection", "keep-alive"):
                continue
            if name == "content-length":
                with contextlib.suppress(ValueError):
                    clen = int(h.split(":", 1)[1])
            fwd.append(h)
        fwd.append("Connection: close")
        up_w.write(("\r\n".join(fwd) + "\r\n\r\n").encode("latin-1"))
        if clen:
            up_w.write(await reader.readexactly(min(clen, 10_000_000)))
        await up_w.drain()
        try:
            while chunk := await asyncio.wait_for(up_r.read(65536), timeout=IDLE_TIMEOUT):
                writer.write(chunk)
                await writer.drain()
        finally:
            with contextlib.suppress(Exception):
                up_w.close()

    @staticmethod
    async def _pipe(r1, w1, r2, w2) -> None:  # noqa: ANN001
        async def copy(src, dst) -> None:  # noqa: ANN001
            try:
                while chunk := await asyncio.wait_for(src.read(65536), timeout=IDLE_TIMEOUT):
                    dst.write(chunk)
                    await dst.drain()
            except (TimeoutError, ConnectionError, OSError):
                pass
            finally:
                with contextlib.suppress(Exception):
                    dst.close()

        await asyncio.gather(copy(r1, w2), copy(r2, w1))
