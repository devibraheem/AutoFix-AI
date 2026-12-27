# Scanner security & production network isolation (Phase 2)

## Application-level controls (implemented, tested)
| Layer | Control | Where |
|---|---|---|
| API | `attestation: true` required; target must be in `AUTHORIZED_TARGET_HOSTS` (or a dev loopback entry); optional `X-API-Key` | `api/scans.py` |
| Pre-flight | scheme http/https only, no `user:pass@`, port 80/443/8080/8443, DNS resolved and **every** IP must be public | `security/target_guard.py` |
| Browser egress | Chromium is forced through a local policy proxy (`<-loopback>` so loopback is proxied too). The proxy re-resolves every destination, refuses non-public IPs (RFC1918, loopback, link-local/metadata 169.254.0.0/16, CGNAT, multicast, reserved, IPv4-mapped/6to4/NAT64 forms) and connects to the **validated IP** (DNS pinning) | `security/egress_proxy.py` |
| Redirects | Handled by the proxy on every hop. (Playwright route handlers do not see redirect hops - verified experimentally; this is why the proxy exists.) | `egress_proxy.py` |
| Scope | Main-frame navigation must stay on the scan origin; external links are counted, not visited | `tools/exploration.py` |
| Method policy | Non-GET/HEAD/OPTIONS requests aborted unless a scenario run explicitly allows them (login uses a one-off window) | `tools/exploration.py` |
| Element policy | Destructive-looking buttons/links/forms, non-GET forms and password forms are never used; each skip is reported | `tools/exploration.py` |
| Browser | New browser process + fresh context per scan, downloads off, service workers blocked, no permissions | `tools/exploration.py` |
| Evidence | Passwords/tokens/cookies/emails/card numbers redacted; test-account credentials registered as literals; input values stripped from DOM; password/hidden inputs masked in screenshots; DOM served as `text/plain` with CSP `default-src 'none'` | `evidence/` |
| Credentials | Held in memory for the scan only, dropped afterwards, never in reports/logs | `workers/scan_manager.py` |

## Development environment
Loopback benchmark servers are reachable only through `DEV_LOCAL_TARGETS=127.0.0.1:<port>` and only when `APP_ENV=development`; each entry must resolve to loopback. In any other `APP_ENV` the entries are ignored (tested).

## Production requirements (NOT implemented by this repo - must be provided by deployment)
1. Run the scanner (API worker + Chromium) in a dedicated container/VM with **egress firewall rules** denying RFC1918, loopback of the host, link-local and the cloud metadata address, allowing only 80/443 to the internet. The in-process proxy is defense in depth, not a substitute.
2. Block IMDS at the hypervisor (IMDSv2 hop-limit 1 / disabled) and run without cloud credentials mounted.
3. Run Chromium unprivileged (non-root) with a seccomp/AppArmor profile; Docker image must not bind the Docker socket.
4. Separate DNS resolver for the scanner (no internal zones).
5. Set `API_ACCESS_KEY` (later: Supabase JWT + ownership checks) and put the API behind TLS.
6. Persist evidence to private Supabase Storage with ownership paths; local disk is for development.

## Known limitations
- HTTPS content is not inspected by the proxy (CONNECT tunnels); only host/port/IP policy applies there. Method and scope policy for HTTPS is enforced by the Playwright route handler.
- Public third-party subresources and redirects to *public* third-party sites are permitted at the network layer; main-frame landings outside scope are detected after the fact and not explored.
- Screenshots cannot redact arbitrary on-screen personal data.
- Scan state is in memory; a server restart loses queued/running scans (reports and evidence on disk remain).

## Addendum (Phase 6B): scope-restricted egress for the security scan
`ScopedEgressProxy` extends the policy proxy with an approved scope (`host:port` for the target origin, bare host = default web ports for extra approved hosts). Both ZAP (as its outgoing proxy) and A3's own HTTP client use it,
so a ZAP-originated or A3-originated request can only reach the approved scope; every connection is still subject to the public-IP / port / IP-pinning rules above. The ZAP daemon binds to 127.0.0.1 with a per-run API key.
Limitation: ZAP is a plain child process (heap and priority limits); network-level isolation (container/namespace) is still the production recommendation.
