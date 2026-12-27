import pytest

from app.security.target_guard import (
    TargetNotAllowed,
    TargetPolicy,
    check_subresource,
    check_url,
    is_public_ip,
)


def fake_resolver(mapping):
    def resolve(host, port):
        if host in mapping:
            return mapping[host]
        raise OSError("no such host")

    return resolve


def policy(mapping=None, hosts=("app.example.com",), **kw):
    return TargetPolicy(
        authorized_hosts=frozenset(hosts),
        resolver=fake_resolver(mapping or {"app.example.com": ["93.184.216.34"]}),
        **kw,
    )


def test_authorized_public_host_allowed():
    t = check_url("https://app.example.com/path?x=1", policy())
    assert t.origin == "https://app.example.com" and t.ips == ("93.184.216.34",)


def test_unauthorized_host_refused():
    with pytest.raises(TargetNotAllowed, match="not in the authorized"):
        check_url("https://other.example.com/", policy({"other.example.com": ["93.184.216.34"]}))


def test_wildcard_authorization():
    p = policy({"a.corp.test": ["93.184.216.34"], "corp.test": ["93.184.216.34"]}, hosts=("*.corp.test",))
    assert check_url("https://a.corp.test/", p)
    with pytest.raises(TargetNotAllowed):
        check_url("https://corp.test/", p)  # wildcard does not cover the apex


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.9",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "64:ff9b::7f00:1",
        "2002:7f00:0001::1",
    ],
)
def test_non_public_ips(ip):
    assert not is_public_ip(ip)


@pytest.mark.parametrize("ip", ["93.184.216.34", "8.8.8.8", "2606:4700:4700::1111"])
def test_public_ips(ip):
    assert is_public_ip(ip)


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.0.10", "::1"])
def test_authorized_host_resolving_to_private_is_blocked(ip):
    with pytest.raises(TargetNotAllowed, match="non-public"):
        check_url("https://app.example.com/", policy({"app.example.com": [ip]}))


def test_mixed_public_and_private_resolution_blocked():
    with pytest.raises(TargetNotAllowed, match="non-public"):
        check_url("https://app.example.com/", policy({"app.example.com": ["93.184.216.34", "10.0.0.1"]}))


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1/",
        "http://localhost/",
        "http://[::1]/",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://0177.0.0.1/",
        "http://10.0.0.1:8080/",
    ],
)
def test_literal_and_obfuscated_internal_targets_refused(url):
    # Not authorized AND (for the real resolver) non-public: refused either way.
    with pytest.raises(TargetNotAllowed):
        check_url(url, TargetPolicy(authorized_hosts=frozenset({"app.example.com"})))


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "ftp://app.example.com/",
        "gopher://app.example.com/",
        "javascript:alert(1)",
        "https://user:pass@app.example.com/",
        "https:///nohost",
        "not a url",
    ],
)
def test_invalid_schemes_and_forms(url):
    with pytest.raises(TargetNotAllowed) as e:
        check_url(url, policy())
    assert e.value.kind == "invalid"


def test_unusual_port_refused_for_production_hosts():
    with pytest.raises(TargetNotAllowed, match="port 22"):
        check_url("http://app.example.com:22/", policy())
    assert check_url("https://app.example.com:8443/", policy())


def test_dns_failure_refused():
    with pytest.raises(TargetNotAllowed, match="DNS"):
        check_url("https://app.example.com/", policy({"unrelated.test": ["8.8.8.8"]}))


def test_dev_local_allowlist_exact_host_port_only():
    p = TargetPolicy(
        dev_local_targets=frozenset({"127.0.0.1:8801"}),
        allow_dev_local=True,
        resolver=fake_resolver({"127.0.0.1": ["127.0.0.1"]}),
    )
    assert check_url("http://127.0.0.1:8801/", p).dev_local
    with pytest.raises(TargetNotAllowed):
        check_url("http://127.0.0.1:8802/", p)  # other port on loopback
    with pytest.raises(TargetNotAllowed):
        check_url("http://127.0.0.1/", p)


def test_dev_local_ignored_outside_development():
    p = TargetPolicy(
        dev_local_targets=frozenset({"127.0.0.1:8801"}),
        allow_dev_local=False,
        resolver=fake_resolver({"127.0.0.1": ["127.0.0.1"]}),
    )
    with pytest.raises(TargetNotAllowed):
        check_url("http://127.0.0.1:8801/", p)


def test_dev_local_entry_must_resolve_to_loopback():
    p = TargetPolicy(
        dev_local_targets=frozenset({"evil.test:8801"}),
        allow_dev_local=True,
        resolver=fake_resolver({"evil.test": ["10.0.0.9"]}),
    )
    with pytest.raises(TargetNotAllowed, match="loopback"):
        check_url("http://evil.test:8801/", p)


def test_subresource_policy():
    p = policy(
        {"app.example.com": ["93.184.216.34"], "cdn.example.net": ["8.8.8.8"], "evil.test": ["10.0.0.1"]}
    )
    check_subresource("https://cdn.example.net/x.js", p, "https://app.example.com")  # public third party ok
    with pytest.raises(TargetNotAllowed):
        check_subresource("http://evil.test/x", p, "https://app.example.com")
    with pytest.raises(TargetNotAllowed):
        check_subresource("http://169.254.169.254/", TargetPolicy(), "https://app.example.com")


def test_star_entry_allows_any_host_but_the_address_checks_still_apply() -> None:
    from app.security.target_guard import TargetNotAllowed, TargetPolicy, check_url

    pol = TargetPolicy(authorized_hosts=frozenset({"*"}), resolver=lambda h, p: ["93.184.216.34"] if h == "example.com" else ["10.0.0.5"])
    assert check_url("https://example.com/", pol).host == "example.com"
    with pytest.raises(TargetNotAllowed, match="non-public"):
        check_url("https://internal.corp/", pol)
