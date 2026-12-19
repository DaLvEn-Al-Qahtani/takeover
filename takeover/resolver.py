"""Resolve a host's CNAME chain and fetch its HTTP body.

DNS: uses dnspython if installed (it can read the CNAME even when the final
name no longer resolves — exactly the dangling case we care about). Falls back
to the standard library's resolver otherwise, which only sees the CNAME chain
when the name still resolves to an address.
"""

from __future__ import annotations

import socket
import ssl
import urllib.error
import urllib.request

from . import __version__
from .detect import Resolved

USER_AGENT = f"takeover/{__version__} (+https://github.com/DaLvEn-Al-Qahtani/takeover)"
BODY_SAMPLE = 4096


def _strip(host: str) -> str:
    host = host.strip().rstrip(".")
    if "://" in host:
        from urllib.parse import urlsplit
        host = urlsplit(host).hostname or host
    return host


def resolve_dns(host: str) -> tuple[list[str], bool, str]:
    """Return (cname_chain, resolves, error)."""
    try:
        import dns.resolver  # type: ignore
        return _resolve_dnspython(host)
    except ImportError:
        return _resolve_stdlib(host)


def _resolve_dnspython(host: str) -> tuple[list[str], bool, str]:
    import dns.resolver  # type: ignore
    chain: list[str] = []
    name = host
    for _ in range(10):  # follow the CNAME chain
        try:
            ans = dns.resolver.resolve(name, "CNAME")
        except Exception:  # noqa: BLE001  (NoAnswer, NXDOMAIN, etc.)
            break
        target = str(ans[0].target).rstrip(".")
        chain.append(target)
        name = target
    resolves = True
    try:
        dns.resolver.resolve(name, "A")
    except Exception:  # noqa: BLE001
        try:
            dns.resolver.resolve(name, "AAAA")
        except Exception:  # noqa: BLE001
            resolves = False
    return chain, resolves, ""


def _resolve_stdlib(host: str) -> tuple[list[str], bool, str]:
    try:
        _, aliases, addrs = socket.gethostbyname_ex(host)
        return aliases, bool(addrs), ""
    except socket.gaierror as err:
        # Name did not resolve; stdlib cannot show the CNAME in this case.
        return [], False, f"DNS resolution failed ({err.strerror or err})"
    except Exception as err:  # noqa: BLE001
        return [], False, f"DNS error: {err}"


def fetch_body(host: str, timeout: float = 12.0, insecure: bool = False) -> tuple[int | None, str]:
    try:
        import truststore  # type: ignore
        ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except ImportError:
        ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        req = urllib.request.Request(url, method="GET", headers={"User-Agent": USER_AGENT})
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
        try:
            resp = opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as err:
            try:
                body = err.read(BODY_SAMPLE).decode("utf-8", "replace")
            except Exception:  # noqa: BLE001
                body = ""
            return err.code, body
        except Exception:  # noqa: BLE001
            continue
        with resp:
            body = resp.read(BODY_SAMPLE).decode("utf-8", "replace")
        return getattr(resp, "status", None), body
    return None, ""


def resolve(host: str, timeout: float = 12.0, insecure: bool = False) -> Resolved:
    host = _strip(host)
    chain, resolves, err = resolve_dns(host)
    r = Resolved(host, cname_chain=chain, resolves=resolves, dns_error="")
    if err and not chain:
        # Could not resolve and have no CNAME to reason about.
        r.dns_error = err
        return r
    status, body = fetch_body(host, timeout, insecure)
    r.http_status, r.body = status, body
    return r
