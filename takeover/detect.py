"""Correlate a resolved subdomain with the takeover fingerprints. No I/O here."""

from __future__ import annotations

from dataclasses import dataclass, field

from .fingerprints import FINGERPRINTS, Fingerprint


@dataclass
class Resolved:
    """What the resolver/fetcher gathered for one hostname."""
    host: str
    cname_chain: list[str] = field(default_factory=list)
    resolves: bool = True            # did the name resolve to an address at all?
    http_status: int | None = None
    body: str = ""
    dns_error: str = ""


@dataclass
class Result:
    host: str
    verdict: str                     # vulnerable | potential | dangling | clean | error
    service: str = ""
    severity: str = "info"
    detail: str = ""
    cname_chain: list[str] = field(default_factory=list)
    recommendation: str = ""


def _matches_cname(chain: list[str], patterns: tuple[str, ...]) -> bool:
    joined = " ".join(chain).lower()
    return any(p.lower() in joined for p in patterns)


def _body_signals(body: str, signatures: tuple[str, ...]) -> bool:
    low = body.lower()
    return any(sig.lower() in low for sig in signatures)


def match_service(chain: list[str]) -> Fingerprint | None:
    for fp in FINGERPRINTS:
        if _matches_cname(chain, fp.cname_patterns):
            return fp
    return None


def evaluate(r: Resolved) -> Result:
    if r.dns_error:
        return Result(r.host, "error", detail=r.dns_error, cname_chain=r.cname_chain)

    fp = match_service(r.cname_chain)

    # A CNAME pointing to a service, but the name no longer resolves to an IP:
    # classic dangling record.
    if not r.resolves:
        if fp:
            return Result(r.host, "vulnerable", fp.service, "high",
                          f"CNAME points to {fp.service} but the name no longer resolves "
                          "(dangling record).", r.cname_chain,
                          "Remove the DNS record, or re-claim the resource on " + fp.service + ".")
        return Result(r.host, "dangling", severity="medium",
                      detail="Name has a CNAME but does not resolve to an address.",
                      cname_chain=r.cname_chain,
                      recommendation="Remove the stale DNS record if the target is gone.")

    if fp is None:
        return Result(r.host, "clean", detail="No known takeover service in the CNAME chain.",
                      cname_chain=r.cname_chain)

    # Service recognised and still resolving: decide on the body signature.
    if _body_signals(r.body, fp.body_signatures):
        if fp.status == "edge":
            return Result(r.host, "potential", fp.service, "medium",
                          f"{fp.service} returned an unclaimed-looking page" +
                          (f" ({fp.note})" if fp.note else "") +
                          "; this service has false positives, so confirm manually.",
                          r.cname_chain,
                          f"Manually verify whether the {fp.service} resource is claimable.")
        return Result(r.host, "vulnerable", fp.service, "high",
                      f"{fp.service} returned its unclaimed-resource page while DNS still "
                      "points at it.", r.cname_chain,
                      f"Re-claim the resource on {fp.service} or remove the DNS record. "
                      "Treat as takeover-able until confirmed otherwise.")

    return Result(r.host, "clean", fp.service, "info",
                  f"Points at {fp.service} but the response looks like a live, claimed site.",
                  r.cname_chain)
