"""Fingerprints of services whose dangling DNS records can be taken over.

Each entry pairs the CNAME domains a record may point at with the response
"fingerprint" an *unclaimed* instance returns. A subdomain is vulnerable when
its DNS still points at the service but the service itself is unclaimed.

Data is a condensed, commented subset of the community can-i-take-over-xyz
project (CC-BY). Fingerprints change over time; always confirm a finding by
hand before acting on it.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Fingerprint:
    service: str
    cname_patterns: tuple[str, ...]   # substrings expected in the CNAME chain
    body_signatures: tuple[str, ...]  # text an unclaimed instance returns
    status: str = "vulnerable"        # vulnerable | edge (needs manual check)
    note: str = ""


FINGERPRINTS: tuple[Fingerprint, ...] = (
    Fingerprint("GitHub Pages", ("github.io",),
                ("There isn't a GitHub Pages site here.",
                 "For root URLs (like http://example.com/) you must provide an index.html file")),
    Fingerprint("Amazon S3", ("s3.amazonaws.com", "s3-website", ".s3."),
                ("NoSuchBucket", "The specified bucket does not exist")),
    Fingerprint("Heroku", ("herokudns.com", "herokuapp.com", "herokussl.com"),
                ("No such app", "no-such-app.html", "herokucdn.com/error-pages/no-such-app.html"),
                note="Heroku has many false positives; confirm the app is unclaimed."),
    Fingerprint("Amazon CloudFront", ("cloudfront.net",),
                ("The request could not be satisfied", "Bad request.",
                 "ERROR: The request could not be satisfied"),
                status="edge", note="CloudFront errors also appear for live-but-misconfigured dists."),
    Fingerprint("Fastly", ("fastly.net", "fastlylb.net"),
                ("Fastly error: unknown domain",), ),
    Fingerprint("Shopify", ("myshopify.com", "shops.myshopify.com"),
                ("Sorry, this shop is currently unavailable.",
                 "Only one step left!"), status="edge"),
    Fingerprint("Zendesk", ("zendesk.com",),
                ("Help Center Closed", "this help center no longer exists")),
    Fingerprint("Tumblr", ("domains.tumblr.com",),
                ("Whatever you were looking for doesn't currently exist at this address.",
                 "There's nothing here.")),
    Fingerprint("WordPress.com", ("wordpress.com",),
                ("Do you want to register",)),
    Fingerprint("Ghost", ("ghost.io",),
                ("The thing you were looking for is no longer here, or never was",
                 "Domain error")),
    Fingerprint("Surge.sh", ("surge.sh",),
                ("project not found",)),
    Fingerprint("Bitbucket", ("bitbucket.io",),
                ("Repository not found",)),
    Fingerprint("Netlify", ("netlify.app", "netlify.com"),
                ("Not Found - Request ID",), status="edge",
                note="Netlify custom-domain takeover is partially mitigated; verify manually."),
    Fingerprint("Pantheon", ("pantheonsite.io",),
                ("The gods are wise", "404 error unknown site")),
    Fingerprint("Readthedocs", ("readthedocs.io",),
                ("unknown to Read the Docs",)),
    Fingerprint("Help Scout", ("helpscoutdocs.com",),
                ("No settings were found for this company:",)),
    Fingerprint("Tilda", ("tilda.ws",),
                ("Please renew your subscription",), status="edge"),
    Fingerprint("Webflow", ("proxy-ssl.webflow.com", "proxy.webflow.com"),
                ("The page you are looking for doesn't exist or has been moved.",),
                status="edge"),
    Fingerprint("Unbounce", ("unbouncepages.com",),
                ("The requested URL was not found on this server.",), status="edge"),
    Fingerprint("Azure", ("azurewebsites.net", "cloudapp.net", "trafficmanager.net",
                          "blob.core.windows.net", "azureedge.net"),
                ("404 Web Site not found",), status="edge",
                note="Azure takeover requires the resource name to be claimable; verify."),
)
