"""`web_fetch` of the triage (door 6, criterion 23): an `https` GET of a public host, nothing else.

The checks are pure and sit before the network: the scheme must be `https`, the URL carries no
credentials, and every address the host resolves to must be public (not private, loopback,
link-local, multicast, unspecified or otherwise non-global; an IPv4-mapped IPv6 address is judged
as its IPv4 address). A redirect is followed by hand, at most five times, to another `https` URL
that passes the same checks. The connection goes to the address that was checked, with the host
name kept for TLS and the `Host` header, so a second DNS answer cannot move it. The answer is cut
at 2 MB, no cookie is stored or sent, and the only identifying header is a fixed User-Agent.

The resolver and the transport are injected: tests need no DNS and no socket."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

MAX_BODY = 2 * 1024 * 1024
MAX_REDIRECTS = 5
TIMEOUT_S = 20.0
USER_AGENT = "assay-triage/1 (+https://github.com/assay-sec/assay)"
HEADERS = {"User-Agent": USER_AGENT, "Accept": "*/*", "Accept-Encoding": "identity"}
REDIRECTS = (301, 302, 303, 307, 308)


class FetchRefused(Exception):
    """The URL or an address it leads to is not allowed; the message goes back to the model."""


@dataclass(frozen=True)
class RawResponse:
    status: int
    headers: Mapping[str, str]
    body: bytes  # at most MAX_BODY + 1 bytes: one more than the cap says it was cut


@dataclass(frozen=True)
class WebResponse:
    status: int
    url: str
    content_type: str
    body: bytes
    truncated: bool


Resolver = Callable[[str], list[str]]
# (host, port, path_and_query, address, headers) -> RawResponse; connects to `address` only
Transport = Callable[[str, int, str, str, Mapping[str, str]], RawResponse]


def system_resolver(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise FetchRefused(f"cannot resolve {host}: {exc}") from exc
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


def address_refusal(address: str) -> str | None:
    """Why this IP may not be contacted, or None when it is a public address."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return f"not an IP address: {address}"
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:
        return "link-local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_private:
        return "private"
    if ip.is_unspecified or ip.is_reserved or not ip.is_global:
        return "not a public address"
    return None


def check_url(url: str, resolver: Resolver) -> tuple[str, int, str, list[str]]:
    """Validate one URL. Returns host, port, path with query, and the checked addresses."""
    parts = urlsplit(url.strip())
    if parts.scheme.lower() != "https":
        raise FetchRefused("only https URLs are allowed")
    if parts.username is not None or parts.password is not None:
        raise FetchRefused("URLs with credentials are not allowed")
    host = parts.hostname
    if not host:
        raise FetchRefused("the URL has no host")
    try:
        port = parts.port or 443
    except ValueError as exc:
        raise FetchRefused("the URL has an invalid port") from exc
    try:
        ipaddress.ip_address(host)
        addresses = [host]  # a literal IP is judged as it is, never resolved
    except ValueError:
        addresses = resolver(host)
    if not addresses:
        raise FetchRefused(f"cannot resolve {host}")
    for address in addresses:
        why = address_refusal(address)
        if why is not None:
            raise FetchRefused(f"{host} resolves to a {why} address ({address}); refused")
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return host, port, path, addresses


class _PinnedHTTPS(http.client.HTTPSConnection):
    """HTTPS to a fixed address, with the host name kept for SNI, certificate and `Host`."""

    def __init__(self, host: str, port: int, address: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._address = address

    def connect(self) -> None:
        sock = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def https_transport(
    host: str, port: int, path: str, address: str, headers: Mapping[str, str]
) -> RawResponse:
    conn = _PinnedHTTPS(host, port, address, TIMEOUT_S)
    try:
        conn.request("GET", path, headers=dict(headers))
        response = conn.getresponse()
        body = response.read(MAX_BODY + 1)
        return RawResponse(response.status, {k.lower(): v for k, v in response.getheaders()}, body)
    except (OSError, http.client.HTTPException) as exc:
        raise FetchRefused(f"request failed: {exc}") from exc
    finally:
        conn.close()


@dataclass
class Web:
    resolver: Resolver = system_resolver
    transport: Transport = https_transport

    def fetch(self, url: str) -> WebResponse:
        current = url
        for _ in range(MAX_REDIRECTS + 1):
            host, port, path, addresses = check_url(current, self.resolver)
            raw = self.transport(host, port, path, addresses[0], dict(HEADERS))
            if raw.status in REDIRECTS and raw.headers.get("location"):
                current = urljoin(current, raw.headers["location"])  # re-checked at the top
                continue
            body = raw.body
            return WebResponse(
                raw.status,
                current,
                raw.headers.get("content-type", ""),
                body[:MAX_BODY],
                len(body) > MAX_BODY,
            )
        raise FetchRefused(f"more than {MAX_REDIRECTS} redirects")


def describe(response: WebResponse) -> dict[str, Any]:
    return {
        "status": response.status,
        "url": response.url,
        "content_type": response.content_type,
        "body": response.body.decode("utf-8", errors="replace"),
        "truncated": response.truncated,
    }
