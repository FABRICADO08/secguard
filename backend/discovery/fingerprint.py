from __future__ import annotations

from time import perf_counter
from typing import Any
from urllib.parse import urlparse

import requests

from backend.config.settings import FETCH_TIMEOUT, USER_AGENT
from backend.discovery.http import build_session, cookie_to_dict
from backend.security.targets import BlockedTargetError, unwrap_blocked


class TargetUnreachableError(Exception):
    """The target refused, dropped or never answered the connection."""


class CertificateRejectedError(TargetUnreachableError):
    """
    The target answered but its certificate failed validation.

    Separated from a transport failure because it is exactly what the TLS
    rules exist to report: the endpoint can still be described even
    though no page could be fetched from it.

    `url` is the request that was rejected, which is not the scanned URL
    when the rejection happened on a redirect hop.
    """

    def __init__(self, message: str, url: str = "") -> None:
        super().__init__(message)

        self.url = url


def validate_url(url: str) -> str:
    url = str(url or "").strip()

    if not url:
        raise ValueError("Application URL is required.")

    parsed = urlparse(url)

    if parsed.scheme not in {"http", "https"}:
        raise ValueError(
            "URL must start with http:// or https://."
        )

    if not parsed.netloc or not parsed.hostname:
        raise ValueError("The application URL is invalid.")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing username or password credentials are not supported.")

    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("The application URL contains an invalid port.") from exc

    return url.rstrip("/")


def check_http_redirect(
    url: str,
    session: requests.Session | None = None,
) -> dict[str, Any]:
    """
    Determine whether the plain-HTTP origin redirects to HTTPS.

    Returns `{"tested": False}` when the check could not be performed.
    """

    parsed = urlparse(url)

    if parsed.scheme != "https":
        return {"tested": False, "reason": "target is not https"}

    session = session or build_session()

    http_url = parsed._replace(scheme="http").geturl()

    try:
        response = session.get(
            http_url,
            timeout=FETCH_TIMEOUT,
            allow_redirects=True,
        )

    except requests.RequestException as exc:
        return {"tested": False, "reason": str(exc)}

    return {
        "tested": True,
        "http_url": http_url,
        "final_url": response.url,
        "redirects_to_https": urlparse(response.url).scheme == "https",
        "status_code": response.status_code,
    }


def _get_application_response(url: str, session: requests.Session) -> requests.Response:
    try:
        return session.get(
            url,
            timeout=FETCH_TIMEOUT,
            allow_redirects=True,
        )

    # A blocked redirect is a policy decision, not a transport failure,
    # so it keeps its own message instead of "could not connect".
    except BlockedTargetError:
        raise

    except requests.Timeout as exc:
        raise TargetUnreachableError(
            f"{url} did not respond within {FETCH_TIMEOUT} seconds. "
            "Check that the application is running and reachable "
            "from this machine."
        ) from exc

    except requests.exceptions.SSLError as exc:
        blocked = unwrap_blocked(exc)

        if blocked is not None:
            raise blocked from exc

        rejected = str(getattr(exc.request, "url", "") or url)

        raise CertificateRejectedError(
            f"The certificate presented by {rejected} did not validate: "
            f"{exc}.",
            rejected,
        ) from exc

    except requests.RequestException as exc:
        blocked = unwrap_blocked(exc)

        if blocked is not None:
            raise blocked from exc

        raise TargetUnreachableError(
            f"Could not connect to {url}. Check the host, port and "
            "scheme, and that the application is reachable from this "
            "machine."
        ) from exc

def _application_result(
    url: str, response: requests.Response, elapsed_ms: float, session: requests.Session
) -> dict:
    parsed = urlparse(response.url)

    return {
        "requested_url": url,
        "final_url": response.url,
        "status_code": response.status_code,
        "response_time_ms": elapsed_ms,
        "https": parsed.scheme == "https",
        "content_type": response.headers.get(
            "Content-Type",
            "",
        ),
        "server": response.headers.get(
            "Server",
            "",
        ),
        "powered_by": response.headers.get(
            "X-Powered-By",
            "",
        ),
        "headers": {
            key: value
            for key, value in response.headers.items()
        },
        "cookies": [
            cookie_to_dict(cookie)
            for cookie in response.cookies
        ],
        "redirect_chain": [
            {
                "url": step.url,
                "status_code": step.status_code,
                "location": step.headers.get("Location", ""),
            }
            for step in response.history
        ],
        "http_redirect": check_http_redirect(
            response.url,
            session,
        ),
        "body": response.text,
    }


def fetch_application(url: str) -> dict:
    url = validate_url(url)
    session = build_session()
    started = perf_counter()
    response = _get_application_response(url, session)
    elapsed_ms = round((perf_counter() - started) * 1000, 2)
    return _application_result(url, response, elapsed_ms, session)


__all__ = [
    "USER_AGENT",
    "CertificateRejectedError",
    "TargetUnreachableError",
    "check_http_redirect",
    "fetch_application",
    "validate_url",
]
