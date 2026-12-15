from __future__ import annotations

import hashlib
import os


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))

    except (TypeError, ValueError):
        return default


USER_AGENT = os.environ.get(
    "SECGUARD_USER_AGENT",
    "Application-Security-Platform/0.2 (authorized-security-discovery)",
)

# Timeout for the initial fingerprint request.
FETCH_TIMEOUT = _int_env("SECGUARD_FETCH_TIMEOUT", 20)

# Timeout for each crawled page.
CRAWL_TIMEOUT = _int_env("SECGUARD_CRAWL_TIMEOUT", 15)

# Timeout for lightweight existence probes.
PROBE_TIMEOUT = _int_env("SECGUARD_PROBE_TIMEOUT", 8)

MAX_CRAWL_PAGES = _int_env("SECGUARD_MAX_CRAWL_PAGES", 20)


def _bool_env(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)

    if value is None:
        return default

    return value.strip().lower() in {"1", "true", "yes", "on"}


def _list_env(name: str) -> frozenset[str]:
    return frozenset(
        item.strip().lower()
        for item in os.environ.get(name, "").split(",")
        if item.strip()
    )

# Postgres connection string. When set (Neon supplies POSTGRES_URL), scan
# results, findings and application names persist in the database instead of
# JSON files under data/. Empty keeps the file-based store, which is what
# local development and the tests use.
DATABASE_URL = (
    os.environ.get("POSTGRES_URL")
    or os.environ.get("DATABASE_URL")
    or ""
).strip()


# Shared secret required by the scanning and delete endpoints. When it is
# empty those endpoints only answer requests from the loopback interface,
# so a default install stays usable locally but is never remotely driveable.
API_TOKEN = os.environ.get("SECGUARD_API_TOKEN", "").strip()

# Scanning a target that resolves to a private, loopback or otherwise
# internal address is server-side request forgery unless it is deliberate,
# so it has to be switched on.
ALLOW_PRIVATE_TARGETS = _bool_env("SECGUARD_ALLOW_PRIVATE_TARGETS")

# Hostnames that may be scanned regardless of the address they resolve to,
# e.g. "localhost,127.0.0.1" for the bundled fixture server.
ALLOWED_TARGET_HOSTS = _list_env("SECGUARD_ALLOWED_TARGET_HOSTS")

# Fixed-window rate limit applied per client address to the scanning
# endpoints, which each fan out into dozens of outbound requests.
RATE_LIMIT_REQUESTS = _int_env("SECGUARD_RATE_LIMIT_REQUESTS", 10)

RATE_LIMIT_WINDOW_SECONDS = _int_env("SECGUARD_RATE_LIMIT_WINDOW", 60)

# GitHub sign-in. With a client id and secret configured, repository
# results are only shown to signed-in users whose GitHub account can read
# the repository.
GITHUB_CLIENT_ID = os.environ.get("SECGUARD_GITHUB_CLIENT_ID", "").strip()

GITHUB_CLIENT_SECRET = os.environ.get("SECGUARD_GITHUB_CLIENT_SECRET", "").strip()

# Must match the callback URL registered on the OAuth app; derived from the
# request when empty.
GITHUB_CALLBACK_URL = os.environ.get("SECGUARD_GITHUB_CALLBACK_URL", "").strip()

# The app sits behind more than one hop on some platforms (Azure Front Door
# in front of App Service, for example); when the real hop count is unknown,
# trusting the first X-Forwarded-* value of each header still yields the
# public scheme and host visitors actually reach.
TRUST_FIRST_FORWARDED_VALUE = _bool_env("SECGUARD_TRUST_FIRST_FORWARDED_VALUE")

# Number of proxies in front of SecGuard. When it is above zero, the
# X-Forwarded-* headers the proxy sets decide the scheme and host seen by
# the application, so URLs derived from the request (for example the
# GitHub OAuth callback) use the public address visitors actually reach.
PROXY_DEPTH = _int_env("SECGUARD_PROXY_DEPTH", 0)

# `repo` is needed to see private repositories and to start workflow runs.
GITHUB_SCOPES = os.environ.get("SECGUARD_GITHUB_SCOPES", "repo workflow read:user")

GITHUB_URL = os.environ.get("SECGUARD_GITHUB_URL", "https://github.com").rstrip("/")

GITHUB_API_URL = os.environ.get("SECGUARD_GITHUB_API_URL", "https://api.github.com").rstrip("/")

# GitHub logins allowed to change portfolio-wide settings such as objectives.
ADMINS = frozenset(
    login.strip().lower()
    for login in os.environ.get("SECGUARD_ADMINS", "").split(",")
    if login.strip()
)

# Workflow file started by "Run scan".
GITHUB_WORKFLOW = os.environ.get("SECGUARD_GITHUB_WORKFLOW", "secguard.yml")

# Signs the session cookie. When unset, the key is derived from the GitHub
# OAuth client secret so cookies survive restarts; without either, a random
# key is used and everyone is signed out whenever the server restarts.
SECRET_KEY = os.environ.get("SECGUARD_SECRET_KEY", "").strip()

if not SECRET_KEY and GITHUB_CLIENT_SECRET:
    SECRET_KEY = hashlib.sha256(
        b"secguard-session-key\0" + GITHUB_CLIENT_SECRET.encode()
    ).hexdigest()

SESSION_COOKIE_SECURE = _bool_env("SECGUARD_SECURE_COOKIES")

SESSION_HOURS = _int_env("SECGUARD_SESSION_HOURS", 8)

# Alerts and the weekly digest. Webhook URLs and SMTP credentials are
# secrets: configure them in the server environment, never in the UI.
SLACK_WEBHOOK_URL = os.environ.get("SECGUARD_SLACK_WEBHOOK_URL", "").strip()

TEAMS_WEBHOOK_URL = os.environ.get("SECGUARD_TEAMS_WEBHOOK_URL", "").strip()

SMTP_HOST = os.environ.get("SECGUARD_SMTP_HOST", "").strip()

SMTP_PORT = _int_env("SECGUARD_SMTP_PORT", 587)

SMTP_USERNAME = os.environ.get("SECGUARD_SMTP_USERNAME", "").strip()

SMTP_PASSWORD = os.environ.get("SECGUARD_SMTP_PASSWORD", "")

SMTP_FROM = os.environ.get("SECGUARD_SMTP_FROM", "").strip() or SMTP_USERNAME

ALERT_EMAILS = tuple(
    address.strip()
    for address in os.environ.get("SECGUARD_ALERT_EMAILS", "").split(",")
    if address.strip()
)

# Lowest severity of a newly introduced finding that triggers an alert.
ALERT_MIN_SEVERITY = os.environ.get("SECGUARD_ALERT_MIN_SEVERITY", "critical").strip().lower()

# Base URL of this server, used for links in alerts and digests.
PUBLIC_URL = os.environ.get("SECGUARD_PUBLIC_URL", "").strip().rstrip("/")

# Ticket sync: each finding at or above TICKET_MIN_SEVERITY gets a ticket in
# the chosen tracker ("github", "jira" or "azure"), and status changes flow
# both ways. Tokens are secrets: set them in the server environment only.
TICKET_PROVIDER = os.environ.get("SECGUARD_TICKET_PROVIDER", "").strip().lower()

# Lowest severity that opens a ticket automatically after a scan; "none"
# leaves ticket creation to the finding page.
TICKET_MIN_SEVERITY = os.environ.get("SECGUARD_TICKET_MIN_SEVERITY", "high").strip().lower()

# Token allowed to read and write issues in the applications' repositories.
GITHUB_TICKET_TOKEN = os.environ.get("SECGUARD_GITHUB_TICKET_TOKEN", "").strip()

# Shared secret of the GitHub "Issues" webhook that reports issue changes.
TICKET_WEBHOOK_SECRET = os.environ.get("SECGUARD_TICKET_WEBHOOK_SECRET", "").strip()

JIRA_URL = os.environ.get("SECGUARD_JIRA_URL", "").strip().rstrip("/")

JIRA_EMAIL = os.environ.get("SECGUARD_JIRA_EMAIL", "").strip()

JIRA_API_TOKEN = os.environ.get("SECGUARD_JIRA_API_TOKEN", "").strip()

JIRA_PROJECT = os.environ.get("SECGUARD_JIRA_PROJECT", "").strip()

JIRA_ISSUE_TYPE = os.environ.get("SECGUARD_JIRA_ISSUE_TYPE", "Bug").strip()
JIRA_WONT_FIX_RESOLUTION = os.environ.get(
    "SECGUARD_JIRA_WONT_FIX_RESOLUTION", "Won't Do"
).strip()

# e.g. https://dev.azure.com/contoso
AZURE_DEVOPS_URL = os.environ.get("SECGUARD_AZURE_DEVOPS_URL", "").strip().rstrip("/")

AZURE_DEVOPS_PROJECT = os.environ.get("SECGUARD_AZURE_DEVOPS_PROJECT", "").strip()

AZURE_DEVOPS_TOKEN = os.environ.get("SECGUARD_AZURE_DEVOPS_TOKEN", "").strip()

AZURE_DEVOPS_WORK_ITEM_TYPE = os.environ.get("SECGUARD_AZURE_DEVOPS_WORK_ITEM_TYPE", "Bug").strip()

# Work item states SecGuard moves to when closing and reopening.
AZURE_DEVOPS_DONE_STATE = os.environ.get("SECGUARD_AZURE_DEVOPS_DONE_STATE", "Closed").strip()

AZURE_DEVOPS_WONT_FIX_STATE = os.environ.get("SECGUARD_AZURE_DEVOPS_WONT_FIX_STATE", "Removed").strip()

AZURE_DEVOPS_OPEN_STATE = os.environ.get("SECGUARD_AZURE_DEVOPS_OPEN_STATE", "Active").strip()


# Refuse to start with an unsafe configuration. Off by default so local
# development and the tests need no setup; turn it on for every deployment.
PRODUCTION = _bool_env("SECGUARD_PRODUCTION")

# Production normally requires Postgres because App Service disks are
# ephemeral; this opts back in to JSON files on a persistent volume.
ALLOW_FILE_STORAGE = _bool_env("SECGUARD_ALLOW_FILE_STORAGE")

# Scans older than this many days are pruned, except each system's newest; 0 keeps all.
SCAN_RETENTION_DAYS = _int_env("SECGUARD_SCAN_RETENTION_DAYS", 0)

# "json" emits one JSON object per line for log collectors; production defaults to it.
LOG_FORMAT = os.environ.get("SECGUARD_LOG_FORMAT", "json" if PRODUCTION else "text").strip().lower()

LOG_LEVEL = os.environ.get("SECGUARD_LOG_LEVEL", "INFO").strip().upper()

# Set by Azure when Application Insights is enabled on the App Service.
APPLICATIONINSIGHTS_CONNECTION_STRING = os.environ.get("APPLICATIONINSIGHTS_CONNECTION_STRING", "").strip()


def production_problems() -> list[str]:
    """Settings a production deployment is missing or has set unsafely."""
    checks = [
        (GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET,
         "SECGUARD_GITHUB_CLIENT_ID and SECGUARD_GITHUB_CLIENT_SECRET (without sign-in every application is public)"),
        (SECRET_KEY, "SECGUARD_SECRET_KEY"),
        (SESSION_COOKIE_SECURE, "SECGUARD_SECURE_COOKIES=1"),
        (API_TOKEN, "SECGUARD_API_TOKEN"),
        (DATABASE_URL or ALLOW_FILE_STORAGE, "POSTGRES_URL or DATABASE_URL (or SECGUARD_ALLOW_FILE_STORAGE=1)"),
        (not ALLOW_PRIVATE_TARGETS, "SECGUARD_ALLOW_PRIVATE_TARGETS must be off"),
    ]
    return [problem for satisfied, problem in checks if not satisfied]


def check_production() -> None:
    """Raise at startup when SECGUARD_PRODUCTION is on and the configuration is unsafe."""
    problems = production_problems() if PRODUCTION else []
    if problems:
        raise RuntimeError("SECGUARD_PRODUCTION is set but these settings are missing or unsafe: " + "; ".join(problems))


# Durable background worker process. Keep worker concurrency bounded and
# configure the global ceiling from measured staging load.
BACKGROUND_WORKER_CONCURRENCY = _int_env("SECGUARD_WORKER_CONCURRENCY", 2)
BACKGROUND_WORKER_GLOBAL_LIMIT = _int_env("SECGUARD_WORKER_GLOBAL_LIMIT", 4)
BACKGROUND_WORKER_PER_TARGET_LIMIT = _int_env("SECGUARD_WORKER_PER_TARGET_LIMIT", 1)
BACKGROUND_WORKER_POLL_SECONDS = _int_env("SECGUARD_WORKER_POLL_SECONDS", 3)
BACKGROUND_WORKER_LEASE_SECONDS = _int_env("SECGUARD_WORKER_LEASE_SECONDS", 120)
BACKGROUND_WORKER_HEARTBEAT_SECONDS = _int_env("SECGUARD_WORKER_HEARTBEAT_SECONDS", 30)
