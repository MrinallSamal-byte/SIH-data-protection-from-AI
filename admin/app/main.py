"""
Admin UI — FastAPI + HTMX.
Runs on port 8003 (ADMIN_PORT is not a real env var; docker-compose sets PORT).
Talks to detection/gateway/ingestion over real HTTP to their respective
internal/status endpoints — NOT Python imports — so writes reach the actual
running services in a multi-container deployment.
"""
from __future__ import annotations

import logging
import os
import secrets as _secrets
from html import escape
from pathlib import Path
from urllib.parse import quote, unquote

import httpx
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

log = logging.getLogger(__name__)

DETECTION_URL = os.environ.get("DETECTION_URL", "http://localhost:8000")
GATEWAY_URL = os.environ.get("GATEWAY_URL", "http://localhost:8001")
INGESTION_URL = os.environ.get("INGESTION_URL", "http://localhost:8002")
INTERNAL_API_KEY = os.environ.get("INTERNAL_API_KEY", "")
ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")

_INTERNAL_HEADERS = {"X-Internal-Key": INTERNAL_API_KEY} if INTERNAL_API_KEY else {}
_security = HTTPBasic(auto_error=False)
_VALID_BADGE_CLASSES = {"ALLOW", "WARN", "JUSTIFY", "REDACT", "BLOCK"}


def require_admin_auth(credentials: HTTPBasicCredentials | None = Depends(_security)) -> None:
    """HTTP Basic auth for the whole admin UI. Open access (no auth) when both
    ADMIN_USERNAME and ADMIN_PASSWORD are unset — fine for local/dev only."""
    if not ADMIN_USERNAME and not ADMIN_PASSWORD:
        return
    ok = (
        credentials is not None
        and _secrets.compare_digest(credentials.username, ADMIN_USERNAME)
        and _secrets.compare_digest(credentials.password, ADMIN_PASSWORD)
    )
    if not ok:
        raise HTTPException(status_code=401, detail="Unauthorized", headers={"WWW-Authenticate": "Basic"})


def _call(method: str, base_url: str, path: str, default, **kwargs):
    """Call an internal/status endpoint on another service. Degrades to
    `default` (rather than a hard 500) if that service is unreachable."""
    try:
        with httpx.Client(timeout=10) as client:
            resp = client.request(method, f"{base_url}{path}", headers=_INTERNAL_HEADERS, **kwargs)
            resp.raise_for_status()
            return resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        log.warning("Call to %s%s failed: %s", base_url, path, exc)
        return default


def _html(value: object) -> str:
    return escape(str(value), quote=True)


def _url(value: object) -> str:
    return quote(str(value), safe="")


def _badge(decision: object) -> str:
    label = str(decision)
    class_name = label if label in _VALID_BADGE_CLASSES else "WARN"
    return f'<span class="badge {class_name}">{_html(label)}</span>'


def get_crown_terms() -> list[str]:
    return _call("GET", DETECTION_URL, "/internal/crown-jewels", {"terms": []})["terms"]


def reload_terms(terms: list[str]) -> None:
    _call("PUT", DETECTION_URL, "/internal/crown-jewels", {}, json={"terms": terms})


def get_role_overrides() -> dict:
    return _call("GET", DETECTION_URL, "/internal/role-overrides", {"overrides": {}})["overrides"]


def set_role_override(role: str, from_decision: str, to_decision: str) -> None:
    _call(
        "POST", DETECTION_URL, "/internal/role-overrides", {},
        json={"role": role, "from_decision": from_decision, "to_decision": to_decision},
    )


def remove_role_override(role: str, from_decision: str) -> None:
    _call("DELETE", DETECTION_URL, f"/internal/role-overrides/{role}/{from_decision}", {})


def get_recent_events(n: int = 50) -> list[dict]:
    return _call("GET", GATEWAY_URL, f"/internal/audit-events?n={n}", {"events": []})["events"]


def index_status() -> dict:
    return _call("GET", INGESTION_URL, "/status", {"total_chunks": 0})


_TEMPLATES_DIR = Path(__file__).parent / "templates"
_STATIC_DIR = Path(__file__).parent / "static"
templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))

app = FastAPI(title="DLP Admin UI", dependencies=[Depends(require_admin_auth)])
app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    # Starlette 1.x: request is first arg, context dict does NOT include request
    return templates.TemplateResponse(request, "index.html", {
        "crown_terms": get_crown_terms(),
        "role_overrides": get_role_overrides(),
    })


# ── HTMX fragments ────────────────────────────────────────────────────────────

@app.get("/fragment/status", response_class=HTMLResponse)
def fragment_status():
    s = index_status()
    return HTMLResponse(f"<strong>{s['total_chunks']}</strong> chunks indexed")


@app.get("/fragment/events", response_class=HTMLResponse)
def fragment_events():
    events = get_recent_events(20)
    if not events:
        return HTMLResponse("<em>No events yet</em>")
    rows = "".join(
        f'<tr><td>{_html(str(e.get("request_id", ""))[:8])}</td>'
        f'<td>{_html(e.get("stage", ""))}</td>'
        f'<td>{_badge(e.get("decision", ""))}</td>'
        f'<td>{", ".join(_html(t) for t in e.get("finding_types", [])) or "-"}</td></tr>'
        for e in events
    )
    return HTMLResponse(
        '<table><thead><tr><th>Request</th><th>Stage</th>'
        '<th>Decision</th><th>Finding types</th></tr></thead>'
        f'<tbody>{rows}</tbody></table>'
    )


# ── Crown jewels API ──────────────────────────────────────────────────────────

def _crown_list_html() -> str:
    terms = get_crown_terms()
    items = "".join(
        f'<li><code>{_html(t)}</code> '
        f'<form hx-delete="/api/crown/{_url(t)}" hx-target="#crown-list" hx-swap="outerHTML">'
        f'<button type="submit">Remove</button></form></li>'
        for t in terms
    )
    # hx-swap-oob updates the panel's live count out-of-band — it lives outside
    # #crown-list (the primary hx-target) so it would otherwise go stale after
    # every add/remove until the next full page load.
    count = f'<span id="crown-count" class="panel-tag" hx-swap-oob="true">{len(terms)} protected</span>'
    return f'<ul id="crown-list">{items}</ul>{count}'


@app.post("/api/crown", response_class=HTMLResponse)
def add_crown(term: str = Form(...)):
    clean_term = term.strip()
    if clean_term:
        reload_terms(get_crown_terms() + [clean_term])
    return HTMLResponse(_crown_list_html())


@app.delete("/api/crown/{term}", response_class=HTMLResponse)
def delete_crown(term: str):
    term = unquote(term)
    reload_terms([t for t in get_crown_terms() if t != term])
    return HTMLResponse(_crown_list_html())


# ── Role overrides API ────────────────────────────────────────────────────────

def _role_table_html() -> str:
    overrides = get_role_overrides()
    rows = ""
    for role, ov in overrides.items():
        for from_d, to_d in ov.items():
            role_path = _url(role)
            from_path = _url(from_d)
            rows += (
                f'<tr><td>{_html(role)}</td>'
                f'<td>{_badge(from_d)}</td>'
                f'<td>{_badge(to_d)}</td>'
                f'<td><form hx-delete="/api/roles/{role_path}/{from_path}" '
                f'hx-target="#role-table" hx-swap="outerHTML">'
                f'<button type="submit">Remove</button></form></td></tr>'
            )
    if not rows:
        rows = '<tr><td colspan="4"><em>No overrides configured</em></td></tr>'
    return f'<tbody id="role-table">{rows}</tbody>'


@app.post("/api/roles", response_class=HTMLResponse)
def add_role_override(
    role: str = Form(...),
    from_decision: str = Form(...),
    to_decision: str = Form(...),
):
    set_role_override(role.strip(), from_decision, to_decision)
    return HTMLResponse(_role_table_html())


@app.delete("/api/roles/{role}/{from_decision}", response_class=HTMLResponse)
def delete_role_override(role: str, from_decision: str):
    remove_role_override(role, from_decision)
    return HTMLResponse(_role_table_html())
