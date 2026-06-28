"""
Admin UI — FastAPI + HTMX.
Runs on port 8002 (ADMIN_PORT env var).
Imports directly from detection/gateway modules (same process in dev).
"""
from __future__ import annotations

from pathlib import Path
from urllib.parse import unquote

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from detection.app.crown import reload_terms, get_crown_terms
from detection.app.policy import (
    set_role_override, remove_role_override, get_role_overrides
)
from gateway.app.audit import get_recent_events
from ingestion.app.indexer import index_status

_TEMPLATES_DIR = Path(__file__).parent / "templates"
templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))

app = FastAPI(title="DLP Admin UI")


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
        f'<tr><td>{e["request_id"][:8]}</td>'
        f'<td>{e["stage"]}</td>'
        f'<td><span class="badge {e["decision"]}">{e["decision"]}</span></td>'
        f'<td>{", ".join(e["finding_types"]) or "-"}</td></tr>'
        for e in events
    )
    return HTMLResponse(
        '<table><thead><tr><th>Request</th><th>Stage</th>'
        '<th>Decision</th><th>Finding types</th></tr></thead>'
        f'<tbody>{rows}</tbody></table>'
    )


# ── Crown jewels API ──────────────────────────────────────────────────────────

def _crown_list_html() -> str:
    items = "".join(
        f'<li><code>{t}</code> '
        f'<form hx-delete="/api/crown/{t}" hx-target="#crown-list" hx-swap="outerHTML">'
        f'<button type="submit">x</button></form></li>'
        for t in get_crown_terms()
    )
    return f'<ul id="crown-list">{items}</ul>'


@app.post("/api/crown", response_class=HTMLResponse)
def add_crown(term: str = Form(...)):
    reload_terms(get_crown_terms() + [term.strip()])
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
            rows += (
                f'<tr><td>{role}</td>'
                f'<td><span class="badge {from_d}">{from_d}</span></td>'
                f'<td><span class="badge {to_d}">{to_d}</span></td>'
                f'<td><form hx-delete="/api/roles/{role}/{from_d}" '
                f'hx-target="#role-table" hx-swap="outerHTML">'
                f'<button type="submit">x</button></form></td></tr>'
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
