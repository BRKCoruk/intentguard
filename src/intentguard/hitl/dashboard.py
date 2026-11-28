"""Local FastAPI dashboard and live WebSocket event hub."""

from __future__ import annotations

import asyncio
import hmac
from html.parser import HTMLParser
import ipaddress
import json
import secrets
import sqlite3
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal
from urllib.error import URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request as URLRequest, urlopen

import uvicorn
from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field, field_validator

from intentguard.storage.audit_db import AuditDB

_DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="intentguard-token" content="__CSRF_TOKEN__">
<title>IntentGuard</title>
<style>
:root{color-scheme:dark;--bg:#0b1020;--panel:#131b2e;--line:#25314b;--text:#e5ecf8;
--muted:#91a0ba;--green:#42d392;--red:#ff667d;--amber:#f6c453;--blue:#6ca8ff}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at top,#172441,var(--bg) 55%);
color:var(--text);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1180px;margin:0 auto;padding:36px 22px}header{display:flex;justify-content:space-between;
align-items:center;margin-bottom:26px}h1{font-size:25px;margin:0;letter-spacing:.02em}
.live{color:var(--muted);font-size:13px}.dot{display:inline-block;width:8px;height:8px;border-radius:50%;
background:var(--amber);margin-right:8px}.dot.on{background:var(--green);box-shadow:0 0 12px var(--green)}
.grid{display:grid;grid-template-columns:1fr 2fr;gap:18px}.panel{background:rgba(19,27,46,.92);
border:1px solid var(--line);border-radius:14px;padding:20px;box-shadow:0 12px 35px #0002}
h2{font-size:14px;text-transform:uppercase;letter-spacing:.1em;color:var(--muted);margin:0 0 16px}
.session{padding:12px 0;border-top:1px solid var(--line);display:flex;justify-content:space-between;
gap:12px}.session:first-child{border-top:0}.id{font-family:ui-monospace,monospace;overflow-wrap:anywhere}
.badge{font-size:11px;font-weight:700;border-radius:999px;padding:4px 8px;white-space:nowrap}
.CLEAN,.ALLOW,.ALLOW_ONCE,.DECLASSIFIED{color:var(--green);background:#123a30}.UNTRUSTED_INPUT,.ASK_USER{color:var(--amber);background:#41351b}
.SECRET_TAINT,.DENY,.DENIED{color:var(--red);background:#451f2b}.event{display:grid;grid-template-columns:150px 100px 1fr;
gap:12px;padding:11px 0;border-top:1px solid var(--line);align-items:start}.event:first-child{border-top:0}
.reason{color:var(--muted);overflow-wrap:anywhere}.empty{color:var(--muted);padding:10px 0}
.pending{margin-bottom:18px}.approval{border:1px solid #55451e;border-radius:10px;padding:16px;margin-top:12px;
background:linear-gradient(130deg,#241f19,#171c2a)}.approval-head{display:flex;justify-content:space-between;
align-items:center;gap:12px}.approval-meta{color:var(--muted);font-size:13px;margin:8px 0}
.approval-reason{color:#f3d996;margin:10px 0}.schema-change{margin-top:12px}.approval pre{white-space:pre-wrap;overflow-wrap:anywhere;
max-height:220px;overflow:auto;background:#0a0e19;border:1px solid var(--line);padding:12px;border-radius:8px;
font:12px/1.5 ui-monospace,monospace;color:#d4def0}.approval-actions{display:flex;gap:9px;margin-top:12px}
button{border:0;border-radius:8px;padding:8px 14px;font-weight:700;cursor:pointer}
button:disabled{opacity:.55;cursor:wait}.approve{background:#1b7957;color:white}.deny{background:#9e3145;color:white}
.countdown{font-variant-numeric:tabular-nums;color:var(--amber);font-weight:700}
@media(max-width:760px){.grid{grid-template-columns:1fr}.event{grid-template-columns:1fr;gap:4px}header{align-items:flex-start;gap:12px;flex-direction:column}}
</style>
</head>
<body><main>
<header><h1>IntentGuard <span style="color:#6ca8ff">/</span> Runtime Monitor</h1>
<div class="live"><span id="dot" class="dot"></span><span id="connection">Connecting</span></div></header>
<section class="panel pending"><h2>Pending Approvals (HITL)</h2>
<div id="approvals" class="empty">No pending approvals</div></section>
<div class="grid">
<section class="panel"><h2>Active sessions</h2><div id="sessions" class="empty">Waiting for sessions…</div></section>
<section class="panel"><h2>Recent policy events</h2><div id="events" class="empty">Loading audit log…</div></section>
</div></main>
<script>
const sessions=document.querySelector('#sessions'),events=document.querySelector('#events'),
approvals=document.querySelector('#approvals'),csrf=document.querySelector('meta[name="intentguard-token"]').content;
const timers=new Map();
function el(tag,cls,text){const n=document.createElement(tag);if(cls)n.className=cls;if(text)n.textContent=text;return n}
function showSessions(items){sessions.replaceChildren();if(!items.length){sessions.append(el('div','empty','No active sessions'));return}
 for(const s of items){const row=el('div','session'),name=el('span','id',s.session_id),state=el('span','badge '+s.state,s.state);
 row.append(name,state);sessions.append(row)}}
function showEvents(items){events.replaceChildren();if(!items.length){events.append(el('div','empty','No policy events yet'));return}
 for(const e of items){const row=el('div','event'),when=el('span','id',new Date(e.timestamp).toLocaleTimeString()),
 decision=el('span','badge '+e.decision,e.decision),details=el('div','reason');
 details.append(el('strong','',e.tool_name||'resource'),el('div','',e.reason));row.append(when,decision,details);events.append(row)}}
function removeApproval(id){const timer=timers.get(id);if(timer)clearInterval(timer);timers.delete(id);
 const card=approvals.querySelector(`[data-approval-id="${CSS.escape(id)}"]`);if(card)card.remove();
 if(!approvals.children.length)approvals.append(el('div','empty','No pending approvals'))}
function addApproval(a){if(approvals.querySelector(`[data-approval-id="${CSS.escape(a.approval_id)}"]`))return;
 const empty=approvals.querySelector('.empty');if(empty)empty.remove();
 const card=el('article','approval');card.dataset.approvalId=a.approval_id;
 const head=el('div','approval-head'),tool=el('strong','',a.tool_name),timer=el('span','countdown','');
 head.append(tool,timer);card.append(head);
 card.append(el('div','approval-meta',`Session ${a.session_id}`));
 card.append(el('div','approval-meta',`Taint state: ${a.taint_state}`));
 card.append(el('div','approval-reason',a.reason));
 const params=el('pre','',JSON.stringify(a.arguments,null,2));card.append(params);
 const actions=el('div','approval-actions'),approve=el('button','approve','Approve Once'),
 deny=el('button','deny','Deny'),buttons=[approve,deny];
 approve.type='button';deny.type='button';actions.append(approve);
 if(a.available_decisions&&a.available_decisions.includes('DECLASSIFY')){
  const declassify=el('button','approve','Approve & Declassify');declassify.type='button';
  actions.append(declassify);buttons.push(declassify);
  declassify.addEventListener('click',()=>sendDecision('DECLASSIFY'))}
 if(a.available_decisions&&a.available_decisions.includes('APPROVE_REPIN')){
  const repin=el('button','approve','Approve & Re-pin');repin.type='button';
  actions.append(repin);buttons.push(repin);
  repin.addEventListener('click',()=>sendDecision('APPROVE_REPIN'))}
 actions.append(deny);card.append(actions);approvals.append(card);
 if(a.old_schema&&a.new_schema){
  const diff=el('div','schema-diff');
  for(const key of ['description','inputSchema']){
   if(JSON.stringify(a.old_schema[key])===JSON.stringify(a.new_schema[key]))continue;
   const section=el('section','schema-change'),title=el('strong','',key);
   section.append(title,el('div','approval-meta','Pinned version'),
    el('pre','',JSON.stringify(a.old_schema[key]??null,null,2)),
    el('div','approval-meta','Candidate version'),
    el('pre','',JSON.stringify(a.new_schema[key]??null,null,2)));
   diff.append(section)}
  card.append(diff)}
 const updateTimer=()=>{const left=Math.max(0,Math.ceil((Date.parse(a.expires_at)-Date.now())/1000));
 timer.textContent=`Auto-deny in ${left}s`};
 updateTimer();timers.set(a.approval_id,setInterval(updateTimer,1000));
 const sendDecision=async decision=>{for(const button of buttons)button.disabled=true;
 try{const response=await fetch(`/api/approvals/${encodeURIComponent(a.approval_id)}/decision`,{
 method:'POST',headers:{'Content-Type':'application/json','X-IntentGuard-Token':csrf},
 body:JSON.stringify({decision})});
 if(!response.ok)throw new Error(`Decision rejected (${response.status})`);
 }catch(error){timer.textContent=error.message;for(const button of buttons)button.disabled=false}};
 approve.addEventListener('click',()=>sendDecision('ALLOW_ONCE'));
 deny.addEventListener('click',()=>sendDecision('DENY'))}
function showApprovals(items){for(const timer of timers.values())clearInterval(timer);timers.clear();
 approvals.replaceChildren();if(!items.length){approvals.append(el('div','empty','No pending approvals'));return}
 for(const item of items)addApproval(item)}
async function refresh(){const [s,e,a]=await Promise.all([fetch('/api/state'),fetch('/api/events'),fetch('/api/approvals')]);
 showSessions((await s.json()).sessions);showEvents((await e.json()).events);showApprovals((await a.json()).approvals)}
const ws=new WebSocket(`${location.protocol==='https:'?'wss':'ws'}://${location.host}/ws?token=${encodeURIComponent(csrf)}`);
ws.onopen=()=>{document.querySelector('#dot').classList.add('on');document.querySelector('#connection').textContent='Live'};
ws.onclose=()=>{document.querySelector('#dot').classList.remove('on');document.querySelector('#connection').textContent='Reconnecting';setTimeout(()=>location.reload(),2500)};
ws.onmessage=event=>{const data=JSON.parse(event.data);if(data.type==='snapshot'){showSessions(data.sessions);showEvents(data.events);showApprovals(data.approvals);return}
 if(data.type==='approval_requested'){addApproval(data);refresh()}
 if(data.type==='approval_resolved'){removeApproval(data.approval_id);refresh()}
 if(data.type==='session'||data.type==='session_closed'||data.type==='state'||data.type==='decision'){refresh()}};
refresh();
</script></body></html>"""


class ApprovalSubmission(BaseModel):
    approval_id: str = Field(min_length=8, max_length=128)
    session_id: str = Field(min_length=1, max_length=256)
    tool_name: str = Field(min_length=1, max_length=256)
    arguments: dict[str, object]
    taint_state: Literal["CLEAN", "UNTRUSTED_INPUT", "SECRET_TAINT"]
    reason: str = Field(min_length=1, max_length=4096)
    timeout_sec: int = Field(ge=1, le=3600)
    server_id: str | None = None
    candidate_hash: str | None = None
    old_schema: dict[str, object] | None = None
    new_schema: dict[str, object] | None = None


class ApprovalDecision(BaseModel):
    decision: Literal["ALLOW_ONCE", "DECLASSIFY", "APPROVE_REPIN", "DENY"]

    @field_validator("decision", mode="before")
    @classmethod
    def support_legacy_decisions(cls, value: object) -> object:
        if value == "approve":
            return "ALLOW_ONCE"
        if value == "deny":
            return "DENY"
        return value


class DashboardEvent(BaseModel):
    type: Literal["session", "session_closed", "state", "decision"]
    session_id: str = Field(min_length=1, max_length=256)
    state: Literal["CLEAN", "UNTRUSTED_INPUT", "SECRET_TAINT"] | None = None
    tool_name: str | None = Field(default=None, max_length=256)
    decision: Literal[
        "ALLOW",
        "DENY",
        "ASK_USER",
        "ALLOW_ONCE",
        "DECLASSIFIED",
        "DENIED",
        "APPROVE_REPIN",
        "TOOL_SCHEMA_DRIFT",
        "TOOL_SCHEMA_DRIFT_DENIED",
        "TOOL_SCHEMA_REPINNED",
    ] | None = None
    reason: str | None = Field(default=None, max_length=4096)
    resource_uri: str | None = Field(default=None, max_length=4096)
    record_audit: bool = True
    state_before: Literal["CLEAN", "UNTRUSTED_INPUT", "SECRET_TAINT"] | None = None
    state_after: Literal["CLEAN", "UNTRUSTED_INPUT", "SECRET_TAINT"] | None = None


@dataclass
class PendingApproval:
    approval_id: str
    session_id: str
    tool_name: str
    arguments: dict[str, object]
    taint_state: str
    reason: str
    timeout_sec: int
    created_at: datetime
    expires_at: datetime
    future: asyncio.Future[str]
    timeout_task: asyncio.Task[None] | None = None
    waiters: int = 0
    audit_recorded: bool = False
    server_id: str | None = None
    candidate_hash: str | None = None
    old_schema: dict[str, object] | None = None
    new_schema: dict[str, object] | None = None

    def public_data(self) -> dict[str, object]:
        if self.reason == "TOOL_SCHEMA_DRIFT":
            decisions = ["ALLOW_ONCE", "APPROVE_REPIN", "DENY"]
        else:
            decisions = ["ALLOW_ONCE", "DENY"]
            if self.taint_state == "UNTRUSTED_INPUT":
                decisions.insert(1, "DECLASSIFY")
        data: dict[str, object] = {
            "approval_id": self.approval_id,
            "session_id": self.session_id,
            "tool_name": self.tool_name,
            "arguments": self.arguments,
            "taint_state": self.taint_state,
            "available_decisions": decisions,
            "reason": self.reason,
            "timeout_sec": self.timeout_sec,
            "created_at": self.created_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
        }
        if self.server_id is not None:
            data["server_id"] = self.server_id
        if self.candidate_hash is not None:
            data["candidate_hash"] = self.candidate_hash
        if self.old_schema is not None:
            data["old_schema"] = self.old_schema
        if self.new_schema is not None:
            data["new_schema"] = self.new_schema
        return data


class DashboardUnavailable(ConnectionError):
    """The dashboard approval API could not be reached."""


@dataclass(frozen=True)
class ApprovalResult:
    decision: str
    audit_recorded: bool


class DashboardApprovalClient:
    def __init__(self, port: int, csrf_token: str, timeout_sec: int = 60) -> None:
        self.base_url = f"http://127.0.0.1:{port}"
        self.csrf_token = csrf_token
        self.timeout_sec = timeout_sec
        self._approval_decisions: dict[tuple[str, str, str], int] = {}

    @classmethod
    async def connect(cls, port: int, timeout_sec: int = 60) -> DashboardApprovalClient:
        try:
            token = await asyncio.to_thread(_fetch_dashboard_token, port)
        except (OSError, ValueError) as error:
            raise DashboardUnavailable("Could not connect to the dashboard.") from error
        return cls(port, token, timeout_sec)

    async def publish_event(self, event: dict[str, object]) -> None:
        payload = dict(event)
        key = self._decision_key(payload)
        if key is not None and self._approval_decisions.get(key, 0) > 0:
            payload["record_audit"] = False
            remaining = self._approval_decisions[key] - 1
            if remaining:
                self._approval_decisions[key] = remaining
            else:
                del self._approval_decisions[key]
        try:
            await asyncio.to_thread(
                self._request_json,
                "POST",
                f"{self.base_url}/api/events",
                payload,
                5,
            )
        except (OSError, ValueError) as error:
            raise DashboardUnavailable("Could not publish an event to the dashboard.") from error

    async def request_approval(self, payload: dict[str, object]) -> ApprovalResult:
        approval_id = str(payload["approval_id"])
        try:
            await asyncio.to_thread(
                self._request_json,
                "POST",
                f"{self.base_url}/api/approvals",
                payload,
                5,
            )
        except (OSError, ValueError) as error:
            await self._best_effort_deny(approval_id)
            raise DashboardUnavailable("Dashboard approval API is unavailable.") from error

        try:
            result = await asyncio.to_thread(
                self._request_json,
                "GET",
                f"{self.base_url}/api/approvals/{quote(approval_id, safe='')}/wait",
                None,
                self.timeout_sec + 5,
            )
        except (OSError, ValueError):
            audited = await self._best_effort_deny(approval_id)
            return ApprovalResult("DENY", audited)
        decision = result.get("decision")
        audit_recorded = result.get("audit_recorded") == "true"
        session_id = payload.get("session_id")
        tool_name = payload.get("tool_name")
        if audit_recorded and isinstance(session_id, str) and isinstance(tool_name, str):
            audit_decision = {
                "ALLOW_ONCE": "ALLOW_ONCE",
                "DECLASSIFY": "DECLASSIFIED",
                "APPROVE_REPIN": "APPROVE_REPIN",
                "DENY": "DENIED",
            }.get(decision, "DENIED")
            key = (session_id, tool_name, audit_decision)
            self._approval_decisions[key] = self._approval_decisions.get(key, 0) + 1
        if decision in {"ALLOW_ONCE", "DECLASSIFY", "APPROVE_REPIN", "DENY"}:
            return ApprovalResult(decision, audit_recorded)
        return ApprovalResult("DENY", audit_recorded)

    @staticmethod
    def _decision_key(
        event: dict[str, object],
    ) -> tuple[str, str, str] | None:
        if event.get("type") != "decision":
            return None
        session_id = event.get("session_id")
        tool_name = event.get("tool_name")
        decision = event.get("decision")
        if (
            not isinstance(session_id, str)
            or not isinstance(tool_name, str)
            or not isinstance(decision, str)
        ):
            return None
        return session_id, tool_name, decision

    async def _best_effort_deny(self, approval_id: str) -> bool:
        try:
            await asyncio.to_thread(
                self._request_json,
                "POST",
                f"{self.base_url}/api/approvals/{quote(approval_id, safe='')}/decision",
                {"decision": "deny"},
                2,
            )
            return True
        except (OSError, ValueError):
            sys.stderr.write(
                "IntentGuard dashboard: could not submit fail-closed approval cancellation.\n"
            )
            sys.stderr.flush()
            return False

    def _request_json(
        self,
        method: str,
        url: str,
        payload: dict[str, object] | None,
        timeout: int,
    ) -> dict[str, object]:
        return _dashboard_request_json(
            method, url, self.csrf_token, payload, timeout
        )


class _DashboardTokenParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.token: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "meta":
            return
        values = dict(attrs)
        if values.get("name") == "intentguard-token":
            token = values.get("content")
            if token:
                self.token = token


def _fetch_dashboard_token(port: int) -> str:
    if not 0 < port < 65536:
        raise ValueError("Dashboard port must be between 1 and 65535.")
    request = URLRequest(
        f"http://127.0.0.1:{port}/",
        headers={"Accept": "text/html"},
    )
    with urlopen(request, timeout=5) as response:
        page = response.read(1_000_000).decode("utf-8")
    parser = _DashboardTokenParser()
    parser.feed(page)
    if parser.token is None:
        raise ValueError("Dashboard page did not provide an approval token.")
    return parser.token


def _dashboard_request_json(
    method: str,
    url: str,
    csrf_token: str,
    payload: dict[str, object] | None,
    timeout: int,
) -> dict[str, object]:
    body = (
        json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
        if payload is not None
        else None
    )
    request = URLRequest(
        url,
        data=body,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-IntentGuard-Token": csrf_token,
        },
        method=method,
    )
    with urlopen(request, timeout=timeout) as response:
        result = json.loads(response.read().decode("utf-8"))
    if not isinstance(result, dict):
        raise ValueError("Dashboard returned an invalid approval response.")
    return result


class DashboardHub:
    def __init__(self, database_path: str | Path, port: int = 8765) -> None:
        self.database_path = Path(database_path)
        self.port = port
        self.csrf_token = secrets.token_urlsafe(24)
        self._sessions: dict[str, str] = {}
        self._clients: set[WebSocket] = set()
        self._approvals: dict[str, PendingApproval] = {}
        self._used_approval_ids: set[str] = set()
        self._approval_lock = asyncio.Lock()

    def active_sessions(self) -> list[dict[str, str]]:
        return [
            {"session_id": session_id, "state": state}
            for session_id, state in sorted(self._sessions.items())
        ]

    def recent_events(self, limit: int = 50) -> list[dict[str, object]]:
        with AuditDB(self.database_path) as database:
            records = database.recent_decisions(limit)
        return [
            {
                "id": record.id,
                "timestamp": record.timestamp,
                "session_id": record.session_id,
                "tool_name": record.tool_name,
                "decision": record.decision,
                "reason": record.reason,
                "session_state": record.session_state,
                "session_state_before": record.session_state_before,
                "session_state_after": record.session_state_after,
            }
            for record in records
        ]

    async def publish_event(self, event: dict[str, object]) -> None:
        payload = dict(event)
        payload.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
        session_id = payload.get("session_id")
        state = payload.get("state")
        if payload.get("type") == "session_closed" and isinstance(session_id, str):
            self._sessions.pop(session_id, None)
        elif isinstance(session_id, str) and isinstance(state, str):
            self._sessions[session_id] = state
        disconnected: list[WebSocket] = []
        for client in tuple(self._clients):
            try:
                await client.send_json(payload)
            except (OSError, RuntimeError, WebSocketDisconnect):
                disconnected.append(client)
        for client in disconnected:
            self._clients.discard(client)

    def pending_approvals(self) -> list[dict[str, object]]:
        return [
            approval.public_data()
            for approval in self._approvals.values()
            if not approval.future.done()
        ]

    async def enqueue_approval(self, submission: ApprovalSubmission) -> bool:
        async with self._approval_lock:
            if submission.approval_id in self._used_approval_ids:
                return False
            cutoff = datetime.now(timezone.utc) - timedelta(minutes=5)
            for old_id, old_approval in tuple(self._approvals.items()):
                if (
                    old_approval.future.done()
                    and old_approval.waiters == 0
                    and old_approval.expires_at < cutoff
                ):
                    self._approvals.pop(old_id, None)
            now = datetime.now(timezone.utc)
            future = asyncio.get_running_loop().create_future()
            approval = PendingApproval(
                approval_id=submission.approval_id,
                session_id=submission.session_id,
                tool_name=submission.tool_name,
                arguments=submission.arguments,
                taint_state=submission.taint_state,
                reason=submission.reason,
                timeout_sec=submission.timeout_sec,
                created_at=now,
                expires_at=now + timedelta(seconds=submission.timeout_sec),
                future=future,
                server_id=submission.server_id,
                candidate_hash=submission.candidate_hash,
                old_schema=submission.old_schema,
                new_schema=submission.new_schema,
            )
            with AuditDB(self.database_path) as database:
                database.record_approval_request(
                    submission.approval_id,
                    submission.session_id,
                    submission.tool_name,
                    submission.arguments,
                    submission.taint_state,
                    submission.reason,
                    submission.timeout_sec,
                )
            self._approvals[submission.approval_id] = approval
            self._used_approval_ids.add(submission.approval_id)
            approval.timeout_task = asyncio.create_task(
                self._expire_approval(submission.approval_id, submission.timeout_sec)
            )
        await self.publish_event(
            {"type": "approval_requested", **approval.public_data()}
        )
        return True

    async def resolve_approval(
        self, approval_id: str, decision: str, reason: str | None = None
    ) -> bool | None:
        decision = {"approve": "ALLOW_ONCE", "deny": "DENY"}.get(decision, decision)
        if decision not in {"ALLOW_ONCE", "DECLASSIFY", "APPROVE_REPIN", "DENY"}:
            raise ValueError(
                "Approval decision must be ALLOW_ONCE, DECLASSIFY, APPROVE_REPIN, or DENY."
            )
        async with self._approval_lock:
            approval = self._approvals.get(approval_id)
            if approval is None:
                return None
            if approval.future.done():
                return False
            if decision == "DECLASSIFY" and approval.reason == "TOOL_SCHEMA_DRIFT":
                raise ValueError(
                    "Schema drift approvals cannot declassify the session."
                )
            if decision == "APPROVE_REPIN" and (
                approval.reason != "TOOL_SCHEMA_DRIFT"
                or approval.server_id is None
                or approval.candidate_hash is None
            ):
                raise ValueError("Re-pinning is only valid for a pending schema drift.")
            requested_decision = decision
            resolution_reason = reason or (
                "Approved through the local dashboard."
                if decision in {"ALLOW_ONCE", "DECLASSIFY", "APPROVE_REPIN"}
                else "Rejected through the local dashboard."
            )
            try:
                with AuditDB(self.database_path) as database:
                    persisted = database.resolve_approval(
                        approval_id,
                        decision,
                        resolution_reason,
                        server_id=approval.server_id,
                        candidate_hash=approval.candidate_hash,
                    )
            except sqlite3.Error as error:
                persisted = False
                decision = "DENY"
                resolution_reason = "Audit storage failed; approval denied."
                sys.stderr.write(
                    f"IntentGuard dashboard: could not persist approval decision: {error}\n"
                )
                sys.stderr.flush()
            if not persisted:
                decision = "DENY"
                if requested_decision != "DENY":
                    resolution_reason = (
                        "Approval could not be durably recorded; request denied."
                    )
            approval.audit_recorded = persisted
            approval.future.set_result(decision)
            resolved_state = (
                "CLEAN"
                if decision == "DECLASSIFY" and persisted
                else approval.taint_state
            )
            self._sessions[approval.session_id] = resolved_state
            timeout_task = approval.timeout_task
            if timeout_task is not None and timeout_task is not asyncio.current_task():
                timeout_task.cancel()
        await self.publish_event(
            {
                "type": "approval_resolved",
                "approval_id": approval_id,
                "session_id": approval.session_id,
                "tool_name": approval.tool_name,
                "decision": decision,
                "reason": resolution_reason,
                "state": resolved_state,
            }
        )
        return persisted

    async def wait_for_approval(self, approval_id: str) -> dict[str, str] | None:
        async with self._approval_lock:
            approval = self._approvals.get(approval_id)
            if approval is None:
                return None
            approval.waiters += 1
        try:
            decision = await asyncio.shield(approval.future)
            return {
                "approval_id": approval_id,
                "decision": decision,
                "audit_recorded": str(approval.audit_recorded).lower(),
            }
        finally:
            async with self._approval_lock:
                approval.waiters -= 1
                if approval.future.done() and approval.waiters == 0:
                    self._approvals.pop(approval_id, None)

    async def _expire_approval(self, approval_id: str, timeout_sec: int) -> None:
        await asyncio.sleep(timeout_sec)
        await self.resolve_approval(
            approval_id, "DENY", "Approval timed out; request denied."
        )

    def snapshot(self) -> dict[str, object]:
        return {
            "type": "snapshot",
            "sessions": self.active_sessions(),
            "events": self.recent_events(),
            "approvals": self.pending_approvals(),
        }


def create_dashboard_app(hub: DashboardHub) -> FastAPI:
    app = FastAPI(title="IntentGuard local dashboard", docs_url=None, redoc_url=None)

    @app.middleware("http")
    async def protect_approval_routes(request: Request, call_next):
        approval_wait = request.url.path.endswith("/wait")
        if request.method == "POST" or approval_wait:
            provided_token = request.headers.get("X-IntentGuard-Token", "")
            if not hmac.compare_digest(provided_token, hub.csrf_token):
                return JSONResponse(status_code=403, content={"detail": "Forbidden"})
        if request.method == "POST":
            origin = request.headers.get("Origin")
            if origin is not None and not _is_allowed_origin(origin, hub.port):
                return JSONResponse(status_code=403, content={"detail": "Forbidden"})
        return await call_next(request)

    @app.get("/", response_class=HTMLResponse)
    async def dashboard_page() -> str:
        return _DASHBOARD_HTML.replace("__CSRF_TOKEN__", hub.csrf_token)

    @app.get("/api/state")
    async def session_state() -> dict[str, object]:
        return {"sessions": hub.active_sessions()}

    @app.get("/api/events")
    async def audit_events() -> dict[str, object]:
        return {"events": hub.recent_events()}

    @app.get("/api/approvals")
    async def pending_approvals() -> dict[str, object]:
        return {"approvals": hub.pending_approvals()}

    @app.post("/api/events", status_code=202)
    async def publish_event(event: DashboardEvent) -> dict[str, str]:
        payload = event.model_dump(exclude_none=True)
        if event.type == "decision":
            if (
                event.tool_name is None
                or event.decision is None
                or event.reason is None
                or event.state is None
            ):
                raise HTTPException(
                    status_code=422,
                    detail="Decision events require tool_name, decision, reason, and state.",
                )
            if event.record_audit:
                with AuditDB(hub.database_path) as database:
                    database.record_decision(
                        event.session_id,
                        event.tool_name,
                        event.decision,
                        event.reason,
                        event.state_after or event.state,
                        event.state_before or event.state,
                        event.state_after or event.state,
                    )
        await hub.publish_event(payload)
        return {"status": "accepted"}

    @app.post("/api/approvals", status_code=202)
    async def create_approval(submission: ApprovalSubmission) -> dict[str, str]:
        try:
            created = await hub.enqueue_approval(submission)
        except sqlite3.IntegrityError as error:
            raise HTTPException(status_code=409, detail="Approval id already exists.") from error
        if not created:
            raise HTTPException(status_code=409, detail="Approval id already exists.")
        return {"approval_id": submission.approval_id, "status": "pending"}

    @app.get("/api/approvals/{approval_id}/wait")
    async def wait_for_approval(approval_id: str) -> dict[str, str]:
        result = await hub.wait_for_approval(approval_id)
        if result is None:
            raise HTTPException(status_code=404, detail="Approval request not found.")
        return result

    @app.post("/api/approvals/{approval_id}/decision")
    async def decide_approval(
        approval_id: str, decision: ApprovalDecision
    ) -> dict[str, str]:
        try:
            resolved = await hub.resolve_approval(approval_id, decision.decision)
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        if resolved is None:
            raise HTTPException(status_code=404, detail="Approval request not found.")
        if not resolved:
            raise HTTPException(status_code=409, detail="Approval request already resolved.")
        return {"approval_id": approval_id, "decision": decision.decision}

    @app.websocket("/ws")
    async def event_stream(websocket: WebSocket) -> None:
        token = websocket.query_params.get("token", "")
        origin = websocket.headers.get("origin")
        if not hmac.compare_digest(token, hub.csrf_token) or (
            origin is not None and not _is_allowed_origin(origin, hub.port)
        ):
            await websocket.close(code=1008)
            return
        await websocket.accept()
        hub._clients.add(websocket)
        try:
            await websocket.send_json(hub.snapshot())
            while True:
                await websocket.receive_text()
        except WebSocketDisconnect:
            pass
        finally:
            hub._clients.discard(websocket)

    return app


def _is_allowed_origin(origin: str, port: int) -> bool:
    try:
        parsed = urlsplit(origin)
        origin_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return False
    try:
        loopback = ipaddress.ip_address(parsed.hostname or "").is_loopback
    except ValueError:
        loopback = (parsed.hostname or "").lower() == "localhost"
    return (
        parsed.scheme == "http"
        and loopback
        and origin_port == port
        and parsed.username is None
        and parsed.password is None
        and parsed.path in {"", "/"}
        and not parsed.query
        and not parsed.fragment
    )


class DashboardServer:
    def __init__(
        self,
        database_path: str | Path,
        port: int = 8765,
    ) -> None:
        if not 0 < port < 65536:
            raise ValueError("Dashboard port must be between 1 and 65535.")
        self.port = port
        self.hub = DashboardHub(database_path, port)
        config = uvicorn.Config(
            create_dashboard_app(self.hub),
            host="127.0.0.1",
            port=port,
            log_level="warning",
            log_config=None,
            access_log=False,
            ws="websockets-sansio",
        )
        self._server = uvicorn.Server(config)
        self._task: asyncio.Task[None] | None = None

    async def start(self) -> None:
        if self._task is not None:
            raise RuntimeError("Dashboard server has already been started.")
        self._task = asyncio.create_task(self._server.serve())
        for _ in range(200):
            if self._server.started:
                return
            if self._task.done():
                await self._task
                break
            await asyncio.sleep(0.025)
        raise RuntimeError("Dashboard server did not start.")

    async def stop(self) -> None:
        if self._task is None:
            return
        self._server.should_exit = True
        await self._task
        self._task = None

    async def serve(self) -> None:
        await self.start()
        if self._task is not None:
            await self._task
