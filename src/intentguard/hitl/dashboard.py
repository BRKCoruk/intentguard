"""Local FastAPI dashboard and live WebSocket event hub."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
import errno
import hashlib
import hmac
from http.client import HTTPException as HTTPClientException
import ipaddress
import json
import os
import re
import secrets
import socket
import sqlite3
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    ProxyHandler,
    Request as URLRequest,
    build_opener,
)

import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field, field_validator

from intentguard.storage.audit_db import (
    AuditDB,
    approval_request_digest,
    redact_sensitive_data,
)

_DASHBOARD_HTML = """<!doctype html>
<html lang="tr">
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
.transport{color:#c7d7f5;background:#26344f;letter-spacing:.04em}
.CLEAN,.ALLOW,.ALLOW_ONCE,.DECLASSIFIED{color:var(--green);background:#123a30}.UNTRUSTED_INPUT,.ASK_USER{color:var(--amber);background:#41351b}
.SECRET_TAINT,.DENY,.DENIED,.SECRET_DETECTED{color:var(--red);background:#451f2b}.event{display:grid;grid-template-columns:150px minmax(100px,max-content) 1fr;
gap:12px;padding:11px 0;border-top:1px solid var(--line);align-items:start}.event:first-child{border-top:0}
.reason,.muted{color:var(--muted);overflow-wrap:anywhere}.empty{color:var(--muted);padding:10px 0}
.tabs{display:flex;gap:8px;margin-bottom:14px}.tab{background:#1b263d;color:var(--muted);border:1px solid var(--line)}
.tab.active{color:var(--text);border-color:var(--blue);background:#1b3153}.tab-panel[hidden]{display:none}
.pending{margin-bottom:18px}.approval{border:1px solid #55451e;border-radius:10px;padding:18px;margin-top:12px;
background:linear-gradient(130deg,#241f19,#171c2a)}.approval-head{display:flex;justify-content:space-between;
align-items:center;gap:12px;flex-wrap:wrap}.approval-meta{color:var(--muted);font-size:13px;margin:8px 0}
.approval-reason{color:#f3d996;margin:10px 0}.schema-change{margin-top:12px}.approval pre{white-space:pre-wrap;overflow-wrap:anywhere;
max-height:220px;overflow:auto;background:#0a0e19;border:1px solid var(--line);padding:12px;border-radius:8px;
font:12px/1.5 ui-monospace,monospace;color:#d4def0}.approval-actions{display:flex;gap:9px;margin-top:12px;flex-wrap:wrap}
.decision-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:16px 0}
.decision-box{background:#0e1627;border:1px solid var(--line);border-radius:9px;padding:12px}
.decision-box strong{display:block;color:#b8c9e6;font-size:12px;margin-bottom:5px}
.risk{font-size:11px;font-weight:800;border-radius:999px;padding:5px 10px}
.risk-LOW{color:var(--green);background:#123a30}.risk-MEDIUM{color:var(--amber);background:#41351b}
.risk-HIGH{color:#ffb36b;background:#482d1b}.risk-CRITICAL{color:var(--red);background:#451f2b}
.param-list{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}.param{background:#101a2d;border:1px solid var(--line);
border-radius:8px;padding:7px 10px;font-size:12px;overflow-wrap:anywhere}.param strong{color:#b8c9e6}
.timeline{border-left:2px solid #344463;margin:8px 0 0 5px;padding-left:14px}.timeline-item{position:relative;
padding:3px 0 8px;color:var(--muted);font-size:12px}.timeline-item:before{content:'';position:absolute;left:-20px;top:10px;
width:8px;height:8px;border-radius:50%;background:var(--blue)}
.effect{font-size:12px;color:var(--muted);margin-top:8px}.filters{display:flex;gap:10px;margin-bottom:14px;flex-wrap:wrap}
.filters select,.filters input{background:#0e1627;color:var(--text);border:1px solid var(--line)}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:10px;border-bottom:1px solid var(--line);
vertical-align:top}th{color:#b8c9e6}td{overflow-wrap:anywhere}
button,select,input{border-radius:8px;padding:8px 14px;font:inherit}button{border:0;font-weight:700;cursor:pointer}
button:disabled{opacity:.55;cursor:wait}.approve{background:#1b7957;color:white}.deny{background:#9e3145;color:white}
.confirm{background:#bc7621;color:#17100a}.countdown{font-variant-numeric:tabular-nums;color:var(--amber);font-weight:700}
@media(max-width:760px){.grid{grid-template-columns:1fr}.event{grid-template-columns:1fr;gap:4px}header{align-items:flex-start;gap:12px;flex-direction:column}.decision-grid{grid-template-columns:1fr}}
</style>
</head>
<body><main>
<header><h1>IntentGuard <span style="color:#6ca8ff">/</span> Runtime Monitor</h1>
<div class="live"><span id="dot" class="dot"></span><span id="connection">Bağlanıyor</span></div></header>
<nav class="tabs" aria-label="Panel bölümleri">
<button type="button" class="tab active" data-tab="pending-panel">Bekleyen Onaylar</button>
<button type="button" class="tab" data-tab="audit-panel">Denetim Geçmişi (Audit Log)</button></nav>
<section id="pending-panel" class="tab-panel panel pending"><h2>Bekleyen Onaylar</h2>
<div id="approvals" class="empty">Bekleyen onay yok</div></section>
<section id="audit-panel" class="tab-panel panel pending" hidden><h2>Denetim Geçmişi (Audit Log)</h2>
<div class="filters"><select id="audit-decision" aria-label="Karara göre filtrele">
<option value="">Tüm kararlar</option><option>DENY</option><option>DENIED</option><option>SECRET_DETECTED</option><option>ASK_USER</option>
<option>ALLOW</option><option>ALLOW_ONCE</option><option>DECLASSIFIED</option>
<option>TOOL_SCHEMA_DRIFT</option><option>TOOL_SCHEMA_DRIFT_DENIED</option>
<option>TOOL_SCHEMA_REPINNED</option><option>APPROVE_REPIN</option></select>
<input id="audit-server" placeholder="Sunucu adına göre filtrele" aria-label="Sunucu adına göre filtrele">
<button id="audit-refresh" type="button" class="tab">Yenile</button></div>
<div id="audit-table" class="empty">Denetim kayıtları yükleniyor…</div></section>
<div class="grid">
<section class="panel"><h2>Etkin Oturumlar</h2><div id="sessions" class="empty">Oturumlar bekleniyor…</div></section>
<section class="panel"><h2>Son Politika Olayları</h2><div id="events" class="empty">Denetim kayıtları yükleniyor…</div></section>
</div></main>
<script>
const sessions=document.querySelector('#sessions'),events=document.querySelector('#events'),
approvals=document.querySelector('#approvals'),auditTable=document.querySelector('#audit-table'),
csrf=document.querySelector('meta[name="intentguard-token"]').content;
const timers=new Map();
function el(tag,cls,text){const n=document.createElement(tag);if(cls)n.className=cls;if(text)n.textContent=text;return n}
function transportBadge(value){const transport=String(value||'stdio').toLowerCase();
 return el('span',`badge transport transport-${transport}`,transport.toUpperCase())}
function showSessions(items){sessions.replaceChildren();if(!items.length){sessions.append(el('div','empty','Etkin oturum yok'));return}
 for(const s of items){const row=el('div','session'),name=el('span','id',s.session_id),state=el('span','badge '+s.state,s.state);
 row.append(name,state);sessions.append(row)}}
function showEvents(items){events.replaceChildren();if(!items.length){events.append(el('div','empty','Henüz politika olayı yok'));return}
 for(const e of items){const row=el('div','event'),when=el('span','id',new Date(e.timestamp).toLocaleTimeString()),
 decision=el('span','badge '+e.decision,e.decision),details=el('div','reason');
 details.append(el('strong','',e.server_name||'mcp-server'),transportBadge(e.transport),
  el('div','',e.tool_name||'resource'),el('div','',e.reason));
 if(e.command_metadata)details.append(el('div','',`Komut: ${e.command_metadata.binary||'bilinmiyor'}; ${e.command_metadata.plain_reason||''}`));
 row.append(when,decision,details);events.append(row)}}
function showAudit(items){auditTable.replaceChildren();if(!items.length){auditTable.append(el('div','empty','Filtrelerle eşleşen kayıt yok'));return}
 const table=el('table'),head=el('thead'),header=el('tr');
 for(const label of ['Zaman','Karar','Sunucu','Araç','Taint','Açıklama'])header.append(el('th','',label));
 head.append(header);const body=el('tbody');
 for(const item of [...items].reverse()){const row=el('tr');
  for(const value of [new Date(item.timestamp).toLocaleString(),item.decision])
   row.append(el('td','',String(value||'')));
  const server=el('td');server.append(document.createTextNode(String(item.server_name||'mcp-server')+' '),
   transportBadge(item.transport));row.append(server);
  for(const value of [item.tool_name,item.taint_after,item.reason])
   row.append(el('td','',String(value||'')));
  body.append(row)}
 table.append(head,body);auditTable.append(table)}
async function refreshAudit(){const decision=document.querySelector('#audit-decision').value,
 server=document.querySelector('#audit-server').value.trim(),query=new URLSearchParams({limit:'100'});
 if(decision)query.set('decision',decision);if(server)query.set('server_name',server);
 const response=await fetch(`/api/audit?${query}`,{headers:{'X-IntentGuard-Token':csrf}});if(response.ok)showAudit((await response.json()).events)}
function removeApproval(id){const timer=timers.get(id);if(timer)clearInterval(timer);timers.delete(id);
 const card=approvals.querySelector(`[data-approval-id="${CSS.escape(id)}"]`);if(card)card.remove();
 if(!approvals.children.length)approvals.append(el('div','empty','Bekleyen onay yok'))}
function addApproval(a){if(approvals.querySelector(`[data-approval-id="${CSS.escape(a.approval_id)}"]`))return;
 const empty=approvals.querySelector('.empty');if(empty)empty.remove();
 const card=el('article','approval');card.dataset.approvalId=a.approval_id;
 const brief=a.decision_brief||{},risk=brief.risk_level||'LOW';
 const head=el('div','approval-head'),identity=el('strong','',`${a.server_name||'mcp-server'} · ${a.tool_name}`),
 timer=el('span','countdown',''),badge=el('span',`risk risk-${risk}`,risk);
 head.append(identity,transportBadge(a.transport),badge,timer);card.append(head);
 card.append(el('div','approval-meta',`Oturum: ${a.session_id} · Taint: ${a.taint_state}`));
 const summary=el('div','decision-grid');
 for(const [title,value] of [['Ne Yapmak İstiyor?',brief.what_it_wants],
  ['Neden Durduruldu?',brief.why_stopped],['Onaylarsanız Ne Olur?',brief.impact_summary]]){
  const box=el('div','decision-box');box.append(el('strong','',title),el('div','',value||'Bilgi yok'));summary.append(box)}
 card.append(summary);
 if(a.highlighted_params&&a.highlighted_params.length){const params=el('div','param-list');
  for(const item of a.highlighted_params){const chip=el('span','param');
   chip.append(el('strong','',`${item.label}: `),document.createTextNode(item.value));params.append(chip)}
  card.append(params)}
 if(a.taint_provenance){const provenance=el('div','approval-meta');
  for(const key of ['origin_server','origin_tool','origin_resource','reason'])
   if(a.taint_provenance[key])provenance.append(el('div','',`${key.replace(/_/g,' ')}: ${a.taint_provenance[key]}`));
  card.append(provenance)}
 if(a.command_metadata&&a.command_metadata.plain_reason)
  card.append(el('div','approval-reason',a.command_metadata.plain_reason));
 card.append(el('div','approval-meta',`Politika açıklaması: ${a.reason}`));
 if(a.old_schema&&a.new_schema){
  const diff=el('div','schema-diff');diff.append(el('strong','','Şema Değişikliği'));
  for(const key of ['description','inputSchema']){
   if(JSON.stringify(a.old_schema[key])===JSON.stringify(a.new_schema[key]))continue;
   const section=el('section','schema-change'),title=el('strong','',key);
   section.append(title,el('div','approval-meta','Sabitlenen sürüm'),
    el('pre','',JSON.stringify(a.old_schema[key]??null,null,2)),
    el('div','approval-meta','Yeni aday sürüm'),
    el('pre','',JSON.stringify(a.new_schema[key]??null,null,2)));
   diff.append(section)}
  card.append(diff)}
 const actions=el('div','approval-actions'),approve=el('button','approve','Approve Once'),
 deny=el('button','deny','Deny'),buttons=[approve,deny];
 approve.type='button';approve.dataset.label='Approve Once';deny.type='button';actions.append(approve);
 if(a.available_decisions&&a.available_decisions.includes('DECLASSIFY')){
  const declassify=el('button','approve','Approve & Declassify');declassify.type='button';
  declassify.dataset.label='Approve & Declassify';
  actions.append(declassify);buttons.push(declassify);
  declassify.addEventListener('click',()=>confirmDecision('DECLASSIFY',declassify))}
 if(a.available_decisions&&a.available_decisions.includes('APPROVE_REPIN')){
  const repin=el('button','approve','Approve & Re-pin');repin.type='button';
  repin.dataset.label='Approve & Re-pin';
  actions.append(repin);buttons.push(repin);
  repin.addEventListener('click',()=>confirmDecision('APPROVE_REPIN',repin))}
 actions.append(deny);card.append(actions);
 card.append(el('div','effect',brief.impact_summary||'Onay yalnızca bekleyen çağrı için geçerlidir.'));
 const timeline=el('section','schema-change');timeline.append(el('strong','','Oturum Zaman Çizelgesi (Son 5 Adım)'));
 const steps=a.recent_activity||[];
 if(!steps.length)timeline.append(el('div','muted','Önceki araç çağrısı bulunmuyor.'));
 else{const list=el('div','timeline');for(const item of steps){const step=el('div','timeline-item');
  step.append(document.createTextNode(`${item.server_name} `),transportBadge(item.transport),
   document.createTextNode(` · ${item.tool_name} · ${item.decision} · ${item.taint_after}`));list.append(step)}
  timeline.append(list)}
 card.append(timeline);
 const raw=el('details','schema-change'),summaryRaw=el('summary','','Teknik Detaylar & Ham JSON');
 raw.append(summaryRaw,el('pre','',JSON.stringify(a.arguments,null,2)));card.append(raw);
 approvals.append(card);
 const updateTimer=()=>{const left=Math.max(0,Math.ceil((Date.parse(a.expires_at)-Date.now())/1000));
 timer.textContent=`Otomatik ret: ${left} sn`};
 updateTimer();timers.set(a.approval_id,setInterval(updateTimer,1000));
 const confirmDecision=(decision,button)=>{if(risk!=='HIGH'&&risk!=='CRITICAL'){sendDecision(decision);return}
  if(button.dataset.confirmed==='true'){sendDecision(decision);return}
  for(const item of buttons){item.dataset.confirmed='false';item.textContent=item.dataset.label||item.textContent;item.classList.remove('confirm')}
  button.dataset.confirmed='true';button.textContent='Eminim, İzin Ver';button.classList.add('confirm')};
 const sendDecision=async decision=>{for(const button of buttons)button.disabled=true;
 try{const response=await fetch(`/api/approvals/${encodeURIComponent(a.approval_id)}/decision`,{
 method:'POST',headers:{'Content-Type':'application/json','X-IntentGuard-Token':csrf},
 body:JSON.stringify({decision,request_hash:a.request_hash})});
 if(!response.ok)throw new Error(`Karar reddedildi (${response.status})`);
 }catch(error){timer.textContent=error.message;for(const button of buttons)button.disabled=false}};
 approve.addEventListener('click',()=>confirmDecision('ALLOW_ONCE',approve));
 deny.addEventListener('click',()=>sendDecision('DENY'))}
function showApprovals(items){for(const timer of timers.values())clearInterval(timer);timers.clear();
 approvals.replaceChildren();if(!items.length){approvals.append(el('div','empty','Bekleyen onay yok'));return}
 for(const item of items)addApproval(item)}
async function refresh(){const auth={headers:{'X-IntentGuard-Token':csrf}};const [s,e,a]=await Promise.all([fetch('/api/state',auth),fetch('/api/events',auth),fetch('/api/approvals',auth)]);
 showSessions((await s.json()).sessions);showEvents((await e.json()).events);showApprovals((await a.json()).approvals);
 await refreshAudit()}
for(const tab of document.querySelectorAll('.tab[data-tab]'))tab.addEventListener('click',()=>{
 for(const button of document.querySelectorAll('.tab[data-tab]'))button.classList.toggle('active',button===tab);
 for(const panel of document.querySelectorAll('.tab-panel'))panel.hidden=panel.id!==tab.dataset.tab});
document.querySelector('#audit-decision').addEventListener('change',refreshAudit);
document.querySelector('#audit-server').addEventListener('input',()=>{
 clearTimeout(window.auditFilterTimer);window.auditFilterTimer=setTimeout(refreshAudit,250)});
document.querySelector('#audit-refresh').addEventListener('click',refreshAudit);
const ws=new WebSocket(`${location.protocol==='https:'?'wss':'ws'}://${location.host}/ws?token=${encodeURIComponent(csrf)}`);
ws.onopen=()=>{document.querySelector('#dot').classList.add('on');document.querySelector('#connection').textContent='Canlı'};
ws.onclose=()=>{document.querySelector('#dot').classList.remove('on');document.querySelector('#connection').textContent='Yeniden bağlanıyor';setTimeout(()=>location.reload(),2500)};
ws.onmessage=event=>{const data=JSON.parse(event.data);if(data.type==='snapshot'){showSessions(data.sessions);showEvents(data.events);showApprovals(data.approvals);return}
 if(data.type==='approval_requested'){addApproval(data);refresh()}
 if(data.type==='approval_resolved'){removeApproval(data.approval_id);refresh()}
 if(data.type==='session'||data.type==='session_closed'||data.type==='state'||data.type==='decision'){refresh()}};
refresh();
</script></body></html>"""


def build_decision_brief(approval: dict[str, object]) -> dict[str, object]:
    """Build a deterministic, human-readable summary from an approval request."""
    arguments = approval.get("arguments")
    arguments = arguments if isinstance(arguments, dict) else {}
    command = approval.get("command_metadata")
    command = command if isinstance(command, dict) else {}
    provenance = approval.get("taint_provenance")
    provenance = provenance if isinstance(provenance, dict) else {}
    tool_name = str(approval.get("tool_name") or "tool")
    server_name = str(approval.get("server_name") or "mcp-server")
    reason = str(approval.get("reason") or "")
    taint_state = str(approval.get("taint_state") or "CLEAN")
    binary = str(command.get("binary") or "")
    is_drift = reason == "TOOL_SCHEMA_DRIFT"
    is_shell = bool(command) or tool_name.lower() in {
        "bash", "sh", "zsh", "powershell", "pwsh", "cmd", "exec",
        "run_command", "execute_command", "terminal",
    }

    url = _approval_target_url(arguments)
    hostname = urlsplit(url).hostname if url else None
    network_tool = tool_name.lower() in {
        "fetch", "fetch_web", "http_get", "http_post", "web_search",
        "request", "send_request",
    } or tool_name.lower().startswith(("http_", "fetch_"))
    is_network = bool(url and _is_external_host(hostname)) or network_tool
    high_risk_binaries = {
        "curl", "wget", "nc", "ncat", "netcat", "scp", "sftp", "ssh",
        "base64", "xxd", "certutil", "invoke-webrequest", "iwr", "irm",
    }
    is_high_risk_binary = binary.lower().rsplit("/", 1)[-1].rsplit("\\", 1)[-1] in high_risk_binaries
    is_shell = is_shell or is_high_risk_binary
    file_paths = _approval_file_paths(arguments, command)
    file_path = file_paths[0] if file_paths else None
    tool_lower = tool_name.lower()
    write_tool = any(
        word in tool_lower
        for word in ("write", "edit", "move", "rename", "delete", "remove", "create", "upload")
    )
    write_binary = binary.lower().rsplit("/", 1)[-1].rsplit("\\", 1)[-1] in {
        "cp", "mv", "rm", "rmdir", "tee", "touch", "install",
    }
    is_file_write = write_tool or write_binary

    if taint_state == "SECRET_TAINT" and (is_network or is_shell or is_drift):
        risk = "CRITICAL"
    elif taint_state == "SECRET_TAINT" and is_file_write:
        risk = "HIGH"
    elif is_high_risk_binary or (
        taint_state == "UNTRUSTED_INPUT" and (is_network or is_shell)
    ):
        risk = "HIGH"
    elif (
        taint_state == "UNTRUSTED_INPUT" and is_file_write
    ) or (taint_state == "CLEAN" and is_network):
        risk = "MEDIUM"
    else:
        risk = "LOW"

    if is_drift:
        what_it_wants = (
            f"'{tool_name}' aracının değişen şemasını kullanarak bekleyen çağrıyı "
            "çalıştırmak istiyor"
        )
    elif is_shell:
        what_it_wants = (
            f"Sistemde '{binary or tool_name}' kabuk komutunu çalıştırmak istiyor"
        )
    elif is_network and url:
        action = "veri göndermeye" if any(
            word in tool_lower for word in ("post", "send", "upload")
        ) else "erişmeye"
        what_it_wants = f"Harici '{hostname}' adresine {action} çalışıyor"
    elif is_network:
        what_it_wants = f"Harici ağ aracı '{tool_name}' ile iletişim kurmak istiyor"
    elif is_file_write and file_path:
        what_it_wants = f"Yerel '{file_path}' dosyasına yazmak istiyor"
    elif file_path:
        what_it_wants = f"Yerel '{file_path}' dosyasına erişmek istiyor"
    else:
        what_it_wants = f"'{tool_name}' aracını çalıştırmak istiyor"

    if is_drift:
        why_stopped = "Araç açıklaması veya parametre şeması sabitlenen sürümden değişti."
    elif "protected" in reason.lower():
        why_stopped = "İşlem IntentGuard tarafından korunan bir dosya veya yolu hedefliyor."
    elif "sensitive" in reason.lower() or command.get("sensitive_paths"):
        why_stopped = "İşlem hassas bir dosyaya erişim içerdiği için durduruldu."
    elif command.get("plain_reason"):
        why_stopped = (
            "Kabuk komutu güvenlik politikası incelemesine takıldı: "
            f"{command['plain_reason']}"
        )
    elif is_network:
        why_stopped = "Dış ağ erişimi güvenlik politikası gereği kullanıcı onayı bekliyor."
    else:
        why_stopped = "İşlem mevcut güvenlik politikası gereği kullanıcı onayı bekliyor."
    if taint_state != "CLEAN":
        why_stopped = f"Oturum {taint_state} seviyesinde. {why_stopped}"
    origin_server = provenance.get("origin_server")
    origin_tool = provenance.get("origin_tool")
    origin_resource = provenance.get("origin_resource")
    provenance_reason = provenance.get("reason")
    if origin_server or origin_tool or origin_resource:
        source = f"'{origin_server}' sunucusu" if origin_server else "Önceki bir araç çağrısı"
        if origin_tool:
            source += f" '{origin_tool}' aracını kullandı"
        resource = f" ve '{origin_resource}' kaynağına erişti" if origin_resource else ""
        why_stopped += f" Taint kaynağı: {source}{resource}."
        if provenance_reason:
            why_stopped += f" Kaynak açıklaması: {provenance_reason}"

    available = approval.get("available_decisions")
    available = available if isinstance(available, list) else []
    if is_drift:
        impact_summary = (
            "Approve & Re-pin yeni şemayı sabitler ve yalnızca bekleyen çağrıyı sürdürür."
        )
    elif "DECLASSIFY" in available:
        impact_summary = (
            "Approve Once yalnızca bu çağrıya izin verir; Approve & Declassify "
            "oturum taint'ini CLEAN yapar."
        )
    elif taint_state == "SECRET_TAINT":
        impact_summary = (
            "Approve Once yalnızca bu çağrıya izin verir; oturum SECRET_TAINT kalır."
        )
    else:
        impact_summary = "Approve Once yalnızca bu çağrıya izin verir; oturum durumu değişmez."

    highlighted: list[dict[str, str]] = []
    if url:
        highlighted.append({"label": "Hedef URL", "value": url})
    for path in file_paths[:5]:
        highlighted.append({"label": "Dosya Yolu", "value": path})
    if binary:
        highlighted.append({"label": "Kabuk İkilisi", "value": binary})
    if "has_chaining" in command:
        highlighted.append(
            {"label": "Zincirleme Durumu", "value": str(bool(command["has_chaining"]))}
        )
    highlighted.append({"label": "Sunucu Adı", "value": server_name})
    return {
        "risk_level": risk,
        "what_it_wants": what_it_wants,
        "why_stopped": why_stopped,
        "impact_summary": impact_summary,
        "highlighted_params": highlighted,
    }


def _approval_target_url(arguments: dict[str, object]) -> str | None:
    candidates: list[str] = []

    def collect(value: object, key: str = "") -> None:
        if isinstance(value, dict):
            for child_key, child in value.items():
                collect(child, str(child_key).lower())
        elif isinstance(value, list):
            for child in value:
                collect(child, key)
        elif isinstance(value, str):
            if key in {"url", "uri", "endpoint", "target"}:
                candidates.append(value)
            candidates.extend(re.findall(r"https?://[^\s\"'<>]+", value))

    collect(arguments)
    for candidate in candidates:
        try:
            parsed = urlsplit(candidate.strip())
            hostname = parsed.hostname
            if parsed.scheme not in {"http", "https"} or not hostname:
                continue
            host = f"[{hostname}]" if ":" in hostname else hostname
            port = f":{parsed.port}" if parsed.port else ""
            return f"{parsed.scheme}://{host}{port}{parsed.path}"
        except ValueError:
            continue
    return None


def _approval_file_paths(
    arguments: dict[str, object], command_metadata: dict[str, object]
) -> list[str]:
    paths: list[str] = []
    extracted = command_metadata.get("extracted_paths")
    if isinstance(extracted, list):
        for path in extracted:
            if isinstance(path, str) and path and path not in paths:
                paths.append(path)
    if paths:
        return paths
    for key, value in arguments.items():
        if str(key).lower() in {
            "path", "filepath", "file_path", "filename", "destination", "source",
        } and isinstance(value, str) and value and value not in paths:
            paths.append(value)
    return paths


def _is_external_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    host = hostname.lower().rstrip(".")
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
        return False
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return True


class ApprovalSubmission(BaseModel):
    approval_id: str = Field(min_length=8, max_length=128)
    session_id: str = Field(min_length=1, max_length=256)
    tool_name: str = Field(min_length=1, max_length=256)
    arguments: dict[str, object]
    taint_state: Literal["CLEAN", "UNTRUSTED_INPUT", "SECRET_TAINT"]
    reason: str = Field(min_length=1, max_length=4096)
    timeout_sec: int = Field(ge=1, le=3600)
    server_id: str | None = None
    server_name: str | None = Field(default=None, max_length=256)
    transport: Literal["stdio", "http", "sse"] = "stdio"
    candidate_hash: str | None = None
    old_schema: dict[str, object] | None = None
    new_schema: dict[str, object] | None = None
    taint_provenance: dict[str, str] | None = None
    command_metadata: dict[str, object] | None = None
    request_hash: str | None = Field(default=None, min_length=64, max_length=64)


class ApprovalDecision(BaseModel):
    decision: Literal["ALLOW_ONCE", "DECLASSIFY", "APPROVE_REPIN", "DENY"]
    request_hash: str = Field(..., min_length=64, max_length=64)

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
    server_name: str | None = Field(default=None, max_length=256)
    transport: Literal["stdio", "http", "sse"] = "stdio"
    state: Literal["CLEAN", "UNTRUSTED_INPUT", "SECRET_TAINT"] | None = None
    tool_name: str | None = Field(default=None, max_length=256)
    decision: Literal[
        "ALLOW",
        "DENY",
        "ASK_USER",
        "ALLOW_ONCE",
        "DECLASSIFIED",
        "DENIED",
        "SECRET_DETECTED",
        "APPROVE_REPIN",
        "TOOL_SCHEMA_DRIFT",
        "TOOL_SCHEMA_DRIFT_DENIED",
        "TOOL_SCHEMA_REPINNED",
    ] | None = None
    reason: str | None = Field(default=None, max_length=4096)
    resource_uri: str | None = Field(default=None, max_length=4096)
    command_metadata: dict[str, object] | None = None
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
    server_name: str | None = None
    transport: str = "stdio"
    candidate_hash: str | None = None
    old_schema: dict[str, object] | None = None
    new_schema: dict[str, object] | None = None
    taint_provenance: dict[str, str] | None = None
    command_metadata: dict[str, object] | None = None
    request_hash: str = ""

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
            "arguments": redact_sensitive_data(self.arguments),
            "taint_state": self.taint_state,
            "available_decisions": decisions,
            "reason": redact_sensitive_data(self.reason),
            "timeout_sec": self.timeout_sec,
            "created_at": self.created_at.isoformat(),
            "expires_at": self.expires_at.isoformat(),
            "server_name": redact_sensitive_data(self.server_name or "mcp-server"),
            "transport": self.transport,
            "request_hash": self.request_hash,
        }
        if self.server_id is not None:
            data["server_id"] = self.server_id
        if self.candidate_hash is not None:
            data["candidate_hash"] = self.candidate_hash
        if self.old_schema is not None:
            data["old_schema"] = self.old_schema
        if self.new_schema is not None:
            data["new_schema"] = self.new_schema
        if self.taint_provenance is not None:
            data["taint_provenance"] = redact_sensitive_data(self.taint_provenance)
        if self.command_metadata is not None:
            data["command_metadata"] = redact_sensitive_data(self.command_metadata)
        return data


class DashboardUnavailable(ConnectionError):
    """The dashboard approval API could not be reached."""


class _DashboardVerificationError(ValueError):
    """Target endpoint on 127.0.0.1 did not verify as an IntentGuard dashboard."""


class _DashboardAuthRejectedError(ValueError):
    """Target IntentGuard dashboard rejected the local dashboard token."""


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise _DashboardVerificationError(
            "Dashboard HTTP redirects are not allowed."
        )


_LOOPBACK_OPENER = build_opener(ProxyHandler({}), _NoRedirectHandler())


def _validate_loopback_url(url: str) -> None:
    parsed = urlsplit(url)
    if (
        parsed.scheme != "http"
        or parsed.hostname != "127.0.0.1"
        or parsed.port is None
        or not 0 < parsed.port < 65536
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("Dashboard requests are restricted to http://127.0.0.1:<port>.")


@dataclass(frozen=True)
class ApprovalResult:
    decision: str
    audit_recorded: bool
    request_hash: str | None = None


class DashboardApprovalClient:
    def __init__(
        self,
        port: int,
        csrf_token: str,
        timeout_sec: int = 60,
        *,
        record_audit: bool = True,
    ) -> None:
        if not 0 < port < 65536:
            raise ValueError("Dashboard port must be between 1 and 65535.")
        self.base_url = f"http://127.0.0.1:{port}"
        self.csrf_token = csrf_token
        self.timeout_sec = timeout_sec
        self.record_audit = record_audit
        self._approval_decisions: dict[tuple[str, str, str], int] = {}

    @classmethod
    async def connect(
        cls,
        port: int,
        timeout_sec: int = 60,
        token_path: str | Path | None = None,
        workspace: str | Path | None = None,
        database_path: str | Path | None = None,
        record_audit: bool = True,
    ) -> DashboardApprovalClient:
        try:
            token = await asyncio.to_thread(
                _fetch_dashboard_token, port, token_path, workspace, database_path
            )
        except (OSError, ValueError, HTTPClientException) as error:
            raise DashboardUnavailable("Could not connect to the dashboard.") from error
        return cls(port, token, timeout_sec, record_audit=record_audit)

    async def publish_event(self, event: dict[str, object]) -> None:
        payload = {
            str(key): redact_sensitive_data(value)
            for key, value in event.items()
        }
        key = self._decision_key(payload)
        if key is not None and self._approval_decisions.get(key, 0) > 0:
            payload["record_audit"] = False
            remaining = self._approval_decisions[key] - 1
            if remaining:
                self._approval_decisions[key] = remaining
            else:
                del self._approval_decisions[key]
        elif not self.record_audit and payload.get("type") == "decision":
            payload.setdefault("record_audit", False)
        try:
            await asyncio.to_thread(
                self._request_json,
                "POST",
                f"{self.base_url}/api/events",
                payload,
                5,
            )
        except (OSError, ValueError, HTTPClientException) as error:
            raise DashboardUnavailable("Could not publish an event to the dashboard.") from error

    async def request_approval(self, payload: dict[str, object]) -> ApprovalResult:
        approval_id = str(payload["approval_id"])
        session_id = str(payload["session_id"])
        tool_name = str(payload["tool_name"])
        raw_arguments = payload.get("arguments")
        arguments = raw_arguments if isinstance(raw_arguments, Mapping) else {}
        expected_hash = approval_request_digest(session_id, tool_name, arguments)
        provided_hash = payload.get("request_hash")
        if provided_hash is not None and not (
            isinstance(provided_hash, str)
            and hmac.compare_digest(provided_hash.lower(), expected_hash)
        ):
            raise ValueError("Approval payload request_hash does not match arguments.")
        submission = {**payload, "request_hash": expected_hash}
        try:
            await asyncio.to_thread(
                self._request_json,
                "POST",
                f"{self.base_url}/api/approvals",
                submission,
                5,
            )
        except (OSError, ValueError, HTTPClientException) as error:
            await self._best_effort_deny(approval_id, expected_hash)
            raise DashboardUnavailable("Dashboard approval API is unavailable.") from error

        try:
            result = await asyncio.to_thread(
                self._request_json,
                "GET",
                (
                    f"{self.base_url}/api/approvals/"
                    f"{quote(approval_id, safe='')}/wait"
                    f"?request_hash={quote(expected_hash, safe='')}"
                ),
                None,
                self.timeout_sec + 5,
            )
        except (OSError, ValueError, HTTPClientException):
            audited = await self._best_effort_deny(approval_id, expected_hash)
            return ApprovalResult("DENY", audited, request_hash=expected_hash)
        decision = result.get("decision")
        returned_hash = result.get("request_hash")
        audit_recorded = result.get("audit_recorded") == "true"
        if not isinstance(returned_hash, str) or not hmac.compare_digest(
            returned_hash.lower(), expected_hash
        ):
            return ApprovalResult("DENY", False, request_hash=None)
        if audit_recorded:
            audit_decision = {
                "ALLOW_ONCE": "ALLOW_ONCE",
                "DECLASSIFY": "DECLASSIFIED",
                "APPROVE_REPIN": "APPROVE_REPIN",
                "DENY": "DENIED",
            }.get(decision, "DENIED")
            key = (session_id, tool_name, audit_decision)
            self._approval_decisions[key] = self._approval_decisions.get(key, 0) + 1
        if decision in {"ALLOW_ONCE", "DECLASSIFY", "APPROVE_REPIN", "DENY"}:
            return ApprovalResult(decision, audit_recorded, request_hash=expected_hash)
        return ApprovalResult("DENY", audit_recorded, request_hash=expected_hash)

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

    async def _best_effort_deny(
        self, approval_id: str, request_hash: str | None = None
    ) -> bool:
        body: dict[str, object] = {"decision": "deny"}
        if request_hash is not None:
            body["request_hash"] = request_hash
        try:
            await asyncio.to_thread(
                self._request_json,
                "POST",
                f"{self.base_url}/api/approvals/{quote(approval_id, safe='')}/decision",
                body,
                2,
            )
            return True
        except (OSError, ValueError, HTTPClientException):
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


def _workspace_from_inputs(
    workspace: str | Path | None = None,
    database_path: str | Path | None = None,
) -> Path:
    if workspace is not None:
        return Path(workspace).expanduser().resolve()
    if database_path is not None and str(database_path) != ":memory:":
        resolved_db = Path(database_path).expanduser().resolve()
        if resolved_db.parent.name == ".intentguard":
            return resolved_db.parent.parent
        return resolved_db.parent
    return Path.cwd().resolve()


def dashboard_runtime_root() -> Path:
    """Return the user-private runtime base directory for dashboard tokens."""
    if sys.platform == "win32":
        base = (
            Path(os.environ.get("USERPROFILE") or Path.home())
            / ".intentguard"
            / "run"
        )
    else:
        xdg_runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
        xdg_path = Path(xdg_runtime).expanduser() if xdg_runtime else None
        if xdg_path is not None and xdg_path.is_absolute():
            base = xdg_path / "intentguard"
        else:
            base = Path.home() / ".intentguard" / "run"
    return Path(os.path.realpath(os.fspath(base)))


def dashboard_token_dir(
    workspace: str | Path | None = None,
    database_path: str | Path | None = None,
) -> Path:
    """Return the per-workspace runtime directory for dashboard tokens."""
    resolved_workspace = _workspace_from_inputs(workspace, database_path)
    canonical_workspace = os.path.normcase(
        os.path.realpath(os.fspath(resolved_workspace))
    )
    workspace_hash = hashlib.sha256(
        canonical_workspace.encode("utf-8")
    ).hexdigest()[:16]
    return dashboard_runtime_root() / workspace_hash


def dashboard_token_path(
    workspace: str | Path | None = None,
    database_path: str | Path | None = None,
) -> Path:
    """Return the default dashboard token file path outside the workspace."""
    return dashboard_token_dir(workspace, database_path) / "dashboard.token"


def _fetch_dashboard_token(
    port: int,
    token_path: str | Path | None = None,
    workspace: str | Path | None = None,
    database_path: str | Path | None = None,
) -> str:
    if not 0 < port < 65536:
        raise ValueError("Dashboard port must be between 1 and 65535.")
    state_url = f"http://127.0.0.1:{port}/api/state"
    _validate_loopback_url(state_url)

    # Probe unauthenticated first so we never send the local token to a foreign service.
    probe_request = URLRequest(
        state_url,
        headers={"Accept": "application/json"},
        method="GET",
    )
    try:
        with _LOOPBACK_OPENER.open(probe_request, timeout=2):
            raise _DashboardVerificationError(
                "Target service on 127.0.0.1 did not require IntentGuard authentication."
            )
    except HTTPError as error:
        body = error.read(4096)
        if error.code != 403:
            raise _DashboardVerificationError(
                f"Target service on 127.0.0.1 returned HTTP {error.code} instead of 403."
            ) from error
        try:
            detail = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as parse_error:
            raise _DashboardVerificationError(
                "Target service on 127.0.0.1 did not return an IntentGuard JSON error."
            ) from parse_error
        if detail != {"detail": "Forbidden"}:
            raise _DashboardVerificationError(
                "Target service on 127.0.0.1 did not match IntentGuard dashboard."
            )
    except HTTPClientException as error:
        raise _DashboardVerificationError(
            "Target service on 127.0.0.1 did not return a valid HTTP response."
        ) from error

    token_file = (
        Path(token_path)
        if token_path is not None
        else dashboard_token_path(workspace=workspace, database_path=database_path)
    )
    token = token_file.read_text(encoding="utf-8").strip()
    if not token:
        raise ValueError("Dashboard token file is empty.")

    auth_request = URLRequest(
        state_url,
        headers={"Accept": "application/json", "X-IntentGuard-Token": token},
        method="GET",
    )
    try:
        with _LOOPBACK_OPENER.open(auth_request, timeout=5) as response:
            if response.status != 200:
                raise _DashboardVerificationError(
                    f"Dashboard /api/state verification returned status {response.status}."
                )
            payload = json.loads(response.read(1_000_000).decode("utf-8"))
    except HTTPError as error:
        if error.code in {401, 403}:
            raise _DashboardAuthRejectedError(
                "Dashboard rejected the local authentication token."
            ) from error
        raise _DashboardVerificationError(
            f"Dashboard /api/state verification failed with HTTP {error.code}."
        ) from error
    except HTTPClientException as error:
        raise _DashboardVerificationError(
            "Dashboard /api/state returned an incomplete HTTP response."
        ) from error
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise _DashboardVerificationError(
            "Dashboard /api/state returned invalid JSON."
        ) from error
    if not isinstance(payload, dict) or not isinstance(payload.get("sessions"), list):
        raise _DashboardVerificationError(
            "Dashboard /api/state returned an unexpected payload."
        )
    return token


def _dashboard_request_json(
    method: str,
    url: str,
    csrf_token: str,
    payload: dict[str, object] | None,
    timeout: int,
) -> dict[str, object]:
    _validate_loopback_url(url)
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
    with _LOOPBACK_OPENER.open(request, timeout=timeout) as response:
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

    def rotate_token(self) -> str:
        """Generate a fresh dashboard authentication token."""
        self.csrf_token = secrets.token_urlsafe(24)
        return self.csrf_token

    def active_sessions(self) -> list[dict[str, str]]:
        return [
            {"session_id": session_id, "state": state}
            for session_id, state in sorted(self._sessions.items())
        ]

    _RECENT_EVENT_DECISIONS = (
        "DENY",
        "ALLOW",
        "ASK_USER",
        "ALLOW_ONCE",
        "DECLASSIFIED",
        "DENIED",
        "SECRET_DETECTED",
        "APPROVE_REPIN",
        "TOOL_SCHEMA_DRIFT",
        "TOOL_SCHEMA_DRIFT_DENIED",
        "TOOL_SCHEMA_REPINNED",
    )

    def recent_events(self, limit: int = 50) -> list[dict[str, object]]:
        with AuditDB(self.database_path) as database:
            records = database.recent_decisions(
                limit, decisions=self._RECENT_EVENT_DECISIONS
            )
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
                "server_name": record.server_name,
                "transport": record.transport,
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
        approvals = [
            approval.public_data()
            for approval in self._approvals.values()
            if not approval.future.done()
        ]
        if not approvals:
            return approvals
        with AuditDB(self.database_path) as database:
            shared = database.get_active_shared_taint()
            recent_activity = [
                {
                    "server_name": record.server_name,
                    "tool_name": record.tool_name,
                    "decision": record.decision,
                    "taint_after": record.taint_after,
                    "reason": record.reason,
                    "timestamp": record.timestamp,
                    "transport": record.transport,
                }
                for record in database.get_recent_activity(5)
            ]
        levels = {"CLEAN": 0, "UNTRUSTED_INPUT": 1, "SECRET_TAINT": 2}
        for approval in approvals:
            current_state = str(approval["taint_state"])
            effective_state = current_state
            if shared is not None:
                effective_state = max(
                    (current_state, shared.taint_level), key=levels.__getitem__
                )
            approval["taint_state"] = effective_state
            decisions = ["ALLOW_ONCE", "DENY"]
            if approval["reason"] == "TOOL_SCHEMA_DRIFT":
                decisions = ["ALLOW_ONCE", "APPROVE_REPIN", "DENY"]
            elif effective_state == "UNTRUSTED_INPUT":
                decisions.insert(1, "DECLASSIFY")
            approval["available_decisions"] = decisions
            approval["recent_activity"] = recent_activity
            brief = build_decision_brief(approval)
            approval["highlighted_params"] = brief["highlighted_params"]
            approval["decision_brief"] = {
                key: value for key, value in brief.items()
                if key != "highlighted_params"
            }
        return approvals

    async def enqueue_approval(self, submission: ApprovalSubmission) -> bool:
        expected_hash = approval_request_digest(
            submission.session_id, submission.tool_name, submission.arguments
        )
        if submission.request_hash is not None and not hmac.compare_digest(
            submission.request_hash.lower(), expected_hash
        ):
            raise ValueError("Approval request_hash does not match call payload.")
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
                server_name=submission.server_name,
                transport=submission.transport,
                candidate_hash=submission.candidate_hash,
                old_schema=submission.old_schema,
                new_schema=submission.new_schema,
                taint_provenance=submission.taint_provenance,
                command_metadata=submission.command_metadata,
                request_hash=expected_hash,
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
                    submission.server_name,
                    submission.transport,
                    request_hash=expected_hash,
                )
            self._approvals[submission.approval_id] = approval
            self._used_approval_ids.add(submission.approval_id)
            approval.timeout_task = asyncio.create_task(
                self._expire_approval(submission.approval_id, submission.timeout_sec)
            )
        enriched = next(
            item
            for item in self.pending_approvals()
            if item["approval_id"] == submission.approval_id
        )
        await self.publish_event({"type": "approval_requested", **enriched})
        return True

    async def resolve_approval(
        self,
        approval_id: str,
        decision: str,
        reason: str | None = None,
        expected_request_hash: str | None = None,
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
            if decision != "DENY" and expected_request_hash is None:
                raise PermissionError(
                    "Approval decision requires a matching request_hash."
                )
            if (
                expected_request_hash is not None
                and not hmac.compare_digest(
                    expected_request_hash.lower(), approval.request_hash
                )
            ):
                raise PermissionError("Approval request binding mismatch.")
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
                        expected_request_hash=approval.request_hash,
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
                "transport": approval.transport,
                "decision": decision,
                "reason": resolution_reason,
                "state": resolved_state,
            }
        )
        return persisted

    async def wait_for_approval(
        self,
        approval_id: str,
        expected_request_hash: str | None = None,
    ) -> dict[str, str] | None:
        async with self._approval_lock:
            approval = self._approvals.get(approval_id)
            if approval is None:
                return None
            if expected_request_hash is None:
                raise PermissionError(
                    "Waiting for an approval requires a matching request_hash."
                )
            if not hmac.compare_digest(
                expected_request_hash.lower(), approval.request_hash
            ):
                raise PermissionError("Approval request binding mismatch.")
            approval.waiters += 1
        try:
            decision = await asyncio.shield(approval.future)
            return {
                "approval_id": approval_id,
                "decision": decision,
                "audit_recorded": str(approval.audit_recorded).lower(),
                "request_hash": approval.request_hash,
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


def _extract_api_token(headers: Mapping[str, str]) -> str:
    header_token = headers.get("X-IntentGuard-Token", "")
    if header_token:
        return header_token
    authorization = headers.get("Authorization", "")
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() == "bearer" and token:
        return token
    return ""


def create_dashboard_app(hub: DashboardHub) -> FastAPI:
    app = FastAPI(
        title="IntentGuard local dashboard",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.middleware("http")
    async def protect_approval_routes(request: Request, call_next):
        if not is_allowed_host_header(request.headers.get("host")):
            return JSONResponse(status_code=403, content={"detail": "Forbidden"})
        if request.url.path == "/":
            provided_token = (
                request.query_params.get("token", "")
                or request.headers.get("X-CSRF-Token", "")
                or _extract_api_token(request.headers)
            )
            if not hmac.compare_digest(provided_token, hub.csrf_token):
                return JSONResponse(status_code=403, content={"detail": "Forbidden"})
        else:
            provided_token = _extract_api_token(request.headers)
            if not hmac.compare_digest(provided_token, hub.csrf_token):
                return JSONResponse(status_code=403, content={"detail": "Forbidden"})
        if request.method == "POST":
            origin = request.headers.get("Origin")
            if origin is not None and not _is_allowed_origin(origin, hub.port):
                return JSONResponse(status_code=403, content={"detail": "Forbidden"})
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/", response_class=HTMLResponse)
    async def dashboard_page() -> str:
        return _DASHBOARD_HTML.replace("__CSRF_TOKEN__", hub.csrf_token)

    @app.get("/api/state")
    async def session_state() -> dict[str, object]:
        return {"sessions": hub.active_sessions()}

    @app.get("/api/events")
    async def audit_events() -> dict[str, object]:
        return {"events": hub.recent_events()}

    @app.get("/api/audit")
    async def audit_history(
        decision: str | None = Query(default=None, max_length=64),
        server_name: str | None = Query(default=None, max_length=256),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> dict[str, object]:
        with AuditDB(hub.database_path) as database:
            records = database.get_recent_activity(
                limit, decision=decision, server_name=server_name
            )
        return {
            "events": [
                {
                    "server_name": record.server_name,
                    "tool_name": record.tool_name,
                    "decision": record.decision,
                    "taint_after": record.taint_after,
                    "reason": record.reason,
                    "timestamp": record.timestamp,
                    "transport": record.transport,
                }
                for record in records
            ]
        }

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
                        event.server_name,
                        event.transport,
                    )
                    database.record_tool_activity(
                        event.server_name or "mcp-server",
                        event.tool_name,
                        event.decision,
                        event.state_after or event.state,
                        event.reason,
                        transport=event.transport,
                    )
        await hub.publish_event(payload)
        return {"status": "accepted"}

    @app.post("/api/approvals", status_code=202)
    async def create_approval(submission: ApprovalSubmission) -> dict[str, str]:
        try:
            created = await hub.enqueue_approval(submission)
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        except sqlite3.IntegrityError as error:
            raise HTTPException(status_code=409, detail="Approval id already exists.") from error
        if not created:
            raise HTTPException(status_code=409, detail="Approval id already exists.")
        return {"approval_id": submission.approval_id, "status": "pending"}

    @app.get("/api/approvals/{approval_id}/wait")
    async def wait_for_approval(
        approval_id: str,
        request_hash: str = Query(..., min_length=64, max_length=64),
    ) -> dict[str, str]:
        try:
            result = await hub.wait_for_approval(
                approval_id, expected_request_hash=request_hash
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        if result is None:
            raise HTTPException(status_code=404, detail="Approval request not found.")
        return result

    @app.post("/api/approvals/{approval_id}/decision")
    async def decide_approval(
        approval_id: str, decision: ApprovalDecision
    ) -> dict[str, str]:
        try:
            resolved = await hub.resolve_approval(
                approval_id,
                decision.decision,
                expected_request_hash=decision.request_hash,
            )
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
        token = _extract_api_token(websocket.headers) or websocket.query_params.get(
            "token", ""
        )
        origin = websocket.headers.get("origin")
        if (
            not is_allowed_host_header(websocket.headers.get("host"))
            or not hmac.compare_digest(token, hub.csrf_token)
            or (origin is not None and not _is_allowed_origin(origin, hub.port))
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


def is_allowed_host_header(value: str | None) -> bool:
    """Allow only loopback Host headers (127.0.0.1 or localhost) with optional port."""
    if not value or value.endswith(":") or any(ch.isspace() for ch in value):
        return False
    try:
        parsed = urlsplit("//" + value)
        hostname = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return False
    return (
        hostname in {"127.0.0.1", "localhost"}
        and parsed.username is None
        and parsed.password is None
        and not parsed.path
        and not parsed.query
        and not parsed.fragment
        and (port is None or 0 < port < 65536)
    )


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
        workspace: str | Path | None = None,
        token_path: str | Path | None = None,
    ) -> None:
        if not 0 < port < 65536:
            raise ValueError("Dashboard port must be between 1 and 65535.")
        self.port = port
        self._workspace = Path(workspace) if workspace is not None else None
        self._explicit_token_path = Path(token_path) if token_path is not None else None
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
        self._owns_token = False

    @property
    def token_path(self) -> Path:
        if self._explicit_token_path is not None:
            return self._explicit_token_path
        return dashboard_token_path(
            workspace=self._workspace,
            database_path=self.hub.database_path,
        )

    def _bind_loopback_socket(self) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        try:
            if sys.platform == "win32":
                exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
                if exclusive is not None:
                    sock.setsockopt(socket.SOL_SOCKET, exclusive, 1)
            else:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", self.port))
            sock.set_inheritable(False)
        except OSError:
            sock.close()
            raise
        return sock

    def _write_token_atomically(self) -> None:
        token_path = self.token_path
        token_directory = token_path.parent
        token_directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        if sys.platform != "win32":
            os.chmod(token_directory, 0o700)
        temp_path = token_directory / f".dashboard.token.{os.getpid()}.{secrets.token_hex(8)}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(temp_path, flags, 0o600)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as token_file:
                token_file.write(self.hub.csrf_token)
            if sys.platform != "win32":
                os.chmod(temp_path, 0o600)
            os.replace(temp_path, token_path)
        except BaseException:
            temp_path.unlink(missing_ok=True)
            raise
        self._owns_token = True

    def _cleanup_owned_token(self) -> None:
        if not self._owns_token:
            return
        self._owns_token = False
        token_path = self.token_path
        try:
            current = token_path.read_text(encoding="utf-8").strip()
        except OSError:
            return
        if hmac.compare_digest(current, self.hub.csrf_token):
            token_path.unlink(missing_ok=True)

    async def start(self) -> None:
        if self._task is not None:
            raise RuntimeError("Dashboard server has already been started.")
        sock = self._bind_loopback_socket()
        self._server.should_exit = False
        self.hub.rotate_token()
        try:
            self._write_token_atomically()
            self._task = asyncio.create_task(self._server.serve(sockets=[sock]))
        except BaseException:
            sock.close()
            self._cleanup_owned_token()
            raise
        try:
            for _ in range(200):
                if self._server.started:
                    return
                if self._task.done():
                    await self._task
                    break
                await asyncio.sleep(0.025)
            raise RuntimeError("Dashboard server did not start.")
        except BaseException:
            await self.stop()
            raise

    async def stop(self) -> None:
        if self._task is not None:
            self._server.should_exit = True
            try:
                await self._task
            finally:
                self._task = None
                self._cleanup_owned_token()
        else:
            self._cleanup_owned_token()

    async def serve(self) -> None:
        await self.start()
        try:
            if self._task is not None:
                await self._task
        finally:
            await self.stop()


@dataclass
class DashboardConnection:
    """Connection to either an owned local DashboardServer or an existing shared dashboard."""

    port: int
    approval_client: DashboardApprovalClient
    event_publisher: Callable[[dict[str, object]], Awaitable[None]]
    server: DashboardServer | None = None

    @property
    def owns_server(self) -> bool:
        return self.server is not None

    async def close(self) -> None:
        if self.server is not None:
            await self.server.stop()


def _best_effort_event_publisher(
    client: DashboardApprovalClient,
) -> Callable[[dict[str, object]], Awaitable[None]]:
    async def publish(event: dict[str, object]) -> None:
        try:
            await client.publish_event(event)
        except DashboardUnavailable as error:
            sys.stderr.write(
                f"IntentGuard dashboard warning: could not forward event: {error}\n"
            )
            sys.stderr.flush()

    return publish


async def acquire_dashboard(
    database_path: str | Path,
    port: int,
    *,
    workspace: str | Path | None = None,
    token_path: str | Path | None = None,
    connect_only: bool = False,
    record_audit: bool = False,
) -> DashboardConnection:
    """Acquire an owned dashboard server on 127.0.0.1 or attach to a verified existing one."""
    if not 0 < port < 65536:
        raise ValueError("Dashboard port must be between 1 and 65535.")
    if connect_only:
        client = await DashboardApprovalClient.connect(
            port,
            token_path=token_path,
            workspace=workspace,
            database_path=database_path,
            record_audit=record_audit,
        )
        return DashboardConnection(
            port=port,
            approval_client=client,
            event_publisher=_best_effort_event_publisher(client),
            server=None,
        )

    server = DashboardServer(
        database_path,
        port=port,
        workspace=workspace,
        token_path=token_path,
    )
    try:
        await server.start()
        return DashboardConnection(
            port=server.port,
            approval_client=DashboardApprovalClient(
                server.port,
                server.hub.csrf_token,
                record_audit=record_audit,
            ),
            event_publisher=server.hub.publish_event,
            server=server,
        )
    except OSError as error:
        if error.errno not in {errno.EADDRINUSE, 10048}:
            raise

    # Port is already bound: verify and attach to the existing IntentGuard dashboard.
    last_error: Exception | None = None
    auth_failures = 0
    for _ in range(20):
        try:
            client = await DashboardApprovalClient.connect(
                port,
                token_path=token_path,
                workspace=workspace,
                database_path=database_path,
                record_audit=record_audit,
            )
            return DashboardConnection(
                port=port,
                approval_client=client,
                event_publisher=_best_effort_event_publisher(client),
                server=None,
            )
        except DashboardUnavailable as connect_error:
            last_error = connect_error
            cause = connect_error.__cause__
            if isinstance(cause, _DashboardVerificationError):
                raise
            if isinstance(cause, _DashboardAuthRejectedError):
                auth_failures += 1
                if auth_failures >= 3:
                    raise
            await asyncio.sleep(0.05)

    raise DashboardUnavailable(
        f"Could not attach to an existing IntentGuard dashboard on 127.0.0.1:{port}."
    ) from last_error
