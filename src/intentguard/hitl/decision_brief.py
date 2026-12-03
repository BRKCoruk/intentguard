"""Deterministic approval decision brief localization and risk classification."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit


def build_decision_brief(
    approval: dict[str, object], lang: str = "en"
) -> dict[str, object]:
    """Build a deterministic, human-readable summary from an approval request."""
    locale = "tr" if lang == "tr" else "en"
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
    is_high_risk_binary = (
        binary.lower().rsplit("/", 1)[-1].rsplit("\\", 1)[-1] in high_risk_binaries
    )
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
    elif (taint_state == "SECRET_TAINT" and is_file_write) or is_high_risk_binary or (
        taint_state == "UNTRUSTED_INPUT" and (is_network or is_shell)
    ):
        risk = "HIGH"
    elif (
        taint_state == "UNTRUSTED_INPUT" and is_file_write
    ) or (taint_state == "CLEAN" and is_network):
        risk = "MEDIUM"
    else:
        risk = "LOW"

    is_send_action = any(
        word in tool_lower for word in ("post", "send", "upload")
    )
    available = approval.get("available_decisions")
    available = available if isinstance(available, list) else []
    origin_server = provenance.get("origin_server")
    origin_tool = provenance.get("origin_tool")
    origin_resource = provenance.get("origin_resource")
    provenance_reason = provenance.get("reason")

    if locale == "tr":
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
            action = "veri göndermeye" if is_send_action else "erişmeye"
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
        if origin_server or origin_tool or origin_resource:
            source = f"'{origin_server}' sunucusu" if origin_server else "Önceki bir araç çağrısı"
            if origin_tool:
                source += f" '{origin_tool}' aracını kullandı"
            resource = f" ve '{origin_resource}' kaynağına erişti" if origin_resource else ""
            why_stopped += f" Taint kaynağı: {source}{resource}."
            if provenance_reason:
                why_stopped += f" Kaynak açıklaması: {provenance_reason}"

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

        labels = {
            "url": "Hedef URL",
            "path": "Dosya Yolu",
            "binary": "Kabuk İkilisi",
            "chaining": "Zincirleme Durumu",
            "server": "Sunucu Adı",
        }
    else:
        if is_drift:
            what_it_wants = (
                f"Wants to run the pending call using the changed schema of '{tool_name}'"
            )
        elif is_shell:
            what_it_wants = (
                f"Wants to run the shell command '{binary or tool_name}' on the system"
            )
        elif is_network and url:
            action = "send data to" if is_send_action else "access"
            what_it_wants = f"Attempting to {action} external host '{hostname}'"
        elif is_network:
            what_it_wants = f"Wants to communicate using external network tool '{tool_name}'"
        elif is_file_write and file_path:
            what_it_wants = f"Wants to write to local file '{file_path}'"
        elif file_path:
            what_it_wants = f"Wants to access local file '{file_path}'"
        else:
            what_it_wants = f"Wants to run tool '{tool_name}'"

        if is_drift:
            why_stopped = "The tool description or parameter schema changed from the pinned version."
        elif "protected" in reason.lower():
            why_stopped = "The operation targets a file or path protected by IntentGuard."
        elif "sensitive" in reason.lower() or command.get("sensitive_paths"):
            why_stopped = "Stopped because the operation accesses a sensitive file."
        elif command.get("plain_reason"):
            why_stopped = (
                f"Shell command flagged by security policy: {command['plain_reason']}"
            )
        elif is_network:
            why_stopped = "External network access requires user approval under the active security policy."
        else:
            why_stopped = "This action requires user approval under the active security policy."
        if taint_state != "CLEAN":
            why_stopped = f"Session is in {taint_state} state. {why_stopped}"
        if origin_server or origin_tool or origin_resource:
            source = f"server '{origin_server}'" if origin_server else "A previous tool call"
            if origin_tool:
                source += f" used tool '{origin_tool}'"
            resource = f" and accessed '{origin_resource}'" if origin_resource else ""
            why_stopped += f" Taint origin: {source}{resource}."
            if provenance_reason:
                why_stopped += f" Origin detail: {provenance_reason}"

        if is_drift:
            impact_summary = (
                "Approve & Re-pin pins the new schema and allows only the pending call to continue."
            )
        elif "DECLASSIFY" in available:
            impact_summary = (
                "Approve Once allows only this call; Approve & Declassify resets session taint to CLEAN."
            )
        elif taint_state == "SECRET_TAINT":
            impact_summary = (
                "Approve Once allows only this call; the session remains SECRET_TAINT."
            )
        else:
            impact_summary = "Approve Once allows only this call; session state does not change."

        labels = {
            "url": "Target URL",
            "path": "File Path",
            "binary": "Shell Binary",
            "chaining": "Chaining",
            "server": "Server Name",
        }

    highlighted: list[dict[str, str]] = []
    if url:
        highlighted.append({"label": labels["url"], "value": url})
    highlighted.extend({"label": labels["path"], "value": path} for path in file_paths[:5])
    if binary:
        highlighted.append({"label": labels["binary"], "value": binary})
    if "has_chaining" in command:
        highlighted.append(
            {"label": labels["chaining"], "value": str(bool(command["has_chaining"]))}
        )
    highlighted.append({"label": labels["server"], "value": server_name})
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
