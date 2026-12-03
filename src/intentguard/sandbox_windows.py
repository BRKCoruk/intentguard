"""Windows AppContainer and Job Object process sandboxing via Win32 ctypes."""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import subprocess
import sys
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any

_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

# Win32 constants
_SE_FILE_OBJECT = 1
_DACL_SECURITY_INFORMATION = 0x00000004
_UNPROTECTED_DACL_SECURITY_INFORMATION = 0x20000000
_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
_SE_DACL_PROTECTED = 0x1000
_GRANT_ACCESS = 1
_DENY_ACCESS = 3
_REVOKE_ACCESS = 4
_NO_INHERITANCE = 0
_OBJECT_INHERIT_ACE = 0x1
_CONTAINER_INHERIT_ACE = 0x2
_INHERITED_ACE = 0x10
_SUB_CONTAINERS_AND_OBJECTS_INHERIT = _OBJECT_INHERIT_ACE | _CONTAINER_INHERIT_ACE

_ACL_REVISION = 2
_ACL_SIZE_INFORMATION_CLASS = 2
_ACCESS_ALLOWED_ACE_TYPE = 0
_ACCESS_DENIED_ACE_TYPE = 1
_MAXDWORD = 0xFFFFFFFF

_SID_ALL_APPLICATION_PACKAGES = "S-1-15-2-1"
_SID_ALL_RESTRICTED_APPLICATION_PACKAGES = "S-1-15-2-2"

_FILE_GENERIC_READ_EXECUTE = 0x001200A9
_FILE_ALL_ACCESS = 0x001F01FF
_SE_GROUP_ENABLED = 0x00000004

_STD_INPUT_HANDLE = -10
_STD_OUTPUT_HANDLE = -11
_STD_ERROR_HANDLE = -12
_HANDLE_FLAG_INHERIT = 0x00000001
_FILE_TYPE_UNKNOWN = 0

_CREATE_SUSPENDED = 0x00000004
_CREATE_UNICODE_ENVIRONMENT = 0x00000400
_EXTENDED_STARTUPINFO_PRESENT = 0x00080000
_STARTF_USESTDHANDLES = 0x00000100

_PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
_PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009

_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_INFINITE = 0xFFFFFFFF

_SC_MANAGER_CONNECT = 0x0001
_SERVICE_QUERY_STATUS = 0x0004
_SERVICE_RUNNING = 0x0004

_CAPABILITY_INTERNET_CLIENT = "S-1-15-3-1"
_CAPABILITY_PRIVATE_NETWORK = "S-1-15-3-3"


def collect_windows_runtime_ro_paths(
    command: Sequence[str], *, workspace_real: str
) -> list[str]:
    """Return narrow Windows runtime/venv directories needed read-only by child."""
    candidates: list[str] = []
    if command:
        abs_exec = os.path.abspath(command[0])
        exec_dir = os.path.dirname(abs_exec)
        exec_parent = os.path.dirname(exec_dir)
        if exec_dir:
            candidates.append(exec_dir)
        if (
            exec_dir
            and os.path.basename(exec_dir).lower() in {"scripts", "bin"}
            and (
                os.path.isfile(os.path.join(exec_parent, "pyvenv.cfg"))
                or any(
                    os.path.isdir(os.path.join(exec_parent, sub))
                    for sub in ("Lib", "lib", "node_modules")
                )
            )
        ):
            candidates.append(exec_parent)
        real_exec_dir = os.path.dirname(os.path.realpath(abs_exec))
        if real_exec_dir:
            candidates.append(real_exec_dir)

    candidates.extend([sys.prefix, sys.base_prefix])

    selected: list[str] = []
    seen: set[str] = set()
    ws_norm = os.path.normcase(os.path.abspath(workspace_real))
    for raw in candidates:
        if not raw:
            continue
        resolved = os.path.realpath(raw)
        norm = os.path.normcase(resolved)
        if norm in seen or not os.path.exists(resolved):
            continue
        drive, tail = os.path.splitdrive(norm)
        if tail in {"\\", "/", ""} or (not drive and norm == "/"):
            continue
        try:
            common = os.path.commonpath([norm, ws_norm])
        except ValueError:
            common = ""
        if common in {norm, ws_norm}:
            continue
        seen.add(norm)
        selected.append(resolved)
    return selected


def probe_appcontainer_available() -> tuple[bool, str]:
    """Verify that Windows AppContainer profile creation works without admin rights."""
    if sys.platform != "win32":
        return False, "Windows AppContainer is only available on Windows."

    userenv, advapi32, _ = _load_win32_libs()
    profile_name = f"IntentGuard.Probe.{uuid.uuid4().hex[:12]}"
    sid = ctypes.c_void_p()
    try:
        hr = userenv.CreateAppContainerProfile(
            profile_name,
            "IntentGuard Sandbox Probe",
            "Verify Windows AppContainer profile creation",
            None,
            0,
            ctypes.byref(sid),
        )
        if hr != 0 or not sid.value:
            return False, f"CreateAppContainerProfile returned HRESULT 0x{hr & 0xFFFFFFFF:08x}."
        return True, ""
    except OSError as error:
        return False, str(error)
    finally:
        if sid.value:
            advapi32.FreeSid(sid.value)
        userenv.DeleteAppContainerProfile(profile_name)


class _ServiceStatus(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", ctypes.c_uint32),
        ("dwCurrentState", ctypes.c_uint32),
        ("dwControlsAccepted", ctypes.c_uint32),
        ("dwWin32ExitCode", ctypes.c_uint32),
        ("dwServiceSpecificExitCode", ctypes.c_uint32),
        ("dwCheckPoint", ctypes.c_uint32),
        ("dwWaitHint", ctypes.c_uint32),
    ]


def probe_windows_firewall_service() -> tuple[bool, str]:
    """Check read-only whether Windows Defender Firewall (MpsSvc) is running."""
    if sys.platform != "win32":
        return (
            False,
            "Windows Defender Firewall (MpsSvc) check is only available on Windows.",
        )

    try:
        win_dll_cls = vars(ctypes)["WinDLL"]
        advapi32 = win_dll_cls("advapi32", use_last_error=True)
        advapi32.OpenSCManagerW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_uint32,
        ]
        advapi32.OpenSCManagerW.restype = ctypes.c_void_p
        advapi32.OpenServiceW.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.c_uint32,
        ]
        advapi32.OpenServiceW.restype = ctypes.c_void_p
        advapi32.QueryServiceStatus.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_ServiceStatus),
        ]
        advapi32.QueryServiceStatus.restype = ctypes.c_int
        advapi32.CloseServiceHandle.argtypes = [ctypes.c_void_p]
        advapi32.CloseServiceHandle.restype = ctypes.c_int
    except OSError as error:
        return False, str(error)

    scm_handle: int | None = None
    svc_handle: int | None = None
    try:
        raw_scm = advapi32.OpenSCManagerW(None, None, _SC_MANAGER_CONNECT)
        if not raw_scm:
            return False, f"OpenSCManagerW failed (Win32 error {_win32_last_error()})."
        scm_handle = int(raw_scm)

        raw_svc = advapi32.OpenServiceW(
            ctypes.c_void_p(scm_handle), "MpsSvc", _SERVICE_QUERY_STATUS
        )
        if not raw_svc:
            return (
                False,
                f"OpenServiceW('MpsSvc') failed (Win32 error {_win32_last_error()}).",
            )
        svc_handle = int(raw_svc)

        status = _ServiceStatus()
        if not advapi32.QueryServiceStatus(
            ctypes.c_void_p(svc_handle), ctypes.byref(status)
        ):
            return (
                False,
                f"QueryServiceStatus('MpsSvc') failed (Win32 error {_win32_last_error()}).",
            )
        if int(status.dwCurrentState) != _SERVICE_RUNNING:
            return (
                False,
                f"MpsSvc service state is {int(status.dwCurrentState)} (not running).",
            )
        return True, ""
    except OSError as error:
        return False, str(error)
    finally:
        if svc_handle is not None:
            advapi32.CloseServiceHandle(ctypes.c_void_p(svc_handle))
        if scm_handle is not None:
            advapi32.CloseServiceHandle(ctypes.c_void_p(scm_handle))


def _load_win32_libs() -> tuple[Any, Any, Any]:
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        raise RuntimeError("Win32 ctypes.windll is unavailable on this platform.")
    userenv = windll.userenv
    win_dll_cls = vars(ctypes)["WinDLL"]
    advapi32 = win_dll_cls("advapi32", use_last_error=True)
    kernel32 = win_dll_cls("kernel32", use_last_error=True)

    userenv.CreateAppContainerProfile.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    userenv.CreateAppContainerProfile.restype = ctypes.c_long

    userenv.DeleteAppContainerProfile.argtypes = [ctypes.c_wchar_p]
    userenv.DeleteAppContainerProfile.restype = ctypes.c_long

    advapi32.FreeSid.argtypes = [ctypes.c_void_p]
    advapi32.FreeSid.restype = ctypes.c_void_p

    advapi32.ConvertStringSidToSidW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.ConvertStringSidToSidW.restype = ctypes.c_int

    advapi32.GetNamedSecurityInfoW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_int,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetNamedSecurityInfoW.restype = ctypes.c_uint32

    advapi32.SetNamedSecurityInfoW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_int,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    advapi32.SetNamedSecurityInfoW.restype = ctypes.c_uint32

    advapi32.GetAclInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_int,
    ]
    advapi32.GetAclInformation.restype = ctypes.c_int

    advapi32.GetAce.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetAce.restype = ctypes.c_int

    advapi32.InitializeAcl.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
    ]
    advapi32.InitializeAcl.restype = ctypes.c_int

    advapi32.AddAce.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    advapi32.AddAce.restype = ctypes.c_int

    advapi32.AddAccessDeniedAceEx.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    advapi32.AddAccessDeniedAceEx.restype = ctypes.c_int

    advapi32.AddAccessAllowedAceEx.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    advapi32.AddAccessAllowedAceEx.restype = ctypes.c_int

    advapi32.GetLengthSid.argtypes = [ctypes.c_void_p]
    advapi32.GetLengthSid.restype = ctypes.c_uint32

    advapi32.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    advapi32.EqualSid.restype = ctypes.c_int

    advapi32.GetSecurityDescriptorControl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint16),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    advapi32.GetSecurityDescriptorControl.restype = ctypes.c_int

    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    return userenv, advapi32, kernel32


class _SidAndAttributes(ctypes.Structure):
    _fields_ = [
        ("Sid", ctypes.c_void_p),
        ("Attributes", ctypes.c_uint32),
    ]


class _SecurityCapabilities(ctypes.Structure):
    _fields_ = [
        ("AppContainerSid", ctypes.c_void_p),
        ("Capabilities", ctypes.POINTER(_SidAndAttributes)),
        ("CapabilityCount", ctypes.c_uint32),
        ("Reserved", ctypes.c_uint32),
    ]


class _AclSizeInformation(ctypes.Structure):
    _fields_ = [
        ("AceCount", ctypes.c_uint32),
        ("AclBytesInUse", ctypes.c_uint32),
        ("AclBytesFree", ctypes.c_uint32),
    ]


class _AceHeader(ctypes.Structure):
    _fields_ = [
        ("AceType", ctypes.c_uint8),
        ("AceFlags", ctypes.c_uint8),
        ("AceSize", ctypes.c_uint16),
    ]


class _StartupInfoW(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("lpReserved", ctypes.c_wchar_p),
        ("lpDesktop", ctypes.c_wchar_p),
        ("lpTitle", ctypes.c_wchar_p),
        ("dwX", ctypes.c_uint32),
        ("dwY", ctypes.c_uint32),
        ("dwXSize", ctypes.c_uint32),
        ("dwYSize", ctypes.c_uint32),
        ("dwXCountChars", ctypes.c_uint32),
        ("dwYCountChars", ctypes.c_uint32),
        ("dwFillAttribute", ctypes.c_uint32),
        ("dwFlags", ctypes.c_uint32),
        ("wShowWindow", ctypes.c_uint16),
        ("cbReserved2", ctypes.c_uint16),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", ctypes.c_void_p),
        ("hStdOutput", ctypes.c_void_p),
        ("hStdError", ctypes.c_void_p),
    ]


class _StartupInfoExW(ctypes.Structure):
    _fields_ = [
        ("StartupInfo", _StartupInfoW),
        ("lpAttributeList", ctypes.c_void_p),
    ]


class _ProcessInformation(ctypes.Structure):
    _fields_ = [
        ("hProcess", ctypes.c_void_p),
        ("hThread", ctypes.c_void_p),
        ("dwProcessId", ctypes.c_uint32),
        ("dwThreadId", ctypes.c_uint32),
    ]


class _JobObjectBasicLimitInformation(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _IoCounters(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JobObjectExtendedLimitInformation(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JobObjectBasicLimitInformation),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


def _win32_last_error(default: int = 1) -> int:
    fn = vars(ctypes).get("get_last_error")
    if callable(fn):
        return int(fn() or default)
    return default


def _set_sid_acl(
    advapi32: Any,
    kernel32: Any,
    path_str: str,
    sid_ptr: int,
    *,
    access_mode: int,
    permissions: int,
) -> int:
    """Apply or revoke an explicit canonical DACL ACE for sid_ptr on path_str."""
    p_old_dacl = ctypes.c_void_p()
    p_sd = ctypes.c_void_p()
    try:
        err = advapi32.GetNamedSecurityInfoW(
            path_str,
            _SE_FILE_OBJECT,
            _DACL_SECURITY_INFORMATION,
            None,
            None,
            ctypes.byref(p_old_dacl),
            None,
            ctypes.byref(p_sd),
        )
        if err != 0:
            return int(err)

        kept_denies: list[tuple[int, int]] = []
        kept_others: list[tuple[int, int]] = []
        if p_old_dacl.value:
            acl_info = _AclSizeInformation()
            if not advapi32.GetAclInformation(
                p_old_dacl.value,
                ctypes.byref(acl_info),
                ctypes.sizeof(acl_info),
                _ACL_SIZE_INFORMATION_CLASS,
            ):
                return _win32_last_error()
            for idx in range(acl_info.AceCount):
                ace_ptr = ctypes.c_void_p()
                if not advapi32.GetAce(p_old_dacl.value, idx, ctypes.byref(ace_ptr)):
                    return _win32_last_error()
                ace_val = int(ace_ptr.value or 0)
                header = _AceHeader.from_address(ace_val)
                if header.AceFlags & _INHERITED_ACE:
                    continue
                if header.AceType in {
                    _ACCESS_ALLOWED_ACE_TYPE,
                    _ACCESS_DENIED_ACE_TYPE,
                } and advapi32.EqualSid(ace_val + 8, sid_ptr):
                    continue
                if header.AceType == _ACCESS_DENIED_ACE_TYPE:
                    kept_denies.append((ace_val, int(header.AceSize)))
                else:
                    kept_others.append((ace_val, int(header.AceSize)))

        sid_len = int(advapi32.GetLengthSid(sid_ptr))
        raw_acl_size = (
            8
            + sum(sz for _, sz in kept_denies)
            + sum(sz for _, sz in kept_others)
            + (12 + sid_len if access_mode in {_GRANT_ACCESS, _DENY_ACCESS} else 0)
            + 64
        )
        new_acl_size = (raw_acl_size + 3) & ~3
        acl_buf = (ctypes.c_byte * new_acl_size)()
        acl_ptr = ctypes.cast(acl_buf, ctypes.c_void_p)
        if not advapi32.InitializeAcl(acl_ptr, new_acl_size, _ACL_REVISION):
            return _win32_last_error()

        inheritance = (
            _NO_INHERITANCE
            if access_mode == _REVOKE_ACCESS or not os.path.isdir(path_str)
            else _SUB_CONTAINERS_AND_OBJECTS_INHERIT
        )
        if access_mode == _DENY_ACCESS and not advapi32.AddAccessDeniedAceEx(
            acl_ptr, _ACL_REVISION, inheritance, permissions, sid_ptr
        ):
            return _win32_last_error()

        for ace_val, ace_size in kept_denies:
            if not advapi32.AddAce(
                acl_ptr, _ACL_REVISION, _MAXDWORD, ace_val, ace_size
            ):
                return _win32_last_error()

        for ace_val, ace_size in kept_others:
            if not advapi32.AddAce(
                acl_ptr, _ACL_REVISION, _MAXDWORD, ace_val, ace_size
            ):
                return _win32_last_error()

        if access_mode == _GRANT_ACCESS and not advapi32.AddAccessAllowedAceEx(
            acl_ptr, _ACL_REVISION, inheritance, permissions, sid_ptr
        ):
            return _win32_last_error()

        err = advapi32.SetNamedSecurityInfoW(
            path_str,
            _SE_FILE_OBJECT,
            _DACL_SECURITY_INFORMATION,
            None,
            None,
            acl_ptr,
            None,
        )
        return int(err)
    finally:
        if p_sd.value:
            kernel32.LocalFree(p_sd.value)


def _build_acl_from_ace_bytes(
    advapi32: Any,
    aces: list[bytes],
    *,
    extra_bytes: int = 0,
) -> tuple[ctypes.Array[ctypes.c_byte], ctypes.c_void_p] | None:
    """Allocate and initialize an ACL buffer containing the supplied raw ACE blobs."""
    raw_acl_size = 8 + sum(len(ace) for ace in aces) + extra_bytes + 64
    new_acl_size = (raw_acl_size + 3) & ~3
    acl_buf = (ctypes.c_byte * new_acl_size)()
    acl_ptr = ctypes.cast(acl_buf, ctypes.c_void_p)
    if not advapi32.InitializeAcl(acl_ptr, new_acl_size, _ACL_REVISION):
        return None
    for ace_blob in aces:
        ace_buf = ctypes.create_string_buffer(ace_blob, len(ace_blob))
        if not advapi32.AddAce(
            acl_ptr,
            _ACL_REVISION,
            _MAXDWORD,
            ctypes.cast(ace_buf, ctypes.c_void_p),
            len(ace_blob),
        ):
            return None
    return acl_buf, acl_ptr


def _protect_deny_path_acl(
    advapi32: Any,
    kernel32: Any,
    path_str: str,
    appcontainer_sid_ptr: int,
    blocked_sids: tuple[int, ...],
) -> tuple[int, bool, list[bytes]]:
    """Break DACL inheritance on path_str and strip AppContainer ACEs.

    Returns `(win32_error, was_protected, original_explicit_aces)` so the caller
    can restore the exact pre-existing protection flag and explicit ACEs on exit.
    """
    p_old_dacl = ctypes.c_void_p()
    p_sd = ctypes.c_void_p()
    try:
        err = advapi32.GetNamedSecurityInfoW(
            path_str,
            _SE_FILE_OBJECT,
            _DACL_SECURITY_INFORMATION,
            None,
            None,
            ctypes.byref(p_old_dacl),
            None,
            ctypes.byref(p_sd),
        )
        if err != 0:
            return int(err), False, []

        control = ctypes.c_uint16(0)
        revision = ctypes.c_uint32(0)
        if not advapi32.GetSecurityDescriptorControl(
            p_sd.value, ctypes.byref(control), ctypes.byref(revision)
        ):
            return _win32_last_error(), False, []
        was_protected = bool(control.value & _SE_DACL_PROTECTED)

        original_explicit_aces: list[bytes] = []
        kept_denies: list[bytes] = []
        kept_others: list[bytes] = []
        if p_old_dacl.value:
            acl_info = _AclSizeInformation()
            if not advapi32.GetAclInformation(
                p_old_dacl.value,
                ctypes.byref(acl_info),
                ctypes.sizeof(acl_info),
                _ACL_SIZE_INFORMATION_CLASS,
            ):
                return _win32_last_error(), was_protected, []

            for idx in range(acl_info.AceCount):
                ace_ptr = ctypes.c_void_p()
                if not advapi32.GetAce(p_old_dacl.value, idx, ctypes.byref(ace_ptr)):
                    return _win32_last_error(), was_protected, []
                ace_val = int(ace_ptr.value or 0)
                header = _AceHeader.from_address(ace_val)
                raw = bytearray(ctypes.string_at(ace_val, int(header.AceSize)))
                is_appcontainer_ace = header.AceType in {
                    _ACCESS_ALLOWED_ACE_TYPE,
                    _ACCESS_DENIED_ACE_TYPE,
                } and bool(advapi32.EqualSid(ace_val + 8, appcontainer_sid_ptr))
                if not (header.AceFlags & _INHERITED_ACE) and not is_appcontainer_ace:
                    original_explicit_aces.append(bytes(raw))

                if header.AceType in {
                    _ACCESS_ALLOWED_ACE_TYPE,
                    _ACCESS_DENIED_ACE_TYPE,
                } and any(
                    advapi32.EqualSid(ace_val + 8, bsid) for bsid in blocked_sids
                ):
                    continue

                raw[1] &= ~_INHERITED_ACE
                if header.AceType == _ACCESS_DENIED_ACE_TYPE:
                    kept_denies.append(bytes(raw))
                else:
                    kept_others.append(bytes(raw))

        built = _build_acl_from_ace_bytes(advapi32, kept_denies + kept_others)
        if built is None:
            return _win32_last_error(), was_protected, original_explicit_aces
        _acl_buf, acl_ptr = built

        err = advapi32.SetNamedSecurityInfoW(
            path_str,
            _SE_FILE_OBJECT,
            _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            acl_ptr,
            None,
        )
        return int(err), was_protected, original_explicit_aces
    finally:
        if p_sd.value:
            kernel32.LocalFree(p_sd.value)


def _restore_deny_path_acl(
    advapi32: Any,
    path_str: str,
    *,
    was_protected: bool,
    original_explicit_aces: list[bytes],
) -> int:
    """Restore original DACL inheritance and explicit ACEs on a protected deny_path."""
    denies = [
        ace for ace in original_explicit_aces if ace[0] == _ACCESS_DENIED_ACE_TYPE
    ]
    others = [
        ace for ace in original_explicit_aces if ace[0] != _ACCESS_DENIED_ACE_TYPE
    ]
    built = _build_acl_from_ace_bytes(advapi32, denies + others)
    if built is None:
        return _win32_last_error()
    _acl_buf, acl_ptr = built
    sec_info = _DACL_SECURITY_INFORMATION | (
        _PROTECTED_DACL_SECURITY_INFORMATION
        if was_protected
        else _UNPROTECTED_DACL_SECURITY_INFORMATION
    )
    return int(
        advapi32.SetNamedSecurityInfoW(
            path_str,
            _SE_FILE_OBJECT,
            sec_info,
            None,
            None,
            acl_ptr,
            None,
        )
    )


def _create_unicode_env_block(env_map: dict[str, str]) -> ctypes.Array[ctypes.c_wchar]:
    entries = [f"{k}={v}" for k, v in sorted(env_map.items()) if "=" not in k]
    block = "\0".join(entries) + "\0\0"
    return ctypes.create_unicode_buffer(block, len(block))


def _inheritable_std_handles(kernel32: Any) -> tuple[list[int], dict[int, int]]:
    std_handles: dict[int, int] = {}
    unique_handles: list[int] = []
    seen: set[int] = set()
    for std_id in (_STD_INPUT_HANDLE, _STD_OUTPUT_HANDLE, _STD_ERROR_HANDLE):
        raw = kernel32.GetStdHandle(std_id)
        if not raw or raw == _INVALID_HANDLE_VALUE:
            std_handles[std_id] = 0
            continue
        handle_val = int(raw)
        if kernel32.GetFileType(ctypes.c_void_p(handle_val)) == _FILE_TYPE_UNKNOWN:
            std_handles[std_id] = 0
            continue
        if not kernel32.SetHandleInformation(
            ctypes.c_void_p(handle_val), _HANDLE_FLAG_INHERIT, _HANDLE_FLAG_INHERIT
        ):
            std_handles[std_id] = 0
            continue
        std_handles[std_id] = handle_val
        if handle_val not in seen:
            seen.add(handle_val)
            unique_handles.append(handle_val)
    return unique_handles, std_handles


def run_appcontainer_spec(spec_path: Path) -> int:
    """Execute a child command inside an ephemeral Windows AppContainer + Job Object."""
    if sys.platform != "win32":
        raise RuntimeError("Windows AppContainer runner can only execute on Windows.")

    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    command: list[str] = [str(item) for item in spec["command"]]
    cwd: str = str(spec["cwd"])
    no_network: bool = bool(spec.get("no_network", False))
    rw_paths: list[str] = [str(p) for p in spec.get("rw_paths", ())]
    ro_paths: list[str] = [str(p) for p in spec.get("ro_paths", ())]
    explicit_ro_paths: set[str] = {
        os.path.normcase(str(p)) for p in spec.get("explicit_ro_paths", ())
    }
    deny_paths: list[str] = [str(p) for p in spec.get("deny_paths", ())]
    child_env: dict[str, str] = {
        str(k): str(v) for k, v in dict(spec.get("child_env", {})).items()
    }

    userenv, advapi32, kernel32 = _load_win32_libs()
    kernel32.GetStdHandle.argtypes = [ctypes.c_int32]
    kernel32.GetStdHandle.restype = ctypes.c_void_p
    kernel32.GetFileType.argtypes = [ctypes.c_void_p]
    kernel32.GetFileType.restype = ctypes.c_uint32
    kernel32.SetHandleInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
    ]
    kernel32.SetHandleInformation.restype = ctypes.c_int
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    kernel32.CreateJobObjectW.restype = ctypes.c_void_p
    kernel32.SetInformationJobObject.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        ctypes.c_uint32,
    ]
    kernel32.SetInformationJobObject.restype = ctypes.c_int
    kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    kernel32.AssignProcessToJobObject.restype = ctypes.c_int
    kernel32.InitializeProcThreadAttributeList.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.InitializeProcThreadAttributeList.restype = ctypes.c_int
    kernel32.UpdateProcThreadAttribute.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    kernel32.UpdateProcThreadAttribute.restype = ctypes.c_int
    kernel32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
    kernel32.DeleteProcThreadAttributeList.restype = None
    kernel32.CreateProcessW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_wchar_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    kernel32.CreateProcessW.restype = ctypes.c_int
    kernel32.ResumeThread.argtypes = [ctypes.c_void_p]
    kernel32.ResumeThread.restype = ctypes.c_uint32
    kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    kernel32.WaitForSingleObject.restype = ctypes.c_uint32
    kernel32.GetExitCodeProcess.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    kernel32.GetExitCodeProcess.restype = ctypes.c_int
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int

    profile_name = f"IntentGuard.Sandbox.{uuid.uuid4().hex[:16]}"
    appcontainer_sid = ctypes.c_void_p()
    capability_sids: list[int] = []
    acl_touched_paths: list[str] = []
    deny_restores: list[tuple[str, bool, list[bytes]]] = []
    job_handle: int | None = None
    attr_list_initialized = False
    attr_list_buf: ctypes.Array[ctypes.c_byte] | None = None
    process_info = _ProcessInformation()

    try:
        hr = userenv.CreateAppContainerProfile(
            profile_name,
            "IntentGuard MCP Sandbox",
            "Isolated AppContainer sandbox for IntentGuard wrapped MCP server",
            None,
            0,
            ctypes.byref(appcontainer_sid),
        )
        if hr != 0 or not appcontainer_sid.value:
            raise OSError(
                f"CreateAppContainerProfile failed with HRESULT 0x{hr & 0xFFFFFFFF:08x}."
            )
        sid_val = int(appcontainer_sid.value)

        for path_str in rw_paths:
            if not os.path.exists(path_str) or os.path.islink(path_str):
                continue
            err = _set_sid_acl(
                advapi32,
                kernel32,
                path_str,
                sid_val,
                access_mode=_GRANT_ACCESS,
                permissions=_FILE_ALL_ACCESS,
            )
            if err != 0:
                raise OSError(
                    f"Failed to grant AppContainer RW ACL on {path_str!r} (Win32 error {err})."
                )
            acl_touched_paths.append(path_str)

        for path_str in ro_paths:
            if not os.path.exists(path_str) or os.path.islink(path_str):
                continue
            err = _set_sid_acl(
                advapi32,
                kernel32,
                path_str,
                sid_val,
                access_mode=_GRANT_ACCESS,
                permissions=_FILE_GENERIC_READ_EXECUTE,
            )
            if err == 0:
                acl_touched_paths.append(path_str)
            elif os.path.normcase(path_str) in explicit_ro_paths or err != 5:
                raise OSError(
                    f"Failed to grant AppContainer RO ACL on {path_str!r} (Win32 error {err})."
                )

        blocked_sids: list[int] = [sid_val]
        for well_known_sid in (
            _SID_ALL_APPLICATION_PACKAGES,
            _SID_ALL_RESTRICTED_APPLICATION_PACKAGES,
        ):
            wk_ptr = ctypes.c_void_p()
            if not advapi32.ConvertStringSidToSidW(
                well_known_sid, ctypes.byref(wk_ptr)
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            wk_val = int(wk_ptr.value)
            capability_sids.append(wk_val)
            blocked_sids.append(wk_val)

        seen_deny_paths: set[str] = set()
        for path_str in deny_paths:
            norm = os.path.normcase(path_str)
            if norm in seen_deny_paths or not os.path.exists(path_str):
                continue
            seen_deny_paths.add(norm)
            err, was_protected, original_explicit_aces = _protect_deny_path_acl(
                advapi32,
                kernel32,
                path_str,
                sid_val,
                tuple(blocked_sids),
            )
            if err != 0:
                raise OSError(
                    f"Failed to protect AppContainer DENY ACL on {path_str!r} (Win32 error {err})."
                )
            deny_restores.append((path_str, was_protected, original_explicit_aces))

        sec_caps = _SecurityCapabilities()
        sec_caps.AppContainerSid = sid_val
        sec_caps.Reserved = 0
        caps_array: ctypes.Array[_SidAndAttributes] | None = None
        if no_network:
            sec_caps.CapabilityCount = 0
            sec_caps.Capabilities = None
        else:
            cap_strings = (_CAPABILITY_INTERNET_CLIENT, _CAPABILITY_PRIVATE_NETWORK)
            caps_array = (_SidAndAttributes * len(cap_strings))()
            for idx, sid_str in enumerate(cap_strings):
                cap_ptr = ctypes.c_void_p()
                if not advapi32.ConvertStringSidToSidW(sid_str, ctypes.byref(cap_ptr)):
                    raise ctypes.WinError(ctypes.get_last_error())
                capability_sids.append(int(cap_ptr.value))
                caps_array[idx].Sid = int(cap_ptr.value)
                caps_array[idx].Attributes = _SE_GROUP_ENABLED
            sec_caps.CapabilityCount = len(cap_strings)
            sec_caps.Capabilities = ctypes.cast(
                caps_array, ctypes.POINTER(_SidAndAttributes)
            )

        raw_job = kernel32.CreateJobObjectW(None, None)
        if not raw_job:
            raise ctypes.WinError(ctypes.get_last_error())
        job_handle = int(raw_job)

        job_info = _JobObjectExtendedLimitInformation()
        job_info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel32.SetInformationJobObject(
            ctypes.c_void_p(job_handle),
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(job_info),
            ctypes.sizeof(job_info),
        ):
            raise ctypes.WinError(ctypes.get_last_error())

        unique_handles, std_handles = _inheritable_std_handles(kernel32)
        attr_count = 2 if unique_handles else 1
        attr_size = ctypes.c_size_t(0)
        kernel32.InitializeProcThreadAttributeList(
            None, attr_count, 0, ctypes.byref(attr_size)
        )
        attr_list_buf = (ctypes.c_byte * attr_size.value)()
        if not kernel32.InitializeProcThreadAttributeList(
            ctypes.cast(attr_list_buf, ctypes.c_void_p),
            attr_count,
            0,
            ctypes.byref(attr_size),
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        attr_list_initialized = True

        if not kernel32.UpdateProcThreadAttribute(
            ctypes.cast(attr_list_buf, ctypes.c_void_p),
            0,
            _PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            ctypes.byref(sec_caps),
            ctypes.sizeof(sec_caps),
            None,
            None,
        ):
            raise ctypes.WinError(ctypes.get_last_error())

        handle_array: ctypes.Array[ctypes.c_void_p] | None = None
        if unique_handles:
            handle_array = (ctypes.c_void_p * len(unique_handles))(
                *(ctypes.c_void_p(h) for h in unique_handles)
            )
            if not kernel32.UpdateProcThreadAttribute(
                ctypes.cast(attr_list_buf, ctypes.c_void_p),
                0,
                _PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                ctypes.cast(handle_array, ctypes.c_void_p),
                ctypes.sizeof(handle_array),
                None,
                None,
            ):
                raise ctypes.WinError(ctypes.get_last_error())

        si_ex = _StartupInfoExW()
        si_ex.StartupInfo.cb = ctypes.sizeof(_StartupInfoExW)
        si_ex.lpAttributeList = ctypes.cast(attr_list_buf, ctypes.c_void_p)
        if unique_handles:
            si_ex.StartupInfo.dwFlags = _STARTF_USESTDHANDLES
            si_ex.StartupInfo.hStdInput = std_handles.get(_STD_INPUT_HANDLE) or None
            si_ex.StartupInfo.hStdOutput = std_handles.get(_STD_OUTPUT_HANDLE) or None
            si_ex.StartupInfo.hStdError = std_handles.get(_STD_ERROR_HANDLE) or None

        cmdline_buf = ctypes.create_unicode_buffer(subprocess.list2cmdline(command))
        env_buf = _create_unicode_env_block(child_env)
        creation_flags = (
            _CREATE_SUSPENDED
            | _EXTENDED_STARTUPINFO_PRESENT
            | _CREATE_UNICODE_ENVIRONMENT
        )
        ok = kernel32.CreateProcessW(
            None,
            cmdline_buf,
            None,
            None,
            1 if unique_handles else 0,
            creation_flags,
            ctypes.cast(env_buf, ctypes.c_void_p),
            cwd,
            ctypes.byref(si_ex),
            ctypes.byref(process_info),
        )
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())

        if not kernel32.AssignProcessToJobObject(
            ctypes.c_void_p(job_handle), process_info.hProcess
        ):
            raise ctypes.WinError(ctypes.get_last_error())

        if kernel32.ResumeThread(process_info.hThread) == 0xFFFFFFFF:
            raise ctypes.WinError(ctypes.get_last_error())
        kernel32.CloseHandle(process_info.hThread)
        process_info.hThread = None

        kernel32.WaitForSingleObject(process_info.hProcess, _INFINITE)
        exit_code = ctypes.c_uint32(1)
        kernel32.GetExitCodeProcess(process_info.hProcess, ctypes.byref(exit_code))
        return int(exit_code.value)
    finally:
        if process_info.hThread:
            kernel32.CloseHandle(process_info.hThread)
        if process_info.hProcess:
            kernel32.CloseHandle(process_info.hProcess)
        if attr_list_initialized and attr_list_buf is not None:
            kernel32.DeleteProcThreadAttributeList(
                ctypes.cast(attr_list_buf, ctypes.c_void_p)
            )
        if job_handle is not None:
            kernel32.CloseHandle(ctypes.c_void_p(job_handle))
        if appcontainer_sid.value:
            sid_val = int(appcontainer_sid.value)
            seen_cleanup: set[str] = set()
            for path_str in reversed(acl_touched_paths):
                norm = os.path.normcase(path_str)
                if norm in seen_cleanup:
                    continue
                seen_cleanup.add(norm)
                if os.path.exists(path_str):
                    _set_sid_acl(
                        advapi32,
                        kernel32,
                        path_str,
                        sid_val,
                        access_mode=_REVOKE_ACCESS,
                        permissions=0,
                    )
            for path_str, was_protected, original_explicit_aces in reversed(
                deny_restores
            ):
                if os.path.exists(path_str):
                    _restore_deny_path_acl(
                        advapi32,
                        path_str,
                        was_protected=was_protected,
                        original_explicit_aces=original_explicit_aces,
                    )
            advapi32.FreeSid(sid_val)
        for cap_sid in capability_sids:
            kernel32.LocalFree(cap_sid)
        userenv.DeleteAppContainerProfile(profile_name)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="intentguard.sandbox_windows")
    parser.add_argument("--spec", type=Path, required=True)
    parsed = parser.parse_args(argv)
    try:
        return run_appcontainer_spec(parsed.spec)
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as error:
        sys.stderr.write(f"IntentGuard Windows AppContainer sandbox failed: {error}\n")
        sys.stderr.flush()
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
