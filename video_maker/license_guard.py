"""Local license activation & HWID binding for AI Wave Studio.

Honest scope note
-----------------
This module implements *client-side* license checks: a stable hardware id
(HWID), a tamper-evident HMAC-signed token stored in the app data dir, offline
grace, and periodic silent re-validation against the license server. It is a
strong *deterrent* against casual copying and token tampering. It is **not**
unbreakable DRM: anyone with full control of the machine and source can patch
the app. The server (`LICENSE_API_URL`) remains the source of truth; treat the
local token as a cache, not a secret. The embedded HMAC secret below only
guarantees local integrity, it is not a server secret.

No third-party packages are required (Python standard library only).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import platform
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

__all__ = [
    "LICENSE_API_URL",
    "APP_NAME",
    "get_hwid",
    "activate_license",
    "check_local_license",
    "data_dir",
    "license_path",
]

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

APP_NAME = "AI Wave Studio"
APP_DIR_NAME = "AIWaveStudio"

# Endpoint that validates keys and binds them to a HWID.
# Override at runtime with the AI_WAVE_LICENSE_URL environment variable.
_DEFAULT_LICENSE_API_URL = "https://ai-wave-license.mergenmasterf1.workers.dev/activate"
LICENSE_API_URL = os.environ.get("AI_WAVE_LICENSE_URL", _DEFAULT_LICENSE_API_URL)

LICENSE_FILE = "license.json"

# Silent re-validation cadence / offline grace.
ONLINE_RECHECK_SECONDS = 7 * 24 * 60 * 60    # re-check online after 7 days
OFFLINE_GRACE_SECONDS = 14 * 24 * 60 * 60    # allow offline up to 14 days
REQUEST_TIMEOUT = 8                          # seconds

# Local integrity secret for the HMAC token (obfuscation only; NOT a server
# secret). Override with AI_WAVE_LICENSE_SECRET if you like.
_HMAC_SECRET = os.environ.get(
    "AI_WAVE_LICENSE_SECRET", "AIWaveStudio-local-integrity-v1"
).encode("utf-8")

# Error codes returned by the server that we translate into clear messages.
_ERR_INVALID_KEY = "invalid_key"
_ERR_DEVICE_LIMIT = "device_limit_reached"


# ---------------------------------------------------------------------------
# App data directory
# ---------------------------------------------------------------------------

def data_dir() -> Path:
    """Return (and create) the per-user app data directory."""
    override = os.environ.get("AI_WAVE_DATA_DIR")
    if override:
        path = Path(override).expanduser()
    elif sys.platform.startswith("win"):
        base = os.environ.get("APPDATA") or str(Path.home() / "AppData" / "Roaming")
        path = Path(base) / APP_DIR_NAME
    elif sys.platform == "darwin":
        path = Path.home() / "Library" / "Application Support" / APP_DIR_NAME
    else:  # Linux / other Unix
        base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
        path = Path(base) / APP_DIR_NAME.lower()
    path.mkdir(parents=True, exist_ok=True)
    return path


def license_path() -> Path:
    """Path to the local signed license token."""
    return data_dir() / LICENSE_FILE


# ---------------------------------------------------------------------------
# Hardware id (HWID)
# ---------------------------------------------------------------------------

def _linux_machine_id() -> str:
    for candidate in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            value = Path(candidate).read_text(encoding="utf-8").strip()
        except OSError:
            continue
        if value:
            return value
    return ""


def _windows_machine_guid() -> str:
    if not sys.platform.startswith("win"):
        return ""
    # Preferred: registry MachineGuid
    try:
        import winreg  # type: ignore

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography"
        ) as key:
            value, _ = winreg.QueryValueEx(key, "MachineGuid")
            if value:
                return str(value).strip()
    except Exception:
        pass
    # Fallback: wmic csproduct uuid (absent on newer Windows 11; guarded)
    try:
        out = subprocess.check_output(
            ["wmic", "csproduct", "get", "uuid"],
            timeout=REQUEST_TIMEOUT,
            stderr=subprocess.DEVNULL,
        ).decode("utf-8", errors="ignore")
        rows = [r.strip() for r in out.splitlines() if r.strip()]
        rows = [r for r in rows if r.lower() != "uuid" and r not in ("...", "Not present")]
        if rows:
            return rows[0]
    except Exception:
        pass
    return ""


def get_hwid() -> str:
    """Return a stable SHA-256 hash identifying this machine.

    Combines the network node id (`uuid.getnode()`), the OS machine id
    (`/etc/machine-id` on Linux; `MachineGuid` registry value or
    `wmic csproduct get uuid` on Windows), and the platform name. All probes
    are best-effort; missing sources simply contribute nothing.
    """
    parts: list[str] = []

    # Platform name(s)
    parts.append(platform.system() or "")
    parts.append(platform.machine() or "")
    parts.append(platform.node() or "")

    # Network node (MAC) as integer; uuid.getnode() is stable per interface.
    try:
        parts.append(str(uuid.getnode()))
    except Exception:
        parts.append("0")

    # OS machine id
    parts.append(_linux_machine_id())      # Linux
    parts.append(_windows_machine_guid())  # Windows

    raw = "|".join(p.strip() for p in parts if p and p.strip())
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# HMAC-signed local token
# ---------------------------------------------------------------------------

def _canonical(payload: dict) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _sign(payload: dict) -> str:
    return hmac.new(_HMAC_SECRET, _canonical(payload), hashlib.sha256).hexdigest()


def _make_token(payload: dict) -> dict:
    return {"payload": payload, "signature": _sign(payload)}


def _verify_token(token: object) -> dict | None:
    """Return the payload if the token is well-formed and HMAC matches."""
    if not isinstance(token, dict):
        return None
    payload = token.get("payload")
    signature = token.get("signature")
    if not isinstance(payload, dict) or not isinstance(signature, str):
        return None
    expected = _sign(payload)
    if not hmac.compare_digest(signature, expected):
        return None
    return payload


def _save_license(payload: dict) -> None:
    license_path().write_text(
        json.dumps(_make_token(payload), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def _load_license() -> dict | None:
    try:
        token = json.loads(license_path().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return _verify_token(token)


# ---------------------------------------------------------------------------
# Server communication
# ---------------------------------------------------------------------------

def _try_json(raw: str) -> dict | None:
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _send_activation(key: str, hwid: str) -> tuple[bool, dict | None, bool]:
    """POST {"key","hwid"} to the license server.

    Returns (server_ok, response_dict, reachable):
      - server_ok: server responded with {"ok": true, ...}
      - response_dict: parsed JSON body if any
      - reachable: we got an HTTP response (even an error status); False on
        network failure (offline / DNS / timeout).
    """
    body = json.dumps({"key": key, "hwid": hwid}).encode("utf-8")
    request = urllib.request.Request(
        LICENSE_API_URL,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"{APP_DIR_NAME}/license",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        # Server reachable but returned an error status; body may explain why.
        try:
            raw = exc.read().decode("utf-8", errors="replace")
        except Exception:
            raw = ""
        data = _try_json(raw)
        ok = bool(data and data.get("ok") is True)
        return (ok, data, True)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return (False, None, False)

    data = _try_json(raw)
    ok = bool(data and data.get("ok") is True)
    return (ok, data, True)


def _friendly_error(data: dict | None) -> str:
    """Clear message, with explicit handling of invalid_key / device_limit_reached."""
    code = ""
    if isinstance(data, dict):
        code = str(
            data.get("error") or data.get("code") or data.get("reason") or ""
        ).strip().lower()
    server_msg = ""
    if isinstance(data, dict):
        server_msg = str(data.get("message") or "").strip()

    if code == _ERR_INVALID_KEY or code in ("invalid", "not_found", "unknown_key"):
        return "Неверный лицензионный ключ. Проверьте формат AIW-XXXX-XXXX-XXXX."
    if code == _ERR_DEVICE_LIMIT or code in ("device_limit", "hwid_limit", "too_many_devices", "limit_reached"):
        return (
            "Достигнут лимит устройств для этого ключа. "
            "Отвяжите старое устройство или обратитесь в поддержку."
        )
    if server_msg:
        return server_msg
    if code:
        return f"Не удалось активировать лицензию: {code}."
    return "Не удалось активировать лицензию. Проверьте ключ и подключение к интернету."


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def activate_license(key: str) -> tuple[bool, str, str]:
    """Activate a license key bound to this machine's HWID.

    POSTs {"key", "hwid"} to `LICENSE_API_URL`. On `{"ok": true, "tier": ...}`
    stores a locally-signed HMAC token in `license.json` (hwid + key + tier +
    check time). Returns (success, message, tier); `tier` is "" on failure.
    Clear messages are produced for `invalid_key` and `device_limit_reached`.
    """
    key = (key or "").strip()
    if not key:
        return (False, "Введите лицензионный ключ.", "")

    hwid = get_hwid()
    ok, data, reachable = _send_activation(key, hwid)

    if not reachable:
        return (
            False,
            "Не удалось связаться с сервером активации. Проверьте подключение к интернету.",
            "",
        )
    if not ok:
        return (False, _friendly_error(data), "")

    tier = "starter"
    if isinstance(data, dict):
        tier = str(data.get("tier") or data.get("plan") or "starter")
    now = time.time()
    payload = {
        "hwid": hwid,
        "key": key,
        "tier": tier,
        "checked_at": now,        # last successful online verification
        "last_online_check": now,
    }
    try:
        _save_license(payload)
    except OSError as exc:
        return (False, f"Не удалось сохранить лицензию: {exc}", tier)

    return (True, "Активация успешна!", tier)


def check_local_license() -> dict | None:
    """Return the verified local license payload, or None.

    Verifies `license.json` exists, its HMAC signature matches, and the bound
    `hwid` equals the current `get_hwid()`. If more than 7 days passed since
    the last online check and the network is available, silently re-validates
    against the server (refreshing `checked_at`, or invalidating on rejection).
    If offline, allows operation for up to 14 days from the last online check.
    """
    payload = _load_license()
    if not payload:
        return None
    if payload.get("hwid") != get_hwid():
        return None  # moved machine or tampered token
    key = payload.get("key")
    if not key:
        return None

    try:
        checked_at = float(payload.get("checked_at", 0.0))
    except (TypeError, ValueError):
        checked_at = 0.0
    now = time.time()
    age = now - checked_at if checked_at > 0 else OFFLINE_GRACE_SECONDS + 1

    if age < ONLINE_RECHECK_SECONDS:
        return payload

    # --- Silent re-validation after 7 days -------------------------------
    ok, data, reachable = _send_activation(str(key), payload["hwid"])

    if reachable:
        if not ok:
            # Server rejected it (revoked/invalid/device limit) -> invalidate.
            try:
                license_path().unlink(missing_ok=True)
            except OSError:
                pass
            return None
        tier = payload.get("tier", "starter")
        if isinstance(data, dict):
            tier = str(data.get("tier") or data.get("plan") or tier)
        payload.update({
            "tier": tier,
            "checked_at": now,
            "last_online_check": now,
        })
        try:
            _save_license(payload)
        except OSError:
            pass
        return payload

    # Offline: allow up to 14 days from the last successful online check.
    if age <= OFFLINE_GRACE_SECONDS:
        return payload
    return None
