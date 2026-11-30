"""AI Wave Studio — NiceGUI application entry point.

Startup ordering
----------------
1. **License gate first.** On every page load the *very first* thing we do is
   `check_local_license()`. If there is no valid, HWID-bound license, we render
   a clean activation screen and `return` *before* any first-run wizard or main
   UI is built. On successful activation we `ui.navigate.reload()`.
2. Only then do we resolve UI language (auto-detect on first launch, persist
   in `settings.json`, provide a header switcher) and render the app.

Run with:  python app.py   (requires `pip install nicegui`)
"""

from __future__ import annotations

import json
import locale
import re
from pathlib import Path

from nicegui import app, ui
from starlette.requests import Request

from video_maker.license_guard import (
    activate_license,
    check_local_license,
    data_dir,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

APP_TITLE = "AI Wave Studio"
PURCHASE_URL = "https://ai-wave-site.mergenmasterf1.workers.dev/"

SUPPORTED_LANGS = ("EN", "ES", "RU")
DEFAULT_LANG = "EN"
SETTINGS_FILE = "settings.json"

# Header switcher labels
_LANG_LABELS = {"EN": "English", "ES": "Español", "RU": "Русский"}


# ---------------------------------------------------------------------------
# Settings persistence (settings.json in the app data directory)
# ---------------------------------------------------------------------------

def _settings_path() -> Path:
    return data_dir() / SETTINGS_FILE


def load_settings() -> dict:
    try:
        data = json.loads(_settings_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def save_settings(settings: dict) -> None:
    try:
        _settings_path().write_text(
            json.dumps(settings, indent=2, ensure_ascii=False), encoding="utf-8"
        )
    except OSError:
        pass


def set_language(lang: str) -> None:
    """Persist chosen UI language and reload so everything re-renders."""
    lang = (lang or "").upper()
    if lang not in SUPPORTED_LANGS:
        lang = DEFAULT_LANG
    settings = load_settings()
    settings["language"] = lang
    save_settings(settings)
    ui.navigate.reload()


# ---------------------------------------------------------------------------
# Language auto-detection (first launch) — RU / ES / EN
# ---------------------------------------------------------------------------

def _norm_lang(value: str | None) -> str | None:
    """Map a locale / Accept-Language token to RU / ES / EN, else None."""
    if not value:
        return None
    # Accept-Language: "es-ES,es;q=0.9,en;q=0.8" -> inspect ordered tokens
    for token in re.split(r"[,;]", value):
        token = token.strip()
        if not token or "=" in token or token == "*":
            continue
        code = re.split(r"[-_]", token.lower())[0]
        if code == "ru":
            return "RU"
        if code == "es":
            return "ES"
        if code == "en":
            return "EN"
    return None


def _system_locale() -> str | None:
    """System locale via locale.getlocale() (and LC env as a backstop)."""
    candidates: list[str] = []
    try:
        loc = locale.getlocale()
        if loc and loc[0]:
            candidates.append(loc[0])
    except Exception:
        pass
    for env in ("LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        v = __import__("os").environ.get(env)
        if v:
            candidates.append(v.split(":")[0].split(".")[0])
    for c in candidates:
        mapped = _norm_lang(c)
        if mapped:
            return mapped
    return None


def detect_language(request: Request | None) -> str:
    """Return saved language, else auto-detect on first launch and persist."""
    settings = load_settings()
    saved = (settings.get("language") or "").upper()
    if saved in SUPPORTED_LANGS:
        return saved  # user already chose / we already saved on first launch

    detected: str | None = None
    # 1) Browser Accept-Language header (web requests)
    if request is not None:
        try:
            detected = _norm_lang(request.headers.get("accept-language"))
        except Exception:
            detected = None
    # 2) System locale via locale.getlocale()
    if detected is None:
        detected = _system_locale()

    lang = detected or DEFAULT_LANG
    settings["language"] = lang
    save_settings(settings)  # persist for next launches
    return lang


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------

def _render_activation() -> None:
    """Clean activation screen. Requires nothing else to be built first."""
    ui.page_title(f"{APP_TITLE} — Активация")
    with ui.column().classes("w-full max-w-md mx-auto items-stretch gap-4 p-8"):
        ui.label("Активация AI Wave Studio").classes("text-2xl font-bold text-center")
        ui.label(
            "Введите лицензионный ключ, чтобы привязать программу к этому ПК."
        ).classes("text-sm text-gray-500 text-center")

        key_input = ui.input(
            label="Лицензионный ключ",
            placeholder="AIW-XXXX-XXXX-XXXX",
        ).classes("w-full")

        status = ui.label("").classes("text-sm text-center")

        async def do_activate() -> None:
            key = (key_input.value or "").strip()
            if not key:
                status.text = "Введите лицензионный ключ."
                status.classes(replace="text-sm text-center text-red-500")
                return
            ok, message, _tier = activate_license(key)
            if ok:
                ui.notify(message, type="positive")
                ui.navigate.reload()  # reload so the gate re-runs and app builds
            else:
                status.text = message
                status.classes(replace="text-sm text-center text-red-500")
                ui.notify(message, type="negative")

        ui.button("Активировать", on_click=do_activate).classes("w-full")
        ui.link("Купить ключ", PURCHASE_URL, new_tab=True).classes(
            "text-sm text-center mx-auto"
        )
        key_input.on("keydown.enter", do_activate)


def _render_main(lang: str, license_info: dict) -> None:
    ui.page_title(APP_TITLE)
    with ui.header().classes("items-center justify-between"):
        ui.label(APP_TITLE).classes("font-bold")
        ui.select(
            {k: _LANG_LABELS[k] for k in SUPPORTED_LANGS},
            value=lang,
            on_change=lambda e: set_language(e.value),
        ).classes("w-32").props("dense borderless")

    ui.label(f"Лицензия: {license_info.get('tier', '')}").classes("text-sm text-gray-500")

    # NOTE: first-run wizard and main UI go here — strictly AFTER the license
    # gate above. On first launch this is where the wizard would be rendered.
    ui.label("Добро пожаловать в AI Wave Studio").classes("text-xl mt-4")


@ui.page("/")
def index(request: Request) -> None:
    # ================= LICENSE GATE — MUST RUN FIRST =================
    # Before any first-run wizard or main UI.
    license_info = check_local_license()
    if not license_info:
        _render_activation()
        return
    # =================================================================

    lang = detect_language(request)  # auto-detect + persist on first launch
    _render_main(lang, license_info)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ in {"__main__", "__mp_main__"}:
    ui.run(title=APP_TITLE, host="127.0.0.1", port=8080, reload=False)
