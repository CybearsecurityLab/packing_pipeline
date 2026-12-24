"""Shared fixture: wrapper/gui_runner.py importable without a Windows desktop."""

from __future__ import annotations

import importlib
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

ROOT = Path(__file__).resolve().parent.parent
GUI_MODULES = (
    "pyautogui", "pyperclip", "pygetwindow", "win32gui", "win32con", "win32api",
    "win32process", "win32service", "win32event", "win32file", "pywintypes", "winerror", "win32clipboard",
    "win32event", "win32ui", "screeninfo", "pywinauto",
    "pywinauto.application", "pywinauto.keyboard",
)


@pytest.fixture
def gui(monkeypatch):
    for name in GUI_MODULES:
        monkeypatch.setitem(sys.modules, name, MagicMock())
    monkeypatch.syspath_prepend(str(ROOT / "utils"))
    monkeypatch.syspath_prepend(str(ROOT / "wrapper"))
    monkeypatch.setattr("time.sleep", lambda _s: None)
    before = set(sys.modules)
    yield importlib.import_module("gui_runner")
    for name in set(sys.modules) - before:
        del sys.modules[name]
