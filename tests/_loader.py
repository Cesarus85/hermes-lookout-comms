"""Test helper loading hermes-proactive-comms cleanly as a package."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
PKG_NAME = "hermes_proactive_comms_pkg"


def load_plugin_package():
    if PKG_NAME in sys.modules:
        return sys.modules[PKG_NAME]
    spec = importlib.util.spec_from_file_location(
        PKG_NAME,
        PLUGIN_ROOT / "__init__.py",
        submodule_search_locations=[str(PLUGIN_ROOT)],
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[PKG_NAME] = module
    spec.loader.exec_module(module)
    return module
