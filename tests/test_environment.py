"""Validate the WETD development environment."""

import importlib
import sys

import pytest

from wetd import __version__


def test_python_version():
    """Ensure the minimum supported Python version is available."""
    assert sys.version_info >= (3, 12)


def test_package_version():
    """Ensure the research package exposes its version."""
    assert __version__ == "0.1.0"


@pytest.mark.parametrize(
    "module_name",
    ["win32evtlog", "yaml", "psutil"],
)
def test_required_dependencies(module_name):
    """Ensure required dependencies can be imported."""
    assert importlib.import_module(module_name) is not None