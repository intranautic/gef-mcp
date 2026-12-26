"""Legacy build entry point so ``pip install .`` works with setuptools.

All metadata lives in ``pyproject.toml``; this file exists because pip and
older tooling still reach for setup.py. It also installs the agent shim
(``gef_mcp_agent.py``) as a top-level module, since that file is loaded by GDB
via ``source`` and must be on disk, not inside a package directory.
"""

from setuptools import setup

setup()
