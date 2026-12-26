"""Source this file inside GDB to load the gef-mcp agent.

    (gdb) source /path/to/src/gef_mcp_agent.py
    (gdb) mcp-serve

Nothing is started until ``mcp-serve`` runs, and GEF is never modified: the
agent registers a plain GDB command and reads GEF only through its public
objects.
"""

import os
import sys

try:
    _here = os.path.dirname(os.path.abspath(__file__))
except NameError:  # sourced through exec(open(...).read()), where __file__ is absent
    _here = None

if _here and _here not in sys.path:
    sys.path.insert(0, _here)

from gef_mcp.agent import loader

try:
    import gef as _gef_module
except Exception:  # GEF is not loaded in this GDB; the agent still works
    _gef_module = None

import gdb as _gdb_module

loader.register(_gdb_module, _gef_module)
