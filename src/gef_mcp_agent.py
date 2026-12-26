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

import gdb as _gdb_module

# GEF is resolved by the loader: it may be an imported module or, when a human
# loaded it with `source gef.py`, the __main__ namespace.
loader.register(_gdb_module)
