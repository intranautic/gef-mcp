from gef_mcp.server.catalog import Catalog

ENTRIES = [
  {
    "name": "heap chunks",
    "aliases": ["chunks"],
    "category": "05-a. Heap - Glibc",
    "summary": "Show heap chunks.",
    "doc": "Show heap chunks with tcache annotations.",
    "example": "heap chunks",
    "note": "",
    "syntax": "usage: heap chunks",
    "schema": {"type": "object", "properties": {}},
    "preconditions": {
      "requires_running": True,
      "requires_kernel": False,
      "requires_arch_set": True,
      "required_modes": [],
      "excluded_modes": ["kgdb"],
      "required_archs": [],
      "excluded_archs": [],
      "modules": [],
      "timeout": None,
    },
  },
  {
    "name": "checksec",
    "aliases": [],
    "category": "01-a. Debugging Support - Context",
    "summary": "Check binary protections.",
    "doc": "Checksec.",
    "example": "",
    "note": "",
    "syntax": "usage: checksec",
    "schema": {"type": "object", "properties": {}},
    "preconditions": {
      "requires_running": False,
      "requires_kernel": False,
      "requires_arch_set": False,
      "required_modes": [],
      "excluded_modes": [],
      "required_archs": [],
      "excluded_archs": [],
      "modules": [],
      "timeout": None,
    },
  },
  {
    "name": "kwalk rbtree",
    "aliases": [],
    "category": "06-g. Qemu-system/KGDB Cooperation",
    "summary": "Walk a kernel rbtree.",
    "doc": "Walk a kernel rbtree.",
    "example": "",
    "note": "",
    "syntax": "usage: kwalk rbtree",
    "schema": {"type": "object", "properties": {}},
    "preconditions": {
      "requires_running": True,
      "requires_kernel": True,
      "requires_arch_set": False,
      "required_modes": ["qemu-system", "kgdb"],
      "excluded_modes": [],
      "required_archs": [],
      "excluded_archs": [],
      "modules": [],
      "timeout": None,
    },
  },
]


def test_search_ranks_name_matches_first():
  cat = Catalog.from_entries(ENTRIES)
  assert [e.name for e in cat.search("heap chunks")][:1] == ["heap chunks"]
  assert cat.search("protections")[0].name == "checksec"


def test_state_filter_hides_commands_that_cannot_run():
  cat = Catalog.from_entries(ENTRIES)
  stopped = {"running": False, "mode": "userspace", "arch": "x86_64", "kernel": False}
  names = [e.name for e in cat.search("heap", state=stopped)]
  assert "heap chunks" not in names  # needs a running target

  kgdb = {"running": True, "mode": "kgdb", "arch": "x86_64", "kernel": True}
  assert "kwalk rbtree" in [e.name for e in cat.search("rbtree", state=kgdb)]
  assert "heap chunks" not in [
    e.name for e in cat.search("heap", state=kgdb)
  ]  # excluded mode


def test_alias_lookup_and_missing_name():
  cat = Catalog.from_entries(ENTRIES)
  assert cat.get("chunks").name == "heap chunks"
  assert cat.get("nope") is None


def test_kernel_intent_matches_kernel_category_commands():
  cat = Catalog.from_entries(ENTRIES)
  kgdb = {"running": True, "mode": "kgdb", "arch": "x86_64", "kernel": True}
  names = [e.name for e in cat.search("kernel", state=kgdb)]
  assert "kwalk rbtree" in names


def test_search_grouped_explains_unavailable_commands():
  cat = Catalog.from_entries(ENTRIES)
  stopped = {"running": False, "mode": "userspace", "arch": "x86_64", "kernel": False}
  grouped = cat.search_grouped("kernel", state=stopped)
  available = [e.name for e in grouped["available"]]
  unavailable = {e.name: reason for e, reason in grouped["unavailable"]}
  assert "kwalk rbtree" not in available
  assert "kwalk rbtree" in unavailable
  assert "kgdb" in unavailable["kwalk rbtree"]

  grouped = cat.search_grouped("heap", state=stopped)
  unavailable = {e.name: reason for e, reason in grouped["unavailable"]}
  assert "running" in unavailable["heap chunks"]


def test_empty_query_returns_nothing_and_limit_is_respected():
  cat = Catalog.from_entries(ENTRIES)
  assert cat.search("") == []
  assert len(cat.search("a", limit=1)) <= 1
