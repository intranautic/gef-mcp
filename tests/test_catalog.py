from gef_mcp.server.catalog import Catalog, normalize_arch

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
    "name": "angr",
    "aliases": [],
    "category": "01-h. Debugging Support - Emulation",
    "summary": "Use angr to find simple constraints.",
    "doc": "Use angr to find simple constraints.",
    "example": "angr -f 0x400607 -a 0x400613 -s $rdi 30",
    "note": (
      "If the symbolic memory overwrites the stack canary, angr may fail to "
      "find the solution."
    ),
    "syntax": "usage: angr [-h] [-f FIND] [-a AVOID]",
    "schema": {"type": "object", "properties": {}},
    "preconditions": {
      "requires_running": True,
      "requires_kernel": False,
      "requires_arch_set": True,
      "required_modes": [],
      "excluded_modes": [],
      "required_archs": [],
      "excluded_archs": [],
      "modules": [],
      "timeout": None,
    },
  },
  {
    "name": "vmlinux-to-elf-apply",
    "aliases": [],
    "category": "06-e. Qemu-system/KGDB Cooperation - Linux Symbol/Type",
    "summary": "Apply symbols from kallsyms in memory using vmlinux-to-elf.",
    "doc": "",
    "example": "",
    "note": "",
    "syntax": "usage: vmlinux-to-elf-apply",
    "schema": {"type": "object", "properties": {}},
    "preconditions": {
      "requires_running": True,
      "requires_kernel": True,
      "requires_arch_set": False,
      "required_modes": ["qemu-system", "vmware"],
      "excluded_modes": [],
      "required_archs": [],
      "excluded_archs": [],
      "modules": [],
      "timeout": None,
    },
  },
  {
    "name": "ksymaddr-remote-apply",
    "aliases": ["ks-apply"],
    "category": "06-e. Qemu-system/KGDB Cooperation - Linux Symbol/Type",
    "summary": "Apply symbol from kallsyms in memory.",
    "doc": "",
    "example": "",
    "note": "",
    "syntax": "usage: ksymaddr-remote-apply",
    "schema": {"type": "object", "properties": {}},
    "preconditions": {
      "requires_running": True,
      "requires_kernel": True,
      "requires_arch_set": False,
      "required_modes": ["qemu-system", "vmware", "kgdb"],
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


def test_symbolic_execution_intent_surfaces_angr():
  # "symbolic" appears in no scored field of GEF's angr entry (name, alias,
  # category, summary, doc) - only in its note, which _score never reads -
  # so the vocabulary has to map the intent onto the command name.
  cat = Catalog.from_entries(ENTRIES)
  assert "angr" in [e.name for e in cat.search("symbolic")]
  names = [e.name for e in cat.search("symbolic execution path to address")]
  assert "angr" in names
  # the +3.0 name hit must outrank "to"-shaped stopword text matches
  assert names[0] == "angr"


def test_kernel_symbol_intent_surfaces_the_apply_loaders():
  cat = Catalog.from_entries(ENTRIES)
  names = [e.name for e in cat.search("kernel symbols kaslr kallsyms")]
  assert names[:2] == ["vmlinux-to-elf-apply", "ksymaddr-remote-apply"]


def test_module_note_is_attached_only_to_entries_that_need_it():
  cat = Catalog.from_entries(ENTRIES)
  assert "angr" in cat.get("angr").preconditions["module_note"]
  assert "module_note" not in cat.get("checksec").preconditions
  assert "module_note" not in cat.get("vmlinux-to-elf-apply").preconditions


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


def test_empty_query_grouped_result_carries_the_same_keys_as_the_normal_path():
  # the short-circuit used to omit the totals keys, so Tools.search_commands
  # crashed with KeyError('unavailable_total') on an empty query
  cat = Catalog.from_entries(ENTRIES)
  for query in ("", "   "):
    grouped = cat.search_grouped(query)
    assert grouped["available"] == []
    assert grouped["unavailable"] == []
    assert grouped["available_total"] == 0
    assert grouped["unavailable_total"] == 0


X86_ONLY_ENTRY = {
  "name": "fsbase",
  "aliases": [],
  "category": "07-a. Kernel - x86",
  "summary": "Read the fs base register.",
  "doc": "Read the fs base register.",
  "example": "",
  "note": "",
  "syntax": "usage: fsbase",
  "schema": {"type": "object", "properties": {}},
  "preconditions": {
    "requires_running": False,
    "requires_kernel": False,
    "requires_arch_set": False,
    "required_modes": [],
    "excluded_modes": [],
    "required_archs": ["x86_64"],
    "excluded_archs": [],
    "modules": [],
    "timeout": None,
  },
}


def test_normalize_arch_maps_gdb_names_to_gef_tokens():
  assert normalize_arch("i386:x86-64") == "x86_64"
  assert normalize_arch("x86-64") == "x86_64"
  assert normalize_arch("i386") == "x86_32"
  assert normalize_arch("aarch64") == "ARM64"


def test_normalize_arch_passes_known_and_unknown_tokens_through():
  assert normalize_arch("x86_64") == "x86_64"
  assert normalize_arch("mips:isa64") == "mips:isa64"
  assert normalize_arch(None) is None


def test_gdb_kernel_arch_string_satisfies_a_required_arch():
  cat = Catalog.from_entries([X86_ONLY_ENTRY])
  kernel_state = {
    "running": True,
    "mode": "qemu-system",
    "arch": "i386:x86-64",
    "kernel": True,
  }
  assert "fsbase" in [e.name for e in cat.search("fsbase", state=kernel_state)]
  grouped = cat.search_grouped("fsbase", state=kernel_state)
  assert grouped["unavailable"] == []


def test_gdb_kernel_arch_string_is_respected_for_excluded_archs():
  entry = dict(X86_ONLY_ENTRY)
  entry["preconditions"] = {
    **X86_ONLY_ENTRY["preconditions"],
    "required_archs": [],
    "excluded_archs": ["x86_32"],
  }
  cat = Catalog.from_entries([entry])
  state = {"running": True, "mode": "qemu-system", "arch": "i386", "kernel": True}
  grouped = cat.search_grouped("fsbase", state=state)
  assert [e.name for e, _ in grouped["unavailable"]] == ["fsbase"]
  assert grouped["available"] == []
