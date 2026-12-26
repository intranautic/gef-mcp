import argparse

from gef_mcp.agent.introspect import build_catalog, parser_to_schema, decode_preconditions


class FakeCommand:
    _cmdline_ = "heap chunks"
    _category_ = "05-a. Heap - Glibc"
    _example_ = "heap chunks\nheap chunks -a 0x1000"
    _note_ = "tcache annotations"
    _aliases_ = ["chunks"]
    __doc__ = "Show heap chunks.\n\nLong body."

    def __init__(self):
        self.parser = argparse.ArgumentParser(prog="heap chunks")
        self.parser.add_argument("location", nargs="?")
        self.parser.add_argument("-a", "--arena-addr", type=int)
        self.parser.add_argument("--no-pager", action="store_true")

    def do_invoke(self, args):
        pass

    do_invoke.gef_decorators = [
        ("Decorator.only_if_gdb_running", ()),
        ("Decorator.exclude_specific_gdb_mode", ("qemu-system", "kgdb")),
        ("Decorator.require_arch_set", ()),
        ("ModuleLoader.load_capstone", ()),
    ]


class BareCommand:
    _cmdline_ = "mystery"
    __doc__ = None


def test_entry_carries_metadata_schema_and_preconditions():
    entry = build_catalog({"heap chunks": FakeCommand()})[0]
    assert entry["name"] == "heap chunks"
    assert entry["aliases"] == ["chunks"]
    assert entry["category"] == "05-a. Heap - Glibc"
    assert entry["summary"] == "Show heap chunks."
    assert entry["example"].startswith("heap chunks")
    assert entry["note"] == "tcache annotations"
    assert entry["preconditions"]["requires_running"] is True
    assert entry["preconditions"]["excluded_modes"] == ["qemu-system", "kgdb"]
    assert entry["preconditions"]["requires_arch_set"] is True
    assert entry["preconditions"]["modules"] == ["capstone"]
    assert entry["preconditions"]["timeout"] is None


def test_schema_describes_arguments():
    schema = parser_to_schema(FakeCommand().parser)
    assert schema["type"] == "object"
    assert schema["properties"]["location"] == {"type": "string"}
    assert schema["properties"]["arena_addr"] == {"type": "integer"}
    assert schema["properties"]["no_pager"] == {"type": "boolean"}
    assert "help" not in schema["properties"]["location"]


def test_entry_survives_command_without_parser_or_decorators():
    entry = build_catalog({"mystery": BareCommand()})[0]
    assert entry["name"] == "mystery"
    assert entry["schema"] == {"type": "object", "properties": {}}
    assert entry["preconditions"]["requires_running"] is False
    assert entry["preconditions"]["modules"] == []
    assert entry["aliases"] == [] and entry["example"] == "" and entry["note"] == ""


def test_timeout_decorator_is_decoded():
    pre = decode_preconditions([("Decorator.timeout", (5.0,))])
    assert pre["timeout"] == 5.0


def test_malformed_decorator_does_not_break_the_whole_catalog():
    """One broken command must not cost us the other 506."""

    class BadCommand:
        _cmdline_ = "bad"
        __doc__ = "Bad command."

        def do_invoke(self, args):
            pass

        do_invoke.gef_decorators = [("Decorator.timeout", ("not-a-number",))]

    class GoodCommand:
        _cmdline_ = "good"
        __doc__ = "Good command."

    entries = build_catalog({"bad": BadCommand(), "good": GoodCommand()})
    assert [entry["name"] for entry in entries] == ["bad", "good"]
    assert entries[0]["preconditions"]["timeout"] is None
    assert entries[0]["introspect_error"]
    assert "introspect_error" not in entries[1]


def test_catalog_version_is_stable_and_order_independent():
    from gef_mcp.agent.introspect import catalog_version

    class A:
        _cmdline_ = "alpha"

    class B:
        _cmdline_ = "beta"

    first = catalog_version({"alpha": A(), "beta": B()})
    second = catalog_version({"beta": B(), "alpha": A()})
    assert first == second
    assert first["count"] == 2
    assert first["digest"] != catalog_version({"alpha": A()})["digest"]
