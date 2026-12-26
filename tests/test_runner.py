from gef_mcp.agent.runner import CommandRunner, strip_ansi


def test_strip_ansi_removes_colour_and_keeps_text():
  assert strip_ansi("\x1b[1;31mred\x1b[0m plain") == "red plain"


def test_run_captures_output_and_reports_success():
  runner = CommandRunner(lambda cmd: "chunk 0x1\n")
  assert runner.run("heap chunks") == {
    "ok": True,
    "output": "chunk 0x1\n",
    "error": None,
  }


def test_run_converts_gdb_error_to_failed_result():
  class GdbError(Exception):
    pass

  def boom(cmd):
    raise GdbError("Selected thread is running.")

  assert CommandRunner(boom).run("info registers") == {
    "ok": False,
    "output": "",
    "error": "Selected thread is running.",
  }


def test_run_strips_ansi_from_output():
  assert (
    CommandRunner(lambda cmd: "\x1b[32mok\x1b[0m").run("gef status")["output"] == "ok"
  )
