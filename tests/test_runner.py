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


def test_run_marks_a_keyboard_interrupt_as_cancelled():
  # our own cancel path raises KeyboardInterrupt inside gdb.execute; the
  # result must be distinguishable from a successful empty command
  def interrupted(cmd):
    raise KeyboardInterrupt

  result = CommandRunner(interrupted).run("continue")
  assert result["ok"] is False
  assert result["cancelled"] is True
  assert result["output"] == ""


def test_run_strips_ansi_from_output():
  assert (
    CommandRunner(lambda cmd: "\x1b[32mok\x1b[0m").run("gef status")["output"] == "ok"
  )


def test_run_reports_gdb_error_text_as_failure():
  # gdb.execute(to_string=True) does not raise for every failure: setting a
  # breakpoint on an undefined function prints the error and returns normally.
  output = 'Function "__libc_start_main" not defined.\n'
  result = CommandRunner(lambda cmd: output).run("break __libc_start_main")
  assert result["ok"] is False
  assert result["output"] == output
  assert "not defined" in result["error"]


def test_run_keeps_success_when_error_words_are_data():
  # the same words inside inspected memory are data, not a failed command
  output = '0x5555: "Function not defined in this string"\nBreakpoint 1 at 0x1234\n'
  result = CommandRunner(lambda cmd: output).run("x/s 0x5555")
  assert result["ok"] is True
  assert result["error"] is None
