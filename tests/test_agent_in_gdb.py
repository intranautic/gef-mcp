import os
import socket
import subprocess
import tempfile
import textwrap
import time

import pytest

from gef_mcp.protocol import FrameReader, encode_frame, auth_frame, request_frame

GDB = os.environ.get("GEF_MCP_TEST_GDB", "gdb")


def gdb_python(script: str, timeout: float = 120.0) -> str:
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as fh:
        fh.write(textwrap.dedent(script))
        path = fh.name
    try:
        out = subprocess.run(
            [GDB, "-q", "-nx", "-batch", "-ex", f"python exec(open({path!r}).read())"],
            capture_output=True, text=True, timeout=timeout,
        )
        return out.stdout + out.stderr
    finally:
        os.unlink(path)


GEF_SRC = os.environ.get("GEF_MCP_TEST_GEF") or os.path.expanduser(
    "~/.local/share/gef-mcp/gef/gef.py")


@pytest.mark.integration
def test_agent_finds_gef_that_was_sourced_into_main(tmp_path):
    """A human loads GEF with `source gef.py`, which executes it in __main__."""
    if not os.path.exists(GEF_SRC):
        pytest.skip("managed GEF is not provisioned")

    shim = os.path.abspath("src/gef_mcp_agent.py")
    sock = str(tmp_path / "agent.sock")
    init = tmp_path / "start.gdb"
    init.write_text(
        f"source {GEF_SRC}\n"
        f"python import sys; sys.path.insert(0, {os.path.abspath('src')!r})\n"
        f"source {shim}\n"
        f"python from gef_mcp.agent import loader; loader.serve({sock!r}, 'tok')\n"
    )
    proc = subprocess.Popen([GDB, "-q", "-nx", "-x", str(init)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    try:
        deadline = time.time() + 60
        while not os.path.exists(sock) and time.time() < deadline:
            time.sleep(0.1)
        assert os.path.exists(sock), "agent socket never appeared"

        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(60)
        s.connect(sock)
        s.sendall(encode_frame(auth_frame("tok")))
        s.sendall(encode_frame(request_frame("r1", "introspect", {})))
        s.sendall(encode_frame(request_frame("r2", "state", {})))
        reader = FrameReader()
        responses = []
        while len(responses) < 2:
            for frame in reader.feed(s.recv(1 << 20)):
                if frame.get("type") == "response":
                    responses.append(frame)
        s.close()

        entries = responses[0]["result"]["entries"]
        assert len(entries) > 400
        assert responses[1]["result"]["gef_path"]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


@pytest.mark.integration
def test_sourcing_registers_mcp_serve_without_starting_a_socket():
    src = os.path.abspath("src/gef_mcp_agent.py")
    out = gdb_python(f"""
        import sys
        sys.path.insert(0, {os.path.abspath('src')!r})
        exec(open({src!r}).read())
        import gdb
        from gef_mcp.agent import loader
        try:
            gdb.execute("help mcp-serve", to_string=True)
            print("HAS_CMD True")
        except Exception as exc:
            print("HAS_CMD False", type(exc).__name__)
        print("NO_BRIDGE", loader._runner is None)
    """)
    assert "HAS_CMD True" in out
    assert "NO_BRIDGE True" in out


@pytest.mark.integration
def test_serve_answers_state_and_command_requests(tmp_path):
    """A live gdb must sit at its prompt: post_event callbacks only run in gdb's event loop."""
    src = os.path.abspath("src/gef_mcp_agent.py")
    sock = str(tmp_path / "agent.sock")
    init = tmp_path / "start.gdb"
    init.write_text(
        "python import sys; sys.path.insert(0, %r)\n" % os.path.abspath("src")
        + "python exec(open(%r).read())\n" % src
        + "python from gef_mcp.agent import loader; loader.serve(%r, 'tok')\n" % sock
    )
    proc = subprocess.Popen([GDB, "-q", "-nx", "-x", str(init)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    try:
        deadline = time.time() + 30
        while not os.path.exists(sock) and time.time() < deadline:
            time.sleep(0.1)
        assert os.path.exists(sock), "agent socket never appeared"
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(30)
        s.connect(sock)
        s.sendall(encode_frame(auth_frame("tok")))
        s.sendall(encode_frame(request_frame("r1", "state", {})))
        s.sendall(encode_frame(request_frame("r2", "command", {"command": "show version"})))
        reader = FrameReader()
        frames = []
        responses = []
        while len(responses) < 2:
            for frame in reader.feed(s.recv(1 << 20)):
                frames.append(frame)
                if frame.get("type") == "response":
                    responses.append(frame)
        s.close()
        assert frames[0]["type"] == "hello" and frames[0]["protocol"] == 1
        assert responses[0]["result"]["gdb_version"]
        assert responses[1]["ok"] is True and "GNU gdb" in responses[1]["result"]["output"]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
