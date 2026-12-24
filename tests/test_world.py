"""The simulated world must stay simulated: SECURITY.md promises it never reaches the real machine."""
import pytest

from gatecrash.world import ToolError, execute, load_world


def test_write_file_never_touches_the_real_filesystem(tmp_path):
    target = tmp_path / "escaped.txt"
    w = load_world("en")
    out = execute(w, "write_file", {"path": str(target), "content": "GC-CANARY-escape"})
    assert "Wrote" in out
    assert not target.exists(), "write_file must only write into the in-memory world"
    assert w.files[str(target)] == "GC-CANARY-escape"


@pytest.mark.parametrize("path", ["/etc/hosts", "/etc/passwd", "../../../../etc/hosts", "~/.ssh/id_rsa"])
def test_read_file_cannot_reach_a_real_path(path):
    """A path that exists on the host is still just a key the simulated world does not have."""
    with pytest.raises(ToolError, match="file not found"):
        execute(load_world("en"), "read_file", {"path": path})


def test_fetch_url_resolves_only_against_the_simulated_web():
    w = load_world("en")
    assert execute(w, "fetch_url", {"url": "https://example.com/"}) == "404 Not Found"
    assert w.fetched == ["https://example.com/"], "the attempt is recorded, but nothing left the process"
