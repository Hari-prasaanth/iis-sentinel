"""Tests for the progress indicator (no network)."""
import io

from iis_sentinel.report import Progress, fmt_dur


class _TTY(io.StringIO):
    """A StringIO that pretends to be a terminal, so Progress activates."""
    def isatty(self):
        return True


def test_fmt_dur():
    assert fmt_dur(5) == "5s"
    assert fmt_dur(65) == "1m05s"
    assert fmt_dur(3725) == "1h02m"


def test_progress_writes_when_tty():
    s = _TTY()
    p = Progress("preflight", 10, stream=s, min_interval=0)
    p.update(5, "2 open")
    out = s.getvalue()
    assert "preflight" in out and "5/10" in out and "2 open" in out and "50%" in out
    p.finish("preflight: 2 open of 10")
    assert "preflight: 2 open of 10" in s.getvalue()


def test_progress_silent_when_not_tty():
    s = io.StringIO()   # isatty() is False
    p = Progress("x", 10, stream=s)
    p.update(5)
    p.finish("done")
    assert s.getvalue() == ""


def test_progress_disabled_flag():
    s = _TTY()
    p = Progress("x", 10, enable=False, stream=s)
    p.update(5)
    p.finish("done")
    assert s.getvalue() == ""
