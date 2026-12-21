"""The /ana Analyse button (lab-automation-plan 0004, 0039): offline tests."""

from __future__ import annotations

import json
import subprocess
from types import SimpleNamespace

import pytest

from hcms import ana_button

SET = SimpleNamespace(isaac_ssh_host="192.0.2.107", isaac_ssh_user="agent", isaac_ssh_key="/k/id", isaac_known_hosts="/k/kh")
SAMPLE = {
    "query": "Analyse recent failures on rb5009",
    "host": "rb5009",
    "hours": 24,
    "report": "## 1. Timeline\n- ok\n\n**Verdict:** No hard failure detected.",
    "pack_chars": 4200,
    "pack_seconds": 0.1,
    "llm_seconds": 28.4,
    "seconds": 28.5,
    "finish_reason": "stop",
    "secret": "must-not-pass",
}


class Proc:
    def __init__(self, out="", rc=0, err=""):
        self.stdout, self.returncode, self.stderr = out, rc, err


def test_ana_ssh_argv_validates_device_and_clamps_hours():
    argv = ana_button.ssh_argv(SET, "rb5009", 48, "Ops Admin")
    assert argv[-1] == "ana rb5009 48 Ops_Admin" and argv[-2] == "agent@192.0.2.107"
    assert "StrictHostKeyChecking=yes" in argv and "BatchMode=yes" in argv
    assert ana_button.ssh_argv(SET, "rb5009", 999, "ops")[-1] == "ana rb5009 168 ops"
    assert ana_button.ssh_argv(SET, "rb5009", 0, "ops")[-1] == "ana rb5009 1 ops"
    for bad in ("a b", "a;id", "..", ".", "$(id)", ""):
        with pytest.raises(ValueError):
            ana_button.ssh_argv(SET, bad, 24, "ops")


def test_ana_analyse_parses_json_strips_extras_and_adds_hints():
    report, err = ana_button.analyse(SET, "rb5009", 24, "admin", lambda *a, **k: Proc(json.dumps(SAMPLE)))
    assert err == ""
    assert "Verdict:" in report["report"]
    assert "secret" not in report
    assert "/ana run rerun-backup rb5009" in report["allowlisted_hints"]


def test_ana_analyse_reports_timeout_and_errors():
    def boom(*a, **k):
        raise subprocess.TimeoutExpired(cmd="ssh", timeout=240)
    rep, err = ana_button.analyse(SET, "rb5009", 24, "admin", boom)
    assert rep is None and "240 s" in err
    rep2, err2 = ana_button.analyse(SET, "rb5009", 24, "admin", lambda *a, **k: Proc('{"error":"rejected"}', rc=3))
    assert rep2 is None and "rejected" in err2
