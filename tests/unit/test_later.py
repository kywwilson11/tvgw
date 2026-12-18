"""(start) A module named at a head and read at its first use (later.py), and what each start reads.

The test process has read the whole package (conftest.py imports half of it), so what a start reads is
asked of a fresh interpreter each time: the command itself, run through `cli.main()` on a settings file
that makes a daemon stand down at once, and then the imports that daemon's own code makes before its
loop where it is in use. Each start has a ceiling, the modules of the package it may hold: a module that
creeps back into a head fails here by name."""

import json
import os
import subprocess
import sys
from unittest import mock

import pytest

import tvgw
from tvgw import cli, later, lgwebos

SRC = os.path.dirname(os.path.dirname(tvgw.__file__))
NINE = ("attention", "budget", "coverage", "ingest", "ledger", "namebound", "pcaps", "queries", "uplink")


@pytest.fixture()
def probe(tmp_path, monkeypatch):
    """A module nobody has read: `tvgw_later_probe`, on the path, gone from `sys.modules` afterwards."""
    (tmp_path / "tvgw_later_probe.py").write_text("VALUE = 1\n\n\ndef double(n):\n    return 2 * n\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    yield "tvgw_later_probe"
    sys.modules.pop("tvgw_later_probe", None)


def test_a_module_named_later_is_read_at_its_first_use_and_not_before(probe):
    m = later.module(probe)
    assert probe not in sys.modules and "read at its first use" in repr(m)
    assert probe not in sys.modules  # naming it and printing it read nothing
    assert m.VALUE == 1 and m.double(4) == 8
    assert sys.modules[probe].VALUE == 1 and m.double is sys.modules[probe].double
    assert m.__name__ == probe


def test_what_is_set_or_deleted_through_the_stand_in_is_set_or_deleted_on_the_module(probe):
    m = later.module(probe)
    m.VALUE = 7  # the first use may be a write
    real = sys.modules[probe]
    assert real.VALUE == 7 and vars(m) is vars(real)
    del m.VALUE
    assert not hasattr(real, "VALUE") and not hasattr(m, "VALUE")
    with pytest.raises(AttributeError, match=r"tvgw_later_probe.*nothing_of_this_name"):
        m.nothing_of_this_name  # noqa: B018


def test_a_test_s_patch_through_the_stand_in_lands_on_the_module_and_is_undone(probe, monkeypatch):
    m = later.module(probe)
    with monkeypatch.context() as patch:
        patch.setattr(m, "double", lambda n: -n)
        assert sys.modules[probe].double(4) == -4 and m.double(4) == -4
    assert m.double(4) == 8
    with mock.patch.object(m, "double", return_value=0):
        assert sys.modules[probe].double(4) == 0
    assert sys.modules[probe].double(4) == 8
    with monkeypatch.context() as patch:
        patch.delattr(m, "VALUE")
        patch.setattr(f"{probe}.double", len)
        assert not hasattr(sys.modules[probe], "VALUE") and m.double("four") == 4
    assert m.VALUE == 1 and m.double(4) == 8


def test_a_module_that_does_not_exist_fails_at_its_first_use_not_where_it_is_named():
    m = later.module("tvgw_no_such_module_anywhere")
    with pytest.raises(ModuleNotFoundError):
        m.anything  # noqa: B018


def test_the_names_cli_and_lgwebos_read_later_are_still_the_modules_under_their_old_names():
    for name in NINE:
        stand_in = vars(cli)[name]
        assert isinstance(stand_in, later._Later), name
        assert getattr(cli, name).__name__ == f"tvgw.{name}"
    assert cli.queries.brief is sys.modules["tvgw.queries"].brief
    assert isinstance(vars(lgwebos)["asyncio"], later._Later) and isinstance(
        vars(lgwebos)["ssl"], later._Later
    )
    assert lgwebos.asyncio.wait_for is sys.modules["asyncio"].wait_for
    assert lgwebos.ssl.CERT_NONE is sys.modules["ssl"].CERT_NONE


# ---- what a start reads ---------------------------------------------------------------------------------
START = {"cli", "config", "db", "later", "profile"}  # `import tvgw.cli`
PARSER = {"listpause", "onscreen", "quiet"}  # build_parser() reads three modules for their constants
SETTINGS = {"names", "profiles", "threats"}  # config.load() checks the threat lists' URLs; the profile's data
MAIN = START | PARSER | SETTINGS
# queries, read for its constants by appfront, nametap and tvlive, and what its own head reads
QUERIES = {"queries", "activity", "adguard", "coverage", "dnsmsg", "flowlog", "gfts", "health", "lgkeys"}
QUERIES |= {"lgwebos"}
# the attention count's test of a name (attention.platform_check), which both fillers run for every answer
ESSENTIALS = {"attention", "appfront", "companies", "nfnl"} | QUERIES
FILLER = {"inpath", "dnsgate", "dnsmsg", "nfnl"}
NAMES = {"nametap", "namebound", "clienthello", "dnsq", "probe", "minimize"} | FILLER | QUERIES
STANDS_DOWN = "DNSGATE=off\nNAME_BINDING=off\nLIVE_READING=off\n"
# what runs; what its own code then reads where it is in use; the package's modules it may hold; and
# which of an event loop and TLS are its to read (the name count's probe module speaks TLS)
# the small module that says what a job wrote as it ends: read only when the start is a service's own
# main process (its pid is `SYSTEMD_EXEC_PID`), and then by every start alike
OWN_WORDS = {"ownwrote"}
STARTS = {
    "import tvgw.cli": (None, "", START, set()),
    "the parser": (None, "tvgw.cli.build_parser()", START | PARSER, set()),
    "tvgw sql": (["sql", "SELECT 1"], "", MAIN, set()),
    "tvgw pcap-ring": (["pcap-ring"], "", MAIN | {"pcaps"}, set()),
    "the in-path filler": (
        ["dnsgate-inpath"],
        "from tvgw import attention",
        MAIN | FILLER | ESSENTIALS,
        set(),
    ),
    "the passive feeder": (
        ["dnsgate-feed"],
        "from tvgw import attention",
        MAIN | {"dnsgate", "dnsmsg"} | ESSENTIALS,
        set(),
    ),
    "the attention holder": (
        ["attention-hold"],
        "from tvgw import inpath",
        MAIN | FILLER | ESSENTIALS,
        set(),
    ),
    "the name count": (
        ["names-tap"],
        "from tvgw import minimize, queries",
        MAIN | NAMES,
        {"ssl"},
    ),
    "the live reading": (["tvlive"], "", MAIN | {"tvlive", "durable"} | ESSENTIALS, {"asyncio", "ssl"}),
}
CHILD = """
import contextlib, json, os, sys
import tvgw.cli
if os.environ.get("SYSTEMD_EXEC_PID") == "own":  # a unit sets it to the process's pid, unknown till now
    os.environ["SYSTEMD_EXEC_PID"] = str(os.getpid())
argv = json.loads(sys.argv[1])
if argv is not None:
    with open(os.devnull, "w") as null, contextlib.redirect_stdout(null):
        assert tvgw.cli.main(argv) == 0
exec(sys.argv[2])
print(json.dumps(sorted(sys.modules)))
"""


def read_by(tmp_path, argv, then, exec_pid=None):
    conf = tmp_path / "tvgw.conf"
    conf.write_text(f'TV_IP=10.10.10.17\nSTATE_DIR="{tmp_path}"\nDB_PATH="{tmp_path}/tvgw.db"\n{STANDS_DOWN}')
    env = {k: v for k, v in os.environ.items() if k not in {"NOTIFY_SOCKET", "SYSTEMD_EXEC_PID"}}
    env["PYTHONPATH"] = SRC
    if exec_pid:
        env["SYSTEMD_EXEC_PID"] = exec_pid
    argv = argv and ["--conf", str(conf), *argv]
    done = subprocess.run(
        [sys.executable, "-c", CHILD, json.dumps(argv), then],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-800:]
    return set(json.loads(done.stdout.splitlines()[-1]))


# `SYSTEMD_EXEC_PID` as a service's process has it ("own"), as a command a unit's script started has it
# (another process's pid), and as a person at a terminal does (unset). CI's runner has it set to another's.
@pytest.mark.parametrize("exec_pid", [None, "1", "own"])
@pytest.mark.parametrize("start", STARTS)
def test_a_start_reads_no_module_of_the_package_but_its_own(tmp_path, start, exec_pid):
    """The sentence a job says as it ends once brought `writes`, `health`, `db` and `sqlite3` into every
    service, and into every start on a system whose environment has `SYSTEMD_EXEC_PID`."""
    argv, then, ceiling, its_own = STARTS[start]
    if argv == ["sql", "SELECT 1"]:
        from tvgw import db

        db.connect(str(tmp_path / "tvgw.db")).close()
    read = read_by(tmp_path, argv, then, exec_pid)
    own = {m.removeprefix("tvgw.") for m in read if m.startswith("tvgw.")}
    ceiling = ceiling | (OWN_WORDS if exec_pid == "own" and argv else set())
    assert own - ceiling == set(), f"{start} read {sorted(own - ceiling)}: nothing it runs uses them"
    assert own >= START
    assert {"asyncio", "ssl"} & read <= its_own, f"{start} read an event loop or TLS it never uses"
    assert ("ownwrote" in own) == (exec_pid == "own" and bool(argv)), "only a service's own job says it"


def test_the_tv_client_s_constants_come_without_an_event_loop_or_tls(tmp_path):
    read = read_by(tmp_path, None, "from tvgw import lgwebos, queries, plain; lgwebos.ACR_KEY, lgwebos.READS")
    assert "tvgw.lgwebos" in read and not {"asyncio", "ssl"} & read
    read = read_by(tmp_path, None, "from tvgw import lgwebos; lgwebos.asyncio.sleep; lgwebos.ssl.CERT_NONE")
    assert {"asyncio", "ssl"} <= read


def test_a_recorded_check_keeps_what_is_counting_without_the_tv_client(tmp_path):
    """`verify.keep_counting` asks whether the live reading stood down and which profile it is for, on
    every recorded run. Neither question reads tvlive, which would bring an event loop with it."""
    then = (
        "from tvgw import config, counting, db, profile, verify\n"
        f"s = config.Settings(state_dir={str(tmp_path)!r}, db_path={str(tmp_path / 'tvgw.db')!r},"
        " live_reading='on')\n"
        f"verify.STATUS = {str(tmp_path / 'status.txt')!r}\n"
        "conn = db.connect(s.db_path)\n"
        "verify.keep_counting(conn, s, profile.load('lg-webos'), verify.Result(t=1793000000.0))\n"
        "assert 'live' in counting.load(conn), counting.load(conn)\n"
    )
    read = read_by(tmp_path, None, then)
    assert "tvgw.counting" in read and "tvgw.tvlive" not in read and "asyncio" not in read
