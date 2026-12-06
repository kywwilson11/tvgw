"""Helpers written once and named in each module that had a copy: verify's run_cmd is guard's, its read_file
scrub's, its file_mtime updates'; listguard's address test is profile's; the consent and agreements records
share one lgwebos.word; seven writers of six modules fsync their directory with durable.sync_dir (backup.run's
order is held in test_backup.py). A test's patch of one module's name changes what that module's own code
calls and nothing else, as when each module held its own copy; and each writer still fsyncs the directory
of the file it renamed, after the rename."""

import json
import os
import sqlite3
import stat
import subprocess

import pytest

from tvgw import (
    adguardcfg,
    aghinstall,
    backup,
    discover,
    guard,
    lgwebos,
    listguard,
    localrules,
    profile,
    scrub,
    updates,
    verify,
)
from tvgw.config import Settings


def patched(calls):
    def fake(*args):
        calls.append(args)
        return '{"levels": {"ruleset": "warn"}}'

    return fake


# ---- the seams: a patch of one module's name stays that module's --------------------------------------
def test_a_patch_of_one_module_s_file_reader_leaves_the_other_s_reads_as_they_were(tmp_path, monkeypatch):
    """verify.keep_levels reads the levels file through verify's own name, looked up when it runs."""
    s = Settings(state_dir=str(tmp_path), db_path=str(tmp_path / "tvgw.db"))
    levels = tmp_path / verify.LEVELS_FILE
    levels.write_text(json.dumps({"t": 1.0, "levels": {"ruleset": "ok"}}) + "\n", encoding="utf-8")
    calls = []
    with monkeypatch.context() as patch:
        patch.setattr(scrub, "read_file", patched(calls))
        assert verify.keep_levels(s, {"ruleset": "ok"}, 2.0) == {"ruleset": "ok"} and calls == []
        assert verify.read_file(str(levels)).startswith('{"t": 2.0')
    with monkeypatch.context() as patch:
        patch.setattr(verify, "read_file", patched(calls))
        assert verify.keep_levels(s, {"ruleset": "ok"}, 3.0) == {"ruleset": "warn"} and len(calls) == 1
        assert scrub.read_file(str(levels)).startswith('{"t": 3.0')
    assert verify.read_file(str(tmp_path / "missing")) == "" and verify.read_file(str(tmp_path)) == ""


def test_a_patch_of_one_module_s_runner_leaves_the_other_s_commands_as_they_were(monkeypatch):
    """guard.gather asks guard's own run_cmd, looked up when it runs; verify's is another name for it.
    Every command goes to a stand-in for subprocess.run, so nothing runs."""
    ran, calls = [], []

    def run(cmd, **kwargs):
        ran.append((cmd[0], kwargs["timeout"]))
        return subprocess.CompletedProcess(cmd, 0, "smbd.service enabled enabled\n", "")

    monkeypatch.setattr(subprocess, "run", run)
    with monkeypatch.context() as patch:
        patch.setattr(verify, "run_cmd", lambda cmd: calls.append(cmd) or "")
        assert (
            guard.gather(["smbd"])[0] == {"smbd.service"} and calls == [] and ran == [("systemctl", 30)] * 2
        )
    with monkeypatch.context() as patch:
        patch.setattr(guard, "run_cmd", lambda cmd: calls.append(cmd) or "")
        assert guard.gather(["smbd"]) == (set(), set()) and len(calls) == 2
        assert verify.run_cmd(["nft", "list", "ruleset"]) == "smbd.service enabled enabled\n"
    assert ran[-1] == ("nft", 30)


def test_a_patch_of_one_module_s_file_time_leaves_the_other_s_as_it_was(tmp_path, monkeypatch):
    f = tmp_path / "Release"
    f.write_text("x", encoding="utf-8")
    os.utime(f, (1793000000.5, 1793000000.5))
    with monkeypatch.context() as patch:
        patch.setattr(verify, "file_mtime", lambda path: -1.0)
        assert updates.file_mtime(str(f)) == 1793000000.5 and verify.file_mtime(str(f)) == -1.0
    with monkeypatch.context() as patch:
        patch.setattr(updates, "file_mtime", lambda path: -1.0)
        assert verify.file_mtime(str(f)) == 1793000000.5
    assert verify.file_mtime(str(tmp_path / "missing")) is None


def test_a_patch_of_one_module_s_address_test_leaves_the_other_s_rules_as_they_were(monkeypatch):
    """listguard.parse and profile.rule_target each read a hosts line through their own module's name."""
    hosts = "0.0.0.0 ads.example"
    with monkeypatch.context() as patch:
        patch.setattr(profile, "_is_address", lambda text: False)
        assert [(r.kind, r.target) for r in listguard.parse(hosts)] == [(listguard.HOSTS, "ads.example")]
        assert profile.rule_target(hosts) != ("block", "ads.example")
    with monkeypatch.context() as patch:
        patch.setattr(listguard, "_is_address", lambda text: False)
        assert profile.rule_target(hosts) == ("block", "ads.example")
        assert [r.kind for r in listguard.parse(hosts) or []] != [listguard.HOSTS]
    assert [(r.kind, r.target) for r in listguard.parse(hosts)] == [(listguard.HOSTS, "ads.example")]


def test_the_consent_and_the_agreements_records_read_a_flag_the_same_way():
    """One lgwebos.word for both: a bool, or the string true or false in any case; anything else unknown."""
    flags = [(True, "true"), (False, "false"), ("TRUE", "true"), ("False", "false"), ("yes", "unknown")]
    flags += [(1, "unknown"), (0, "unknown"), (None, "unknown"), (" true", "unknown")]
    for value, word in flags:
        assert lgwebos.consent({lgwebos.CONSENT_KEY: {"acrAllowed": value}})["eula.acrAllowed"] == word
        got = lgwebos.agreements(
            {lgwebos.AGREEMENTS_KEY: [{"id": "S_1", "accepted": value, "updated": value}]}
        )
        assert (got["eula.doc.S_1"], got["agreement.S_1.updated"]) == (word, word)


# ---- the writers: the directory fsynced after the rename -----------------------------------------------
def store(path):
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE t(x)")
    conn.commit()
    conn.close()


def roomy(path):
    return os.statvfs_result((4096, 4096, 10**9, 10**9, 10**9, 0, 0, 0, 0, 255))


def staged(path, then):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("staged\n")
    return then()


WRITERS = {
    "adguardcfg": lambda d: (adguardcfg._write_text(f"{d}/sub/x.yaml", "a: 1\n"), f"{d}/sub/x.yaml"),
    "aghinstall": lambda d: (
        aghinstall._write_private(f"{d}/admin.yaml", "a: 1\n", 0o600),
        f"{d}/admin.yaml",
    ),
    "backup": lambda d: (
        store(f"{d}/t.db"),
        backup.copy_to(f"{d}/t.db", f"{d}/out/copy.db", roomy),
        f"{d}/out/copy.db",
    )[1:],
    "discover": lambda d: (discover.write_conf(f"{d}/tvgw.conf", "TV_IP=192.0.2.7\n"), f"{d}/tvgw.conf"),
    "localrules": lambda d: (
        localrules.write(f"{d}/rules/local.rules", "||ads.example^\n"),
        f"{d}/rules/local.rules",
    ),
    "updates": lambda d: (
        staged(f"{d}/a", lambda: updates._rename_durably(f"{d}/a", f"{d}/sub/b")),
        f"{d}/sub/b",
    ),
}


@pytest.mark.parametrize("writer", WRITERS)
def test_a_writer_fsyncs_the_directory_of_the_file_it_renamed_after_the_rename(tmp_path, monkeypatch, writer):
    os.makedirs(tmp_path / "sub")
    events, opened = [], {}
    real_open, real_fsync, real_replace = os.open, os.fsync, os.replace

    def open_(path, flags, *args, **kwargs):
        fd = real_open(path, flags, *args, **kwargs)
        opened[fd] = os.fspath(path)
        return fd

    def fsync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            events.append(("fsync dir", opened.get(fd)))
        return real_fsync(fd)

    def replace(src, dst, *args, **kwargs):
        events.append(("replace", os.fspath(dst)))
        return real_replace(src, dst, *args, **kwargs)

    monkeypatch.setattr(os, "open", open_)
    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "replace", replace)
    _, target = WRITERS[writer](str(tmp_path))
    assert events[-2:] == [("replace", target), ("fsync dir", os.path.dirname(target))]
    assert events.count(("fsync dir", os.path.dirname(target))) == 1
