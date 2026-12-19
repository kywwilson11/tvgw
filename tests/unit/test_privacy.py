"""(account privacy) Design decision 133: `tvgw privacy`, the switches in each streaming service's own
account for the apps the TV used. The list file's shape, the 30-day and one-hour rules, what is marked done
and how it is kept, the 180-day mark and the weekly report's line. Hand-seeded sessions around the suite's
frozen now."""

import json
import os
import stat
from datetime import date, datetime, timedelta

import pytest
from appfront_store import HOME, NF, YT, Store
from conftest import NOW, pin_paths

from tvgw import cli, companies, privacy

HOUR, DAY = 3600.0, 86400.0
DISNEY = "com.disney.disneyplus-prod"
TOML = """
[[service]]
id = "a"
company = "Acme"
apps = ["a.app"]
[[service.switch]]
what = "w"
where = "x"
kind = "account"
checked = 2026-12-09
source = "https://example.test/help"
"""
SWITCH = TOML.split("[[service.switch]]")[1]


# ---- the list file ---------------------------------------------------------------------------------------
@pytest.fixture(scope="module")
def listed():
    return privacy.services()


def test_the_shipped_list_is_whole_and_every_company_is_one_the_snapshot_knows(listed):
    known = set(companies.snapshot()[1].values())
    assert listed and len({s.id for s in listed}) == len(listed)
    for svc in listed:
        assert svc.company in known and svc.apps and svc.switches
        for sw in svc.switches:
            assert sw.kind in privacy.KINDS and sw.source.startswith("https://") and sw.what.endswith(".")
            assert sw.where and isinstance(sw.checked, date)


@pytest.mark.parametrize(
    ("text", "why"),
    [
        (TOML.replace('where = "x"\n', ""), "needs"),
        (TOML.replace('"account"', '"other"'), "needs"),
        (TOML.replace("2026-12-09", '"2026-12-09"'), "needs"),
        (TOML.replace("https://", "http://"), "https"),
        (TOML + TOML, "twice"),
    ],
    ids=["missing field", "unknown kind", "date as text", "not https", "id twice"],
)
def test_a_list_with_a_bad_row_is_refused(text, why):
    with pytest.raises(ValueError, match=why):
        privacy.parse(text)


# ---- which services ----------------------------------------------------------------------------------------
def watch(store, app_id, ago_days, hours=2):
    """One app in front for `hours`, as the hourly readings say it, `ago_days` before now."""
    t = NOW - ago_days * DAY
    for i in range(int(hours) + 1):
        store.reading(t + i * HOUR, "Active", app_id)


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "tvgw.db")


def ids(rep):
    return [svc["id"] for svc in rep["services"]]


def test_only_services_whose_apps_were_in_front_in_the_last_30_days_are_listed(store):
    watch(store, YT, 2)
    watch(store, NF, 40)  # too long ago
    watch(store, HOME, 1)  # nobody's service
    rep = privacy.report(store.conn, {}, NOW)
    assert ids(rep) == ["youtube"] and rep["unrecorded"] == []
    assert rep["services"][0]["switches"][0]["n"] == 1


def test_all_lists_every_service_in_the_file(store, listed):
    assert ids(privacy.report(store.conn, {}, NOW, everything=True)) == [s.id for s in listed]


@pytest.mark.parametrize(
    ("app_id", "hours", "named"),
    [
        ("example.app", 2, True),
        ("example.app", 0.5, False),  # not over an hour
        ("example.app", 1, False),  # exactly an hour is not over it
        ("com.webos.app.settings", 3, False),  # the TV maker's own screen
        ("com.webos.app.hdmi1", 3, False),  # an input
        (HOME, 3, False),
        ("amazon", 2, True),  # an app the list has no row for
        (YT, 3, False),  # a service the list has
    ],
)
def test_an_app_with_no_row_is_named_only_after_an_hour_in_front(store, app_id, hours, named):
    watch(store, app_id, 2, hours)
    rep = privacy.report(store.conn, {}, NOW)
    assert (app_id in rep["unrecorded"]) is named
    assert (f"No privacy switches are recorded for {app_id}." in privacy.render(rep)) is named


# ---- what is done, and how old a row is ----------------------------------------------------------------------
def test_a_switch_marked_done_shows_done_and_the_others_do_not(store):
    watch(store, NF, 1)
    rep = privacy.report(store.conn, {"netflix": [2]}, NOW)
    assert [sw["done"] for sw in rep["services"][0]["switches"]] == [False, True, False]
    lines = privacy.render(rep)
    assert [x for x in lines if "[done]" in x] == [f"  2. [done] {rep['services'][0]['switches'][1]['what']}"]
    assert privacy.not_done(store.conn, {"netflix": [2]}, NOW) == 2
    assert privacy.not_done(store.conn, {"netflix": [1, 2, 3]}, NOW) == 0


@pytest.mark.parametrize(("age", "moved"), [(180, False), (181, True)])
def test_a_row_read_over_180_days_ago_may_have_moved(store, listed, age, moved):
    checked = listed[1].switches[0].checked  # youtube's only row
    now = datetime.combine(checked + timedelta(age), datetime.min.time()).timestamp() + 12 * HOUR
    for i in range(3):
        store.reading(now - 2 * DAY + i * HOUR, "Active", YT)
    text = "\n".join(privacy.render(privacy.report(store.conn, {}, now)))
    assert (f"(checked {checked:%B %Y}: may have moved)" in text) is moved
    assert ("may have moved" in text) is moved


# ---- the command -------------------------------------------------------------------------------------------
@pytest.fixture
def conf(store, tmp_path, monkeypatch):
    state = tmp_path / "state"
    state.mkdir()
    path = tmp_path / "tvgw.conf"
    pin_paths(monkeypatch, state_dir=str(state), db_path=str(store.path))
    path.write_text("")
    chowned = []
    monkeypatch.setattr(os, "chown", lambda *a: chowned.append(a))
    monkeypatch.setattr(privacy.grp, "getgrnam", lambda name: type("G", (), {"gr_gid": 4})())
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    return str(path), state / "privacy.json", chowned


def run(conf, *args):
    return cli.main(["--conf", conf[0], "privacy", *args])


def test_marking_done_and_undone_is_kept_beside_the_store_for_the_adm_group(conf, store, capsys):
    watch(store, NF, 1)
    assert run(conf, "--done", "netflix", "2") == 0
    assert "netflix 2 marked done." in capsys.readouterr().out
    mode = stat.S_IMODE(conf[1].stat().st_mode)
    assert mode == 0o640 and json.loads(conf[1].read_text()) == {"done": {"netflix": [2]}}
    assert conf[2] and conf[2][0][1:] == (0, 4)  # root:adm
    assert run(conf) == 0 and "  2. [done]" in capsys.readouterr().out
    assert run(conf, "--undone", "netflix", "2") == 0
    assert json.loads(conf[1].read_text()) == {"done": {}}
    assert run(conf) == 0 and "[done]" not in capsys.readouterr().out


@pytest.mark.parametrize(
    ("args", "fragment"),
    [
        (("--done", "nosuch", "1"), "no service 'nosuch'"),
        (("--done", "netflix", "9"), "netflix has switches 1 to 3"),
        (("--done", "netflix", "x"), "netflix has switches 1 to 3"),
        (("--done", "netflix", "1", "--undone", "netflix", "1"), "exclude each other"),
    ],
)
def test_a_mark_that_names_nothing_is_a_usage_error_and_writes_nothing(conf, capsys, args, fragment):
    assert run(conf, *args) == 2
    assert fragment in capsys.readouterr().err and not conf[1].exists()


def test_marking_needs_root(conf, monkeypatch, capsys):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert run(conf, "--done", "netflix", "1") == 1
    assert "run it with sudo" in capsys.readouterr().err and not conf[1].exists()


@pytest.mark.parametrize("content", ["", "{", '{"done": 3}', '{"done": {"netflix": "x"}}', '["a"]'])
def test_a_marks_file_that_is_not_ours_says_nothing_is_done(tmp_path, content):
    path = tmp_path / "privacy.json"
    path.write_text(content)
    assert privacy.read_done(str(path)) == {}
    assert privacy.read_done(str(tmp_path / "missing.json")) == {}


def test_json_carries_the_same_report(conf, store, capsys):
    watch(store, NF, 1, 3)
    watch(store, "example.app", 5, 3)
    assert run(conf, "--json") == 0
    rep = json.loads(capsys.readouterr().out)
    assert ids(rep) == ["netflix"] and rep["unrecorded"] == ["example.app"] and rep["everything"] is False
    assert set(rep["services"][0]["switches"][0]) == {
        "n", "what", "where", "kind", "checked", "source", "done", "may_have_moved"
    }  # fmt: skip
    assert run(conf, "--all", "--json") == 0 and json.loads(capsys.readouterr().out)["everything"] is True


# ---- the weekly report ---------------------------------------------------------------------------------------
def test_the_weekly_report_says_how_many_switches_are_not_done_and_only_then(conf, store, capsys):
    week = datetime.fromtimestamp(NOW - 3 * DAY).strftime("%G-W%V")
    line = "\n2 account privacy switches for apps this TV uses are not marked done: sudo tvgw privacy\n"
    assert cli.main(["--conf", conf[0], "report", "--week", week]) == 0
    assert "account privacy switches" not in capsys.readouterr().out  # no app in front: nothing to say
    watch(store, DISNEY, 3)
    watch(store, YT, 5)
    assert cli.main(["--conf", conf[0], "report", "--week", week]) == 0
    assert line in capsys.readouterr().out
    assert run(conf, "--done", "youtube", "1") == 0
    capsys.readouterr()
    assert cli.main(["--conf", conf[0], "report", "--week", week, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["account_privacy"] == 1
    assert run(conf, "--done", "disney", "1") == 0
    capsys.readouterr()
    assert cli.main(["--conf", conf[0], "report", "--week", week]) == 0
    assert "account privacy switches" not in capsys.readouterr().out


def test_a_day_report_has_no_account_privacy_line(conf, store, capsys):
    watch(store, NF, 1)
    assert cli.main(["--conf", conf[0], "report", "--day", "2026-10-25", "--json"]) == 0
    assert "account_privacy" not in json.loads(capsys.readouterr().out)


def test_a_count_that_fails_costs_only_its_line(conf, store, capsys, monkeypatch):
    def broken(*a):
        raise OSError("disk gone")

    monkeypatch.setattr(privacy, "not_done", broken)
    week = datetime.fromtimestamp(NOW - 3 * DAY).strftime("%G-W%V")
    assert cli.main(["--conf", conf[0], "report", "--week", week]) == 0
    out = capsys.readouterr().out
    assert "report warning: Account privacy switches could not be counted (OSError: disk gone)" in out
