"""(depth) `tvgw status`: three lines about now from /run/tvgw/status.txt alone, and its exit tiers.

It reads no settings file and no store, so it works for any account and with a settings file nobody may
read; 0 means nothing to do, 1 a gateway matter (`sudo tvgw doctor`), 2 something on the TV.
"""

import os
import re
import stat

import pytest
from conftest import NOW, pin_paths

from tvgw import cli, config, status, verify

T = int(NOW) - 240  # the last check, four minutes before now


def lines(text):
    return status.lines(text, NOW)


def test_a_check_that_held_says_nothing_needs_attention():
    shown, code = lines(f"ok {T} 34\n")
    assert code == 0
    assert shown == [
        "tvgw: the protection held at 09:56 (34 checks passed).",
        "The checks run every 10 minutes; this one is 4 minutes old.",
        "Nothing needs your attention.",
    ]


@pytest.mark.parametrize(
    ("held", "first", "code", "third"),
    [
        ("disk", "1 of the 49 checks found something that needs a look: disk.", 1, status.DOCTOR),
        (
            "disk clock_synced",
            "2 of the 49 checks found something that needs a look: disk, clock_synced.",
            1,
            status.DOCTOR,
        ),
        ("tv_paths", "1 of the 49 checks found something that needs a look: tv_paths.", 2, status.ACT),
        (
            "tv_paths disk",
            "2 of the 49 checks found something that needs a look: tv_paths, disk.",
            2,
            status.ACT + " Then run: sudo tvgw doctor",
        ),
    ],
    ids=["one", "two", "one whose fix is on the TV", "one on the TV and one on the gateway"],
)
def test_a_run_that_holds_a_failure_back_as_a_warning_still_needs_a_look(held, first, code, third):
    """(decision 92) A new check's finding of the level of a failure is printed as a warning until the
    check is promoted, and the run passes. The protection did hold; the reader is still told, by name,
    and sent where a failure of that check would send them."""
    shown, got = lines(f"ok {T} 49 held {held}\n")
    assert (got, shown) == (
        code,
        [
            "tvgw: the protection held at 09:56, but " + first,
            "The checks run every 10 minutes; this one is 4 minutes old.",
            third,
        ],
    )


def test_failed_checks_on_the_gateway_send_the_reader_to_the_doctor():
    shown, code = lines(f"fail {T} services disk\n")
    assert code == 1
    assert shown[0] == "tvgw: 2 checks failed at 09:56: services, disk."
    assert shown[2] == "Run: sudo tvgw doctor"
    assert lines(f"fail {T} services\n")[0][0] == "tvgw: 1 check failed at 09:56: services."


def test_a_check_whose_fix_is_on_the_tv_is_the_act_tier():
    shown, code = lines(f"fail {T} tv_paths\n")
    assert code == 2
    assert shown[2] == "On the TV: switch Wi-Fi and Wi-Fi Direct off and forget every saved network."
    both, code = lines(f"fail {T} tv_paths services\n")
    assert code == 2 and both[2].endswith(". Then run: sudo tvgw doctor")


def test_a_check_that_stopped_running_is_a_gateway_matter():
    old = int(NOW) - 2 * 3600
    shown, code = lines(f"ok {old} 34\n")
    assert code == 1
    assert shown[1] == "The checks have not run for 2 hours: they may have stopped."
    assert shown[2] == "Run: sudo tvgw doctor"
    days = int(NOW) - 3 * 86400
    assert lines(f"ok {days} 34\n")[0][0].startswith("tvgw: the protection held at 2026-10-23 ")
    assert lines(f"ok {days} 34\n")[0][1] == "The checks have not run for 3 days: they may have stopped."
    assert lines(f"ok {int(NOW) + 60} 34\n")[0][1].endswith(
        "this one is under a minute old."
    )  # clock set back


def test_no_status_file_yet_and_one_that_cannot_be_parsed():
    shown, code = lines(None)
    assert code == 1 and shown[0] == "tvgw: no check has run since this computer started."
    assert len(shown) == 3
    for bad in (
        *("", "ok", "ok 123", "ok nope 3", "fail 123", "ok 123 3 extra", "fail 123 Services", "maybe 1 2"),
        *("ok 123 3 held", "ok 123 3 held Disk", "ok 123 3 hold disk", "ok 123 x held disk"),
        *("fail 123 a.b", "ok 123 3 held a.b"),
    ):
        shown, code = lines(bad)
        assert code == 1 and shown[0] == "tvgw: the last check's verdict could not be read.", bad


def test_the_lines_carry_check_names_and_times_only():
    """The status file is readable by every account and holds no detail; neither does what status prints."""
    first = lines(f"fail {T} services tv_route\n")[0][0]
    assert re.fullmatch(r"tvgw: 2 checks failed at \d\d:\d\d: services, tv_route\.", first)
    assert all(not re.search(r"\d+\.\d+\.\d+", line) for line in lines(f"ok {T} 34\n")[0])


def test_main_reads_the_status_file_verify_writes(status_file):
    verify.write_status(verify.Result(checks=[verify.Check("ruleset", True)], t=float(T)), str(status_file))
    out = []
    assert status.main(str(status_file), now=NOW, out=out.append) == 0
    assert out[0] == "tvgw: the protection held at 09:56 (1 checks passed)."
    assert status.main(str(status_file.parent / "absent.txt"), now=NOW, out=out.append) == 1


def test_an_unreadable_status_file_is_said_not_raised(tmp_path):
    d = tmp_path / "status.txt"
    d.mkdir()  # reading a directory raises IsADirectoryError, an OSError
    out = []
    assert status.main(str(d), now=NOW, out=out.append) == 1
    assert out[0] == "tvgw: the last check's verdict could not be read."


def test_tvgw_status_reads_no_settings_file(tmp_path, monkeypatch, capsys, status_file):
    """With a settings file this account may not read, every other command stops; status answers."""
    conf = tmp_path / "tvgw.conf"
    conf.write_text("TV_IP=10.10.10.17\n")
    monkeypatch.setattr(config, "load", lambda *a, **k: pytest.fail("status must not load the settings"))
    status_file.write_text(f"fail {T} services\n")
    assert cli.main(["--conf", str(conf), "status"]) == 1
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith("tvgw: 1 check failed at ") and out[2] == "Run: sudo tvgw doctor"


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads any file")
@pytest.mark.parametrize(
    ("line", "code"),
    [("ok {t} 34", 0), ("fail {t} services", 1), ("fail {t} tv_paths", 2), (None, 1)],
)
def test_status_gives_each_exit_tier_with_a_settings_file_it_may_not_read(
    tmp_path, capsys, status_file, line, code
):
    """The settings file really unreadable (mode 0), not a stand-in: every exit tier still comes."""
    conf = tmp_path / "tvgw.conf"
    conf.write_text("TV_IP=10.10.10.17\n")
    if line is None:
        status_file.unlink(missing_ok=True)
    else:
        status_file.write_text(line.format(t=T) + "\n")
    conf.chmod(0)
    try:
        got = cli.main(["--conf", str(conf), "status"])
    finally:
        conf.chmod(stat.S_IRUSR | stat.S_IWUSR)
    out = capsys.readouterr().out.splitlines()
    assert got == code and len(out) == 3, out


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads any file")
def test_a_settings_file_outside_adm_is_one_sentence_not_a_traceback(tmp_path, capsys):
    conf = tmp_path / "tvgw.conf"
    conf.write_text("TV_IP=10.10.10.17\n")
    conf.chmod(0)
    try:
        with pytest.raises(SystemExit) as e:
            cli.main(["--conf", str(conf), "brief"])
    finally:
        conf.chmod(stat.S_IRUSR | stat.S_IWUSR)
    assert e.value.code == cli.NEEDS_SETTINGS
    assert cli.NEEDS_SETTINGS == (
        "tvgw: this needs the gateway's settings: run it with sudo, or ask the computer's owner to add your"
        " account to the adm group"
    )


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads any file")
def test_a_store_outside_adm_is_the_same_sentence(tmp_path, monkeypatch):
    from tvgw import db

    store = tmp_path / "tvgw.db"
    db.connect(str(store)).close()
    store.chmod(0)
    conf = tmp_path / "tvgw.conf"
    pin_paths(monkeypatch, db_path=str(store))
    conf.write_text("")
    try:
        with pytest.raises(SystemExit) as e:
            cli.main(["--conf", str(conf), "size"])
    finally:
        store.chmod(stat.S_IRUSR | stat.S_IWUSR)
    assert e.value.code == cli.NEEDS_SETTINGS


def test_a_permission_error_inside_a_command_is_the_same_sentence(tmp_path, monkeypatch):
    conf = tmp_path / "tvgw.conf"
    conf.write_text("")

    def denied(a, s, prof):
        raise PermissionError(13, "Permission denied", "/var/lib/tvgw/onscreen.log")

    monkeypatch.setattr(cli, "cmd_size", denied)
    parser = cli.build_parser
    monkeypatch.setattr(cli, "build_parser", lambda: _with(parser(), "size", denied))
    monkeypatch.setattr(cli.os, "geteuid", lambda: 1000)
    with pytest.raises(SystemExit) as e:
        cli.main(["--conf", str(conf), "size"])
    assert e.value.code == cli.NEEDS_SETTINGS
    # root may read every file of the gateway's: its PermissionError is something else, and is raised
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    with pytest.raises(PermissionError, match="Permission denied"):
        cli.main(["--conf", str(conf), "size"])


def _with(parser, name, fn):
    for action in parser._subparsers._group_actions:  # the subcommand's handler, replaced
        if name in action.choices:
            action.choices[name].set_defaults(fn=fn)
    return parser


def test_what_is_counting_follows_the_three_lines_and_changes_no_exit_tier(status_file):
    """(counting) The file `tvgw verify --record` leaves beside the status: one plain line for each count
    that runs, under its group's heading, after the three; keys, states, dates and counts only, so nothing
    in it can name the household or say when the TV was watched. A file the record stopped writing says so
    instead."""
    import os

    from tvgw import counting

    status_file.write_text(f"fail {T} services\n", encoding="utf-8")
    counting_file = status_file.parent / counting.FILE
    counting_file.write_text(
        "probe counting 2026-10-23 2026-11-06\nlive stopped 2026-10-20 -\n", encoding="utf-8"
    )
    os.utime(counting_file, (NOW - 300, NOW - 300))
    out = []
    assert status.main(str(status_file), now=NOW, out=out.append) == 1
    assert out[3:] == [
        "Counting, and refusing nothing until you decide:",
        "  a test from the TV's place every 10 minutes: since 23 October; its two weeks end on 6 November. To let"
        " the gateway undo a change that fails it: APPLY_CONFIRM=revert",
    ]
    os.utime(counting_file, (NOW - 7200, NOW - 7200))
    out = []
    assert status.main(str(status_file), now=NOW, out=out.append) == 1
    assert out[3:] == ["What is counting is not known: it was last recorded 2 hours ago."]
    counting_file.write_text("garbage\n", encoding="utf-8")
    os.utime(counting_file, (NOW - 300, NOW - 300))
    out = []
    status.main(str(status_file), now=NOW, out=out.append)
    assert len(out) == 3


# ---- (decision 130) what changed since you last looked -------------------------------------------------------

FRI = NOW + 4 * 86400  # Friday 30 October 2026, 10:00: four days after Monday's look at NOW
TUE, WED, THU = NOW + 86400 - 10 * 3600, NOW + 2 * 86400 - 10 * 3600, NOW + 3 * 86400 - 10 * 3600  # midnights


def log_text(*events) -> str:
    """The log's lines for (time, kind, subject, words) tuples."""
    return "".join(f"{int(t)}\t{kind}\t{subject}\t{words}\n" for t, kind, subject, words in events)


def failed(t, name):
    return (t, "check-failed", name, f'the check "{name}" failed')


def held(t, name):
    return (t, "check-held", name, f'the check "{name}" held again')


def blocklists(t, n=1):  # since.ledger_words' words, written out: nothing of the package runs at import
    return (
        t,
        "ledger",
        "list_refresh",
        "1 change to the blocklists" if n == 1 else f"{n} changes to the blocklists",
    )


WEEK_OF = (  # the brief's own example, Tuesday to Thursday
    failed(TUE + 2 * 3600 + 600, "uplink_router"),
    held(TUE + 2 * 3600 + 2400, "uplink_router"),
    (WED + 4 * 3600 + 31 * 60, "boot", "0f0e0d0c-0b0a-4909-8807-060504030201", "the gateway restarted"),
    (
        WED + 4 * 3600 + 35 * 60,
        "update",
        str(int(WED + 4 * 3600 + 35 * 60)),
        "12 system updates were installed",
    ),
    blocklists(THU + 3600, 2),
    blocklists(THU + 5 * 3600),
)


def look(monkeypatch, status_file, since_log, events, now=FRI, looked=NOW, **kw):
    """`tvgw status` at `now` with the log holding `events`, for the account `owner` that last looked at
    `looked` (None: never); returns its lines after the three, and its exit status."""
    from tvgw import since

    monkeypatch.setenv("SUDO_USER", "owner")
    status_file.write_text(f"ok {int(now) - 240} 34\n", encoding="utf-8")
    since_log.write_text(log_text(*events), encoding="utf-8")
    stamp = os.path.join(since.LOOKED, "owner")
    if looked is not None:
        open(stamp, "w").close()
        os.utime(stamp, (looked, looked))
    out = []
    code = status.main(str(status_file), now=now, out=out.append, **{"mark": False, **kw})
    assert out[:3] == [
        f"tvgw: the protection held at {status._when(now - 240, now)} (34 checks passed).",
        "The checks run every 10 minutes; this one is 4 minutes old.",
        "Nothing needs your attention.",
    ]
    return out[3:], code


def test_what_changed_since_the_last_look_comes_in_plain_words_after_the_three_lines(
    monkeypatch, status_file, since_log
):
    """(decision 130) The owner looks every few days: what happened in between first, oldest first, a check's
    failure and its recovery on one line, a ledger kind summed for its day, and the exit status as it was."""
    said, code = look(monkeypatch, status_file, since_log, WEEK_OF)
    assert code == 0
    assert said == [
        "Since you last looked, 4 days ago:",
        '  Tuesday 02:10: the check "uplink_router" failed; it held again at 02:40',
        "  Wednesday 04:31: the gateway restarted",
        "  Wednesday 04:35: 12 system updates were installed",
        "  Thursday: 3 changes to the blocklists",
    ]


def test_the_words_come_before_what_is_counting(monkeypatch, status_file, since_log):
    counting_file = status_file.parent / "counting.txt"
    counting_file.write_text("probe counting 2026-10-23 2026-11-06\n", encoding="utf-8")
    os.utime(counting_file, (FRI - 300, FRI - 300))
    said, _ = look(monkeypatch, status_file, since_log, WEEK_OF[2:3])
    assert said[:2] == ["Since you last looked, 4 days ago:", "  Wednesday 04:31: the gateway restarted"]
    assert said[2] == "Counting, and refusing nothing until you decide:"


def test_a_check_that_failed_more_than_twice_is_one_line_with_the_count_and_the_first_and_last_time(
    monkeypatch, status_file, since_log
):
    twice = [failed(TUE + 3600, "disk"), held(TUE + 4200, "disk"), failed(WED + 3600, "disk")]
    said, _ = look(monkeypatch, status_file, since_log, twice)
    assert said[1:] == [  # two failures: a line each; the one that still fails says no more
        '  Tuesday 01:00: the check "disk" failed; it held again at 01:10',
        '  Wednesday 01:00: the check "disk" failed',
    ]
    thrice = [*twice, held(THU + 600, "disk"), failed(THU + 3600, "disk"), held(THU + 7200, "disk")]
    said, _ = look(monkeypatch, status_file, since_log, thrice)
    assert said[1:] == [
        '  Tuesday 01:00: the check "disk" failed 3 times, the last at Thursday 01:00; it held again each time'
    ]
    still = [*thrice[:-1]]  # the third failure has not held again
    said, _ = look(monkeypatch, status_file, since_log, still)
    assert said[1:] == ['  Tuesday 01:00: the check "disk" failed 3 times, the last at Thursday 01:00']
    # a failure before the look that held again after it
    said, _ = look(monkeypatch, status_file, since_log, [failed(NOW - 600, "disk"), held(TUE + 600, "disk")])
    assert said[1:] == ['  Tuesday 00:10: the check "disk" held again']


def test_past_twelve_lines_the_newest_are_shown_after_how_many_earlier_ones_are_not(
    monkeypatch, status_file, since_log
):
    """What happened last matters most: the newest 12 in time order, after the count of the earlier ones."""
    many = [
        (TUE + 600 * i, "boot", f"0f0e0d0c-0b0a-4909-8807-0605040302{i:02d}", "the gateway restarted")
        for i in range(19)
    ]
    said, _ = look(monkeypatch, status_file, since_log, many)
    assert said[:3] == [
        "Since you last looked, 4 days ago:",
        "  and 7 earlier ones, not shown",
        "  Tuesday 01:10: the gateway restarted",
    ]
    assert len(said) == 1 + 1 + 12 and said[-1] == "  Tuesday 03:00: the gateway restarted"
    said, _ = look(monkeypatch, status_file, since_log, many[:12])
    assert len(said) == 13 and said[1] == "  Tuesday 00:00: the gateway restarted"


def test_a_line_whose_time_is_no_date_is_left_out_and_the_rest_are_said(monkeypatch, status_file, since_log):
    """A time `int()` reads that no date can be made of raised in the middle of the owner's one command."""
    from tvgw import since

    odd = [
        (-(10**20), "boot", "0f0e0d0c-0b0a-4909-8807-0605040302ff", "the gateway restarted"),
        (10**15, "version", "0.1.0", "tvgw 0.1.0 was installed"),
        (1000, "version", "0.2.0", "tvgw 0.2.0 was installed"),
    ]
    said, code = look(monkeypatch, status_file, since_log, [*WEEK_OF[:3], *odd, *WEEK_OF[3:]])
    good, _ = look(monkeypatch, status_file, since_log, WEEK_OF)
    assert (said, code) == (good, 0) and len(said) == 5
    assert said[1] == '  Tuesday 02:10: the check "uplink_router" failed; it held again at 02:40'
    assert [since.parse(f"{int(t)}\t{k}\t{x}\t{w}") for t, k, x, w in odd] == [None, None, None]
    assert since.parse("1577836800\tversion\t0.1.0\tw") is not None  # 2020-01-01, the first time kept


def test_a_section_that_fails_leaves_the_output_and_the_exit_status_as_they_were(
    monkeypatch, status_file, since_log
):
    """`tvgw status` must never fail for what changed: the three lines, the notes, what is counting and the
    exit status stay as they are without the log."""
    from tvgw import since, updates

    status_file.write_text(f"fail {T} services\n", encoding="utf-8")
    (status_file.parent / verify.NOTES).write_text(f"{updates.NOTE_WAITING} {int(NOW - 20 * 86400)}\n")
    counting_file = status_file.parent / "counting.txt"
    counting_file.write_text("probe counting 2026-10-23 2026-11-06\n", encoding="utf-8")
    os.utime(counting_file, (NOW - 300, NOW - 300))
    today = []
    code = status.main(str(status_file), now=NOW, out=today.append)  # no log
    assert len(today) == 6 and "Security updates have waited" in today[3]
    since_log.write_text(log_text(*WEEK_OF), encoding="utf-8")

    def broken(*a, **k):
        raise ValueError("year -3168808781 is out of range")

    monkeypatch.setattr(since, "status_lines", broken)
    out = []
    assert status.main(str(status_file), now=NOW, out=out.append, mark=False) == code == 1
    assert out == today


def test_an_account_that_never_looked_is_shown_the_last_7_days(monkeypatch, status_file, since_log):
    old = (FRI - 8 * 86400, "version", "0.7.1", "tvgw 0.7.1 was installed")
    said, _ = look(monkeypatch, status_file, since_log, [old, *WEEK_OF[2:4]], looked=None)
    assert said == [
        "In the last 7 days:",
        "  Wednesday 04:31: the gateway restarted",
        "  Wednesday 04:35: 12 system updates were installed",
    ]
    said, _ = look(monkeypatch, status_file, since_log, [old], looked=None)
    assert said == ["Nothing has changed in the last 7 days."]


def test_a_look_newer_than_every_line_says_nothing_has_changed(monkeypatch, status_file, since_log):
    said, code = look(monkeypatch, status_file, since_log, WEEK_OF, looked=FRI - 7200)
    assert (said, code) == (["Nothing has changed since you last looked, 2 hours ago."], 0)
    said, _ = look(monkeypatch, status_file, since_log, [])  # an empty log: installed, nothing yet
    assert said == ["Nothing has changed since you last looked, 4 days ago."]


def test_the_tvs_lines_are_whole_days_with_no_time_of_day(monkeypatch, status_file, since_log):
    """The log is about the gateway, never about the TV: what follows the TV being on or off is counted per
    day under the day's midnight, and said as `<day>: ...`; a day that ended before the look is not."""
    from tvgw import since

    tv = [
        (WED, "check-failed", "tv_paths", 'the check "tv_paths" failed 2 times; it held again each time'),
        (WED, "ledger", "tv_link_up", since.ledger_words("tv_link_up", 3)),
        (NOW - 86400 - 10 * 3600, "ledger", "tv_link_down", since.ledger_words("tv_link_down", 1)),  # Sunday
    ]
    said, _ = look(monkeypatch, status_file, since_log, [*tv, WEEK_OF[2]])
    assert said == [
        "Since you last looked, 4 days ago:",
        '  Wednesday: the check "tv_paths" failed 2 times; it held again each time; the TV\'s port came up 3 times',
        "  Wednesday 04:31: the gateway restarted",
    ]
    assert status.ACT_CHECKS <= since.TV_CHECKS
    # the TV's lines of the day of the look itself, written after midnight, are shown at the next look
    said, _ = look(monkeypatch, status_file, since_log, tv[:1], now=THU + 9 * 3600, looked=WED + 23 * 3600)
    assert said[1:] == ['  Wednesday: the check "tv_paths" failed 2 times; it held again each time']
    said, _ = look(monkeypatch, status_file, since_log, tv[:1], now=THU + 9 * 3600, looked=THU + 8 * 3600)
    assert said == ["Nothing has changed since you last looked, 60 minutes ago."]


def test_a_log_that_cannot_be_read_and_a_folder_that_cannot_be_written_leave_todays_output(
    monkeypatch, status_file, since_log, tmp_path
):
    """A user who can neither read the log nor write the folder gets today's output, without a word."""
    from tvgw import since

    status_file.write_text(f"ok {T} 34\n", encoding="utf-8")
    today = []
    assert status.main(str(status_file), now=NOW, out=today.append) == 0  # no log at all
    assert len(today) == 3
    since_log.mkdir()  # a log that cannot be read, even by root
    (tmp_path / "file").write_text("")
    monkeypatch.setattr(since, "LOOKED", str(tmp_path / "file" / "looked"))  # nor written
    monkeypatch.setattr(since, "on_terminal", lambda: True)
    out = []
    assert status.main(str(status_file), now=NOW, out=out.append) == 0
    assert out == today
    since_log.rmdir()
    since_log.write_text(log_text(WEEK_OF[2]), encoding="utf-8")  # read, and the look not kept
    out = []
    assert status.main(str(status_file), now=FRI, out=out.append) == 1  # four days old: stopped
    assert out[3:] == ["In the last 7 days:", "  Wednesday 04:31: the gateway restarted"]


def test_only_a_look_on_a_terminal_is_marked_and_never_with_since_or_no_mark(
    monkeypatch, status_file, since_log
):
    from tvgw import since

    stamp = os.path.join(since.LOOKED, "owner")
    terminal = {"on": False}
    monkeypatch.setattr(since, "on_terminal", lambda: terminal["on"])
    look(monkeypatch, status_file, since_log, WEEK_OF, looked=None, mark=None)  # not a terminal
    assert not os.path.exists(stamp)
    terminal["on"] = True
    look(monkeypatch, status_file, since_log, WEEK_OF, looked=None, mark=False)  # --no-mark
    look(monkeypatch, status_file, since_log, WEEK_OF, looked=None, mark=None, period=since.period("3d"))
    assert not os.path.exists(stamp)
    said, _ = look(monkeypatch, status_file, since_log, WEEK_OF, looked=None, mark=None)
    assert said[0] == "In the last 7 days:"  # read before it is marked
    assert stat.S_IMODE(os.stat(stamp).st_mode) == 0o660
    os.utime(stamp, (NOW, NOW))
    said, _ = look(monkeypatch, status_file, since_log, WEEK_OF, looked=None, mark=None)
    assert said[0] == "Since you last looked, 4 days ago:" and os.stat(stamp).st_mtime > NOW
    monkeypatch.setenv("SUDO_USER", "../owner")  # never a path
    assert since.login() is None


def test_since_prints_that_period_instead_and_its_option_is_checked(monkeypatch, status_file, since_log):
    from tvgw import since

    said, _ = look(monkeypatch, status_file, since_log, WEEK_OF, looked=FRI - 60, period=since.period("36h"))
    assert said == [
        "In the last 36 hours:",
        "  Thursday: 3 changes to the blocklists",
    ]
    said, _ = look(monkeypatch, status_file, since_log, WEEK_OF, period=since.period("1h"))
    assert said == ["Nothing has changed in the last hour."]
    assert since.period("2w") == (14 * 86400, "2 weeks") and since.period("1d") == (86400, "day")
    for bad in ("0d", "3", "3m", "-1d", "12345h", "3 d"):
        with pytest.raises(ValueError):
            since.period(bad)
    seen = {}
    monkeypatch.setattr(status, "main", lambda **kw: seen.update(kw) or 0)
    assert cli.main(["status", "--since", "3d", "--no-mark"]) == 0
    assert seen == {"period": (3 * 86400, "3 days"), "mark": False}
    assert cli.main(["status"]) == 0
    assert seen == {"period": None, "mark": None}
    with pytest.raises(SystemExit) as e:
        cli.main(["status", "--since", "3m"])
    assert e.value.code == 2


def test_every_ledger_kind_has_words_that_hold_their_count():
    from tvgw import ledger, since

    for kind in ledger.KINDS:
        for n in (1, 2, 17):
            words = since.ledger_words(kind, n)
            assert since.count_of(words) == n and "{" not in words, (kind, words)
    assert since.ledger_words("a_kind_from_later", 4) == "a kind from later 4 times"
