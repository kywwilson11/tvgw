"""(updates) Design decision 137: an update answers only for a check it broke. The checks are read right
before an install and after it; a check that was failing before keeps tvgw's new package and is said, and
the system's updates record it apart from the checks they broke. A reading that cannot be had counts every
failing check, as before."""

from dataclasses import replace

import pytest
from test_updates import S, all_mode, apt_installs, fake_env, sound_night
from test_updates_safe import package, weigh

from tvgw import updates

KEPT = "failed before the install as after it, so the update was kept"


def asked(env_box: list, *verdicts):
    """verify's answers in turn (a list of failing checks, or an exception it raises), each ask noting how
    many packages apt had installed by then, so the test sees when each reading was taken."""
    left, seen = iter(verdicts), []

    def answer():
        seen.append(len(apt_installs(env_box[0])))
        got = next(left)
        if not isinstance(got, list):
            raise got
        return got

    return answer, seen


def judge(tmp_path, *verdicts):
    box: list = []
    verify, seen = asked(box, *verdicts)
    box.append(env := package(tmp_path, verify=verify))
    return updates.install(all_mode(tmp_path), env, "night"), seen


@pytest.mark.parametrize(
    "verdicts, asks, outcome, why",
    [
        # failing before as after: the install is kept and says so, and nobody asks a second time
        ([["disk"], ["disk"]], [0, 1], "installed", f"disk {KEPT}"),
        ([["disk", "web"], ["web", "disk"]], [0, 1], "installed", f"web, disk {KEPT}"),
        ([[], []], [0, 1], "installed", None),
        # a check the install broke, still failing when asked again, puts the package back
        (
            [["disk"], ["jobs", "disk"], ["jobs"], []],
            [0, 1, 1, 2],
            "rolled_back",
            "verify failed: jobs (failing before the install too, and not counted: disk); 0.3.2 was put back",
        ),
        ([[], ["jobs", "web"], ["web"], []], [0, 1, 1, 2], "rolled_back", "verify failed: web; 0.3.2 was put back"),
        # a second ask that cannot be read holds nothing
        ([[], ["jobs"], ["verify"], []], [0, 1, 1, 2], "rolled_back", "verify failed: jobs; 0.3.2 was put back"),
        # a check that fails once and holds when asked again was not broken by the install
        ([[], ["jobs"], []], [0, 1, 1], "installed", None),
        ([["disk"], ["jobs", "disk"], ["disk"]], [0, 1, 1], "installed", f"disk {KEPT}"),
        # a reading before that cannot be had: every failing check counts, at once, as before
        ([OSError("no store"), ["disk"], []], [0, 1, 2], "rolled_back", "verify failed: disk; 0.3.2 was put back"),
        ([["verify"], ["disk"], []], [0, 1, 2], "rolled_back", "verify failed: disk; 0.3.2 was put back"),
    ],
)  # fmt: skip
def test_tvgws_own_package_goes_back_only_for_a_check_it_broke(tmp_path, verdicts, asks, outcome, why):
    """A full disk, an unsynced clock or a silent home router put every night's new tvgw back, though the
    update broke nothing: any failing check after the install counted."""
    run, seen = judge(tmp_path, *verdicts)
    assert (run["tvgw"]["outcome"], run["tvgw"].get("why")) == (outcome, why)
    assert seen == asks  # the reading before comes after the downloads and the store's copy, before apt


def test_a_kept_install_says_which_checks_failed_before_it_wherever_its_run_is_told(tmp_path):
    run, _ = judge(tmp_path, ["disk"], ["disk"])
    assert updates.run_sentence(run, "") == f"The gateway installed tvgw 0.4.0 (disk {KEPT})."


@pytest.mark.parametrize(
    "before, after, verify, failing_before, held, said",
    [
        ([], [], "held", None, None, "its checks held afterwards"),
        (
            ["disk"], ["disk"], "as before: disk", None,
            "the gateway's checks were failing before the updates as after them (disk)",
            "the gateway's checks were failing before the updates as after them (disk)",
        ),
        (
            ["disk", "web"], ["jobs", "disk", "web"], "failed: jobs", ["disk", "web"],
            "the gateway's checks failed after the updates (jobs)",
            "afterwards the gateway's checks found trouble (jobs; disk, web failing before the updates too)",
        ),
        (
            OSError("no store"), ["disk"], "failed: disk", None,
            "the gateway's checks failed after the updates (disk)",
            "afterwards the gateway's checks found trouble (disk)",
        ),
    ],
)  # fmt: skip
def test_the_systems_updates_tell_the_checks_they_broke_from_those_failing_before(
    tmp_path, before, after, verify, failing_before, held, said
):
    """The record said the checks "failed after the updates" when they had been failing before them. The
    night's restart is still held in all but `held`: a gateway failing before cannot judge the restart."""
    box: list = []
    answer, seen = asked(box, before, after)
    box.append(env := sound_night(tmp_path, verify=answer))
    run = updates.install(replace(S, update_install="security", state_dir=str(tmp_path)), env, "night")
    assert (run["verify"], run.get("failing_before")) == (verify, failing_before)
    assert (run["reboot"], run.get("reboot_why")) == (("held", held) if held else ("done", None))
    assert said in updates.run_sentence(run, "") and len(seen) == 2


@pytest.mark.parametrize(
    "verify, ok", [("held", True), ("as before: disk", False), ("failed: jobs", False), (None, True)]
)
def test_may_reboot_restarts_only_on_checks_that_held_or_were_not_asked(verify, ok):
    assert weigh({"verify": verify, "failing_before": ["disk"]})[0] is ok


def test_without_unattended_upgrades_no_reading_is_taken_before_the_system_step(tmp_path):
    env = fake_env(tmp_path, verify=lambda: pytest.fail("asked"))
    run = updates.install(replace(S, update_install="security", state_dir=str(tmp_path)), env, "night")
    assert run["system"]["outcome"] == "skipped" and "verify" not in run
