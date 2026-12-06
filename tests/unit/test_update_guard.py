"""(updates) Design decision 120: the update guard. Before a night's updates that bring a firmware package or a
kernel, the firmware's files are saved and the kernels noted; after the restart, the router is asked for 8
minutes, with one fresh join of the Wi-Fi at half of them, and when it never answers, the guard is disarmed,
the firmware's files are put back, the new kernel is removed, and the gateway restarts once more, only on a
clean dpkg audit and a sound next boot. The first test holds what a gateway with UPDATE_INSTALL=off, the
reference among them until its owner turns installs on, does once this is deployed: none of it. Every
command goes through a fake runner; no test here touches a system, a router or a Wi-Fi."""

import json
import os
import re
import stat
from dataclasses import replace

import pytest
from conftest import NOW, ROOT
from test_updates import fake_env, space
from test_uplink_router import CONN, STATE, UP, UUID, files, router, spooled

from tvgw import cli, ledger, status, updates, verify
from tvgw.config import Settings

OLD, NEW = "6.12.47+rpt-rpi-2712", "6.12.62+rpt-rpi-2712"  # the kernel that ran, and the night's
BRCM = ["/usr/lib/firmware/brcm/brcmfmac43455-sdio.bin", "/usr/lib/firmware/brcm/brcmfmac43455-sdio.txt"]
BLUEZ = ["/usr/lib/firmware/brcm/BCM4345C0.hcd"]
LISTED = {  # dpkg -L: the root, directories, a diversion's line and the files
    "firmware-brcm80211": ["/.", "/usr", "/usr/lib/firmware", "/usr/lib/firmware/brcm", *BRCM],
    "bluez-firmware": ["/.", "/usr/lib/firmware/brcm", *BLUEZ, "package diverts others to: /x.distrib"],
}
TREE = {  # what lstat finds: each file 1 MiB, the .txt a symlink, the rest directories
    **dict.fromkeys(
        ["/.", "/usr", "/usr/lib/firmware", "/usr/lib/firmware/brcm"], (stat.S_IFDIR | 0o755, 4096)
    ),
    BRCM[0]: (stat.S_IFREG | 0o644, 1 << 20),
    BRCM[1]: (stat.S_IFLNK | 0o777, 1 << 20),
    BLUEZ[0]: (stat.S_IFREG | 0o644, 1 << 20),
}
SIM = (  # apt's simulation of a night that brings the Wi-Fi's firmware, the Bluetooth's and a kernel
    "Inst bluez-firmware [1.2-9+rpt2] (1.2-9+rpt3 Raspberry Pi Foundation:stable [all])\n"
    "Inst firmware-brcm80211 [1:20230625-2+rpt3] (1:20240709-2+rpt3 Raspberry Pi Foundation:stable [all])\n"
    f"Inst linux-image-{NEW} (1:6.12.62-1+rpt1 Raspberry Pi Foundation:stable [arm64])\n"
    "Inst linux-image-rpi-2712 [1:6.12.47-1+rpt1] (1:6.12.62-1+rpt1 Raspberry Pi Foundation:stable [arm64])\n"
    "Inst libc6 [2.36-9+rpt2+deb12u12] (2.36-9+rpt2+deb12u13 Debian-Security:12/stable-security [arm64])\n"
    "3 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\n"
)
UNIT = ROOT / "deploy" / "systemd" / "tvgw-update-boot.service"


def on(tmp_path, **kw) -> Settings:
    return replace(
        Settings(), update_install="all", state_dir=str(tmp_path), db_path=str(tmp_path / "tvgw.db"), **kw
    )


def at(s: Settings, name: str) -> str:
    return updates.guard_file(s, name)


def kept_files(s: Settings, env) -> list[str]:
    """The files the guard keeps, as the fake file system holds them."""
    return [path for path in env.files if path.startswith(updates.guard_dir(s))]


def seen(env, *kinds: str) -> list[str]:
    """The env's order, cut to the entries of these kinds."""
    return [e for e in env.order if e in kinds]


def lstat(tree: dict):
    def look(path):
        if path not in tree:
            raise FileNotFoundError(path)
        mode, size = tree[path]
        return os.stat_result((mode, 0, 0, 1, 0, 0, size, 0, 0, 0))

    return look


class Box:
    """A gateway's packages as dpkg and apt answer for them: `installed` until unattended-upgrade runs and
    `upgraded` from then on; `apt-get remove` takes its packages and every one in `depends` on them away,
    and `apt-get install` brings its own and what each `pulls` in. The kernel `running` is uname's. Each
    command is logged in the env's order by its first two words."""

    def __init__(self, installed, upgraded=None, depends=(), remove_rc=0, untar_rc=0, install_rc=0,
                 audit=(0, ""), running=OLD, pulls=None):  # fmt: skip
        self.start, self.installed, self.running, self.pulls = (
            set(installed),
            set(installed),
            running,
            pulls or {},
        )
        self.upgraded, self.depends = set(upgraded or installed), set(depends)
        self.remove_rc, self.untar_rc, self.install_rc, self.audit = remove_rc, untar_rc, install_rc, audit

    def env(self, tmp_path, files=None, **kw):
        env = fake_env(tmp_path, files={updates.UNATTENDED: "", **(files or {})}, lstat=lstat(TREE), **kw)
        env.run = self.run
        self.order, self.calls = env.order, env.calls
        return env

    def run(self, argv, timeout=60, env=None):
        self.calls.append(list(argv))
        self.order.append(" ".join(argv[:2]))
        words = argv[2:] if argv[0] == "env" else argv
        if words[0] == updates.UNATTENDED:
            self.installed = self.upgraded
        elif argv in (updates.KERNELS, updates.DPKG_INSTALLED):
            names = sorted(
                n for n in self.installed if argv == updates.DPKG_INSTALLED or n.startswith("linux-image-")
            )
            return 0, "".join(f"installed\t{n}\n" for n in names)
        elif argv == updates.DPKG_LIST:  # a package the night brought is new; the others keep their version
            return 0, "".join(f"{n}\t{'1' if n in self.start else '2'}\n" for n in self.installed)
        elif words[:3] == ["apt-get", "-s", "-q"]:
            return 0, SIM
        elif argv[:2] == ["dpkg", "-L"]:
            return (
                (0, "\n".join(LISTED[argv[2]]) + "\n") if argv[2] in self.installed else (1, "not installed")
            )
        elif argv == updates.DPKG_AUDIT:
            return self.audit
        elif argv[0] == "uname":
            return 0, f"{self.running}\n"
        elif argv[0] == "tar":
            return self.untar_rc, ""
        elif argv[:4] == ["apt-get", "-y", "-q", "remove"]:
            if self.remove_rc == 0:
                self.installed -= {*argv[4:], *self.depends}
            return self.remove_rc, ""
        elif argv[:2] == ["apt-get", "install"]:
            names = {word for word in argv[6:] if not word.startswith("-")}
            self.installed |= (
                set() if self.install_rc else {*names, *(p for n in names for p in self.pulls.get(n, ()))}
            )
            return self.install_rc, ""
        return 0, ""


INSTALLED = {"firmware-brcm80211", "bluez-firmware", "libc6", f"linux-image-{OLD}", "linux-image-rpi-2712"}
UPGRADED = {*INSTALLED, f"linux-image-{NEW}", f"linux-headers-{NEW}"}
KEPT = {  # the set a night that installed the kernel and both firmwares leaves for the restart
    "t": NOW,
    "firmware": ["bluez-firmware", "firmware-brcm80211"],
    "left_out": [],
    "kernels": [f"linux-image-{OLD}"],
    "kernel_before": OLD,
    "kernels_new": [f"linux-image-{NEW}"],
}


# ---- with UPDATE_INSTALL=off, as on the reference gateway: nothing of the guard runs -------------------------
def test_with_installs_off_no_command_of_the_guard_runs_on_any_night_boot_or_owners_command(tmp_path):
    def touched(*args, **kwargs):
        pytest.fail(f"touched with {args}")

    s = replace(on(tmp_path), update_install="off")
    marker = str(tmp_path / updates.REBOOT_MARKER)
    armed = {marker: "{}", at(s, updates.GUARD_JSON): json.dumps(KEPT), at(s, updates.GUARD_DRILL): ""}
    said = []
    env = fake_env(tmp_path, files=armed, run=touched, router=touched, rejoin=touched, sleep=touched,
                   tar=touched, lstat=touched, quiet=touched, say=said.append)  # fmt: skip
    env.rename = env.mkdir = env.lock = touched
    assert updates.scheduled(s, env) == 0
    assert updates.after_reboot(s, env)["result"] == "held"  # verify, recorded as before; nothing guarded
    assert at(s, updates.GUARD_JSON) in env.files and env.calls == []
    assert updates.take_again(s, env) == updates.guard_drill(s, env, with_kernel=True, now=True) == 1
    assert said[1:] == [updates.GUARD_OFF] * 2


# ---- 1. before the night's updates: what is saved ------------------------------------------------------------
@pytest.mark.parametrize("restart_waits", [False, True])
def test_a_night_without_firmware_or_kernel_makes_no_set_and_drops_an_older_one_unless_its_restart_waits(
    tmp_path, restart_waits
):
    """The older set stays while the restart it guards is still needed: one a TV in use held back, or the one
    `--take-again` leaves for the night, whose own simulation brings nothing."""
    s = on(tmp_path)
    older = {at(s, name): "x" for name in (updates.GUARD_JSON, updates.GUARD_TAR, updates.GUARD_DRILL)}
    used = {at(s, updates.GUARD_USED): "{}"}
    env = Box(INSTALLED).env(
        tmp_path, files={**older, **used, **({updates.REBOOT_FLAG: ""} if restart_waits else {})}
    )
    assert (
        updates.guard_save(s, env, ["libc6", "raspi-firmware", "rpi-eeprom", "linux-headers-rpi-2712"])
        is None
    )
    assert set(older) <= env.files.keys() if restart_waits else not set(older) & env.files.keys()
    assert at(s, updates.GUARD_USED) in env.files and not env.calls  # a put-back's record is not the night's


def test_two_firmware_packages_are_saved_file_by_file_and_the_set_is_armed_last(tmp_path):
    s = on(tmp_path)
    box = Box(INSTALLED)
    env = box.env(tmp_path)
    assert (
        updates.guard_save(s, env, ["libc6", "firmware-brcm80211", "bluez-firmware", "linux-image-rpi-2712"])
        is None
    )
    assert env.files[at(s, updates.GUARD_TAR)].split("\n") == [*BLUEZ, *BRCM]  # no directory, no diversion
    kept = json.loads(env.files[at(s, updates.GUARD_JSON)])
    assert kept == {k: v for k, v in KEPT.items() if k != "kernels_new"}
    assert box.order[-3:] == ["uname -r", "dpkg-query -W", "write guard.json"]  # armed last


MIB = 1 << 20


@pytest.mark.parametrize(
    "free, max_, saved, left",
    [
        (updates.backup.HEADROOM + 3 * MIB, updates.GUARD_MAX, ["bluez-firmware", "firmware-brcm80211"], []),
        (
            updates.backup.HEADROOM + 3 * MIB - 1,
            updates.GUARD_MAX,
            ["bluez-firmware"],
            ["firmware-brcm80211"],
        ),
        (updates.backup.HEADROOM + MIB - 1, updates.GUARD_MAX, [], ["bluez-firmware", "firmware-brcm80211"]),
        (1 << 40, 3 * MIB + 1, ["bluez-firmware", "firmware-brcm80211"], []),
        (1 << 40, 3 * MIB, ["bluez-firmware"], ["firmware-brcm80211"]),  # the total stays under GUARD_MAX
    ],
    ids=["room-for-both", "one-does-not-fit", "no-free-space", "under-the-cap", "at-the-cap"],
)
def test_a_package_that_does_not_fit_is_left_out_and_named(tmp_path, monkeypatch, free, max_, saved, left):
    monkeypatch.setattr(updates, "GUARD_MAX", max_)
    s = on(tmp_path)
    env = Box(INSTALLED).env(tmp_path, statvfs=lambda path: space(free))
    upgrading = ["bluez-firmware", "firmware-brcm80211"] + (["linux-image-rpi-2712"] if not saved else [])
    assert updates.guard_save(s, env, upgrading) is None
    kept = json.loads(env.files[at(s, updates.GUARD_JSON)])
    assert (kept["firmware"], kept["left_out"]) == (saved, left)
    assert (at(s, updates.GUARD_TAR) in env.files) == bool(saved)


def test_firmware_alone_that_does_not_fit_is_said_and_arms_nothing(tmp_path):
    s = on(tmp_path)
    env = Box(INSTALLED).env(tmp_path, statvfs=lambda path: space(0))
    assert updates.guard_save(s, env, ["firmware-brcm80211"]) == "not saved: firmware-brcm80211 did not fit"
    assert not kept_files(s, env)


def tar_fails(path, members):
    raise OSError(28, "No space left on device")


def test_a_tar_that_fails_is_said_in_the_run_and_the_night_installs_and_restarts_as_it_would(tmp_path):
    s = on(tmp_path)
    flag = {updates.REBOOT_FLAG: "", f"/boot/vmlinuz-{NEW}": ""}
    env = Box(INSTALLED, UPGRADED).env(tmp_path, files=flag, tar=tar_fails)
    run = updates.install(s, env, "night")
    assert run["guard"] == "not saved: OSError: [Errno 28] No space left on device"
    assert run["system"]["outcome"] == "installed" and run["reboot"] == "done" and env.order[-1] == "reboot"
    assert not kept_files(s, env)


# ---- 2. after the night's updates: what is new ----------------------------------------------------------------
def test_the_night_asks_apt_once_and_the_set_gains_the_kernels_it_installed(tmp_path):
    s = on(tmp_path)
    flag = {updates.REBOOT_FLAG: "", f"/boot/vmlinuz-{NEW}": ""}
    box = Box(INSTALLED, UPGRADED)
    env = box.env(tmp_path, files=flag)
    run = updates.install(s, env, "night")
    assert "guard" not in run and run["reboot"] == "done"
    assert json.loads(env.files[at(s, updates.GUARD_JSON)]) == KEPT
    assert [c for c in box.calls if "-s" in c] == [list(updates.APT_SIM)]  # one simulation for both
    steps = [
        box.order.index(word) for word in ("apt-get -q", "dpkg -L", updates.UNATTENDED + " -v", "reboot")
    ]
    assert steps == sorted(steps)  # the lists, the save, the upgrade, the restart


def test_a_set_with_no_firmware_and_no_new_kernel_is_removed_after_the_step(tmp_path):
    s = on(tmp_path)
    env = Box(INSTALLED - {"firmware-brcm80211", "bluez-firmware"}, UPGRADED - {f"linux-image-{NEW}"}).env(
        tmp_path
    )
    run = updates.install(s, env, "night")
    assert run["system"]["count"] and not kept_files(s, env)


def test_the_owners_install_now_is_not_guarded(tmp_path):
    s = on(tmp_path)
    env = Box(INSTALLED, UPGRADED).env(tmp_path)
    updates.install(s, env, "owner")
    assert not kept_files(s, env) and "dpkg -L" not in env.order


# ---- 3. after the restart: the router answers, or what came before is put back once ------------------------------
def boot(tmp_path, answers=(), box=None, drill=False, marker="{}", **kw):
    """The boot after a night's restart with KEPT armed: the router answers each ask from `answers`, then
    stays silent; each ask and the one join are logged in the order."""
    s = on(tmp_path)
    box = box or Box(UPGRADED, depends=["linux-image-rpi-2712"])
    asks = list(answers)
    files = {
        str(tmp_path / updates.REBOOT_MARKER): marker,
        at(s, updates.GUARD_JSON): json.dumps(KEPT),
        at(s, updates.GUARD_TAR): "the firmware from before",
        f"/boot/vmlinuz-{OLD}": "",
        f"/boot/vmlinuz-{NEW}": "",
        **({at(s, updates.GUARD_DRILL): ""} if drill else {}),
    }
    env = box.env(tmp_path, files=files, **kw)
    env.router = lambda: env.order.append("ask") or (asks.pop(0) if asks else False)
    joined = kw.get("rejoin", lambda: "failed")
    env.rejoin = lambda: env.order.append("rejoin") or joined()
    return s, env, box


def test_a_router_that_answers_on_the_third_ask_ends_the_guard_and_verify_runs_as_before(tmp_path):
    s, env, _ = boot(tmp_path, [False, False, True], verify=lambda: [])
    run = updates.after_reboot(s, env)
    assert seen(env, "ask", "sleep", "rejoin") == ["ask", "sleep", "ask", "sleep", "ask"]
    assert (run["result"], run["verify"]) == ("held", "held") and "guard" not in run
    assert not kept_files(s, env)
    assert str(tmp_path / updates.REBOOT_MARKER) not in env.files and env.calls == []


HALF = updates.GUARD_WAIT // 2 // updates.GUARD_STEP + 1  # the ask after which the join is made


@pytest.mark.parametrize(
    "joined, answers", [("ok", [False] * HALF + [True]), ("failed", []), ("not tried", [])]
)
def test_one_fresh_join_at_half_the_wait_and_the_asking_goes_on(tmp_path, joined, answers):
    """A router that stopped renewing the lease while the link stayed up was answered, on the reference, by a
    fresh join in two seconds: the guard makes one before it puts anything back, and asks to the end."""
    s, env, _ = boot(tmp_path, answers, rejoin=lambda: joined, verify=lambda: [])
    run = updates.after_reboot(s, env)
    asked = seen(env, "ask", "rejoin")
    assert asked.index("rejoin") == HALF and asked.count("rejoin") == 1
    asks = len(answers) or updates.GUARD_WAIT // updates.GUARD_STEP + 1
    assert asked.count("ask") == asks and env.order.count("sleep") == asks - 1
    if answers:
        assert run["result"] == "held" and not kept_files(s, env)
    else:
        assert json.loads(env.files[at(s, updates.GUARD_USED)])["rejoin"] == joined


@pytest.mark.parametrize(
    "broken, outcome",
    [
        ({"wifi": False}, "not tried"),  # a cable
        ({"carrier": "0"}, "not tried"),
        ({"state": "10 (unmanaged)"}, "not tried"),
        ({"which": None}, "not tried"),  # no NetworkManager
        ({}, "ok"),
        ({"up": (4, "")}, "failed"),
    ],
)
def test_the_join_is_rejoins_own_on_its_conditions_without_its_hour_its_setting_or_a_ledger_line(
    status_file, tmp_path, broken, outcome
):
    gw = replace(on(tmp_path), wan_if="wlan0", uplink_rejoin="off", ledger="on")
    c = {
        "wifi": True,
        "carrier": "1",
        "which": "/usr/bin/nmcli",
        "state": "100 (connected)",
        "up": (0, ""),
        **broken,
    }
    answers = {STATE: (0, c["state"] + "\n"), UUID: (0, f"{CONN}\n"), UP: c["up"]}
    ran = []
    verify.guard.write_atomic(verify.beside(verify.REJOIN_LAST), f"{NOW:.0f}\n")  # a try a minute ago
    got = verify.fresh_join(
        gw,
        lambda cmd, timeout: ran.append((tuple(cmd), timeout)) or answers.get(tuple(cmd), (None, "")),
        lambda p: {"/sys/class/net/wlan0/carrier": f"{c['carrier']}\n"}.get(p, ""),
        lambda p: c["wifi"] and p == "/sys/class/net/wlan0/wireless",
        lambda name: c["which"],
    )
    assert got == outcome and ((UP, verify.REJOIN_WAIT) in ran) == (outcome != "not tried")
    assert spooled(gw) == [] and verify.read_file(verify.beside(verify.REJOIN_LAST)) == f"{NOW:.0f}\n"


@pytest.mark.parametrize(
    "run, read, answers",
    [
        (router(["REACHABLE"]), files(), True),
        (router(ping="1 packets transmitted, 1 received\n"), files(), True),
        (router(["STALE"], ping=""), files(), True),  # a router that ignores pings
        (router(["FAILED"], ping=""), files(), False),
        (router(["REACHABLE"]), files("0"), False),  # no carrier: the firmware did not associate
        (router(routes="[]"), files(), False),  # no route: no lease
    ],
)
def test_the_router_answers_by_uplink_routers_own_test(run, read, answers):
    assert verify.router_answers(replace(Settings(), wan_if="wlan0"), run, read) is answers


PUT_BACK_ORDER = ["rename guard.json", "tar --keep-directory-symlink", "apt-get -y", "dpkg --audit",
                  "write reboot-pending.json", "spool", "sync", "reboot"]  # fmt: skip


def test_a_router_that_never_answers_is_disarmed_first_then_put_back_then_the_gateway_restarts(tmp_path):
    s, env, box = boot(tmp_path, verify=lambda: pytest.fail("verified"))
    run = updates.after_reboot(s, env)
    assert seen(env, *PUT_BACK_ORDER) == PUT_BACK_ORDER
    removed = [f"linux-headers-{NEW}", f"linux-image-{NEW}", "linux-image-rpi-2712"]
    remove = next(c for c in box.calls if c[:2] == ["apt-get", "-y"])
    assert remove[4:] == [f"linux-image-{NEW}", f"linux-headers-{NEW}"]  # the new kernel and its headers
    assert ["tar", "--keep-directory-symlink", "-xpf", at(s, updates.GUARD_TAR), "-C", "/"] in box.calls
    used = json.loads(env.files[at(s, updates.GUARD_USED)])
    assert used == {**KEPT, "rejoin": "failed", "put_back_t": NOW, "drill": False, "removed": removed}
    assert json.loads(env.files[str(tmp_path / updates.REBOOT_MARKER)]) == {"t": NOW, "guard": "put back"}
    assert env.spooled == [["update", "rolled_back", "system", "5"]]  # two firmwares, three packages
    assert at(s, updates.GUARD_JSON) not in env.files and run["result"] == "rolled_back" and not env.stored


@pytest.mark.parametrize(
    "box, files, why",
    [
        (Box(UPGRADED, untar_rc=2), {}, "tar stopped with status 2"),
        (Box(UPGRADED, remove_rc=100), {}, "apt-get remove stopped with status 100"),
        (Box(UPGRADED - {f"linux-image-{OLD}"}), {}, f"the kernel from before, {OLD}, is not installed with"),
        (Box(UPGRADED), {f"/boot/vmlinuz-{OLD}": None}, f"the kernel from before, {OLD}, is not"),
        (Box(UPGRADED, audit=(0, " libc6 (half-configured)")), {}, "dpkg says packages are left half-installed"),
        (Box(UPGRADED), {"/boot": ""}, "/boot is full"),  # the next boot's check: no room on /boot
    ],
    ids=["untar", "removal", "no-kernel-before", "no-image-before", "audit", "boot-check"],
)  # fmt: skip
def test_a_put_back_that_cannot_finish_never_restarts_and_is_a_failed_run(tmp_path, box, files, why):
    s, env, _ = boot(
        tmp_path, box=box, reboot=lambda: pytest.fail("restarted"), statvfs=lambda path: space(0)
    )
    for path, text in files.items():
        env.files.pop(path) if text is None else env.files.__setitem__(path, text)
    run = updates.after_reboot(s, env)
    assert run["result"] == "failed" and run["why"].startswith(why) and updates.load_runs(env.conn) == [run]
    assert str(tmp_path / updates.REBOOT_MARKER) not in env.files and at(s, updates.GUARD_USED) in env.files
    assert updates.run_sentence(run, "").startswith(
        "After the restart for the night's updates the update guard could not put back what came before ("
    ) and updates.run_sentence(run, "").endswith("), so the gateway did not restart.")


def test_a_restart_that_does_not_start_after_a_put_back_is_a_failed_run_and_the_marker_goes(tmp_path):
    s, env, _ = boot(tmp_path, reboot=lambda: 1)
    run = updates.after_reboot(s, env)
    assert (run["result"], run["why"]) == ("failed", "systemctl reboot stopped with status 1")
    assert str(tmp_path / updates.REBOOT_MARKER) not in env.files


WORDS = (
    "after the restart for the night's updates the router could not be reached for 8 minutes, so the firmware"
    " from before was put back and the new kernel removed"
)


@pytest.mark.parametrize(
    "used, said",
    [
        ({"firmware": ["firmware-brcm80211"], "removed": [f"linux-image-{NEW}", "linux-image-rpi-2712"]},
         f"{WORDS} (linux-image-{NEW}, linux-image-rpi-2712); the gateway's checks held afterwards"),
        ({"firmware": ["firmware-brcm80211"], "removed": []},
         f"{WORDS.removesuffix(' and the new kernel removed')}; the gateway's checks held afterwards"),
        ({"firmware": [], "removed": [f"linux-image-{NEW}"], "drill": True},
         "in a drill of the update guard the router was taken as unreachable after the restart, so the new kernel"
         f" was removed (linux-image-{NEW}); the gateway's checks held afterwards"),
    ],
    ids=["both", "firmware", "drill-kernel"],
)  # fmt: skip
def test_the_boot_after_a_put_back_guards_nothing_and_records_it_rolled_back_in_the_owners_words(
    tmp_path, used, said
):
    """A second silent boot with the put-back's record there does nothing: no ask, no command, no restart."""
    s = on(tmp_path)
    marker = str(tmp_path / updates.REBOOT_MARKER)
    files = {marker: json.dumps({"guard": "put back"}), at(s, updates.GUARD_USED): json.dumps(used)}
    env = fake_env(tmp_path, files=files, verify=lambda: [], router=lambda: pytest.fail("asked"),
                   run=lambda *a, **k: pytest.fail(f"ran {a}"), reboot=lambda: pytest.fail("restarted"))  # fmt: skip
    run = updates.after_reboot(s, env)
    assert (run["result"], run["system"]["outcome"], run["verify"]) == ("rolled_back", "rolled_back", "held")
    assert updates.run_sentence(run, "") == said[0].upper() + said[1:] + "."
    assert (
        updates.load_runs(env.conn) == [run]
        and marker not in env.files
        and at(s, updates.GUARD_USED) in env.files
    )
    again = fake_env(tmp_path / "again", files={marker: "{}", at(s, updates.GUARD_USED): json.dumps(used)},
                     router=lambda: pytest.fail("asked"), run=lambda *a, **k: pytest.fail(f"ran {a}"))  # fmt: skip
    assert updates.after_reboot(s, again)["result"] == "held"


def test_a_set_with_nothing_to_put_back_or_one_that_cannot_be_read_guards_nothing(tmp_path):
    for text in ("{not json", json.dumps({**KEPT, "firmware": [], "kernels_new": ["-o", "x y"]})):
        s, env, _ = boot(tmp_path / str(len(text)), verify=lambda: [])
        env.files[at(s, updates.GUARD_JSON)] = text
        assert updates.after_reboot(s, env)["result"] == "held" and "ask" not in env.order


# ---- 4. what the owner is told, and the way forward ---------------------------------------------------------------
def test_tvgw_updates_says_what_was_put_back_when_and_the_command_while_the_record_stands():
    used = {
        "put_back_t": NOW,
        "firmware": ["firmware-brcm80211"],
        "removed": [f"linux-image-{NEW}", "linux-image-rpi-2712"],
    }
    rep = updates.report(
        replace(Settings(), update_install="all"), NOW, None, None, [], "source", "0.5.0", None, None, used
    )
    assert rep.data["put_back"] == used and rep.lines[-1] == (
        "Put back: on Monday 26 October at 10:00, the gateway could not reach your router after the night's"
        f" updates, so it put back the firmware of firmware-brcm80211 and removed linux-image-{NEW} and"
        " linux-image-rpi-2712. To take these updates again: sudo tvgw updates --take-again"
    )
    drill = updates.put_back_line({"drill": True, "firmware": ["bluez-firmware"]})
    assert drill.startswith("Put back: a drill of the update guard put back the firmware of bluez-firmware.")


def taken(tmp_path, box, quiet=True, now=False, removed=(f"linux-image-{NEW}", "linux-image-rpi-2712")):
    s = on(tmp_path)
    used = {**KEPT, "removed": list(removed)}
    said = []
    env = box.env(
        tmp_path, files={at(s, updates.GUARD_USED): json.dumps(used)}, quiet=lambda: quiet, say=said.append
    )
    return s, env, updates.take_again(s, env, now=now), said


def test_take_again_saves_a_set_first_reinstalls_the_firmware_installs_the_removed_and_then_drops_the_record(
    tmp_path,
):
    """The removed kernel's own release is left to the package that pulls kernels in: an archive keeps only its
    newest kernel, so `apt-get install` of the release removed could fail for ever."""
    pulls = {"linux-image-rpi-2712": [f"linux-image-{NEW}"]}
    box = Box(UPGRADED - {f"linux-image-{NEW}", "linux-image-rpi-2712"}, pulls=pulls)
    s, env, rc, said = taken(tmp_path, box)
    installs = [c for c in box.calls if c[:2] == ["apt-get", "install"]]
    assert rc == 0 and installs == [
        ["apt-get", "install", "-y", "-q", "-o", "Dpkg::Options::=--force-confold", "--reinstall", "bluez-firmware", "firmware-brcm80211"],
        ["apt-get", "install", "-y", "-q", "-o", "Dpkg::Options::=--force-confold", "linux-image-rpi-2712"],
    ]  # fmt: skip
    assert box.order.index("dpkg -L") < box.order.index("apt-get install")  # the set first
    assert json.loads(env.files[at(s, updates.GUARD_JSON)])["kernels_new"] == [f"linux-image-{NEW}"]
    assert at(s, updates.GUARD_USED) not in env.files and env.order[-1] != "reboot"
    assert said[-1].endswith(
        "A restart is needed to finish them; the gateway makes it in its next quiet night window, as usual."
    )


def test_take_again_installs_the_removed_kernels_own_packages_when_nothing_else_was_removed(tmp_path):
    removed = [f"linux-headers-{NEW}", f"linux-image-{NEW}"]
    box = Box(UPGRADED - set(removed))
    rc = taken(tmp_path, box, removed=removed)[2]
    assert rc == 0 and [c[6:] for c in box.calls if c[:2] == ["apt-get", "install"]][-1] == removed


def test_take_again_keeps_the_record_when_apt_fails_and_refuses_while_the_tv_is_in_use_unless_now(tmp_path):
    s, env, rc, said = taken(tmp_path / "apt", Box(INSTALLED, install_rc=100))
    assert rc == 1 and at(s, updates.GUARD_USED) in env.files and "apt stopped with status 100" in said[-1]
    s, env, rc, said = taken(tmp_path / "tv", Box(INSTALLED), quiet=False)
    assert rc == 1 and said == [updates.not_quiet("--take-again")] and env.calls == []
    s, env, rc, said = taken(tmp_path / "now", Box(INSTALLED), quiet=False, now=True)
    assert rc == 0 and next(c[:2] for c in env.calls if c[0] == "apt-get") == ["apt-get", "install"]


# the notes `tvgw status` reads, from the store's runs and reading, the flag and the put-back's record
DAY = 86400.0
HELD_RUNS = [
    {"t": NOW - 3 * DAY, "reboot": "done"},
    {"t": NOW - 2 * DAY, "reboot": "held", "reboot_why": "x"},
    {"t": NOW - DAY, "reboot": "failed", "reboot_why": "y"},
    {"t": NOW - 3600, "result": "waited"},
]


@pytest.mark.parametrize(
    "mode, runs, reading, reboot_t, used, want",
    [
        ("all", [], None, None, "", {}),
        ("all", [], None, None, json.dumps({"put_back_t": NOW - DAY}), {"update_put_back": NOW - DAY}),
        ("off", [], None, None, json.dumps({"put_back_t": 1.0, "drill": True}), {"update_drill": 1.0}),
        ("all", HELD_RUNS, None, NOW - 3 * DAY, "", {"restart_held": NOW - 2 * DAY}),
        ("all", HELD_RUNS, None, None, "", {}),  # restarted by hand: no flag
        ("off", HELD_RUNS, None, NOW - 3 * DAY, "", {}),  # as decision 109's check with installs off
        ("all", HELD_RUNS[:1], None, NOW - DAY, "", {}),  # the last weighed restart was made
        ("all", [], {"security": 2, "since": NOW - 15 * DAY}, None, "", {"updates_waiting": NOW - 15 * DAY}),
        ("off", [], {"security": 2, "since": NOW - 14 * DAY}, None, "", {}),  # SECURITY_WARN, not over it
        ("off", [], {"security": 0, "since": NOW - 30 * DAY}, None, "", {}),
    ],
)
def test_the_three_notes_hold_while_what_they_say_does(mode, runs, reading, reboot_t, used, want):
    assert updates.notes(replace(Settings(), update_install=mode), runs, reading, reboot_t, used, NOW) == want


def test_verify_reads_the_notes_from_the_store_and_the_files_and_its_recorded_run_writes_them(
    status_file, tmp_path
):
    s = on(tmp_path)
    meta = {updates.META_SYSTEM: json.dumps({"security": 1, "since": NOW - 20 * DAY}),
            updates.META_RUNS: json.dumps([{"t": NOW - DAY, "reboot": "held"}])}  # fmt: skip
    files_ = {updates.guard_file(s, updates.GUARD_USED): json.dumps({"put_back_t": NOW - 60})}
    mtime = {updates.REBOOT_FLAG: NOW - DAY}.get
    found = verify.update_notes(s, meta, None, mtime, lambda p: files_.get(p, ""), NOW)
    assert found == {
        "update_put_back": NOW - 60,
        "restart_held": NOW - DAY,
        "updates_waiting": NOW - 20 * DAY,
    }
    # with UPLINK_REJOIN on and no router note, the update notes alone ask for no rejoin
    verify.keep_after(replace(s, uplink_rejoin="on"), verify.Result(t=NOW, update_notes=found))
    assert status.read_notes(verify.beside(verify.NOTES), NOW) == {k: float(int(t)) for k, t in found.items()}


SAID = {
    "update_put_back": [
        "After an update on Monday 26 October the gateway could not reach your router. It put back the firmware"
        " and kernel from before and restarted, and works as it did before the update.",
        "Kernel updates are stopped until you run: sudo tvgw updates --take-again",
    ],
    "restart_held": [
        "A restart to finish an update has been held back since Monday 26 October. sudo tvgw updates says why."
    ],
    "updates_waiting": [
        "Security updates have waited since Monday 26 October. sudo tvgw updates lists them."
    ],
}


@pytest.mark.parametrize(
    "verdict, keys, third, code",
    [
        (f"ok {NOW:.0f} 52", ["update_put_back"], [], status.DOCTOR_EXIT),
        (f"ok {NOW:.0f} 52", ["update_drill"], [], status.DOCTOR_EXIT),
        (f"ok {NOW:.0f} 52", ["restart_held", "updates_waiting"], [], status.FINE_EXIT),
        (f"fail {NOW:.0f} ruleset", ["updates_waiting"], [status.DOCTOR], status.DOCTOR_EXIT),
        (f"ok {NOW:.0f} 52", ["uplink_router", "restart_held"], None, status.DOCTOR_EXIT),
    ],
)
def test_status_says_the_notes_after_the_third_line_or_in_its_place_and_only_a_put_back_needs_a_look(
    status_file, verdict, keys, third, code
):
    status_file.write_text(verdict + "\n")
    with open(verify.beside(verify.NOTES), "w") as fh:
        fh.write("".join(f"{key} {NOW:.0f}\n" for key in keys))
    out = []
    assert status.main(str(status_file), NOW + 60, out.append) == code
    tail = out[2:]
    if third is None:  # the router's lines take the third place, and the notes follow them
        assert tail[-1] == SAID["restart_held"][0] and tail[0].startswith("The TV has had no internet since")
    elif keys == ["update_drill"]:
        assert tail[0].startswith("After a drill of the update guard on Monday 26 October") and len(tail) == 2
    else:
        assert tail == [*third, *(line for key in keys for line in SAID[key])]


def test_the_commands_the_notes_and_the_report_name_exist_in_this_version():
    found = {
        m for t in (*status.UPDATE_NOTES.values(), (updates.put_back_line({}), updates.not_quiet("--guard-drill")))
        for line in t for m in re.findall(r"sudo tvgw updates(?: --[a-z-]+)*", line)
    }  # fmt: skip
    assert {"sudo tvgw updates --take-again", "sudo tvgw updates --guard-drill"} <= found, found
    parser = cli.build_parser()
    for command in found:
        parser.parse_args(command.removeprefix("sudo tvgw ").split())


# ---- 5. the drill --------------------------------------------------------------------------------------------------
def drill(tmp_path, quiet=True, now=False, with_kernel=True, box=None):
    s = on(tmp_path)
    said = []
    box = box or Box(UPGRADED, running=NEW)
    files = {f"/boot/vmlinuz-{r}": "" for r in (OLD, NEW, *REFERENCE)}
    env = box.env(tmp_path, files=files, quiet=lambda: quiet, say=said.append)
    return s, env, updates.guard_drill(s, env, with_kernel=with_kernel, now=now), said


def test_the_drill_saves_a_set_with_its_flag_says_what_the_two_boots_do_and_restarts(tmp_path):
    s, env, rc, said = drill(tmp_path)
    kept = json.loads(env.files[at(s, updates.GUARD_JSON)])
    assert rc == 0 and env.order[-1] == "reboot" and at(s, updates.GUARD_DRILL) in env.files
    assert kept["kernels_new"] == [f"linux-image-{NEW}"] and kept["kernel_before"] == OLD
    assert kept["firmware"] == ["bluez-firmware", "firmware-brcm80211"]
    assert json.loads(env.files[str(tmp_path / updates.REBOOT_MARKER)]) == {"t": NOW, "drill": True}
    assert said == [
        "tvgw updates: a drill of the update guard. The gateway restarts now.",
        "After this restart it waits 15 seconds, takes the router as unreachable without asking it, puts back the"
        f" files of bluez-firmware and firmware-brcm80211 and removes linux-image-{NEW}, so the kernel it starts"
        f" next is {OLD}, and restarts again.",
        "After the second restart it runs its checks and records the drill. Then sudo tvgw updates says what was"
        " put back, and sudo tvgw updates --take-again installs it again.",
    ]


@pytest.mark.parametrize("quiet, now, rc", [(False, False, 1), (False, True, 0), (True, False, 0)])
def test_the_drill_refuses_while_the_tv_is_in_use_unless_now_which_says_the_tv_goes_offline_first(
    tmp_path, quiet, now, rc
):
    _, env, got, said = drill(tmp_path, quiet=quiet, now=now)
    assert got == rc and (env.calls == []) == (rc == 1)
    first = {(False, False): updates.not_quiet("--guard-drill"),
             (False, True): "tvgw updates: going on now: the TV will be offline while the gateway restarts twice."}  # fmt: skip
    assert said[0] == first.get(
        (quiet, now), "tvgw updates: a drill of the update guard. The gateway restarts now."
    )


# the reference gateway's kernels: two flavours of each release, and a package that pulls in each flavour
REFERENCE = [f"6.18.{v}+rpt-rpi-{kind}" for v in (50, 60, 65) for kind in ("2712", "v8")]
REF_PACKAGES = {*(f"linux-image-{r}" for r in REFERENCE), "linux-image-rpi-2712", "linux-image-rpi-v8"}


@pytest.mark.parametrize(
    "installed, running, said",
    [
        (REF_PACKAGES, "6.18.65+rpt-rpi-2712", None),
        (REF_PACKAGES, "6.18.60+rpt-rpi-2712", "the running kernel to be the newest installed of its kind"),
        (REF_PACKAGES - {"linux-image-6.18.50+rpt-rpi-2712", "linux-image-6.18.60+rpt-rpi-2712"},
         "6.18.65+rpt-rpi-2712", "an older kernel installed with its image in /boot"),  # only the v8 flavour's
        (UPGRADED - {f"linux-image-{OLD}"}, NEW, "an older kernel installed with its image in /boot"),
    ],
    ids=["reference", "a-newer-one-waits", "only-another-flavour-older", "no-older"],
)  # fmt: skip
def test_with_kernel_the_drill_removes_the_running_kernel_for_an_older_one_of_its_flavour(
    tmp_path, installed, running, said
):
    """On the reference it removed 6.18.65+rpt-rpi-2712 and said the next kernel was 6.18.65+rpt-rpi-v8,
    which that board does not start: the newest and the older one were taken across both flavours."""
    s, env, rc, told = drill(tmp_path, box=Box(installed, running=running))
    if said:
        assert rc == 1 and said in told[-1] and not kept_files(s, env)
    else:
        kept = json.loads(env.files[at(s, updates.GUARD_JSON)])
        assert (kept["kernels_new"], kept["kernel_before"]) == (
            ["linux-image-6.18.65+rpt-rpi-2712"],
            "6.18.60+rpt-rpi-2712",
        )


@pytest.mark.parametrize(
    "release, kind",
    [
        ("6.18.65+rpt-rpi-2712", "+rpt-rpi-2712"),
        ("6.1.0-28-amd64", "-amd64"),
        ("6.8.0-45-generic", "-generic"),
    ],
)
def test_a_kernels_flavour_is_its_release_without_the_leading_version(release, kind):
    assert updates.flavour(release) == kind


@pytest.mark.parametrize("flag", [True, False])
def test_the_drills_flag_shortens_the_wait_and_is_the_only_thing_that_takes_a_router_as_silent_unasked(
    tmp_path, flag
):
    """A set that says it is a drill, and the restart's marker that says so too, are asked like any other
    without the flag file: a router that answers ends the guard."""
    kept = {**KEPT, "drill": True}
    s, env, _ = boot(tmp_path, [True], drill=flag, marker=json.dumps({"drill": True}), verify=lambda: [])
    env.files[at(s, updates.GUARD_JSON)] = json.dumps(kept)
    run = updates.after_reboot(s, env)
    assert seen(env, "ask", "sleep", "rejoin") == (["sleep"] if flag else ["ask"])
    assert run["result"] == ("rolled_back" if flag else "held")


def test_the_boot_units_time_limit_covers_the_wait_the_put_back_and_verifys_settling():
    (limit,) = re.findall(r"^TimeoutStartSec=(\d+)min$", UNIT.read_text(encoding="utf-8"), re.M)
    asks = updates.GUARD_WAIT // updates.GUARD_STEP + 1
    wait = updates.GUARD_WAIT + asks * 2 + verify.REJOIN_WAIT + 2 * ledger.CMD_TIMEOUT  # ping -W 2
    put_back = updates.GUARD_UNTAR_TIMEOUT + updates.GUARD_REMOVE_TIMEOUT + 120 + 60  # the audit, the kernels
    assert int(limit) * 60 >= wait + put_back + 20 * 60  # verify's 20 minutes before this change
