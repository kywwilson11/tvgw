"""(updates) Design decision 120: the update guard. Before a night's updates that bring a firmware package or a
kernel, the firmware's files are saved and the kernels noted; on the first boot after that, whatever made it,
the router is asked for 8 minutes, with one fresh join of the Wi-Fi at half of them, and when it never answers, the guard is disarmed,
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
THIS, EARLIER = "boot-now", "boot-before"  # this boot's id, and the one a set of an earlier boot holds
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
                 audit=(0, ""), running=OLD, pulls=None, listing_fails=0):  # fmt: skip
        self.listing_fails = listing_fails  # the first listings of the kernels that time out
        self.start, self.installed, self.running, self.pulls = (
            set(installed),
            set(installed),
            running,
            pulls or {},
        )
        self.upgraded, self.depends = set(upgraded or installed), set(depends)
        self.remove_rc, self.untar_rc, self.install_rc, self.audit = remove_rc, untar_rc, install_rc, audit

    def env(self, tmp_path, files=None, **kw):
        files = {updates.UNATTENDED: "", updates.BOOT_ID: f"{THIS}\n", **(files or {})}
        env = fake_env(tmp_path, files=files, lstat=lstat(TREE), **kw)
        env.run = self.run
        self.order, self.calls = env.order, env.calls
        return env

    def run(self, argv, timeout=60, env=None):
        self.calls.append(list(argv))
        self.order.append(" ".join(argv[:2]))
        words = argv[2:] if argv[0] == "env" else argv
        if words[0] == updates.UNATTENDED:
            self.installed = self.upgraded
        elif argv == updates.KERNELS and self.listing_fails:
            self.listing_fails -= 1
            return 124, "timed out"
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
        elif argv[:2] == ["apt-get", "-y"] and "remove" in argv:
            if self.remove_rc == 0:
                self.installed -= {*argv[argv.index("remove") + 1 :], *self.depends}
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
KEPT = {  # the set a night that installed the kernel and both firmwares left, in an earlier boot
    "t": NOW,
    "boot": EARLIER,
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
    assert not kept_files(s, env) and env.calls == []  # a set no boot will test is not kept, and nothing ran
    assert updates.take_again(s, env) == updates.guard_drill(s, env, with_kernel=True, now=True) == 1
    assert said[1:] == [updates.GUARD_OFF] * 2


# ---- 1. before the night's updates: what is saved ------------------------------------------------------------
@pytest.mark.parametrize("boot, kept", [(THIS, True), (EARLIER, False)])
def test_a_night_without_firmware_or_kernel_keeps_a_set_of_this_boot_and_drops_one_of_an_earlier_boot(
    tmp_path, boot, kept
):
    """Review B2: firmware that comes alone asks for no restart, and its set was dropped the next night, so the
    boot that first loaded the new firmware came unguarded. A set stays until a boot has tested it."""
    s = on(tmp_path)
    older = {at(s, name): json.dumps({"boot": boot}) for name in (updates.GUARD_JSON, updates.GUARD_TAR)}
    env = Box(INSTALLED).env(tmp_path, files={**older, at(s, updates.GUARD_USED): "{}"})
    assert (
        updates.guard_save(s, env, ["libc6", "raspi-firmware", "rpi-eeprom", "linux-headers-rpi-2712"])
        is None
    )
    assert (set(older) <= env.files.keys()) if kept else not set(older) & env.files.keys()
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
    assert kept == {**{k: v for k, v in KEPT.items() if k != "kernels_new"}, "boot": THIS}
    assert box.order[-3:] == ["dpkg-query -W", "uname -r", "write guard.json"]  # armed last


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


def tar_fails(path, members, append=False):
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
    assert json.loads(env.files[at(s, updates.GUARD_JSON)]) == {**KEPT, "boot": THIS}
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
    assert (run["result"], run["verify"]) == ("held", "held")
    assert run["guard"] == {"answered": True, "waited": 2 * updates.GUARD_STEP, "rejoin": "not tried"}
    assert not kept_files(s, env)
    assert str(tmp_path / updates.REBOOT_MARKER) not in env.files and env.calls == [
        updates.KERNELS
    ]  # no other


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
    assert remove == ["apt-get", "-y", "-q", "-o", "DPkg::Lock::Timeout=120", "remove", f"linux-image-{NEW}",
                      f"linux-headers-{NEW}"]  # fmt: skip
    assert ["tar", "--keep-directory-symlink", "-xpf", at(s, updates.GUARD_TAR), "-C", "/"] in box.calls
    used = json.loads(env.files[at(s, updates.GUARD_USED)])
    assert used == {**KEPT, "rejoin": "failed", "put_back_t": NOW, "drill": False, "removed": removed,
                    "restarted": True}  # fmt: skip
    assert env.order[env.order.index("sync") - 1] == "write guard.used.json"  # `restarted`, on disk first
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
    assert str(tmp_path / updates.REBOOT_MARKER) not in env.files
    used = json.loads(env.files[at(s, updates.GUARD_USED)])
    assert used["why"] == run["why"] and "restarted" not in used  # the record says why, and never restarted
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
    """The kernels to remove are worked out again at boot: a stale `kernels_new` counts for nothing."""
    nothing_new = {
        **KEPT,
        "firmware": [],
        "kernels": [f"linux-image-{OLD}", f"linux-image-{NEW}"],
        "kernels_new": ["x"],
    }
    for text in ("{not json", json.dumps(nothing_new)):
        s, env, _ = boot(tmp_path / str(len(text)), verify=lambda: [])
        env.files[at(s, updates.GUARD_JSON)] = text
        assert updates.after_reboot(s, env)["result"] == "held" and "ask" not in env.order


# ---- 4. what the owner is told, and the way forward ---------------------------------------------------------------
def test_tvgw_updates_says_what_was_put_back_when_and_the_command_while_the_record_stands():
    used = {"put_back_t": NOW, "restarted": True, "firmware": ["firmware-brcm80211"],
            "removed": [f"linux-image-{NEW}", "linux-image-rpi-2712"]}  # fmt: skip
    rep = updates.report(
        replace(Settings(), update_install="all"), NOW, None, None, [], "source", "0.5.0", None, None, used
    )
    assert rep.data["put_back"] == used and rep.lines[-1] == (
        "Put back: on Monday 26 October at 10:00, the gateway could not reach your router after the night's"
        f" updates, so it put back the firmware of firmware-brcm80211 and removed linux-image-{NEW} and"
        " linux-image-rpi-2712. To take these updates again: sudo tvgw updates --take-again"
    )
    drill = updates.put_back_line({"drill": True, "restarted": True, "firmware": ["bluez-firmware"]})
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
        " Nothing more is needed: the update guard watches their first restart, whenever it comes."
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
        (
            "all",
            [],
            None,
            None,
            json.dumps({"put_back_t": NOW - DAY, "restarted": True}),
            {"update_put_back": NOW - DAY},
        ),
        (
            "off",
            [],
            None,
            None,
            json.dumps({"put_back_t": 1.0, "drill": True, "restarted": True}),
            {"update_drill": 1.0},
        ),
        ("all", [], None, None, json.dumps({"put_back_t": 1.0, "why": "x"}), {"update_put_back_failed": 1.0}),
        (
            "all",
            [],
            None,
            None,
            json.dumps({"put_back_t": 1.0, "drill": True}),
            {"update_put_back_failed": 1.0},
        ),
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
    files_ = {
        updates.guard_file(s, updates.GUARD_USED): json.dumps({"put_back_t": NOW - 60, "restarted": True})
    }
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
        "After an update on Monday 26 October the gateway could not reach your router. It put back what came"
        " before and restarted.",
        "sudo tvgw updates says what was put back, and how to take the update again.",
    ],
    "update_drill": [
        "After a drill of the update guard on Monday 26 October the gateway put back what came before and"
        " restarted.",
        "sudo tvgw updates says what was put back, and how to take it again.",
    ],
    "update_put_back_failed": [
        "After an update on Monday 26 October the gateway could not reach your router, and could not put back"
        " what came before.",
        "sudo tvgw updates says why.",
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
        (f"ok {NOW:.0f} 52", ["update_put_back_failed"], [], status.DOCTOR_EXIT),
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
    assert (
        kept["kernels_new"] == [f"linux-image-{NEW}"]
        and kept["kernel_before"] == OLD
        and kept["boot"] == THIS
    )
    assert kept["kernels"] == [f"linux-image-{OLD}"]  # the kernels from before leave out the one to remove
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


# ---- (amended) B1: a kernel is removed only on a whole reading, and never the one from before ---------------------
@pytest.mark.parametrize(
    "answer, want",
    [
        ((0, f"installed\tlinux-image-{OLD}\ninstalled\tlinux-image-rpi-2712\n"), [OLD]),
        ((124, ""), None),  # timed out
        ((1, f"installed\tlinux-image-{OLD}\n"), None),  # a list from a run that failed is no reading
        (
            (0, "installed\tlinux-image-rpi-2712\nconfig-files\tlinux-image-6.1.0-9-amd64\n"),
            None,
        ),  # no kernel
    ],
)
def test_the_guard_reads_the_kernels_whole_or_not_at_all(tmp_path, answer, want):
    env = fake_env(tmp_path, answers={"dpkg-query": answer})
    assert updates.kernels_read(env) == want


def test_a_failed_listing_at_the_save_guards_the_firmware_alone_and_no_kernel_is_removed(tmp_path):
    """Review B1: one dpkg-query that timed out saved `kernels: []`, every kernel became new, and the put-back
    removed the kernel from before with the rest: a gateway up, offline, with no kernel to start."""
    s = on(tmp_path)
    flag = {updates.REBOOT_FLAG: "", f"/boot/vmlinuz-{NEW}": "", f"/boot/vmlinuz-{OLD}": ""}
    box = Box(INSTALLED, UPGRADED, depends=["linux-image-rpi-2712"], listing_fails=1)
    env = box.env(tmp_path, files=flag)
    run = updates.install(s, env, "night")
    kept = json.loads(env.files[at(s, updates.GUARD_JSON)])
    assert run["guard"] == "the kernels could not be listed, so only the firmware is guarded"
    assert (kept["kernels"], kept["kernels_new"], run["reboot"]) == (None, [], "done")
    env.files.update({updates.BOOT_ID: EARLIER, str(tmp_path / updates.REBOOT_MARKER): "{}"})  # the next boot
    env.router = lambda: False
    assert updates.after_reboot(s, env)["result"] == "rolled_back"
    assert (
        not [c for c in box.calls if "remove" in c]
        and {f"linux-image-{OLD}", f"linux-image-{NEW}"} <= box.installed
    )


def test_a_kernel_without_firmware_and_without_a_reading_is_not_saved(tmp_path):
    s = on(tmp_path)
    env = Box(INSTALLED - {"bluez-firmware", "firmware-brcm80211"}, listing_fails=1).env(tmp_path)
    assert updates.guard_save(s, env, [f"linux-image-{NEW}"]) == "not saved: the kernels could not be listed"
    assert not kept_files(s, env)


@pytest.mark.parametrize(
    "kept, reading, want",
    [
        ({"kernels": [f"linux-image-{OLD}"], "kernel_before": OLD}, [OLD, NEW], [f"linux-image-{NEW}"]),
        ({"kernels": [f"linux-image-{OLD}"], "kernel_before": OLD}, None, []),  # a reading that failed now
        ({"kernels": None, "kernel_before": OLD}, [OLD, NEW], []),  # one that failed at the save
        ({"kernels": [], "kernel_before": OLD}, [OLD, NEW], []),  # the kernel from before is not among them
        ({"kernels": [f"linux-image-{NEW}"], "kernel_before": NEW}, [OLD, NEW], [f"linux-image-{OLD}"]),
    ],
)
def test_the_kernels_to_remove_are_worked_out_in_one_place(kept, reading, want):
    assert updates.kernels_to_remove(kept, reading) == want


def test_remove_kernels_never_takes_the_kernel_from_before_and_hands_apt_only_kernel_packages(tmp_path):
    env = Box(UPGRADED).env(tmp_path, files={f"/boot/vmlinuz-{OLD}": ""})
    assert (
        updates.remove_kernels(env, [f"linux-image-{OLD}", f"linux-image-{NEW}"], OLD)
        == (f"the kernel from before, {OLD}, is among the ones to remove", [])
        and env.calls == []
    )
    why, _ = updates.remove_kernels(env, ["linux-image-rpi-2712", "-o", f"linux-image-{NEW}"], OLD)
    remove = next(c for c in env.calls if "remove" in c)
    assert why is None and remove[remove.index("remove") + 1 :] == [
        f"linux-image-{NEW}",
        f"linux-headers-{NEW}",
    ]


def test_the_boot_works_the_kernels_out_again_and_a_stale_kernels_new_counts_for_nothing(tmp_path):
    s, env, box = boot(tmp_path)
    env.files[at(s, updates.GUARD_JSON)] = json.dumps({**KEPT, "firmware": [], "kernels_new": []})
    assert (
        updates.after_reboot(s, env)["result"] == "rolled_back" and f"linux-image-{NEW}" not in box.installed
    )


# ---- (amended) B2: a set stays until a boot has tested it, and any boot tests it -----------------------------------
def test_firmware_that_comes_alone_is_kept_over_nights_and_extended_until_a_boot_tests_it(tmp_path):
    """Review B2's night that brings the Wi-Fi's firmware alone, then nothing, then a kernel: the set keeps its
    firmware from before, its kernels and its time, and adds what a later night brings that it does not hold."""
    s = on(tmp_path)
    box = Box(INSTALLED)
    env = box.env(tmp_path)
    assert updates.guard_save(s, env, ["firmware-brcm80211", "libc6"]) is None
    first = json.loads(env.files[at(s, updates.GUARD_JSON)])
    assert updates.guard_save(s, env, ["libc6"]) is None and first == json.loads(
        env.files[at(s, updates.GUARD_JSON)]
    )
    env.files[at(s, updates.GUARD_JSON)] = json.dumps({**first, "t": 1.0})  # as first written, whatever comes
    assert updates.guard_save(s, env, ["bluez-firmware", "firmware-brcm80211", f"linux-image-{NEW}"]) is None
    kept = json.loads(env.files[at(s, updates.GUARD_JSON)])
    assert (kept["firmware"], kept["t"], kept["kernels"]) == (
        ["firmware-brcm80211", "bluez-firmware"],
        1.0,
        first["kernels"],
    )
    assert env.files[at(s, updates.GUARD_TAR)].split("\n") == [*BRCM, *BLUEZ]  # appended, not made again


@pytest.mark.parametrize("held, saved", [(2 * MIB, ["bluez-firmware"]), (3 * MIB, [])])
def test_what_the_tar_holds_counts_toward_the_cap_when_a_set_is_extended(tmp_path, monkeypatch, held, saved):
    monkeypatch.setattr(updates, "GUARD_MAX", 3 * MIB + 1)
    s = on(tmp_path)
    monkeypatch.setitem(TREE, at(s, updates.GUARD_TAR), (stat.S_IFREG | 0o600, held))
    kept = {**KEPT, "boot": THIS, "firmware": ["firmware-brcm80211"]}
    env = Box(INSTALLED).env(
        tmp_path, files={at(s, updates.GUARD_JSON): json.dumps(kept), at(s, updates.GUARD_TAR): "x"}
    )
    assert updates.guard_save(s, env, ["bluez-firmware"]) is None
    now = json.loads(env.files[at(s, updates.GUARD_JSON)])
    assert now["firmware"] == ["firmware-brcm80211", *saved] and now["left_out"] == (
        [] if saved else ["bluez-firmware"]
    )


def test_the_smallest_package_goes_first_so_a_large_one_cannot_leave_it_out(tmp_path, monkeypatch):
    monkeypatch.setattr(updates, "GUARD_MAX", 2 * MIB + 1)
    monkeypatch.setitem(LISTED, "bluez-firmware", BRCM)  # 2 MiB, and first by name
    monkeypatch.setitem(LISTED, "firmware-brcm80211", BLUEZ)  # 1 MiB
    s = on(tmp_path)
    env = Box(INSTALLED).env(tmp_path)
    assert updates.guard_save(s, env, ["bluez-firmware", "firmware-brcm80211", f"linux-image-{NEW}"]) is None
    kept = json.loads(env.files[at(s, updates.GUARD_JSON)])
    assert (kept["firmware"], kept["left_out"]) == (["firmware-brcm80211"], ["bluez-firmware"])


def test_the_boot_unit_runs_for_the_marker_or_an_armed_set():
    conditions = [ln for ln in UNIT.read_text(encoding="utf-8").splitlines() if ln.startswith("Condition")]
    assert conditions == [
        f"ConditionPathExists=|/var/lib/tvgw/{updates.REBOOT_MARKER}",
        f"ConditionPathExists=|/var/lib/tvgw/{updates.GUARD_DIR}/{updates.GUARD_JSON}",
    ]


@pytest.mark.parametrize("answers", [[False, True], []])
def test_a_boot_the_gateway_did_not_make_tests_an_armed_set_too(tmp_path, answers):
    """A power cut, the owner, a later update: the first boot after the set was saved is the one that loads
    what the night installed. The router answers: the set goes and nothing is recorded. It never does: the
    put-back runs as after the gateway's own restart, and writes the marker itself."""
    s, env, _ = boot(tmp_path, answers, verify=lambda: pytest.fail("verified"))
    said = []
    env.say = said.append
    del env.files[str(tmp_path / updates.REBOOT_MARKER)]
    run = updates.after_reboot(s, env)
    assert at(s, updates.GUARD_JSON) not in env.files
    if answers:
        assert (
            run is None
            and not env.stored
            and said
            == ["tvgw updates: the update guard tested this boot: the router answered after 15 seconds"]
        )
    else:
        assert run["result"] == "rolled_back" and env.order[-1] == "reboot"
        assert json.loads(env.files[str(tmp_path / updates.REBOOT_MARKER)])["guard"] == "put back"


def test_a_set_saved_in_this_boot_is_left_for_the_next_one(tmp_path):
    s, env, _ = boot(tmp_path, verify=lambda: [])
    env.files[at(s, updates.GUARD_JSON)] = json.dumps({**KEPT, "boot": THIS})
    assert updates.after_reboot(s, env)["result"] == "held" and "ask" not in env.order
    assert at(s, updates.GUARD_JSON) in env.files


@pytest.mark.parametrize(
    "flag, then", [(True, "A restart is needed to finish them"), (False, "Nothing more is needed")]
)
def test_take_again_says_a_restart_is_needed_only_when_one_is_flagged(tmp_path, flag, then):
    """Review S5: firmware taken again asks for no restart, and the sentence said the night would make one."""
    s = on(tmp_path)
    used = {**KEPT, "removed": [], "put_back_t": NOW}
    said = []
    files = {at(s, updates.GUARD_USED): json.dumps(used), **({updates.REBOOT_FLAG: ""} if flag else {})}
    env = Box(INSTALLED).env(tmp_path, files=files, say=said.append)
    assert updates.take_again(s, env, now=True) == 0 and f". {then}" in said[-1]
    assert updates.guard_save(s, env, ["libc6"]) is None and at(s, updates.GUARD_JSON) in env.files  # kept


def test_take_again_tried_twice_keeps_the_firmware_the_first_try_saved(tmp_path):
    """Review S9: apt failed once after the firmware went in; the second try saved the new firmware as the
    one to go back to."""
    s = on(tmp_path)
    used = {**KEPT, "removed": ["linux-image-rpi-2712"], "put_back_t": NOW}
    box = Box(INSTALLED - {"linux-image-rpi-2712"})
    env = box.env(tmp_path, files={at(s, updates.GUARD_USED): json.dumps(used)})
    saves = []
    env.tar = lambda path, members, append=False: saves.append(append) or env.files.__setitem__(path, "saved")
    box.install_rc = 100
    assert updates.take_again(s, env, now=True) == 1
    box.install_rc = 0
    assert updates.take_again(s, env, now=True) == 0 and saves == [False]


def test_two_nights_before_one_restart_go_back_to_what_ran_before_the_first(tmp_path):
    """Review S6: the second night's set replaced the first's, so a put-back left the first night's kernel and
    firmware, which never started."""
    s = on(tmp_path)
    newer = "6.12.70+rpt-rpi-2712"
    box = Box(INSTALLED, UPGRADED)
    env = box.env(tmp_path)
    assert updates.guard_save(s, env, ["firmware-brcm80211", f"linux-image-{NEW}"]) is None
    box.installed = {*UPGRADED}
    assert updates.guard_save(s, env, ["firmware-brcm80211", f"linux-image-{newer}"]) is None
    box.installed.add(f"linux-image-{newer}")
    kept = json.loads(env.files[at(s, updates.GUARD_JSON)])
    reading = updates.kernels_read(env)
    assert updates.kernels_to_remove(kept, reading) == [f"linux-image-{NEW}", f"linux-image-{newer}"]
    assert env.files[at(s, updates.GUARD_TAR)] == "\n".join(BRCM)  # the first night's, made once


# ---- (amended) S1 to S6 of the review --------------------------------------------------------------------------
def test_a_second_put_back_carries_the_first_records_names_over_so_take_again_still_installs_them(tmp_path):
    """Review S1: the second put-back's record replaced the first, and `--take-again` installed no kernel."""
    first = {**KEPT, "removed": ["linux-image-rpi-2712"], "firmware": ["bluez-firmware"], "put_back_t": 1.0}
    s, env, box = boot(tmp_path, box=Box(INSTALLED - {"linux-image-rpi-2712"}))
    env.files[at(s, updates.GUARD_USED)] = json.dumps(first)
    env.files[at(s, updates.GUARD_JSON)] = json.dumps({**KEPT, "firmware": ["firmware-brcm80211"]})
    assert updates.after_reboot(s, env)["result"] == "rolled_back"
    used = json.loads(env.files[at(s, updates.GUARD_USED)])
    assert (used["firmware"], used["removed"]) == (
        ["bluez-firmware", "firmware-brcm80211"],
        ["linux-image-rpi-2712"],
    )
    box.calls.clear()
    assert updates.take_again(s, env, now=True) == 0
    assert [c[6:] for c in box.calls if c[:2] == ["apt-get", "install"]][-1] == ["linux-image-rpi-2712"]


RECORD = "tvgw updates: an earlier put-back's record still stands; run sudo tvgw updates --take-again first, so there was no drill."
WAITS = (
    "tvgw updates: an update waits for its first restart, and a drill would take its place; restart the gateway"
    " first or let the night do it, so there was no drill."
)


@pytest.mark.parametrize(
    "name, said",
    [(updates.GUARD_USED, RECORD), (updates.GUARD_JSON, WAITS), (updates.REBOOT_FLAG, WAITS)],
    ids=["record", "armed-set", "restart-flagged"],
)
def test_the_drill_refuses_while_a_record_stands_or_an_update_waits_for_its_first_restart(
    tmp_path, name, said
):
    """Review S1 and S2: a drill overwrote an earlier put-back's record, or replaced the set of a night whose
    restart was waiting, which then came unguarded."""
    s = on(tmp_path)
    path = name if name.startswith("/") else at(s, name)
    told = []
    env = Box(UPGRADED, running=NEW).env(tmp_path, files={path: "{}"}, say=told.append)
    assert updates.guard_drill(s, env, with_kernel=True, now=True) == 1 and told[-1] == said
    assert (
        env.calls == [] and env.files[path] == "{}" and str(tmp_path / updates.REBOOT_MARKER) not in env.files
    )


@pytest.mark.parametrize("how", ["interrupt", "restart-failed", "audit"])
def test_a_drill_that_does_not_restart_leaves_no_marker_set_or_flag(tmp_path, how):
    """Review S2 and its mutants M2 and M6: an interrupt after the flag was written, or a restart that did not
    start, left the drill armed for whatever boot came next; and the audit is asked before the restart."""
    s = on(tmp_path)
    box = Box(UPGRADED, running=NEW, audit=(0, " libc6 (half-configured)") if how == "audit" else (0, ""))
    env = box.env(tmp_path, files={f"/boot/vmlinuz-{r}": "" for r in (OLD, NEW)},
                  reboot=(lambda: 1) if how == "restart-failed" else (lambda: pytest.fail("restarted")))  # fmt: skip
    if how == "interrupt":
        inner = env.run
        env.run = lambda argv, timeout=60, env=None: (
            (_ for _ in ()).throw(KeyboardInterrupt)
            if argv == updates.DPKG_AUDIT
            else inner(argv, timeout, env)
        )
        with pytest.raises(KeyboardInterrupt):
            updates.guard_drill(s, env, with_kernel=True, now=True)
    else:
        assert updates.guard_drill(s, env, with_kernel=True, now=True) == 1
    assert not kept_files(s, env) and str(tmp_path / updates.REBOOT_MARKER) not in env.files


def test_tvgw_updates_says_a_put_back_that_stopped_and_why():
    used = {
        "put_back_t": NOW,
        "why": "apt-get remove stopped with status 100",
        "firmware": ["firmware-brcm80211"],
    }
    assert updates.put_back_line(used) == (
        "Put back: on Monday 26 October at 10:00, the gateway could not reach your router after the night's"
        " updates and tried to put back what came before, but stopped (apt-get remove stopped with status 100)."
        " To take these updates again: sudo tvgw updates --take-again"
    )


def test_take_again_on_a_record_with_nothing_to_install_drops_it_and_says_so(tmp_path):
    """Review S4: `_and([])` raised after the record was gone."""
    s = on(tmp_path)
    said = []
    used = {**KEPT, "firmware": [], "removed": []}
    env = Box(UPGRADED).env(tmp_path, files={at(s, updates.GUARD_USED): json.dumps(used)}, say=said.append)
    assert updates.take_again(s, env) == 0 and at(s, updates.GUARD_USED) not in env.files and env.calls == []
    assert said == [
        "tvgw updates: nothing had been put back or removed, so there is nothing to install again."
    ]


@pytest.mark.parametrize(
    "joined, words", [("ok", "; the router answered only after a fresh join of the Wi-Fi"), ("failed", "")]
)
def test_a_boot_whose_router_answered_keeps_the_wait_and_the_join_in_its_run(tmp_path, joined, words):
    """Review S5: a join that brought the router back left no trace, since the set goes on an answer."""
    s, env, _ = boot(tmp_path, [False] * HALF + [True], rejoin=lambda: joined, verify=lambda: [])
    run = updates.after_reboot(s, env)
    assert run["guard"] == {"answered": True, "waited": HALF * updates.GUARD_STEP, "rejoin": joined}
    assert (
        updates.run_sentence(run, "") == f"After its restart for an update, the gateway's checks held{words}."
    )


def test_the_boot_after_a_put_back_guards_nothing_even_with_a_set_armed(tmp_path):
    """The review's mutant M1: the boot after a put-back tested an armed set again."""
    s, env, _ = boot(tmp_path, marker=json.dumps({"guard": "put back"}), verify=lambda: [])
    env.router = lambda: pytest.fail("asked")
    assert updates.after_reboot(s, env)["result"] == "rolled_back" and at(s, updates.GUARD_JSON) in env.files


def test_anything_raised_while_the_guard_waits_is_a_failed_run_with_no_restart(tmp_path):
    """The review's mutant M4: an exception in the guard at boot was raised on."""
    s, env, _ = boot(tmp_path, reboot=lambda: pytest.fail("restarted"))
    env.router = lambda: {}["no route"]
    run = updates.after_reboot(s, env)
    assert (run["result"], run["why"]) == ("failed", "the update guard stopped: KeyError: 'no route'")
    assert (
        str(tmp_path / updates.REBOOT_MARKER) not in env.files and at(s, updates.GUARD_USED) not in env.files
    )


# the live helpers, on files of the test's own (the review's mutant M3)
def test_the_live_tar_keeps_a_file_and_a_symlink_as_they_are_appends_and_leaves_nothing_on_failure(tmp_path):
    import tarfile

    (tmp_path / "fw").mkdir()
    (tmp_path / "fw" / "a.bin").write_bytes(b"blob")
    (tmp_path / "fw" / "a.txt").symlink_to("a.bin")
    out = str(tmp_path / "set.tar")
    updates._make_tar(out, [str(tmp_path / "fw" / "a.bin")])
    updates._make_tar(out, [str(tmp_path / "fw" / "a.txt")], True)
    with tarfile.open(out) as got:
        members = {m.name: m for m in got.getmembers()}
    root = str(tmp_path).lstrip("/")
    assert set(members) == {f"{root}/fw/a.bin", f"{root}/fw/a.txt"}  # no directory, by the path from /
    assert members[f"{root}/fw/a.bin"].isreg() and members[f"{root}/fw/a.txt"].linkname == "a.bin"
    with pytest.raises(FileNotFoundError):
        updates._make_tar(out, [str(tmp_path / "fw" / "gone")], True)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["fw", "set.tar"]  # the tar as it was, no part left
    with tarfile.open(out) as got:
        assert len(got.getmembers()) == 2


def test_the_live_rename_and_directory_and_the_wiring_of_live_env(tmp_path, monkeypatch):
    src, dst = tmp_path / "guard.json", tmp_path / "guard.used.json"
    src.write_text("{}")
    updates._rename_durably(str(src), str(dst))
    assert not src.exists() and dst.read_text() == "{}"
    (tmp_path / "set").mkdir(mode=0o755)
    updates._private_dir(str(tmp_path / "set"))
    updates._private_dir(str(tmp_path / "new" / "set"))
    assert {stat.S_IMODE(os.stat(tmp_path / d).st_mode) for d in ("set", "new/set")} == {0o700}
    s = on(tmp_path)
    monkeypatch.setattr(verify, "router_answers", lambda got: got is s)
    monkeypatch.setattr(verify, "fresh_join", lambda got: "ok" if got is s else "failed")
    env = updates.live_env(s, None, str(tmp_path / "tvgw.conf"))
    assert env.router() is True and env.rejoin() == "ok"
    assert (env.tar, env.rename, env.mkdir) == (
        updates._make_tar,
        updates._rename_durably,
        updates._private_dir,
    )


# ---- (amended) from the first drill ---------------------------------------------------------------------------------
def test_the_resolver_rewrite_check_is_waited_on_after_a_restart_as_the_resolver_is():
    """The first drill's boot verified 12 seconds after start: AdGuard Home was not answering yet, and the run
    recorded `failed: resolver_rewrite`."""
    assert {"resolver_rewrite", "resolver_must_allow"} <= verify.SETTLING


@pytest.mark.parametrize(
    "extra, after, removed",
    [
        (37, None, sorted([f"linux-headers-{NEW}", f"linux-image-{NEW}", "linux-image-rpi-2712", *(f"lib{n:02d}" for n in range(37))])),
        (38, None, [f"linux-headers-{NEW}", f"linux-image-{NEW}"]),  # 41 names gone: more than REMOVED_MAX
        (0, (124, ""), [f"linux-headers-{NEW}", f"linux-image-{NEW}"]),  # the listing after timed out
        (0, (0, ""), [f"linux-headers-{NEW}", f"linux-image-{NEW}"]),  # and came back empty
    ],
    ids=["forty", "forty-one", "timed-out", "empty"],
)  # fmt: skip
def test_what_was_removed_is_the_names_handed_to_apt_when_the_listing_after_cannot_be_believed(
    tmp_path, extra, after, removed
):
    """A listing after the removal that failed or came back empty recorded every package as removed, and
    `--take-again` would then hand apt two thousand names."""
    libs = {f"lib{n:02d}" for n in range(extra)}
    box = Box({*UPGRADED, *libs}, depends=["linux-image-rpi-2712", *libs])
    env = box.env(tmp_path, files={f"/boot/vmlinuz-{OLD}": ""})
    inner = env.run
    env.run = lambda argv, timeout=60, env=None: (
        after
        if after and argv == updates.DPKG_INSTALLED and any("remove" in c for c in box.calls)
        else inner(argv, timeout, env)
    )
    assert updates.remove_kernels(env, [f"linux-image-{NEW}"], OLD) == (None, removed)
