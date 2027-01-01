# The container tier

This folder holds a whole gateway in one privileged Docker container: Debian 13 booted with systemd as PID 1, NetworkManager, dnsmasq and nginx, and a TV in a network namespace behind its TV port. The tests install AdGuard Home from the pin, run the real `install.sh` through its two setup passes and a deploy (and, on a second new computer, with no pass at all), boot the gateway with its TV port unplugged, require `tvgw verify` to exit 0, and (sandbox) start each sandboxed unit under its sandbox and see its work done, so the installer and the units meet systemd and NetworkManager off the Pi. They run in CI's `container` workflow on every pull request and every push to `main` that changes more than the docs, or one of the two install pages. They report and hold nothing back: `main` has no branch protection, so a pull request can be merged while they run, and `make deploy` reaches the gateway with no CI at all. They also run on any computer with Docker ([running it](#running-it)). The kinds of tests and where each runs are in [the tests overview](../README.md), and why the tier exists is [design decision 27](../../docs/history/design-decisions-1-95.md#27-a-namespace-copy-of-the-gateway-in-ci) and its note.

## Files

| File | What it is | Who uses it |
|---|---|---|
| `Dockerfile` | The gateway's image: `debian:13` by digest, the package's dependencies from `packaging/nfpm.yaml`, udev, D-Bus, busybox and rsync, and `image/` copied over `/`. `CMD` is `/sbin/init`. | `.github/workflows/container.yml`, and `conftest.py` when `TVGW_CONTAINER_IMAGE` names no image |
| `bare.Dockerfile` | The computer the install page starts from: the same `debian:13`, with what Debian's installer and Raspberry Pi OS Lite put on a computer, a login user, and no program the page installs. | `conftest.py` |
| `.dockerignore` | Keeps the build context to the Dockerfiles, `image/` and `bare/`. | `docker build` |
| `bare/usr/local/bin/timedatectl` | Says the clock is synchronized: a container has its host's clock and no time service. | `tvgw verify`, on the empty computer |
| `image/etc/dnsmasq.d/tvgw.conf` | `port=0`: dnsmasq serves neither DNS nor DHCP until `install.sh` writes this file. | dnsmasq, at boot |
| `image/etc/NetworkManager/conf.d/10-tvgw-container.conf` | `dns=none`: NetworkManager leaves Docker's `/etc/resolv.conf` alone. | NetworkManager |
| `image/etc/sysctl.d/10-tvgw-container.conf` | `net.ipv4.ip_forward = 0`, a new computer's default. | `systemd-sysctl`, at boot |
| `conftest.py` | The `container` marker, the skip or failure without Docker, the image, one booted gateway per test module, and the skip of a module's later stages after a failure. | pytest |
| `ctr.py` | The harness: the `docker run` line, the settings file, the TV and its port, the listener sampler, the installer, a reboot, verify's settle loop and the captures for CI's artifact. | the tests, and `tests/unit/test_container_harness.py` for its pure parts |
| `guest/tv-dhcp.sh` | The TV's DHCP hook: busybox `udhcpc` runs it with the lease, and it sets the TV's address and default route and writes the lease to `/run/tvgw-container/tv-lease`. | `udhcpc`, in the TV's namespace |
| `guest/api.py` | A stand-in for the analyst's API on loopback, which answers every request with one proposal that asks for nothing. | a transient unit in the container |
| `guest/enter.py` | Runs a command on a terminal of its own and presses Enter at every question, whatever it asks; a password is the one thing it types. | `test_container_setup.py`, as the login user |
| `guest/listeners.py` | Reads `/proc/net` every 0.1 s and keeps every listening socket it has seen in `/run/tvgw-container/listeners`. | a transient unit in the container |
| `test_container_first_run.py` | A first install on a new computer, stage by stage. | pytest, `-m container` |
| `test_container_no_pass.py` | A first install with no setup pass, as the package's postinst and `sudo ./install.sh` run it, on a container of its own. | pytest, `-m container` |
| `bare/usr/local/bin/curl` | The empty computer's `curl`: an address of tvgw's releases is answered with this checkout's own build, every other one by the real program. | `bare.Dockerfile` |
| `test_container_setup.py` | The install page's one line on an empty computer, with Enter at every question; the same line before the TV's port is there and then again; the source install of `advanced.md`. | pytest, `-m container` |
| `test_container_confined_jobs.py` | The six root jobs over the record, each run without its sandbox and under it, on a container of its own. | pytest, `-m container` |
| `test_container_confined_daemons.py` | The five daemons on the packet path, each run without its sandbox and under it and shown at work, on a container of its own. | pytest, `-m container` |
| `test_container_confined_apply.py` | The firewall's unit, the check and the gateway's own fixes, each run without its sandbox and under it, on a container of its own. | pytest, `-m container` |
| `test_container_watch.py` | (watch) The watch over the gateway's own blocks, started by its path unit, and the block it takes back and the name it allows under its sandbox, on a container of its own. | pytest, `-m container` |
| `test_container_heal.py` | (heal) The gateway's own fix for a check that failed, started by the path unit, on a container of its own. | pytest, `-m container` |
| `test_container_adguard_user.py` | (adguard) AdGuard Home's move to a user of its own: five ways it can fail, one cut short, and everything AdGuard Home does, as root and then as its user, on a container of its own. | pytest, `-m container` |
| `test_container_unit_exposure.py` | Every unit's exposure against its ceiling, in a container with no gateway in it. | pytest, `-m container` |

## The gateway and the TV

| Where | Interfaces | What runs there |
|---|---|---|
| the container | `eth0`, Docker's bridge, as `WAN_IF`; `eth1`, the TV port, as `TV_IF`, a veth with a MAC from RFC 7042's documentation range, the same each time it is plugged in | systemd, udev, NetworkManager, dnsmasq, nginx, AdGuard Home once installed, and everything `install.sh` installs |
| the namespace `tv` | `tvnic`, the other end of the veth, with a MAC from RFC 7042's documentation range | busybox `udhcpc`, kept running by a transient unit with `NetworkNamespacePath=/run/netns/tv`, from before the bringup pass |

The settings file is `deploy/tvgw.conf.example` with the keys setup writes once it has found the TV: `TV_MAC`, `TV_IP=10.10.10.17`, `TV_IF=eth1`, `WAN_IF=eth0`, `WAN_GW` (the container's own default gateway), `UPLINK=direct`, `VPN_IF=none`, `PROFILE=lg-webos` (so nginx and the URL filter are part of the install) and `ADGUARD_LISTEN=gateway`. The TV port is named `eth1` because NetworkManager's own udev rules manage a veth only under an `ethN` name, so the bringup pass meets NetworkManager's automatic DHCP profile on the port, as on a computer with a second network port. Before the first stage the harness copies the checkout to `/opt/tvgw/src` with `deploy/rsync.exclude`, as `deploy/sync-install.sh` does, and installs tvgw into `/opt/tvgw-venv`, so that `tvgw adguard install` can run before the installer, as setup's order has it; `install.sh` installs into the same virtualenv later.

The container runs `--privileged` with its own cgroup namespace and tmpfs on `/run` and `/run/lock`, which systemd needs as PID 1, the checkout read-only at `/mnt/checkout`, and the runner's `/lib/modules` read-only: `tvgw-apply` runs `modprobe nf_conntrack`, and `modprobe` fails without the kernel's module index even when the module is loaded. Two of the three files under `image/` put back what a new computer has and the container would not: Docker's network namespace starts with the runner's `ip_forward=1`, and Docker writes `/etc/resolv.conf` for the container. The third does what the owner of a new computer must do before `tvgw adguard install`: the dnsmasq package starts answering DNS on port 53, which AdGuard Home needs and `tvgw adguard install` refuses to share ([AdGuard install failures](../../docs/use/troubleshooting.md#adguard-install-failures)), and `port=0` keeps dnsmasq off it until `install.sh` writes its own file there.

## What it checks

`test_container_first_run.py` takes a first install in setup's order. Each test is one stage and needs the stages before it; after a failure the rest of the module is skipped, naming the stage that failed.

| Stage | What must hold |
|---|---|
| The computer at the start | No AdGuard Home (`aghinstall.state()` is `absent`), no `inet tvgw` table, `ip_forward` 0, nothing on port 53 or 67. |
| AdGuard Home | `tvgw adguard install` installs the pinned release checked by its SHA-256 and seeds it without the wizard: `state()` is `tvgw`, the marker holds the pinned version, `/etc/tvgw/adguard-admin` is `600 root root`, the YAML has exactly the user `admin` and `http.address: 127.0.0.1:3000`, `AdGuardHome.service` is enabled, active and runs with `--no-check-update`, and DNS answers on 127.0.0.1. A second run does nothing. |
| The bringup pass | Exits 0 with `tvgw: TV side up on eth1 (10.10.10.1)`; `tv-lan` is active on `eth1` with `10.10.10.1/24`; every other profile bound to `eth1` has autoconnect off; dnsmasq holds UDP 67; AdGuard Home's YAML is unchanged; no nginx file, no dispatcher, `tvgw.service` not enabled, no firewall. |
| The TV's lease | The TV holds 10.10.10.17 with 10.10.10.1 as router and DNS server, and dnsmasq's lease file names its MAC. |
| No route out | `ip_forward` and `eth1`'s forwarding are 0, no firewall is loaded, `ip route get <outside> from 10.10.10.17 iif eth1` fails, and a TCP connection from the TV to `github.com` on 443 does not open. |
| The apply pass | Exits 0, or 76 while a check still fails; the firewall is loaded and forwarding on, `tvgw.service` is enabled, nginx listens on 10.10.10.1:80 and :443, and the dispatcher is installed. |
| Verify | `tvgw verify --json` is run until it exits 0, waiting on the checks `verify.SETTLING` names for up to 900 s (15 min) and on any other failure for three runs. |
| AdGuard Home after the apply | DNS on 10.10.10.1:53 and 127.0.0.1:53 over UDP and TCP, the page on 127.0.0.1:3000, and no wildcard listener on 53, 3000 or `aghinstall.FIRSTRUN_PORTS` at any moment since before AdGuard Home was installed; the first must-allow name of the profile, in sorted order, resolves at both; `tvgw adguard diff` has nothing to change; `state()` is `tvgw` without the marker, from the YAML alone. |
| The TV after the apply | The TV opens a connection to `github.com`, a must-allow name resolves for it at 10.10.10.1, and a list's sentinel name answers `0.0.0.0`. |
| A deploy | `deploy/sync-install.sh` from the checkout, as `make deploy` runs it from its staging copy, exits 0 with `tvgw verify`'s last line `OK`, and the TV keeps its address. |
| A boot with the TV port unplugged | `docker restart` boots the gateway again without its TV port, since the veth does not survive it, and `10.10.10.1` is on no interface. Plugged in again with the MAC it had, AdGuard Home answers a must-allow name at `10.10.10.1` within 30 s: with `ADGUARD_LISTEN=gateway` its drop-in restarts it every 5 s until the address exists. |
| After the boot | The TV holds 10.10.10.17 again, and `tvgw verify` exits 0 within 600 s (10 min), with nothing done by hand. |
| (sandbox) The guard | `tvgw-guard` is active after the boot, which ran it under its sandbox before `local-fs.target`, and its listing in `/run/tvgw/guard.applied` equals the live table; a reload under the same sandbox writes it again. systemd-analyze's exposure of each unit [design decision 122](../../docs/history/design-decisions-96-125.md#122-the-units-that-ran-as-root-with-no-sandbox-hold-every-line-their-work-is-shown-to-allow-and-the-rest-is-left-out-and-named) sandboxed, and of `tvgw-update`, goes to the artifacts. |
| The flow log | A TCP connection of the TV's, removed from the kernel's table with `conntrack -D`, is a line in `flows.log` within 15 s. |
| Verify under its unit | `systemctl start tvgw-verify.service` exits 0 and stores a passing run; `tvgw-guard`, which holds `ProtectClock=yes` without `PrivateDevices=`, has `DevicePolicy=auto` and no `DeviceAllow`. |
| Prune under its unit | Beside the capture, which runs as `tvgw-pcap`, a finished capture the store has read and older than `PCAP_DAYS` is deleted, the files the capture holds open stay, and the run says `deleted 1, kept`, which it says only once it read the capture's descriptors. |
| The DoH refresh under its unit | `systemctl start tvgw-doh-update.service` exits 0, says `N DoH IPs loaded` and `tvgw: applied`, rewrites `doh4.txt`, and leaves the same tables loaded and the TV port forwarding. |
| The firewall under its unit | `systemctl restart tvgw.service` loads the same tables and forwards the TV, which reaches the outside; `systemctl stop` turns forwarding off and removes `inet tvgw`, and the TV reaches nothing; `systemctl start` puts both back. |
| (web) The page's helper | Neither install turned the page on, so `tvgw-act.socket` is disabled and its socket absent, though the template has `WEB_ACTIONS=on`. Started with `WEB=on`, it lets the user `tvgw-web` in and refuses a line that is no request; `nobody` cannot reach the socket, and root is refused by the helper. |
| The page's two actions | As `tvgw-web`, `pause` switches the tracker lists off and sets the timer that ends it; `allow` is refused for a name no list refused the TV, and writes the owner's rule for one that a list did. With the page off again the helper refuses, and with the socket stopped its file is gone; no failed unit is left. |

`test_container_no_pass.py` takes the installer's own full run on a second new computer, with the template's placeholder MAC, as the package's postinst and `sudo ./install.sh` meet it:

| Stage | What must hold |
|---|---|
| AdGuard Home | `tvgw adguard install` exits 0. |
| No pass, no TV named | The installer exits 75 with `TV not identified and no terminal to ask on`; `tv-lan` is active; the TV holds a pool address in `TV_NET` with 10.10.10.1 as router and DNS server; no dispatcher, no firewall, `ip_forward` and the TV port's forwarding 0, and the TV's connection to the outside does not open. |
| Discovery | `tvgw discover --write --yes --no-ssdp` exits 0 and writes the TV's MAC and the address it holds. |
| No pass, the TV named | The installer prints `tvgw: installed (tvgw ` and ends in `exec tvgw verify` (0, or 1 while the lists load); the dispatcher is installed and the firewall loaded; `tvgw verify` settles to 0 within 900 s (15 min); the TV keeps its address and opens a connection to the outside. |

`test_container_setup.py` holds what [the install page](../../docs/install/README.md) promises: its one line, and Enter at every question, are enough. It starts from `bare.Dockerfile`, with the ports named as a Raspberry Pi's (`wlan0`, with a leased address and the router's route, and `eth0` for the TV), and reads its commands from the page, so the page and the test cannot drift apart. They run in the page's order as a user who is not root. It does so on three computers in turn: the one line; the one line while the TV's port is missing, which stops with the package half configured, and then the same line again; and the source install of [other ways to install](../../docs/install/advanced.md#install-from-a-source-checkout).

What stands in for what: the release is this checkout's own build, made by `packaging/build-deb.sh` and `packaging/release-assets.sh` as the release job makes it, for Debian 13's Python alone, and served by the computer's own `curl` under GitHub's addresses. AdGuard Home's release is its real one. For the source install, the source is this checkout, copied where the page clones it. The page's `ssh` line, the card and the TV's menus are left out.

| Stage | What must hold |
|---|---|
| The page's commands up to setup | Each exits 0, and the filter's says `set it up without its wizard`. |
| Setup | With the TV cabled, `tvgw setup` at a terminal, an empty answer to every question, exits 0 with `Result: the gateway holds.` and no `FAIL`. Each question it asked is on the page. The settings name the TV, the router of the computer's own route, `WAN_GW_MODE=auto` and `WEB=on`. |
| The package | After the one line, `dpkg` calls it whole, and nothing of the installer's own is left behind. |
| The TV | It has the gateway as router and DNS server and opens a connection to the outside, and `tvgw verify` exits 0 with the page on the phone switched on. |
| The page's last commands | `tvgw status` and `tvgw brief` exit 0. |
| Setup again | On a gateway that holds, it changes nothing, and Enter at every question leaves it alone. |

`test_container_confined_jobs.py` holds that the sandboxes of [design decision 150](../../docs/history/design-decisions-149-166.md#150-every-units-exposure-is-held-and-the-six-root-jobs-that-read-what-the-tv-sent-are-confined) change nothing the six jobs do. It installs the gateway as above, with `TV_PROBE=on` and `APPLY_CONFIRM=report`, stops every timer, and plants what the jobs read: the TV's lookups, connections, a request to the URL filter and a finished capture, a store with an old lookup, a pairing key and an API key. The capture is finished only once its file holds the last request the TV sent, and the file of the live capture never turns on the hour, so both runs of a job find the same captures. Then it runs each job twice from the same state, first under its unit less every line that confines it (`ctr.unconfined`), then under the unit as it ships. The result, the exit status, the journal's lines less their times (`ctr.timeless`), every file's mode and owner, the rows in the store and the firewall must be equal, and no line of the confined run may name a refusal. When the run without the sandbox does not say what it must, the failure prints that run's whole journal, the owners and modes of the state directory, the capture directory and its files, `id nobody`, and the kernel's AppArmor refusals, and keeps them in the artifacts as `<unit>-unsaid.txt`.

| Job | What must be in both journals |
|---|---|
| `tvgw-analyze` | Flows, lookups, a capture with a TLS hello and a request, and URL-filter lines ingested, and the reports of the days since the old lookup written. |
| `tvgw-analyst`, `tvgw-analyst-weekly` | One proposal vetted, from the stand-in's answer. |
| `tvgw-backup` | A copy that passed its check. |
| `tvgw-pause-fallback` | A pause past its end, ended: AdGuard Home's config checked by its own binary, written and AdGuard Home restarted. |
| `tvgw-doh-update` | The list loaded and the apply confirmed by the probe before and after; and, on a second run, the TV's table, route and switches made again after they were taken away. |

`test_container_confined_daemons.py` holds that the sandboxes of [design decision 154](../../docs/history/design-decisions-149-166.md#154-the-five-root-daemons-on-the-packet-path-hold-only-what-their-work-needs-and-each-is-shown-at-work) change nothing the five daemons do. It installs the gateway as above, with `NAME_BINDING=count`, stops every timer, and runs each daemon twice, first under its unit less every line that confines it (a unit with an account of its own keeps its ambient capabilities), then under the unit as it ships. Each must reach its ready state, do its work and never restart; what it left, its result and its journal less its times and counts must be equal, and no line of the confined run may name a refusal. A second test starts each unit with its sandbox and a command that lists its mounts, and fails when a path but the daemon's own is writable.

| Daemon | What it must leave, both times |
|---|---|
| `tvgw-pcap` | A capture, `640 tvgw-pcap:nogroup`, that holds the TLS hello the TV sent. |
| `tvgw-pcap-headers` | The same, with `CAPTURE_MODE=headers` set and the firewall applied again. |
| `tvgw-dnsgate` | Every address the TV was given, in the gate's set for a day. |
| `tvgw-names` | One connection counted as bound, and one to an address no answer named, whose name it asked the gateway's resolver for. The guest sets the 15-minute start-up grace (`nametap.STARTUP_GRACE`) to nothing. |
| `tvgw-vpnseal` | With `VPN_DNS_SEAL=on` and an interface in the tunnel's place: no hold while it stands, port 53 held once it is gone and the unit stopped, and the hold released once it is back. |

`test_container_confined_apply.py` holds that the sandboxes of [design decision 164](../../docs/history/design-decisions-149-166.md#164-the-firewalls-apply-the-check-and-the-gateways-own-fixes-hold-only-what-their-work-needs-and-each-is-shown-at-work) change nothing the firewall's unit, the 10-minute check and the gateway's own fixes do. It installs the gateway as above, with every timer active and none ever due, and runs each unit twice from the same state, first under its unit less every line that confines it, then under the unit as it ships. Its result, its journal less its times, every file's mode and owner, and what it left must be equal, and no line of the confined run may name a refusal. Another test reads the mounts of these three, of `tvgw-walls`, `tvgw-watch` and the analyst's two, and fails when one may write a path that is not its own.

| Unit | What it finds | What it must leave, both times |
|---|---|---|
| `tvgw` | Nothing in force, as at a boot; a firewall in force and a probe that just passed; the same with an owner's list that cuts the TV off | The same tables, sets, routes, switches and records as an apply by hand after it. The second run tests the TV's path before and after; the third undoes itself, and the probe passes again. |
| `tvgw`, reloaded | A firewall in force and a probe that just passed | The same firewall, the unit still up, and the probe passed before and after. |
| `tvgw`, stopped | The firewall it loaded | Forwarding off, no rule 60 and no `inet tvgw`. |
| `tvgw-verify` | A gateway whose checks hold | Each check's level, the verdict, the probe's pass with its connection out, and the same readings in the store, among them one from a stand-in for a Raspberry Pi's `vcgencmd`. |
| `tvgw-heal` | No firewall, AdGuard Home's settings without their rules, and its unit without `--no-check-update` | The three put back, each with a `held` line in the change ledger's spool. |

The last two tests run the installer. With a line in the unit that stops the apply, it must end with the firewall in force, the TV online, the sandbox out by the drop-in, a record that names what stopped the apply, and `apply_confined` warning; the unit must then also start. With the line gone, an install of the same version leaves the drop-in, and the next version's takes it and the record away.

(heal) `test_container_heal.py` holds that the gateway fixes itself ([design decision 156](../../docs/history/design-decisions-149-166.md#156-a-failed-check-whose-fix-is-a-command-the-gateway-may-run-is-fixed-by-the-gateway-and-the-owner-hears-when-that-did-not-help)). It installs the gateway as above and gives the check's timer a date that never comes, so each recorded check is the test's own, run under its unit.

| Stage | What must hold |
|---|---|
| The firewall's table deleted and the capture stopped | After one recorded check, `tvgw-heal.path` has started `tvgw-heal.service`, the table is loaded, the capture runs, the change ledger's spool has one `heal` line for `ruleset` and one for `services`, each `held`, and `tvgw status` says so. |
| Every check holds | A recorded check starts nothing. |
| An install holds the lock | The service runs once, does nothing and leaves the request, which does not start it again; the next recorded check replaces the request, and with the lock free the capture is back. |
| (home) The home-side wall decided up 15 days into its count, with a stand-in for sshd | `tvgw-home.service` loads the wall that refuses, under its sandbox. When the stand-in moves to another port, one recorded check has `tvgw-heal.service` run `tvgw home refresh`, and the wall lets the new port in. `tvgw-home-refresh.service` does the same on its own, for ssh and for a program of another account's, and leaves the same table and files without its sandbox and under it. No journal names a refusal of a sandbox ([design decision 163](../../docs/history/design-decisions-149-166.md#163-the-home-side-wall-is-held-to-what-listens-now-every-10-minutes-and-comes-down-when-it-cannot-let-ssh-in)). |
| The gateway's own test client, with the home-side wall up | Its probe passes. |
| The path unit disabled | `services` does not count it as down, and a stopped capture stays stopped. |

(watch) `test_container_watch.py` holds that `tvgw-watch.path` starts `tvgw-watch.service` for a line of the live reading, written by a process that keeps the file open, and once for the hourly job's request, that the service ends clean with nothing to do, and that it can put AdGuard Home's rules in step with the gateway's own file under its sandbox. Then it shows the service's two jobs, with the live reading's lines written as it writes them and the lookups made from the TV's namespace. With a block of the gateway's own in force, an app that asks for that name and is back at the home screen 20 seconds later gets the block taken back: it is out of the file and the filter, the name answers, and the line that stops it from being added again is there. With a name added to the first shared list's file, an app that fails twice behind it gets the name allowed on trial, and a stay of 61 seconds with 5 MB down keeps the allow. With a port wall the gateway put up in force, an app that tries an unusual port and is back at the home screen gets the wall taken down: the watch writes it down, `tvgw-walls.path` starts `tvgw-walls.service`, and the port is let through again ([design decision 161](../../docs/history/design-decisions-149-166.md#161-a-port-wall-the-gateway-put-up-is-taken-down-the-moment-an-app-fails-to-start-behind-it-and-a-new-gateways-walls-are-on-auto)). The kernel keeps the log of a container's own firewall from everybody, so the wall's log line is added to what the real `journalctl` prints. Then the night run, under its unit, puts the wall up from two planted clean weeks. In all of them no unit's journal may name a refusal of its sandbox ([design decision 158](../../docs/history/design-decisions-149-166.md#158-a-block-of-the-gateways-own-is-watched-for-as-long-as-it-stands-and-taken-back-the-moment-an-app-fails-to-start-behind-it)).

(adguard) `test_container_adguard_user.py` holds [design decision 165](../../docs/history/design-decisions-149-166.md#165-adguard-home-runs-as-a-user-of-its-own-and-root-comes-back-in-the-same-run-where-it-cannot). It installs the gateway as above, with the page's helper listening, and checks that a new gateway's first install makes the move.

| Stage | What must hold |
|---|---|
| A move that fails: the user cannot be made, the restart fails, AdGuard Home stops as it starts, it does not answer, it blocks nothing | `tvgw adguard user` exits 5. AdGuard Home runs as root, answers the TV and refuses a blocked name. The drop-in is gone, every file is root's, the reason is on record, and `adguard_user` warns with it. A second run tries nothing and restarts nothing. |
| A move killed between the restart and its proof | `adguard_user` warns while the move may be running, and fails once it is three minutes old. The 10-minute check then starts `tvgw-heal.service`, which ends the move: AdGuard Home answers as its user where the proof passes, and as root, with the reason on record, where it does not. |
| The work as root, then, after `install.sh` has moved it, the same work as its user | Both times the same: lookups of the TV's answered, refused and rewritten, and recorded by `tvgw-analyze`; the statistics kept over a restart; the lists fetched again; a changed setting; a pause from the page; an owner's allow; a block of the gateway's own put in and taken out; another binary and back; the log emptied by `tvgw forget`. As its user, the journal names no refusal, and every file is still its user's. |
| The unit | Its exposure is under its ceiling, and its mounts let it write `/opt/AdGuardHome` alone. |
| Two files left to root | `adguard_user` fails, `tvgw-heal.service` gives them back and restarts nothing; and with the settings alone left to root, a restart puts them right by itself. |
| A boot, and the package's removal | AdGuard Home answers as its user after each. |

`test_container_unit_exposure.py` needs no gateway: it runs `systemd-analyze security --offline=yes` in the image over every unit file, and fails when a unit's exposure is above the ceiling `CEILINGS` gives it, when a unit has no row, or when a row has no unit.

The tier does not run `tvgw doctor`, a gateway with another profile, a TV that answers a LAN API, or a status page.

## What it found

- **The bringup pass switched forwarding on.** `install.sh` installed NetworkManager's dispatcher before bringing `tv-lan` up, and the dispatcher runs `tvgw-apply` whenever the TV port comes up, so the firewall loaded and the TV was forwarded before the apply pass. The stubbed `tests/unit/test_install_passes.py` cannot see a dispatcher run. The bringup pass now leaves the dispatcher out ([the setup passes](../../deploy/README.md#the-setup-passes)).
- **The TV lost the gateway after the first apply.** On a computer with no VPN client, rule 60 sends what the gateway itself sends to the TV into table 100, which held only the default route (the gap [design decision 27](../../docs/history/design-decisions-1-95.md#27-a-namespace-copy-of-the-gateway-in-ci) records). Debian 13 leaves `net.ipv4.conf.all.rp_filter` at 0, so the strict reverse-path filtering `tvgw-apply` sets on the TV port is in effect, and the TV's ARP request for 10.10.10.1 fails that check: the TV reaches neither the gateway nor the internet. "The TV after the apply" was a strict xfail while `tvgw-apply` lacked the TV subnet in table 100 (`ctr.reply_route_in_apply`); since [design decision 49](../../docs/history/design-decisions-1-95.md#49-the-gateway-answers-the-tv-through-the-tv-port-table-100-carries-the-tv-subnet) `tvgw-apply` has it, so the test runs as any other.
- **A boot without the TV port left the firewall unit failed.** `tvgw-apply` set `net.ipv6.conf.<TV_IF>.disable_ipv6` with no check that the port exists, so at a boot with the TV's adapter unplugged it stopped there, before any table. Now it loads the tables and switches nothing on for a port that is not there, and the NetworkManager dispatcher's apply does the rest when the port comes up ([`test_virtual_tvport.py`](../virtual/README.md#what-it-checks) holds it on a kernel).
- **Setup did not finish on a new computer.** It looked for the TV from an address its port did not have yet, and stopped in a traceback. After the bring-up pass it took the template's example router for the owner's. Every stage before it was tested by calling the installer, so nothing ran `tvgw setup` itself. `test_container_setup.py` does.
- **The package stopped half way on every computer that runs systemd.** apt runs a package's postinst without `/usr/local/bin` on `PATH`, and the `install.sh` it starts calls `tvgw` by name. The release's own checks install the package in containers without systemd, where the postinst does nothing. `test_container_setup.py` installs it on one with it.
- **A runner's AppArmor profile held the gateway's tshark.** The hourly run read no capture in CI: the kernel's journal had `apparmor="DENIED" operation="open" profile="tshark"` for the capture's file. The image has no AppArmor profile, but a container shares its host's kernel, and the runner's Ubuntu loads a profile that attaches to `/usr/bin/tshark` wherever it is run. A gateway that is itself such an Ubuntu refused its captures the same way, so the installer now writes two read lines into the profile's place for additions ([design decision 152](../../docs/history/design-decisions-149-166.md#152-where-apparmor-confines-tshark-the-installer-adds-the-two-lines-that-let-it-read-the-captures)). The workflow prints the runner's profile, gives the runner that block and loads the profile again, so the guest's tshark is held as that gateway's is.

## Running it

The tier needs a Docker daemon and nothing of tvgw on the computer that runs it: the harness drives the container with the `docker` CLI. On Linux the containers share the host's kernel; Docker Desktop runs them in its own Linux VM. On your workstation, from the checkout:

```sh
python3 -m pytest -m container tests/container -rxXs
```

| Variable | Meaning |
|---|---|
| `TVGW_CONTAINER_IMAGE` | An image built from `tests/container` already; without it the harness builds one tagged by the hash of the Dockerfile and `image/`, once. |
| `TVGW_CONTAINER_ARTIFACTS` | Where each container's captures go: the journal, NetworkManager's profiles, the ruleset, the routes, the TV's addresses, the listeners, the settings, the installer's output per pass and a last `tvgw verify --json`. Without it, a pytest temporary directory. |
| `TVGW_CONTAINER_REQUIRED=1` | A missing Docker daemon fails the run instead of skipping it; CI sets it. |

AdGuard Home, pip and the blocklists are fetched from the internet inside the container, so the run needs a network that lets them through. A run takes a few minutes once the image is built. Each container is named `tvgwc-<pid>-<module>` and labelled `tvgw.container`, and is removed when its module ends; a later run removes the ones a killed run left, and CI's cleanup step removes every labelled one.

## Changing it

- A new scenario is a new `test_container_*.py` with `pytestmark = pytest.mark.container` and a module fixture that writes its settings through `Gateway.write_settings(extra)`: each module gets its own container.
- A change to the install page's commands is tried by `python3 -m pytest -m container tests/container/test_container_setup.py`, in about six minutes once its image is built. It builds the package, so it needs `nfpm` and a checkout with nothing untracked under `deploy/`, `src/` and `packaging/`. CI's `container` workflow runs for a change to `docs/install/README.md` or `docs/install/advanced.md` alone, and for no other Markdown.
- A package added to `packaging/nfpm.yaml`'s `depends` or `recommends` goes into the Dockerfile's `apt-get install` line too, or `tests/unit/test_container_harness.py` fails.
- The image's digest is the `debian:13` index that `release.yml` installs the package into, and the unit test keeps the two equal. Refresh both together, with the date read in the comment ([adding or changing a workflow](../../docs/project/supply-chain.md#adding-or-changing-a-workflow)).
- `tests/unit/test_container_harness.py` checks the `docker run` line, the settings file against `config.load`, the parsers, the settle loop, the image's files and the workflow's shape in every `make gate`.

## Gotchas

- On a Linux computer whose AppArmor has a profile for `/usr/bin/tshark`, "the hourly run" fails as it did in CI unless the computer's `/etc/apparmor.d/local/tshark` holds the lines, and the refusal is in its message. The harness does not change the computer's profile: only the workflow does, on a runner that is thrown away.
- A setting that `install.sh` or `tvgw-apply` reads from the template and the tier does not set is the template's value: `CO_TENANT_UNITS` names units the image does not have, and `tvgw guard cotenants` skips them.
- A capture stopped within about a second of the TV's traffic can lose it: dumpcap reads the kernel's buffer a few times a second, and drops what is still in it when it is stopped. A test that stops or restarts `tvgw-pcap` polls the file for what it sent first.
- The listener sampler sees only the container's own network namespace, and a socket that lived for less than 0.1 seconds can escape it. It stops at the reboot, with everything else under `/run`.
- `github.com` stands for the outside because a GitHub-hosted runner always reaches it and it is not a DNS resolver, which the firewall would refuse.
