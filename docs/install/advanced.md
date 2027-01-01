# Other ways to install

This page covers the installs that are not the guided one: from a source checkout, from the package by hand, with nobody at the keyboard, and as a dry run that changes nothing. It shows how to install the filter by hand. It also says what the one-line installer changes on the computer, and covers running setup again. Most of it is for an engineer; [install tvgw](README.md) is the way for everyone else.

## Install from a source checkout

The install guide's one line installs a release. These steps install the newest source code instead, and then run the same setup. The checkout stays on the gateway, and its updates come from it.

1. Do the install guide's steps up to and including [connect the TV](README.md#connect-the-tv).
2. On the gateway, install the programs. The first line answers, in advance, a question one of them asks:
    ```sh
    echo 'wireshark-common wireshark-common/install-setuid boolean false' | sudo debconf-set-selections
    sudo apt update
    sudo apt install -y tcpdump conntrack dnsmasq tshark wireshark-common nginx libnginx-mod-stream python3-venv python3-yaml git unattended-upgrades qrencode
    ```
3. Get tvgw's code:
    ```sh
    sudo git clone https://github.com/kywwilson11/tvgw.git /opt/tvgw/src
    ```
4. Install the filter. The first line frees the place it needs:
    ```sh
    sudo systemctl stop dnsmasq
    cd /opt/tvgw/src
    sudo PYTHONPATH=src python3 -m tvgw --conf deploy/tvgw.conf.example adguard install
    ```
    It worked when it prints `set it up without its wizard`. Its last line names a `next:` command, which setup runs for you.
5. Start setup, with the TV on and its remote at hand. Its first question is `Run the installer now to bring the TV side up?`, and Enter says yes. The others are [the install guide's](README.md#install-tvgw-and-run-setup):
    ```sh
    cd /opt/tvgw/src
    sudo PYTHONPATH=src python3 -m tvgw setup
    ```

### Without setup

Setup drives the installer. These steps do the same by hand, as the reference gateway was first installed.

1. Do steps 1 to 4 above.
2. On the gateway, install the settings template, then set the uplink in it: the interface toward your router, and the router's address. On a gateway with no VPN client, also say so.
    ```sh
    sudo install -D -m 640 -g adm /opt/tvgw/src/deploy/tvgw.conf.example /etc/tvgw/tvgw.conf
    sudoedit /etc/tvgw/tvgw.conf      # WAN_IF, WAN_GW, and VPN_IF=none without a VPN client
    ```
3. On the gateway, run the installer. It finds the TV, finishes the install and ends with `tvgw verify`:
    ```sh
    cd /opt/tvgw/src/deploy
    sudo ./install.sh
    ```
4. On the gateway, check it at any time. Every line must start with `OK`:
    ```sh
    sudo tvgw verify
    ```
5. On an LG TV, pair once and accept the TV's prompt with the remote. The key controls the TV, so it is created readable by the administrator only:
    ```sh
    sudo tvgw tv pair
    ```
6. Optionally, add the analyst's key, as [add the key](../use/analyst.md#add-the-key) shows.
7. The next day, on the gateway, read the brief for the day before:
    ```sh
    tvgw brief
    ```

To change the code later, an engineer deploys from a checkout on a workstation. On your workstation:

```sh
make deploy PI=<ssh-host>
```

How a change reaches the gateway, by hand or through CI, is in [deploy a change](../project/deploying.md).

## Install the filter by hand

Both ways above install the filter with one command, which needs no browser. These steps do the same with the filter's own first-run page, for an engineer who wants to choose its page's password.

1. On the gateway, install AdGuard Home from the release tvgw is tested with. These lines are for a 64-bit ARM computer, such as a Raspberry Pi. The second one checks the download against the fingerprint tvgw expects, and must print `OK`. If it does not, stop and run the lines again later:
    ```sh
    curl -fsSLO https://github.com/AdguardTeam/AdGuardHome/releases/download/v1.0.1/AdGuardHome_linux_arm64.tar.gz
    echo '65f64d207757b6335a79cae2c4de5576c61d42baefd09486dab4df8102ffd34e  AdGuardHome_linux_arm64.tar.gz' | sha256sum -c
    sudo tar -xzf AdGuardHome_linux_arm64.tar.gz -C /opt
    sudo /opt/AdGuardHome/AdGuardHome -s install
    ```
2. Stop the address server, which holds the port the filter needs. tvgw sets it up again later, to hand out the TV's address only:
    ```sh
    sudo systemctl stop dnsmasq
    ```
3. On your own computer, open a tunnel to the gateway in a second terminal, and leave it open:
    ```sh
    ssh -L 3000:127.0.0.1:3000 <username>@tvgw.local
    ```
4. In a browser on your own computer, go to <http://127.0.0.1:3000> and follow the wizard. Let the DNS server listen on **all interfaces**, port 53. Give the web interface port **8080**, since the gateway's web server already uses port 80. Choose an admin username and password.
5. Close the browser tab and the tunnel. tvgw takes over the filter's configuration from here.

Setup then asks whether anything else in the house uses the filter, since it cannot tell. Answer `n` if you installed it for tvgw. A yes stops setup and writes nothing: then give tvgw a computer of its own.

## Install from the package

Each release carries a package and its `SHA256SUMS`, for 64-bit ARM computers, such as a Raspberry Pi, and for Intel and AMD computers. The install guide's one line is the release's installer: it does the steps below, checks every download against the fingerprints written into it, and starts setup. Neither the packages nor the installer has been installed on a real gateway yet.

To stop before setup, give the installer `TVGW_NO_SETUP=1`. It then names `sudo tvgw setup` as the next step. On the gateway:

```sh
curl -fsSL https://github.com/kywwilson11/tvgw/releases/latest/download/get.sh | sudo env TVGW_NO_SETUP=1 sh
```

To do its steps by hand, after the install guide's steps up to and including [connect the TV](README.md#connect-the-tv):

1. Put the filter in place, without starting it. The package refuses a computer without it, and setup cannot finish without it. These lines are for a 64-bit ARM computer, and the second must print `OK`:
    ```sh
    curl -fsSLO https://github.com/AdguardTeam/AdGuardHome/releases/download/v1.0.1/AdGuardHome_linux_arm64.tar.gz
    echo '65f64d207757b6335a79cae2c4de5576c61d42baefd09486dab4df8102ffd34e  AdGuardHome_linux_arm64.tar.gz' | sha256sum -c
    sudo tar -xzf AdGuardHome_linux_arm64.tar.gz -C /opt
    ```
2. Download the package for this computer's kind of processor and `SHA256SUMS` from the release, and check them. `dpkg --print-architecture` names the kind, `arm64` or `amd64`:
    ```sh
    sha256sum -c SHA256SUMS --ignore-missing
    ```
3. Install it, then set the filter up. The first line answers a packaging question in advance, so that tvgw's capture account can run the capture:
    ```sh
    echo 'wireshark-common wireshark-common/install-setuid boolean false' | sudo debconf-set-selections
    sudo apt install ./tvgw_<version>-1_<arch>.deb
    sudo tvgw adguard install
    ```
    On a new gateway the package stops on purpose before it loads the firewall, because the TV is not known yet. It prints `installed but not finished`, and the package is installed.
4. Run setup, as the install guide describes:
    ```sh
    sudo tvgw setup
    ```

An install in an image build, with no running system manager, unpacks the package and does nothing else. Run the package's installer on the first boot.

## What the installer changes

The one-line installer runs as the computer's administrator, and it changes the computer. It installs tvgw's package and the programs tvgw needs: an address server, a web server, a network manager and packet-capture tools. It gives one network port to the TV and adds firewall rules. It also installs the filter (AdGuard Home) where there is none, or takes over the one on that computer, so that only the TV and the computer itself use it.

From then on the computer installs its own updates at night, and may restart itself. After two weeks it closes itself to your home network, all but ssh and the programs your home used.

Install it on a computer that does nothing else important on your network. Sometimes that computer already runs a DNS server, a web site or a filter that the rest of the house uses. Then tvgw stops and says so, or setup asks you first, before it changes that program.

The installer downloads the package and the filter over HTTPS only, each from its own project's release. It installs each only when its fingerprint matches the one written into the installer. To read the installer before it runs, download it first. On the gateway:

```sh
curl -fsSLO https://github.com/kywwilson11/tvgw/releases/latest/download/get.sh
less get.sh
sudo sh get.sh
```

When you pair an LG TV, the key the TV hands over could control the TV. tvgw keeps it in a file only the administrator can read. The same goes for the optional Claude API key.

To remove tvgw, run `sudo apt remove tvgw`. The TV then has no internet through this computer, and your record of the TV stays under `/var/lib/tvgw` until you delete it. To give the computer back to ordinary use, purge tvgw instead, which also gives the network port back. [Remove tvgw](../use/maintenance.md#remove-tvgw) lists what stays and what comes back.

## Install with no one at the keyboard

For an install with nobody at the keyboard, give the answers in a file and pass `--yes`. On the gateway:

```sh
sudo tvgw setup --answers /root/tvgw-answers.conf --yes
```

The answers file uses the settings file's own format: one setting per line, `#` comments, and quotes around a value with a space. A copy of a working settings file is a valid answers file. Every line is checked before anything runs, so a typo stops the install at the start instead of leaving a gateway half set up.

The TV is always a device setup found on the cable, never one the file makes up:

| In the answers file | What setup does |
|---|---|
| A real `TV_MAC` | It names the TV, as `SETUP_TV` does. Setup must find that device; when it does not, setup looks again until `SETUP_WAIT` runs out, then stops. When `SETUP_TV` names a device too, the two must agree. |
| `TV_MAC=00:00:00:00:00:00`, the template's placeholder | It names no TV, and the template's `PROFILE=generic-tv` names no brand, so a copy of the template lets setup pick the TV and its profile. |
| `TV_IP` | Used only when the answers name the TV, with `TV_MAC` or `SETUP_TV`. Otherwise setup says it is not used. |
| Any other key of [the settings](../reference/settings.md) | Written to the settings file. With another `TV_NET`, setup also writes a `TV_PROBE_IP` that fits it. |
| A `SETUP_` key | Steers the run and is never written. The keys are below. |

| Key | Values | Default | What it does |
|---|---|---|---|
| `SETUP_TV` | `auto`, `configured`, an IP address or a MAC address | `auto`, or the answers' `TV_MAC` | Which device is the TV. `auto` takes the configured TV, the only device, or the only device a profile is given to on its evidence, and stops when that is still ambiguous. `configured` skips the search and uses the TV the answers or the settings already name. |
| `SETUP_PAIR` | `auto`, `yes`, `no` | `auto` | Whether to pair an LG TV. `auto` asks when someone is at the keyboard; unattended, it only reads the TV with a key that already exists, which puts no prompt on the TV. `yes` pairs without asking, and the TV's prompt then needs someone to accept it within a minute. `no` skips pairing and the reading. |
| `SETUP_PROFILE` | `auto`, a bundled profile, or the full path of a profile's `.toml` file | `auto` | The TV's profile. `auto` takes the profile the TV's evidence gives. When only a hint names a brand that has a profile, `auto` asks the brand question when someone is at the keyboard. Unattended, it writes `generic-tv` and says which value would name the brand's profile. A `PROFILE` line in the answers must agree with this key. On a re-run, the TV the settings already name keeps its profile. |
| `SETUP_RESOLVER` | a name `tvgw resolver list` shows | absent | Who answers the TV's lookups. Absent, setup keeps the one the settings name, Cloudflare when they name none. A name is checked from the gateway first; when it does not answer, an unattended run stops with nothing written. Setup does not write it with the other settings: it switches once the installer has run, as `sudo tvgw resolver set` does, and exits 1 when that did not take. Your own service goes in the answers as `DNS_UPSTREAMS` instead. It is not asked about and is written with the other settings, as before, also with `SETUP_APPLY=no`; when it is encrypted DNS by address, the gateway asks it first and a failure is only a warning. A `DNS_UPSTREAMS` or `DNS_BOOTSTRAP` line beside a name must be that service's own, and is then written as given too. |
| `SETUP_APPLY` | `auto`, `yes`, `no` | `auto` | Whether to run the installer. `auto` runs it when the settings changed or the gateway was never installed. `no` never runs it, not even to set up the TV's port: then setup goes on only when the answers or the settings already name the TV. |
| `SETUP_SSDP` | `yes`, `no` | `yes` | Whether the search for the TV includes the network announcement search, which opens a short firewall exemption while it runs. |
| `SETUP_WAIT` | seconds, 0 to 3600 | `120` | How long to keep looking for the TV, every 10 seconds, before stopping. |
| `SETUP_INSTALLER` | a path | found | The installer to run. By default, the one in the checkout setup runs from, else `/opt/tvgw/src/deploy/install.sh`. |

An example for a gateway whose TV is known in advance:

```sh
# /root/tvgw-answers.conf
SETUP_TV=b4:b2:91:aa:bb:cc
SETUP_PAIR=no
WAN_IF=wlan0
WAN_GW=192.0.2.1
UPLINK=direct
```

`--yes` without `--answers` takes every default. An unattended run never installs a guess. It stops when several devices could be the TV. It also stops when the gateway has no default route to read the uplink from and the answers do not give it. Run without a terminal and without `--yes`, setup stops and says how to run it unattended.

It switches no page on, since the page's password is yours to choose: it names `sudo tvgw web on` instead.

Exit status: 0 when the gateway holds; 1 on a stop, a failed install or any `FAIL`; 130 when interrupted.

### Every message setup can stop with

| Message | What it means | What to do |
|---|---|---|
| `setup changes the system and needs root` | Run as an ordinary user. | `sudo tvgw setup`, or `--dry-run`. |
| `no terminal to ask on` | No terminal and no `--yes`. | Add `--answers FILE --yes`. |
| `answers file ...: ...` | A key or value in the answers file is not usable. | Fix the named line. |
| `no TV found and none configured` | Nothing answered on the TV's port within `SETUP_WAIT`, or you declined to look again. | Check the cable and that the TV is on; run again. |
| `the installer ran but eth0 still does not carry 10.10.10.1` | The installer could not set up the TV's port. | Read its output above; see [the TV interface](../../deploy/networkmanager/README.md). |
| `several devices could be the TV` | An unattended run with more than one candidate. | Set `SETUP_TV` to the TV's MAC or address. |
| `... has no MAC address in the lease or neighbour table yet` | The TV answered but has not finished getting its address. | Wait a minute and run again. |
| `refused, nothing written: ...` | A value the settings file cannot take, or a line of a changed key the writer cannot read plainly (`not a plain KEY=VALUE line`), or a result the shell's syntax check rejects. | Fix the named key or line by hand. |
| `the answers say TV_MAC=..., but the TV picked is ...` | The answers name one device and another was picked. | Correct `TV_MAC` or `SETUP_TV` in the answers. |
| `the TV side is not up and SETUP_APPLY=no` | The installer would have to run to set up the TV's port, and the answers forbid it. | Set `SETUP_APPLY=auto`, or name the TV in the answers. |
| `install.sh not found` | Setup runs neither from a checkout nor next to `/opt/tvgw/src`, nor from a package of 0.3.2 or later. A package install of 0.3.0 met this. | Pass `--installer PATH`; for the package, `--installer /usr/lib/tvgw/deploy/install.sh`. |
| `/opt/tvgw/src can be changed by a user who is not root` | The checkout setup would run the installer from, as root, is not root's alone: it was cloned without `sudo`, or a user may write to it. | Run the two commands the message names, `chown` and `chmod`, then run again. |
| `another install is running` | A deploy held the install lock for ten minutes. | Wait for it and run again. |
| `the installer stopped (exit N)` | `install.sh` stopped; its output says why. | Fix the cause and run again. |
| `this AdGuard Home serves other devices, so tvgw leaves it as it is` | AdGuard Home here was not set up by tvgw, and the answer to `Does anything else in the house use this AdGuard Home?` was yes: the default, which an unattended run takes, when its log answered another device in the last 7 days ([taking over one that is not tvgw's](../how-it-works/adguard.md#taking-over-one-that-is-not-tvgws)). One whose log shows no other device defaults to no, and an unattended run goes on. | Use a computer of its own for tvgw; or, when nothing else uses it, answer `n`, or put `ADGUARD_TAKE_OVER=yes` in the answers file. |
| `ADGUARD_TAKE_OVER=no in the settings, so tvgw leaves this AdGuard Home as it is` | The settings or the answers say never to take over an AdGuard Home tvgw did not set up, and this one may serve more than the TV. | Set it to `ask` or `yes` if nothing else uses it, or use a computer of its own. |
| `the TV did not answer over its LAN API` | The TV was off, or the prompt was not accepted in time. Setup goes on. | Pair later with `sudo tvgw tv pair`. |

## See what setup would change

On the gateway:

```sh
tvgw setup --dry-run
```

The dry run goes through the same questions and prints every change: the lines of the settings file, whether it would pair, and whether it would run the installer. It writes nothing, pairs nothing, takes no lock and runs no installer. It also skips the network announcement search, because that opens a firewall exemption for a few seconds. It runs without `sudo`, and then sees only what an ordinary account can.

## Run setup again

Setup is safe to repeat. A second run finds the same TV and offers the values already set as its defaults. When nothing differs, it says `already holds these settings; nothing to write`. Enter then leaves a gateway that holds as it is, and runs the installer again on one whose last install did not finish, or whose checks have not passed since it started.

With a pairing key already there, it reads the TV once to report Live Plus, with no new prompt on the TV.

Run it again after a fix, after replacing the TV, or to pair a TV you skipped the first time. To change one setting by hand, edit the settings file directly; setup keeps every comment and line you add there.

```sh
sudoedit /etc/tvgw/tvgw.conf
```

On a gateway set up before 0.10.0, `sudo tvgw setup --automatic` switches on what a new gateway does by itself, and asks none of setup's questions ([hand over an older gateway](../use/maintenance.md#hand-over-an-older-gateway)).

## What setup does not do

- It adds no install steps of its own. The installer is still `install.sh`, which deploys and CI also run, and setup only decides when to call it.
- It does not install the filter, which the one-line installer does.
- It does not change any setting on the TV, and never asks you to accept a TV agreement.
- It never writes a value the gateway's scripts would read as a command, or one the settings check would refuse, or a TV port and subnet the installer would refuse.
