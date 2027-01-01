# Install tvgw

You can take an empty Raspberry Pi to a working gateway here. Read the page once, from top to bottom, and do each step as you reach it. You need no networking knowledge.

## What you need

- **A Raspberry Pi 5**, with its power supply and a microSD card of 32 GB or more. Other computers are in [choose a gateway computer](choosing-a-gateway.md).
- **Home Wi-Fi** where the Pi stands. The Pi's own network port is for the TV.
- **An Ethernet cable** from the Pi to the TV.
- **A TV with a network port.** A TV that can only use Wi-Fi cannot sit behind the gateway.
- **Your own computer**, with Windows, macOS or Linux, on the same home network. You type the gateway's commands from it.

Copy every command as it is written. A word in angle brackets, such as `<username>`, is yours to fill in: replace it, brackets included.

## Prepare the gateway

1. On your own computer, install [Raspberry Pi Imager](https://www.raspberrypi.com/software/) and put the microSD card in.
2. In Imager, choose your Pi, then the operating system **Raspberry Pi OS Lite (64-bit)**, then the card.
3. When Imager offers to customize the system, set the hostname `tvgw`, a username and a password. Set **your Wi-Fi network and its password**, and your time zone. Under remote access, turn on **SSH** with password login.
4. Write the card, put it in the Pi, and power the Pi on. **Leave the Pi's network port empty for now.**
5. After two minutes, open a terminal on your own computer. On Windows it is PowerShell, in the Start menu. On macOS it is Terminal, in Applications > Utilities.
6. In that terminal, connect to the Pi, with the username you chose:
    ```sh
    ssh <username>@tvgw.local
    ```
    Answer `yes` to the first-time question, then give the password. Nothing shows while you type it.

The start of the line now reads `<username>@tvgw`. You are typing on the gateway, and every command below runs there. `sudo` at the start of a command runs it as the administrator, and may ask for your password again.

### Install what tvgw needs

Paste these lines one at a time. Each has worked when the terminal waits for you again and its last lines name no error.

1. Install the programs. The first line answers, in advance, a question one of them asks:
    ```sh
    echo 'wireshark-common wireshark-common/install-setuid boolean false' | sudo debconf-set-selections
    sudo apt update
    sudo apt install -y tcpdump conntrack dnsmasq tshark wireshark-common nginx libnginx-mod-stream python3-venv python3-yaml git unattended-upgrades qrencode
    ```
2. Get tvgw's code:
    ```sh
    sudo git clone https://github.com/kywwilson11/tvgw.git /opt/tvgw/src
    ```
3. Install the filter that answers the TV (AdGuard Home). The first line frees the place it needs:
    ```sh
    sudo systemctl stop dnsmasq
    cd /opt/tvgw/src
    sudo PYTHONPATH=src python3 -m tvgw --conf deploy/tvgw.conf.example adguard install
    ```
    It worked when it prints `set it up without its wizard`. Its last line names a `next:` command. Leave that one: setup does it for you.

## Connect the TV

1. Plug the Ethernet cable into the Pi's network port and into the TV's network port.
2. Switch the TV on.
3. On the TV, first make it **forget every saved Wi-Fi network**, then turn **Wi-Fi off**. Turn Wi-Fi Direct and screen sharing off as well. [Your TV's page](../tv/README.md) says where each switch is.

The TV has no internet until setup is done.

<div class="tv-must" markdown>

> **What you must do.** Keep this cable the TV's only connection. The gateway can only filter what passes through it.

</div>

## Run setup

1. Look up your router's address, which setup asks for:
    ```sh
    ip route show default
    ```
    It prints a line such as `default via 192.0.2.1 dev wlan0`. The number after `via` is your router's address. Write it down.
2. Start setup, with the TV on and its remote at hand:
    ```sh
    cd /opt/tvgw/src
    sudo PYTHONPATH=src python3 -m tvgw setup --no-ssdp
    ```
3. Answer its questions, in the order below. Enter takes the answer shown in brackets.

    | Setup asks | What to answer |
    |---|---|
    | `Run the installer now to bring the TV side up?` | Enter. It sets up the TV's port. |
    | `Look again?` | Wait half a minute, then Enter. The TV is still getting its address. |
    | `Which one is the TV?` | Enter, or the TV's number when the list shows more than one device. |
    | `Name for the TV` | Enter, or a name you like. |
    | `This looks like an LG TV. Is it?` | Enter if it is, `n` if not. Setup names the brand it suspects, and asks only when it is not sure. |
    | `Interface toward the home router` | Enter. |
    | `Home router's address` | **The address you wrote down.** The one in brackets can be an example. |
    | `Who should answer the TV's lookups?` | Enter. |
    | `Pair the TV's LAN API now?` | Asked for an LG TV only. Enter, then accept the prompt on the TV with the remote, within a minute. Leave the TV's own data agreements declined. |
    | `Write these changes to /etc/tvgw/tvgw.conf?` | Enter. |
    | `Run the installer to apply them now?` | Enter. It takes a few minutes, and then setup checks its own work. |

4. Read the result. Setup worked when it says:
    ```text
    Result: the gateway holds.
    ```
5. Setup then asks `Put the gateway's page on your phone?`. Press Enter, and choose a password of at least 12 characters. It prints the page's address, a fingerprint, and a code for your phone's camera.
6. Open the page on your phone, on your home Wi-Fi. Your browser warns you once. Go on only when the fingerprint on the warning is the one setup printed, then sign in.

## If you get stuck

- **`ssh` does not know the name `tvgw.local`.** Wait a minute and try again. If it still fails, your router's app or web page lists the Pi as `tvgw`, with an address. Use `ssh <username>@<address>` instead.
- **Setup keeps asking `Look again?`.** Check both ends of the cable and that the TV is on. Unplug the cable for five seconds, plug it back in, wait half a minute, then press Enter.
- **Setup says `Result: NOT done.`** The `FAIL` lines above it name what is wrong. Run `sudo tvgw doctor`, which explains each one and offers the fixes it can make. Then run setup again: it is safe to repeat.

Setup says why when it stops for another reason. [Every message setup can stop with](advanced.md#every-message-setup-can-stop-with) has what to do for each.

## How to tell it worked

**On the gateway**, at any time, run:

```sh
tvgw status
```

Its first three lines read like this:

```text
tvgw: the protection held at 21:40 (<N> checks passed).
The checks run every 10 minutes; this one is 4 minutes old.
Nothing needs your attention.
```

If it says no check has run yet, wait 10 minutes and run it again.

**On the TV**, open a streaming app and play something. It plays as it did before. If the TV ever has no internet, move its cable from the gateway to your router: the TV then works, without the protection, while you [find the cause](../use/troubleshooting.md).

**The next morning**, read the first brief, on the page on your phone or on the gateway:

```sh
tvgw brief
```

It says whether the protection held, what the TV tried to reach, and whether you must do anything.

## What the gateway does from now on

Leave the gateway on, like your router: when it is off, the TV has no internet, never an unfiltered one. It checks itself every 10 minutes and fixes what it can. It installs its own updates at night, and puts back one that breaks a check. If it can read your TV, it also lets through what kept an app from starting. The page on your phone says whether anything needs you. You can [switch it on](../use/daily-brief.md#read-it-on-your-phone) later.

Next: [read your daily brief](../use/daily-brief.md).
