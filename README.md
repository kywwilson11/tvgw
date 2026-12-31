<div class="tv-hero" markdown>

# tvgw

**A privacy gateway for your smart TV**

A small computer between your smart TV and the internet. It blocks the TV's tracking, keeps it away from your other devices, and tells you every day what the TV tried to do.

- [**Install tvgw**](docs/install/README.md)
- [**See what it stops**](docs/what-it-stops.md)

<!-- badges:start -->
[![latest release](https://img.shields.io/github/v/release/kywwilson11/tvgw?label=release)](https://github.com/kywwilson11/tvgw/releases/latest)
[![MIT license](https://img.shields.io/github/license/kywwilson11/tvgw)](LICENSE)
<!-- badges:end -->

<div class="tv-figure" markdown>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/fig-1-gateway.dark.png">
  <img alt="Inside your home, the smart TV's only cable runs to a small computer with two network connections, the gateway. Known advertising, tracking and fingerprinting services are stopped at the gateway, and nothing from the TV reaches your phones or laptops. The rest goes out through your router to the internet. A card shows 65 measured days of the project's LG CX: every one of its 193,452 lookups of known tracking services was refused." src="docs/diagrams/fig-1-gateway.light.png" width="960">
</picture>

*The TV's only way out is the gateway, which stops what it should, keeps the TV away from your other devices, and writes a brief every day.*

</div>

</div>

<div class="tv-three" markdown>

| Blocks the tracking | Keeps the TV apart | Reports every day |
|---|---|---|
| The TV's known advertising, tracking and screen-recognition services are refused, and so are the known ways around the filter. | The TV cannot open a connection to your phones, your laptops or anything else in your home. | A short brief says whether the protection held, what the TV tried to reach, and whether you must do anything. |

</div>

**Where it stands:** tvgw is in daily use on one LG CX (webOS 5) behind a Raspberry Pi 5. Other TVs and other computers use the same design but are not yet tested on hardware: see [what works with what](#works-with).

<div class="tv-beside" markdown>

## What you see

Every day the gateway writes a short brief: whether the protection held, what the TV tried to reach, what was refused, and anything you should do. You read it in a terminal on the gateway with `tvgw brief`, or on your phone, on a page you switch on. Between briefs, `tvgw status` says in three lines whether the protection holds now, and the page says what changed since you last looked and whether anything needs you.

<div class="tv-figure" markdown>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/fig-21-what-you-see.dark.png">
  <img alt="Two terminals. The first shows the daily brief of an invented day: the protection held all day, the TV was on about 3 hours and asked for known tracking services 1,200 times, every one refused, it used 1 new service, and nothing needs attention. Beside it, four notes say what the lines answer: did it hold, what did the TV try, what is new, and must I do anything. The second terminal shows the status in three lines: the protection held at the last check, how old that check is, and that nothing needs attention." src="docs/diagrams/fig-21-what-you-see.light.png" width="960">
</picture>

*The daily brief and the status, in the words the two commands print; the day and its numbers are invented.*

</div>

In 65 measured days on the LG CX the project was built on, the TV asked for known advertising, tracking and fingerprinting services 193,452 times. Every one was refused, and none led to a connection.

What went through was the streaming itself, 97% of what the TV downloaded, LG's own services, and names the profile does not classify ([the measurements](docs/tv/lg-cx-measured.md)).

</div>

<div class="tv-beside" markdown>

## Get started

You need no networking knowledge. You copy each command as it is written, and setup finds the TV, asks a few questions and checks its own work.

<div class="tv-figure" markdown>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/fig-22-four-steps.dark.png">
  <img alt="Four steps, side by side. One, prepare: put the system on the computer, and the programs tvgw needs. Two, connect: one cable from the TV to the gateway, and the TV's Wi-Fi off. Three, set up: setup finds the TV, asks a few questions and checks itself. Four, read: the next morning, the first brief says what the TV tried." src="docs/diagrams/fig-22-four-steps.light.png" width="960">
</picture>

*Four steps take you from a small computer to the first brief, which comes the next morning.*

</div>

</div>

<div class="tv-steps" markdown>

1. **[Prepare the gateway](docs/install/README.md#prepare-the-gateway).** Put the system on the computer, and the programs tvgw needs.
2. **[Connect the TV](docs/install/README.md#connect-the-tv).** Run one cable from the TV to the gateway, and turn the TV's Wi-Fi off.
3. **[Run setup](docs/install/README.md#run-setup).** It finds the TV, asks a few questions, and says whether the gateway holds.
4. **[Read the brief](docs/use/daily-brief.md).** The first one is ready the next morning.

</div>

<div class="tv-pair" markdown>
<div markdown>

You need:

- a small computer with an Ethernet port for the TV and a second connection to your router, by Wi-Fi or a second port. A Raspberry Pi 5 is the reference;
- an Ethernet cable from that computer to the TV;
- a TV with its own network port, since the cable becomes its only way out;
- your own computer, to type the gateway's commands from.

</div>
<div markdown>

The gateway stays on, like your router. When it is off, the TV has no internet, never an unfiltered one.

tvgw is installed today from its source code, on a Raspberry Pi 5 with Raspberry Pi OS (64-bit). The [install guide](docs/install/README.md) walks through it, including how to open a terminal on the gateway from your own computer.

</div>
</div>

## What it stops, and what it cannot

<div class="tv-stops" markdown>

<div class="tv-must" markdown>

> **What you must do.** Make the cable to the gateway the TV's only connection: its Wi-Fi off, its saved networks forgotten, and Wi-Fi Direct off. tvgw controls only the traffic that passes through the gateway, so all of it rests on this.

</div>

- **It stops** the TV's known advertising, tracking and screen-recognition services, the known ways around the filter, and every connection from the TV to your other devices.
- **It cannot stop** a TV that turns its Wi-Fi back on, or radios such as Bluetooth: the LG CX advertises itself over Bluetooth, and webOS 5 has no switch to stop it. It cannot remove ads inside the video stream, and your internet provider still sees which services the TV connects to.
- **It costs** casting from a phone and phone remote apps, because nothing on your home network can reach the TV. AirPlay from a phone works once you switch it on ([casting from your phone](docs/use/casting.md)).

<div class="tv-never" markdown>

> **What it never does.** tvgw installs nothing on the TV. It does not root the TV or change its software, so it avoids the warranty risk that rooting carries.

</div>

The record of what the TV did stays on the gateway. Only the optional analyst sends anything from it, a scrubbed daily summary, and only when you add its key. tvgw is open source under the MIT license, so anyone can read its code ([your household's privacy](docs/use/privacy.md)).

It works today on the project's LG CX, measured for a week. Because it works at the network and not on the TV, the same approach should apply to newer sets and other brands, but how much it stops depends on the TV. [What it stops, and what it cannot](docs/what-it-stops.md) says what is known for each.

</div>

## Works with

<div class="tv-support" markdown>

<!-- generated:support-table -->
| TV | Status | What tvgw does | What you check on the TV yourself |
|---|---|---|---|
| LG, webOS 5 (2020 sets) | **Tested** on an LG CX (OLED55CX), software 04.64.00 | Blocks, reports every day, and once paired reads the TV's privacy settings and Wi-Fi state every hour | Nothing after setup |
| LG, webOS 6 and later (2021 on) | **Not yet tested** on these versions | Blocks and reports every day; once paired, reads the privacy settings, and the Wi-Fi state where the TV reports it | That the TV's Wi-Fi is off, until tvgw shows it can read it on your TV |
| LG, webOS 3 and 4 (2016 to 2019 sets) | **Not yet tested** on these versions | Blocks and reports every day; once paired, reads the privacy settings, and the Wi-Fi state where the TV reports it | That the TV's Wi-Fi is off, until tvgw shows it can read it on your TV |
| Samsung (Tizen) | **Not yet tested**, built from published research | Blocks and reports every day, and every hour reads whether the TV is on and whether it is on its cable or on Wi-Fi, without pairing | Its privacy and viewing-data settings, in the TV's own menus |
| Roku TV | **Not yet tested**, built from published research | Blocks and reports every day | That the TV's Wi-Fi is off, and its privacy and viewing-data settings, in the TV's own menus |
| Vizio (SmartCast) | **Not yet tested**, built from published research | Blocks and reports every day | That the TV's Wi-Fi is off, and its privacy and viewing-data settings, in the TV's own menus |
| Other TVs (Google TV, Fire TV, Sony, TCL, Hisense and more) | **Not yet tested**, with the general profile | Keeps the TV away from your other devices, reports every day, and blocks known trackers from shared lists | That the TV's Wi-Fi is off, and its privacy and viewing-data settings, in the TV's own menus |
<!-- /generated:support-table -->

</div>

| Gateway computer | Status |
|---|---|
| Raspberry Pi 5 with Raspberry Pi OS (64-bit) | **In daily use** on the project's own gateway, installed from source; a fresh install is not yet tested |
| Debian 12, Debian 13 with a desktop, or Ubuntu 24.04 or 26.04 Desktop | **Checked automatically**: every change is checked against its programs; no gateway runs it yet |

[Choose a gateway computer](docs/install/choosing-a-gateway.md) says what each status word means, for every system.

If you have another TV, a report of what it does behind a gateway is the most useful contribution: [Your TV](docs/tv/README.md) says how to send one.

## Learn more

<div class="tv-links" markdown>

- [Install guide](docs/install/README.md)
- [Read your daily brief](docs/use/daily-brief.md)
- [Your TV: what to switch off, brand by brand](docs/tv/README.md)
- [What it stops, and what it cannot](docs/what-it-stops.md)
- [How it works, and everything else](docs/README.md)
- [Contributing](CONTRIBUTING.md)
- [Report a security problem privately](SECURITY.md)
- MIT [license](LICENSE)
- The company names it shows, and the advertising firms its ad-break report reads, come from AdGuard's companies database, shipped as two separate files under CC BY-SA 4.0 ([notice](NOTICE))

</div>
