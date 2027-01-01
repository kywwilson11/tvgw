# tvgw documentation

These pages show how to install tvgw, use it day to day and set up your TV, then how it works inside. Pick the part that matches what you want to do: the first four need no networking knowledge, and the last three are there when you want them. To read them in order, take one of the [reading paths](#reading-paths).

On the documentation site, every command these pages show exists in the latest release; on GitHub, the same pages describe the newest code, which can be ahead of the release.

<div class="tv-index tv-first" markdown>

## Start here

| Page | Read it to |
|---|---|
| [What it stops, and what it cannot](what-it-stops.md) | know what tvgw assumes about your TV, what it blocks, and what stays outside its reach |
| [Install tvgw](install/README.md) | go from a new computer to a working gateway |
| [Read your daily brief](use/daily-brief.md) | understand the one-screen summary, and what to do when it says RED LINE |
| [Fix a problem](use/troubleshooting.md) | go from a symptom, such as "the TV has no internet", to its fix |

</div>

<div class="tv-index" markdown>

## Install

| Page | Read it to |
|---|---|
| [Install tvgw](install/README.md) | go from a new computer to a working gateway |
| [Choose a gateway computer](install/choosing-a-gateway.md) | pick a computer, check its ports, and see which systems are tested |
| [Other ways to install](install/advanced.md) | install by hand, from the package, with no one at the keyboard, or as a dry run |

</div>

<div class="tv-index" markdown>

## Everyday use

| Page | Read it to |
|---|---|
| [Read your daily brief](use/daily-brief.md) | understand the one-screen summary and what to do when it says RED LINE, see what changed since you last looked, look back over a month, and read it on your phone |
| [What the gateway does by itself](use/by-itself.md) | see what it changes on its own, how each change is checked, watched and taken back, and how to switch one off |
| [Block or unblock something](use/blocking.md) | block a name the TV uses, get an app working again, or see what the gateway blocked, allowed or closed by itself |
| [Fix a problem](use/troubleshooting.md) | go from a symptom, such as "the TV has no internet", to its fix |
| [Turn on the analyst](use/analyst.md) | add the optional Claude analyst, which finds new trackers, and choose whether the gateway blocks them by itself or only proposes them |
| [Your household's privacy](use/privacy.md) | keep less of the record, delete it, find the privacy switches in each service's own account, and tell your household what it holds |
| [Casting from your phone](use/casting.md) | switch on AirPlay from a phone to the TV, and see what it costs |
| [Close the gateway to your home network](use/home-side-wall.md) | see how the gateway closes itself to your home network, all but ssh and what your home uses, and get back in if something goes wrong |
| [See what the TV reached while each app was in front](use/receipt.md) | read an evening's receipt: which app was in front, and what the TV reached meanwhile |
| [Keep it running](use/maintenance.md) | see what the gateway updates by itself, upgrade, back up, restore, see what wears the SD card, or remove tvgw |

</div>

<div class="tv-index" markdown>

## Your TV

| Page | Read it to |
|---|---|
| [Which TVs work](tv/README.md) | find your TV's support level, and what tvgw does for a TV it has no profile for |
| [LG TVs](tv/lg-webos.md) | set up an LG TV: pairing, and what tvgw found on one |
| [What an LG CX does on the network, measured](tv/lg-cx-measured.md) | see two months of one LG CX behind the gateway, in numbers |
| [Samsung TVs](tv/samsung-tizen.md) | set up a Samsung TV, and help test the Samsung profile |
| [Roku TVs](tv/roku.md) | set up a Roku TV or player |
| [Vizio TVs](tv/vizio-smartcast.md) | set up a Vizio TV |

</div>

<div class="tv-index" markdown>

## How it works

For the curious, and for anyone checking that tvgw does what it says. You do not need these pages to use it.

| Page | Read it to |
|---|---|
| [How tvgw works, in pictures](how-it-works/README.md) | see how the parts fit together |
| [Architecture](how-it-works/architecture.md) | follow a packet, a rule and a piece of evidence through the gateway |
| [The firewall](../deploy/nftables/README.md) | read the firewall rule by rule |
| [AdGuard Home](how-it-works/adguard.md) | see how the resolver is installed, configured, watched and upgraded |
| [The capture](how-it-works/capture.md) | see what is recorded from the TV's traffic |
| [The extractor](how-it-works/extractor.md) | see how each connection gets its name |
| [The analyst](how-it-works/analyst-and-autonomy.md) | see what the analyst sends, how a proposal is vetted, and what the gateway blocks and allows by itself |
| [The app in front](how-it-works/app-in-front.md) | see how a connection is matched to the app that was in front, and the rules the live reading keeps |
| [The experiments](how-it-works/experiments.md) | see what the gateway measures before a new rule is built, and what it keeps for you to show or send |
| [Privacy and retention](how-it-works/privacy-and-retention.md) | audit every file the gateway keeps, where, for how long, and what leaves it |

</div>

<div class="tv-index" markdown>

## Reference

Look things up here; the pages above link to the exact entry.

| Page | Holds |
|---|---|
| [Settings](reference/settings.md) | every key in `/etc/tvgw/tvgw.conf`, its default, and what to run after changing it |
| [Commands](reference/commands.md) | every `tvgw` command, its options, who may run it and its exit codes |
| [What tvgw verify checks](reference/verify-checks.md) | every check in the order `tvgw verify` runs it, what it proves, and what a `FAIL` or `WARN` means |
| [The brief, section by section](reference/brief-sections.md) | every line of the brief and of its JSON |
| [The store](reference/data-model.md) | every table and column of the database |
| [The profile format](reference/profile-format.md) | every table and key of a TV profile, and the evidence grades |
| [Glossary](reference/glossary.md) | a short definition of every term these pages use |

</div>

<div class="tv-index" markdown>

## Project

For contributors and the maintainer.

| Page | Read it to |
|---|---|
| [Working on tvgw](project/README.md) | find your way around the repository and its records |
| [Add a profile for another TV](project/adding-a-profile.md) | capture what a new TV does and turn it into a profile |
| [Deploy a change](project/deploying.md) | deploy from a workstation or through CI, and roll back |
| [Packaging and releases](project/packaging.md) | build the package and cut a release |
| [Supply chain](project/supply-chain.md) | see what the repository's automation may do |
| [Writing these pages](project/writing-docs.md) | follow the conventions every page keeps |
| [Rehearse a cold install](project/reinstall-rehearsal.md) | test the install from scratch on a working gateway |
| [Post-deploy validation, 2026-11-01](project/validation-2026-11-01.md) | follow the checks of the 2026-11-01 deploy and where each stands |
| [Design decisions](design-decisions.md) | read why tvgw is the way it is |
| [Incidents](incidents.md) | read what broke |
| [Research](research/README.md) | read what was proposed |

</div>

<div class="tv-paths" markdown>

## Reading paths

| If you are | Read, in this order |
|---|---|
| Setting up a gateway | [What it stops, and what it cannot](what-it-stops.md), [Install tvgw](install/README.md), [your TV's page](tv/README.md), then [Read your daily brief](use/daily-brief.md) the next day |
| Running one | [Read your daily brief](use/daily-brief.md) each day, [the red lines](use/daily-brief.md#red-lines) when one appears, and [Fix a problem](use/troubleshooting.md) when something breaks |
| Checking that it is safe | [What it stops, and what it cannot](what-it-stops.md), [How tvgw works](how-it-works/README.md), [Your household's privacy](use/privacy.md), [Privacy and retention](how-it-works/privacy-and-retention.md), [The analyst](how-it-works/analyst-and-autonomy.md), then the [design decisions](design-decisions.md) |
| Looking for a TV that is not listed | [Which TVs work](tv/README.md), then [Add a profile for another TV](project/adding-a-profile.md) |
| Changing the code | [CONTRIBUTING.md](../CONTRIBUTING.md), [Architecture](how-it-works/architecture.md), [Working on tvgw](project/README.md), then [the tests](../tests/README.md) |

</div>
