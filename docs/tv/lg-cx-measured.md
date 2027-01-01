# What an LG CX does on the network, measured

You can see here what one LG CX did behind a tvgw gateway over 66 days, from 2026-10-25 to 2026-12-30, in numbers. The page covers the whole record, each week, the names behind most refusals, the hours the TV was off, and the first day and week for comparison. It is for anyone who wants the measurements first, or who is comparing another TV.

## The set and the record

One TV: an LG OLED55CX (`OLED55CXPUA`), webOS 5.6.2, software 04.64.00, the set the LG profile was built on. It is cabled to the gateway's TV port with its Wi-Fi turned off. Since 2026-11-01, when the gateway began to read them, every reading the TV answered has found its wired port connected, and Wi-Fi and Wi-Fi Direct disconnected.

Live Plus, LG's screen recognition (ACR), is off. The TV's record of its agreements says Viewing Information, Voice Information, custom ads and third-party sharing are all declined. No reading in the 66 days found either changed, and the software stayed at 04.64.00.

The record starts on the evening of 2026-10-25 and is read here up to the end of 2026-12-30. The numbers of the whole record were computed on 2026-12-31 by the same code that writes the brief, over a backup copy. Sizes are as the brief prints them, in powers of 1024.

## Two months in numbers

In 66 days the TV made 267,379 lookups of 819 distinct names. The filter refused 210,683 of them, 79 in every 100. The TV opened 62,277 connections and moved 40.4 GB up and 2,944.8 GB down, 97% of the download streaming video.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../diagrams/fig-18-tv-record.dark.png">
  <img alt="In the 66 days to 2026-12-30, 210,683 of the LG CX's 267,379 lookups were refused. Under that number, one bar per category on one scale from 0, the refused part in brick and the part let through in blue, with both numbers beside it. Ad and tracking companies: 98,901 lookups, 98,708 refused. Device fingerprinting: 55,117, 55,108 refused. Streaming: 51,176, 382 refused. Apps' usage reports: 37,378, all refused. Not classified: 9,167, 8,630 refused. LG usage reports: 8,759, 8,748 refused. LG's core services: 3,604, 23 refused. LG ads: 1,591, 1,564 refused. Network basics: 1,573, 33 refused. A card says what got through: 2,945 GB down over 62,277 connections, 97% of it streaming video." src="../diagrams/fig-18-tv-record.light.png" width="960">
</picture>

*Four lookups in five were for something the filter refuses, and what got through was the streaming, LG's core services and names no category covers.*

Seven of the profile's categories are tracking: screen recognition (the ACR row), LG ads, LG telemetry, LG fingerprint, LG IoT, third-party ads and app telemetry. The TV made 201,859 lookups in them, and 201,615 were refused.

The other 244 were answered on the first two days of the record, before the rules for those names existed. They led to 116 connections that sent 4.4 MB. From 2026-10-27 on, for 65 days, the TV made 193,452 lookups in the seven categories. Every one was refused, and none led to a connection.

Lookups by the profile's categories, as the profile stood when they were counted. Since 0.10.0 it files most of the refused names in Other under 3rd-party ads, so a brief now counts them there:

| Category | Lookups | Refused | Names |
|---|---|---|---|
| ACR | 3 | 3 | 2 |
| LG ads | 1,591 | 1,564 | 14 |
| LG telemetry | 8,759 | 8,748 | 6 |
| LG fingerprint | 55,117 | 55,108 | 2 |
| LG IoT | 110 | 106 | 3 |
| LG core | 3,604 | 23 | 11 |
| 3rd-party ads | 98,901 | 98,708 | 80 |
| App telemetry | 37,378 | 37,378 | 34 |
| Streaming | 51,176 | 382 | 506 |
| Infra | 1,573 | 33 | 68 |
| Other | 9,167 | 8,630 | 93 |

Connections by category. A refused name gets the answer `0.0.0.0`, which leads nowhere, so the tracking categories have no row after the second day:

| Category | Connections | Up | Down |
|---|---|---|---|
| LG core | 3,711 | 8.5 MB | 43.7 MB |
| Streaming | 37,836 | 39.4 GB | 2,870.2 GB |
| Infra | 3,274 | 217.5 MB | 16.6 GB |
| Other | 785 | 777.8 MB | 57.6 GB |
| Unresolved | 12,805 | 8.3 MB | 45.9 MB |
| Gateway | 3,750 | 27.7 MB | 295.8 MB |

An unresolved connection is one the gateway could not name. Most carry almost nothing: 11,844 of them sent under 200 bytes each.

## Week by week

The nine whole weeks of the record, Monday to Sunday:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../diagrams/fig-24-tv-weeks.dark.png">
  <img alt="One bar per week for nine weeks of the LG CX's lookups, from the week of 2026-10-26 to the week of 2026-12-21, on one scale from 0, the refused part in brick and the part let through in grey. In order: 34,941 lookups and 30,674 refused; 19,283 and 16,249; 22,201 and 17,486; 25,968 and 21,967; 37,531 and 27,377; 34,353 and 27,116; 30,206 and 22,898; 36,093 and 26,799; 14,716 and 11,872. A card gives the nine weeks together: 255,292 lookups, 202,438 refused, 79 in 100, and never under 72 in 100 in a week." src="../diagrams/fig-24-tv-weeks.light.png" width="960">
</picture>

*The refused services keep asking at the same pace, week after week, whether the TV is used much or little.*

| Week of | Lookups | Refused | Connections | Down |
|---|---|---|---|---|
| 2026-10-26 | 34,941 | 30,674 | 7,256 | 418.5 GB |
| 2026-11-02 | 19,283 | 16,249 | 5,777 | 333.5 GB |
| 2026-11-09 | 22,201 | 17,486 | 8,174 | 299.6 GB |
| 2026-11-16 | 25,968 | 21,967 | 12,085 | 405.8 GB |
| 2026-11-23 | 37,531 | 27,377 | 7,939 | 306.5 GB |
| 2026-11-30 | 34,353 | 27,116 | 4,610 | 380.3 GB |
| 2026-12-07 | 30,206 | 22,898 | 5,295 | 284.4 GB |
| 2026-12-14 | 36,093 | 26,799 | 6,801 | 405.9 GB |
| 2026-12-21 | 14,716 | 11,872 | 2,084 | 74.3 GB |

Three things show in the weeks:

- **The refused share holds.** Between 73 and 88 lookups in every 100 were refused each week. No refused service gave up in nine weeks.
- **One app update moved the totals.** From the week of 2026-11-23 more lookups are let through, because one app updated itself and asks more ([what changed in two months](#what-changed-in-two-months)).
- **A quiet week is quiet.** In the last week the TV was off most of the time, and every count fell together.

The TV made lookups in 1,253 hours of the record. In half of those hours the filter refused 170 lookups or more, and in the busiest 621.

## The names behind the refusals

The filter refused 191 names in 66 days, and 45 of them only once. Ten names make 91 of every 100 refusals:

| Name | Refused lookups | Share | What it is |
|---|---|---|---|
| `www.ueiwsp.com` | 50,490 | 24.0% | Universal Electronics QuickSet, which identifies HDMI devices |
| The third subscription service's log host | 32,639 | 15.5% | Its app's logs, since the app updated itself |
| The first subscription service's telemetry host | 31,537 | 15.0% | Its app's telemetry |
| The first service's client-telemetry host | 23,998 | 11.4% | Its app's client telemetry |
| `browser-intake-datadoghq.com` | 16,234 | 7.7% | Datadog's browser-SDK intake, used by an app |
| `cws.conviva.com` | 11,958 | 5.7% | Conviva video analytics |
| `us.rdx2.lgtvsdp.com` | 8,436 | 4.0% | LG telemetry |
| The first service's second client-telemetry host | 7,282 | 3.5% | It took over from the one above in December 2026 |
| `discovery.meethue.com` | 4,618 | 2.2% | Philips Hue bridge discovery |
| The third service's second log host | 4,399 | 2.1% | Its app's logs |

A refused answer may be kept for 60 seconds, and each app retries on a timer of its own. So a handful of names asked again and again make most of the count. QuickSet alone is a quarter of it: the TV asked about 765 times a day.

The first service's name that begins with a hash of the device was looked up 3,254 times and refused. It carries a 63-character code that identifies the device, so the lookup alone tells any resolver on the path which device is asking.

## While the TV is off

The gateway reads the TV's power every hour. For 333 hours two readings in a row found the TV off. In all but about 2 of those hours it made no lookup and opened no connection.

The longest silence was in December 2026: 140 hours, with 141 readings in a row that found the TV off. In those hours it made no lookup, opened no connection and tried no address on the home network.

Three stretches were not silent:

- **One start-up nobody asked for.** Once, in November 2026, the TV came up for under 10 minutes between two readings that found it off. It made 12 lookups and opened 27 connections, most of them to LG's own services, and sent 52.2 KB. Four of the lookups were for names the filter refuses. The record does not say what woke it.
- **Two short sessions.** In two hours between off readings the TV streamed video: a session shorter than the hour between two readings. The brief leaves such hours out of its line for the off time, going by the traffic on the TV's port.

So the first week's finding holds over two months: this CX does not report home while it is off. The one start-up shows what a TV that did would look like on this line.

## What changed in two months

**The TV itself did not change.** Its software, its settings and its agreements read the same at the end as at the start.

**One app updated itself in November 2026**, a third subscription service's. The new version behaves differently on the network:

- It sends each lookup to a public DNS server as well as to the gateway. The firewall sends those to the filter instead: 2,854 packets in the record, almost none before the update. Each of its lookups is therefore counted twice.
- It asks for two log hosts the shared blocklist refuses: 37,038 times in the five weeks since it was first used.
- It gets the addresses of its video servers from the service, not from a lookup. The gateway cannot name such a connection by an answer, only by the name the connection itself asks for.

**New names nearly stopped arriving.** The record holds 855 names, counting those seen only in a connection. The first five weeks brought 761 of them, and the last month 94. Most new names come from an app used for the first time, or updated.

**The first service moved its telemetry.** In December 2026 its app stopped asking for one client-telemetry host and began asking for another. The shared blocklist already refused the new one, so its first lookup was refused.

## What the walls counted

The filter is one wall. The firewall behind it counts what it refuses too. Over the record:

| What the TV tried | Count | What happened |
|---|---|---|
| Five private addresses on port 80, about every 5 minutes while on | 71,219 tries | Dropped |
| Any address on the home network, in all | 138,347 packets | Dropped |
| The gateway's other addresses | 75,521 packets | Dropped |
| A lookup sent to another DNS server | 2,854 packets | Answered by the filter instead |
| The newer UDP web transport | 914 packets | Refused, so the app fell back |
| IPv6 | 2 packets | Refused |
| Encrypted lookups around the filter | 0 | Nothing to refuse |
| LG's ad-tech ports | 0 | Nothing to refuse |

The five private addresses are on a network other than the one the gateway is on. The TV has tried the same five since the first day, 266 times each on the first measured day.

LG's file service is filtered by what is asked of it, not by its name, because the TV needs it for app files. In the record the TV made 2,521 requests to it. The gateway passed 1,291, refused 1,228, and two failed on the way:

| What the TV asked LG's file service for | Requests | Outcome |
|---|---|---|
| App files, icons and everything else | 1,291 | Passed |
| Promotion thumbnails for the home screen | 1,065 | Refused |
| The screen-recognition configuration file | 89 | Refused |
| LG Shopping data | 74 | Refused |

The TV asked for the screen-recognition configuration 89 times with Live Plus off. The firewall counted no packet to LG's ad-tech ports, and the upload test for screen recognition fired on nothing after the first day.

The gateway checked itself 9,312 times in the record, and 50 checks failed. Forty of those fell in two failures of the gateway itself: one of its internet connection, and one of a maintenance test on it. In both the TV had no internet, not an unfiltered one.

## A day in numbers

This section and the next are the first measurement, read on 2026-11-01 from two briefs: the last 24 hours, and the last 7 days. They stay for comparison.

In 24 hours the TV made 4,595 lookups of 96 distinct names. The filter blocked 4,029 of them. The TV opened 813 connections and moved 840.9 MB up and 62.1 GB down, almost all of it video.

The four blocked categories are LG ads, LG telemetry, LG fingerprint and third-party ads. Between them the TV made 3,983 lookups, every one was refused, and none led to a connection.

Lookups by the profile's categories:

| Category | Lookups | Blocked | Names |
|---|---|---|---|
| LG ads | 29 | 29 | 3 |
| LG telemetry | 155 | 155 | 3 |
| LG fingerprint | 1056 | 1056 | 2 |
| LG core | 85 | 0 | 4 |
| 3rd-party ads | 2743 | 2743 | 16 |
| Streaming | 441 | 8 | 37 |
| Infra | 6 | 0 | 3 |
| Other | 80 | 38 | 28 |

The lookups the filter answered were for the streaming services (433 of 441), LG's core services, the infrastructure, and 42 of the 80 in Other, the names no category covers.

Connections by category. A blocked name gets the answer `0.0.0.0`, which leads nowhere, so none of the 3,983 led to a connection and the blocked categories have no row:

| Category | Connections | Up | Down |
|---|---|---|---|
| LG core | 76 | 177.1 KB | 794.3 KB |
| Streaming | 602 | 804.5 MB | 59.4 GB |
| Infra | 14 | 226.4 KB | 13.7 MB |
| Other | 58 | 35.7 MB | 2.7 GB |
| Unresolved | 7 | 3.0 KB | 20.5 KB |
| Gateway | 56 | 275.4 KB | 8.8 MB |

Most blocked lookups are a few names asked again and again. A blocked answer may be kept for 60 seconds, and each app retries on a timer of its own. The busiest, from the brief's "Blocked and still retried", with the blocked lookups per hour the TV was on:

| Name | Lookups | Per hour on | What it is |
|---|---|---|---|
| A subscription service's telemetry host | 931 | 40.5 | Its app's telemetry |
| The same service's client-telemetry host | 931 | 40.5 | Its app's client telemetry |
| `www.ueiwsp.com` | 925 | 40.2 | Universal Electronics QuickSet, which identifies HDMI devices |
| `browser-intake-datadoghq.com` | 538 | 23.4 | Datadog's browser-SDK intake, used by an app |
| `cws.conviva.com` | 228 | 9.9 | Conviva video analytics |
| `us.rdx2.lgtvsdp.com` | 149 | 6.5 | LG telemetry |
| `discovery.meethue.com` | 131 | 5.7 | Philips Hue bridge discovery |

That service's two names were asked exactly as often as each other, about 40 times an hour each. QuickSet kept the same pace. QuickSet and Hue stay blocked, with their cost written down in the profile: the TV cannot set up other remotes or devices by itself, and Hue sync does not work.

A third name of the same service, which begins with a hash of the device, was looked up 77 times and blocked. It carries a 63-character code that identifies the device, so the lookup alone tells any resolver on the path which device is asking.

The rest of the day, from the brief's "Firewall held":

- The firewall refused 13 packets of the newer UDP web transport, so the apps fell back to ordinary connections. The TV tried no encrypted lookups around the filter.
- It dropped 2,740 packets toward the home network. The brief lists five home addresses tried on port 80, 266 times each. Another 1,522 packets aimed at the gateway's own other addresses were dropped too.
- Nothing went over IPv6.
- The TV looked up its clock server 52 times, and it was never blocked.
- The regular timers the brief found among the allowed names were heartbeats of half an hour to an hour. None ran near 15 seconds.

## The week in numbers

Over the 7 days the TV made 36,235 lookups of 270 distinct names, and 30,729 were blocked. It opened 8,059 connections and moved 5.6 GB up and 398.0 GB down.

The finding of the week is the line for the hours the TV was off or in standby:

```text
While off/asleep (27 h): 0 lookups, 0 connections, up 0B
```

This CX is silent when it is off: no lookup, no connection and no byte in 27 hours of off time. A TV that talks in standby shows on this line.

Measured again on 2026-11-05, over 2026-10-26 to 2026-11-05: in the 29 hours between two hourly checks that both found the TV off, it made no lookup and opened no connection. So cutting the TV's connection while it is off would stop nothing on this TV today. A software update or a standby setting could change that, and the brief now names what the TV reaches when it does.

The week's red lines, in the brief's order:

- One lookup of the Content Store's feed, `us.lgrecommends.lgappstv.com`, came back blocked. The Content Store fails without it, so it is one of the names the profile keeps reachable, recorded since 2026-10-26.
- Four of 806 recorded `tvgw verify` runs failed. The last failure was a stopped background service.
- Two uploads shaped like screen recognition on the first day, described under [what the detectors found on day one](#what-the-detectors-found-on-day-one).
- Warnings while reading the logs: on 2026-10-31 the connection log lost events six times, so the connection counts are a floor. Since 2026-11-01 the log hears the TV alone, and it reported no lost events that day.

Over the week the firewall sent 6 DNS packets aimed at another server to the filter instead, and refused 57 packets of the newer UDP web transport. The gateway counted 401 new connections to addresses no lookup had returned. Every one the day's brief logged came within seconds of an answer that named the address, not from a server written into the TV's software.

## What the apps bring

The TV's own background is small and steady. The apps are where the names come from.

**A live-TV service's app.** The day it was first used behind the gateway, the brief's New hosts table filled with names that, by their domains, belong to its stack:

- its own hosts: `api.live.example`, `flags.api.live.example`, `static.www.live.example`, `imagecomposer.live.example`;
- video delivery from Lura (`dcs.mp.lura.live` and its regional names, with an Akamai front) and the THEOplayer player (`license.theoplayer.com`, `discovery.theo.live`, `fastly.cdn.theo.live`);
- PubNub's realtime channel (`ps6.pndsn.com`) and two SDK services, `app-us2.namiml.com` and `claspws.tv` (`sdk.`, `config.`, `ip.`);
- blocked by the lists in force: Adobe Analytics (`smetrics.live.example`, `edge.adobedc.net`), Adobe Audience Manager (`dpm.demdex.net`), Sentry's ingest, Bitmovin's analytics, `events.claspws.tv` (asked 25 times) and Nielsen (`cdn-gl.imrworldwide.com`).

Two names under the app's own domains, `p.livetags.example` and `sedge.live.example`, read like a tag server and an edge collector. They resolved, were allowed, and sit in "Allowed, outside the expected categories". A first-party name in front of a third-party service passes a name-based filter until someone decides to block it.

**One ad-supported service.** Its panel-research names are per device: `<uuid>-panelresearch.video.example`, whose label the brief flags as random, and `eligibility-panelresearch.video.example`. Both are blocked by the profile's rule for its owner's TV viewing panel.

**A second subscription service.** Its edge interface, `api.edge.subscription.example`, carried 33.9 MB up and 2.3 MB down in 47 connections in the day. That is more than 14 times as much up as down, to an interface host, not a video host. It is in the Streaming category, which the profile expects, so the upload test for screen recognition does not look at it. An expected category is a judgment, and this is the kind of traffic it lets pass.

**A third subscription service.** Its app updated itself in November 2026 and became the second-largest source of refused lookups ([what changed in two months](#what-changed-in-two-months)). Its log hosts are refused by the shared blocklist, not by a rule written for this TV.

## Four findings not in the public record

The project's two research passes did not find these in the published record. Each is stated with its evidence and its status.

### Bluetooth advertises with no switch

**Evidence.** On 2026-11-01 a nearby phone saw the TV advertising over Bluetooth Low Energy continuously. Meanwhile the TV's own reading of its settings says Bluetooth advertising is off. webOS 5 offers no supported way to stop it; the known method needs a rooted set.

**Status.** It leaks the TV's presence, not data: the advertisement carries nothing to anyone without a relaying app on a nearby device. The gateway records the setting and raises no red line on it, because a line that is true every hour is not an alarm ([the November report, section 1](../research/state-of-the-art-2026-11.md#1-radios-and-side-channels)).

### Wi-Fi disconnected is not Wi-Fi off

**Evidence.** The TV reports Wi-Fi disconnected, which says only that it has not joined a network. LG's own privacy statement of 2026-09-12 confirms that its TVs survey nearby access points when the relevant agreements are accepted. Nothing the TV reports says whether the radio is listening or probing.

**Status.** Since 2026-11-01 the gateway reads the connection state every hour, and `tvgw verify` fails when Wi-Fi, Wi-Fi Direct or tethering is on. The radio itself stays unknown. A radio switched on between two readings, or a probe while disconnected, is not seen. The test for it is a radio audit with a separate wireless adapter, not yet run.

### A software update after the security window

**Evidence.** LG's stated security-update window for its 2020 sets ended in 2025. Yet software 04.64 was published on 2026-05-13 with "minor bug fixes", according to LG's Romanian support list for the model ([the November report, section 5](../research/state-of-the-art-2026-11.md#5-lgs-acr-on-the-wire-and-one-detector)). This CX runs 04.64.00.

**Status.** LG's update server, `snu.lge.com`, stays reachable, since a 2020 set still receives software. A new version is a change the brief reports: on 2026-11-01 it read `firmware unchanged (04.64.00)`, and the record holds no other version up to 2026-12-30.

### The 15-second screen-recognition timer is inside a connection

**Evidence.** LG's screen recognition is often said to upload every 15 seconds, and that is read as a new connection every 15 seconds. The released trace of a newer LG from the *Watching the Watchers* study shows otherwise.

The client opens a connection about every 60 seconds on TCP 4431, and sends a fingerprint of about 22 KB every 14 to 15 seconds inside it. On a day of screen recognition that is 10 to 39 MB up, at 7 to 17 times the bytes down.

A detector that looks for a new connection every 10 to 20 seconds cannot fire on it. tvgw's own earlier test was such a detector, and fired on 0 of the trace's 17 days.

**Status.** Since 2026-11-01 the red line is an upload test keyed by name and port. The firewall also refuses LG's ad-tech ports: TCP 4001, 4431, 4445, 4447, 8180 and 8883. On this CX, with Live Plus off, the record holds no connection to any of those ports (measured 2026-11-01), and the week's counter for them is 0.

## What the detectors found on day one

The upload test, run on 2026-11-01 over the recorded week, fired twice. Both were on the first day of the record, in October 2026, when both names still resolved:

```text
RED LINE: ACR-shaped upload: browser-intake-datadoghq.com:443 sent 2.7 MB up (17.6x down) in 7 connections in hour <HH> of 2026-10-<DD>; Live Plus reads off
RED LINE: ACR-shaped upload: subscription.example:443 sent 1.1 MB up (16.3x down) in 17 connections in hour <HH> of 2026-10-<DD>; Live Plus reads off
```

Both are upload-heavy telemetry, not screen recognition. They went to port 443: one to an analytics service, one to the first subscription service's own domain, where its client telemetry was that day's biggest non-video upload (961 KB in 9 connections). Live Plus read off throughout. The test fires on this shape whatever the name: the line says what it saw, and you decide.

Both names are blocked now, and the 24-hour brief lists them under "Blocked and still retried". In the 65 days after that first day the test fired on nothing.

## The upload budget, measured on its own record

The upload budget was removed in 0.9.0: it refused nothing, and nothing had been over it. What follows is how it was tried on this TV's record, kept as a measurement.

The gateway held what the TV uploaded each hour to a service outside its everyday ones to a budget. Before the budget went in, its first design was run on this TV's own record of 12 days, on 2026-11-05. That run changed the design.

Counted by the bytes the TV sent, the biggest upload of the 12 days went to a live-video host of the live-TV app's player. It was one connection with a very large download, and 56 MB counted as sent. Those 56 MB were the TV's own replies saying what it had received. A budget of ten times that hour would have been 559 MB, and would never have caught anything.

Counted by what each connection sent beyond what came back on it, the video host sent nothing. A second run on 2026-11-06, with the budget as it then counted, left only real uploads:

| What | Sent beyond what came back, in its busiest hour |
|---|---|
| The analytics service of the record's first day, blocked since | 2.51 MB |
| The first subscription service's tracker the same day, blocked since | 1.01 MB |
| The live-TV app's own host | 0.86 MB |
| A server the gateway could not name | 0.59 MB |
| Everything else | less |

So on this TV its ordinary uploads and an hour of screen recognition are only about three times apart. The budget's limit was set so that an hour of screen recognition always landed well over it. On this record that limit came to 1.4 MB an hour, its highest. In the last day of that run, nothing went over it.

## What gets through, by design

- **The first subscription service's ads.** They are stitched into the stream from the same servers as the show. Blocking the ad service did not remove them (tried in October 2026).
- **Everything inside encrypted connections.** tvgw decrypts nothing. It sees names, sizes and timing, never content.
- **First-party telemetry until judged.** A collector under an app's own domain resolves until you or the analyst block it. The brief lists such names under "Allowed, outside the expected categories" every day.
- **What the TV needs.** The clock server `us.lgtvsdp.com`, the update server `snu.lge.com` and the connectivity check stay reachable on purpose. webOS takes its time from LG, and a blocked clock server breaks every secure connection. LG sees the TV each time it starts.
- **The agreements.** The gateway reads them every hour and cannot change them: on 04.64 the TV refuses changes from the network, so settings change only with the remote.
- **Your home's public address.** LG, the video servers and the streaming services see it. Your internet provider sees each destination and the name of each secure server.
- **Bluetooth.** The advertisement above reaches any phone in range.

## How it was measured

Every number here comes from the gateway's own record, which the daily brief reports:

- a log of each finished connection, with its bytes each way;
- the TV's packets, kept in hourly files, from which each connection is named by the server name it asked for;
- the filter's log of every lookup, and whether it was refused;
- the TV's settings, agreements and network paths, read every hour;
- the firewall's counters, read every 10 minutes.

The Bluetooth observation is the one measurement made off the gateway, with a phone. How each part works is in [the architecture](../how-it-works/architecture.md#naming-a-connection).

The limits: one TV, one software version, one household's apps and 66 days. Apps are matched to names by domain, not by process. Nothing here carries over to another model or software version without its own measurement.

The record has holes. Connections that ended during the lost-event bursts of 2026-10-31 are missing. Twice the gateway itself failed for some hours, and the TV had no internet then. The per-hour rates count the hours the TV made any lookup, not the hours an app was open.
