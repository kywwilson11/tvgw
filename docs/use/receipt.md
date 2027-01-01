# See what the TV reached while each app was in front

You can ask the gateway which app was in front of the TV last evening, and what the TV reached on the internet while it was. This page shows you how to read that screen, and what it can and cannot tell you. Reading one takes a few minutes.

## Print last evening

On the gateway:

```sh
sudo tvgw receipt
```

```text
Last evening, Fri 6 Nov, 19:52 to 23:05 (exact times, reported by the TV)
Home screen, 11 min in all: only the TV's own services.
Example Stream, 20:00 to 21:52 (1 h 52 min), 2.7 GB down
  New for Example Stream: streamcdn.example (streaming), metrics.example (no category yet)
  Advertising and measurement while it was in front: beacon.stream.example, 4 connections, 105.5 KB
  Asked for 4 blocked names 14 times, every one refused: events.stream.example 6 (advertising or
      app measurement), us.info.lgsmartad.com 4 (LG advertising), ...
Example Video, 21:55 to 23:05 (1 h 10 min; the gateway lost touch 22:40 to 22:49), 810.1 MB down
  Not judged yet: the gateway has seen Example Video in front on 2 earlier days, and 3 are needed
      before a name is called new.
  ...

A connection is listed under the app that was in front when it started. That is a match in time, not
    proof of which software opened it: the TV's own software talks under every app.
Action: beacon.stream.example (advertising or app measurement) got through the filter; `sudo tvgw
    check beacon.stream.example` says why, and how to block it.
Every name: sudo tvgw receipt --since 1d   One name: sudo tvgw receipt --why NAME
```

A session is one stretch with one app in front. An evening runs from 5 in the morning to 5 the next morning, so a late film belongs to the evening it started in.

## What each part means

- **The first line** says which evening, when the TV was in use, and whether the times are exact. "Exact times" means the TV reported each change itself. "Times to the hour" means the gateway asked the TV once an hour and saw the app at those readings only.
- **Each block** is one app. Its first line gives the times and how much came down.
- **New for Example Stream** lists sites never seen with this app on an earlier evening. A site is the part of a name its owner registered, such as `streamcdn.example`. It appears once the gateway has seen the app on 3 earlier evenings.
- **Not judged yet** means the app has fewer evenings behind it than that. Nothing is called new before.
- **Advertising and measurement** lists advertisers and measurement services reached while the app was in front, by full name. The TV maker's own advertising, usage reporting and device fingerprinting are listed here too. Its other services, such as smart-home links, are listed with the TV's own.
- **Asked for N blocked names** counts what the TV looked up that the filter refused. It says `every one refused` only when none of those names was also answered in that time, and `3 of them refused` when some were.
- **Whether a lookup was refused ... not known from 21:20 to 22:20** means the gateway's record of the TV's lookups has a gap in that stretch, so it cannot say none was refused. A session with connections and no lookup on record says so too.
- **No category yet** marks a name the gateway has no category for. The receipt does not guess whose it is.
- **Still settling** means the numbers of a session that just ended keep filling in for about three hours.
- **Action** says what to do. `sudo tvgw check NAME` explains why a name got through and how to block it.

Every name a session reached, with sizes and the TV's own services, is one command away: `sudo tvgw receipt --since 1d`.

## When an app may not have started

Sometimes an app opens and the TV goes back to the home screen moments later. When that happens with almost nothing downloaded, to an app the gateway has seen working before, the screen starts with a line about it.

```text
Did it work? Apps back at the home screen soon after opening, with almost nothing downloaded:
  Example Stream opened 2 times from 20:14, and each time the TV went back to the home screen
      within 18 seconds (39.1 KB down); in those minutes the filter refused api.example.net (other
      services), which it had not refused before: sudo tvgw check api.example.net.
```

- Once is often a change of mind, so a single quick exit is shown only when the gateway refused something unusual in that minute. The same goes for an app you had used earlier that evening, which can come back from memory with little to download.
- A name refused in the same minutes may be the reason, or a coincidence. `sudo tvgw check NAME` says why it was refused, and how to let it through if you decide to.
- When the gateway refused nothing in those minutes, look first at the app's own service or your internet connection.
- The line appears about three hours after the app closed, once the gateway has counted what came down.
- The gateway sees this well only with exact times. With the hourly check alone, it can only notice an app that stayed in front and downloaded almost nothing, and it says that this is a weaker sign.

## What this screen cannot tell you

A connection is listed under the app that was in front when it started. That is a match in time. It does not prove which software opened the connection. The TV's own software talks whatever you watch, and another app can keep running behind the one you see.

The gateway cannot read what was said. It sees names, times and sizes.

"New for Example Stream" means new for this app in the last 28 days, and nothing more. An app's own rare name shows up as new once, and new does not mean harmful. "No name was new" does not mean no advertising: the advertising line stands beside it.

Without exact times, a session under about two hours can be missing, and the hour an app started in is left out. Numbers stay incomplete for about three hours after a session.

## Get exact times

The gateway asks the TV which app is in front once an hour. An LG TV can also report the moment the app changes. It works only with a TV you have paired, and it only reads: it asks the TV to report changes and sends no commands. A new gateway does this by itself once the TV is paired. On one set up before 0.10.0, run `sudo tvgw setup --automatic` once ([hand over an older gateway](maintenance.md#hand-over-an-older-gateway)).

To see how it stands, on the gateway:

```sh
sudo tvgw tvlive --status         # the setting, the key, the attempts of the last hour
```

```text
LIVE_READING=on, PROFILE=lg-webos
connection attempts in the last hour: live 1 (at most 6 an hour)
last heard the TV at 2026-11-06 22:49
```

The service connects to the TV only while the TV is on, at most 6 times an hour, and never without the key you paired with. If it stands down, `--status` says why and `sudo tvgw tvlive --resume` lets it try again.

That finer record says to the second what was in front. The gateway keeps it for 14 days, and its copies kept for recovery hold it up to 7 days longer. [Your household's privacy](privacy.md) says how to delete it sooner.

## Count what the TV reached for an app that was not in front

Some names are only ever seen with one app. This screen counts how often the TV reached such a name while that app was not in front. It shows what a rule that keeps an app quiet off screen would have met. Nothing is refused.

On the gateway:

```sh
sudo tvgw receipt --offscreen
```

```text
com.example.player: 46 connections to names seen only with it, while it was not in front (about 3.3
    a day)
  starting: 12 connections, 310.4 KB down, 41.2 KB up, on 9 days (player.example 12)
  leaving: 9 connections, 120.6 KB down, 18.0 KB up, on 7 days (player.example 7, playerlog.example
      2)
  the home screen: 15 connections, 88.1 KB down, 30.5 KB up, on 11 days (playerlog.example 15)
  screen saver: 4 connections, 20.0 KB down, 6.0 KB up, on 2 days (playerlog.example 4)
  the TV off: 6 connections, 12.0 KB down, 9.9 KB up, on 6 days (playerlog.example 6)
  on screen, for scale: 1180 connections, 2.1 GB

com.example.news: 7 connections to names seen only with it, while it was not in front (about 0.5 a
    day)
  another app: 7 connections, 48.8 KB down, 8.8 KB up, on 5 days (news.example 7)
  on screen, for scale: 240 connections, 171.7 MB

Left out: 3 connections to 2 names seen with only one app on fewer than 2 days, too few days to call
    a name an app's own.

In these 14 days, names seen with only one app were reached 53 times while that app was not in
    front: about 3.8 a day, 714.3 KB in all. 12 of them came in the half minute before the TV
    reported the app in front. Those are app starts: a rule that waited for the TV's report would
    have refused them. 9 came within two minutes after an app left the front, when an app may still
    be saving where you stopped. The largest single connection off screen carried 60.0 KB. Nothing
    was refused. This is a count for a decision that is yours.
```

- **Each block** is one app whose own names were reached while it was not in front, the most first.
- **starting** is the half minute before the TV reported the app in front. An app opens connections as it starts.
- **leaving** is the two minutes after the app left the front.
- **another app**, **an input or live TV**, **the home screen**, **screen saver** and **the TV off** say what was in front instead.
- **not known** means nothing says what was in front then.
- **on screen, for scale** counts the same names while the app was in front.
- **Left out** counts names seen with one app on too few days to call them its own.

The TV's own names, advertising and measurement, and names that two apps share are never one app's own. An app's own names are learned from the weeks before the days counted. `--since 7d` counts another span. The screen needs exact times from the TV: with the hourly check alone, it says so in one line.

## Ask about one name

On the gateway:

```sh
sudo tvgw receipt --why img.video.example
```

```text
img.video.example: streaming (video.example), because the profile files it under Streaming. It belongs to an app's picture once it has been seen with that app.
With Example Video it was seen on 6 of 6 viewing days: it is in Example Video's picture.
```

An app's picture is what has been seen with it on earlier evenings. `sudo tvgw receipt --picture` prints every app's picture.

Next: [your household's privacy](privacy.md).
