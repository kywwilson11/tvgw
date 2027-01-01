# Turn on the analyst

You can add the optional analyst here: a Claude model that reads a scrubbed summary of each day and finds new trackers to block. This page shows how to give it a key, what it sends and to whom, and what it costs. It also shows what the gateway then does by itself, and how to undo a block or have proposals only.

## What it does

The analyst is optional, and it needs an Anthropic API key. Without a key, nothing is asked. Once a day, and once a week, it sends a scrubbed summary of what the TV did to a Claude model, which proposes names to block.

On a new gateway, a proposed block that passes every check takes effect by itself. The gateway watches it, and takes it back when an app fails to start behind it. [What the gateway does by itself](#let-the-gateway-block-by-itself) has the steps. Everything else the analyst proposes is a file you read, and you decide.

Every step and every check it passes is in [the analyst](../how-it-works/analyst-and-autonomy.md).

## Add the key

Make the key on the API keys page of Anthropic's [Claude Console](https://platform.claude.com/settings/keys) (address read on 2026-11-04). Each request is billed to that account; the cost section below gives the prices.

The key lives in one file on the gateway, `/etc/tvgw/claude.key`, and nowhere else: not in the settings, and not in the project's code. Only the administrator can read it, and the analyst refuses to run if anyone else can.

On the gateway:

```sh
sudo install -m 600 -o root -g root /dev/null /etc/tvgw/claude.key
sudoedit /etc/tvgw/claude.key      # paste the API key on one line, save, close
```

The next nightly run uses it. To stop the analyst, delete the file:

```sh
sudo rm /etc/tvgw/claude.key
```

## What it sends, and to whom

It sends requests to Anthropic's API, and only on a day with something the gateway has not seen before. A quiet day sends nothing and costs nothing.

Each request carries a summary of the day:

- the names the TV looked up, how often, how they are classed, and whether they were blocked;
- the current rules, and the names the TV must keep reaching;
- the public servers the TV connected to, and the traffic of each name it asks about;
- how often the TV was on, and which apps were seen;
- which TV settings changed, with the value only for the privacy switches, the software version, the model and the country;
- the day's red lines and the firewall's counts.

When a block passes the gateway's own checks, a second, shorter request asks another model about it. It carries the name and its class, what the gateway measured of it, and the apps that were in front.

<div class="tv-never" markdown>

> **What it never sends.** It never carries your home's addresses, any device's hardware address, the TV's or the gateway's names, the postal code the TV holds, or an hour-by-hour timeline of your day. A scrubber removes those before anything is written or sent.

</div>

### Names that carry an identifier

Some internet names carry an identifier of a device or an account, as a long run of letters and digits. In what is sent, a run of 16 or more letters and digits is replaced by a placeholder like `<id32-1>`. The run must be all hexadecimal or hold three digits or more.

A shorter run, a UUID written with hyphens and an identifier split over labels go as they are. The gateway puts the real name back in the answer, so the proposals you read name the real hosts.

### Who else sees it, and for how long

[What leaves the gateway](../how-it-works/privacy-and-retention.md#the-analyst) has the whole list, and the known gaps.

At Anthropic, the standard API deletes the daily requests within 30 days. The weekly model, `claude-fable-5-1`, which also gives the second opinion on a block, requires 30-day retention, and its requests are checked by Anthropic's automated safety systems ([at Anthropic](../how-it-works/privacy-and-retention.md#at-anthropic)).

## See what would be sent

A dry run writes the summary and the request to files and sends nothing. On the gateway:

```sh
sudo tvgw analyst --dry-run --day <day>
sudo less /var/lib/tvgw/reports/proposals/<day>.pack.json
sudo less /var/lib/tvgw/reports/proposals/<day>.prompt.txt
```

## Run a pass

The analyst runs on its own every night and every week. To run it by hand, on the gateway:

```sh
sudo tvgw analyst --day <day>            # one calendar day
sudo tvgw analyst --day <day> --force    # ask even when nothing is new
sudo tvgw analyst --since 6h             # the last 6 hours
sudo tvgw analyst --week 2026-W43        # one week
sudo tvgw analyst --weekly               # the weekly pass, with its own model
sudo tvgw analyst --show                 # print the newest proposals
```

Use one of `--day`, `--since`, `--week` and `--weekly` at a time. `--since` takes up to `168h`.

## Compare two models

To ask another model about the same day, on the gateway:

```sh
sudo tvgw analyst --day <day> --model claude-fable-5-1 --effort max --force
```

It writes its proposals beside the day's own, under the model's name. `--force` is needed once the day's own run has judged its names.

## Let the gateway block by itself

A new gateway does this from the day you add the key. A gateway set up before 0.10.0 does it once you run:

```sh
sudo tvgw setup --automatic
```

That command also hands over the other things a new gateway does by itself, and names each one. For this one alone, write this line in the settings file, `/etc/tvgw/tvgw.conf`:

```sh
ANALYST_APPLY=auto
```

A block the analyst proposes takes effect at once when two things hold:

- it passes the gateway's own checks. The block is of one name only. The TV used that name on more than one day, and received next to nothing from it. Nothing your apps need runs under it;
- a second Claude model, which did not propose the block, finds no reason against it.

The gateway adds at most one block a day. It adds none on a TV whose state it cannot read.

### What watches a block

The gateway watches each of its blocks for as long as it stands. It asks one thing: did an app fail to start while the block was refusing something?

An app that opens and is back at the home screen within a minute, with almost nothing downloaded, failed to start. On an LG TV the gateway listens to, it knows that at once, and takes the block back in the same minute. That can take longer where you installed AdGuard Home yourself, since the gateway cannot ask it for the last few lookups.

It also asks its own record the same once an hour, which finds such a start up to 5 hours later. A Samsung TV does not say which app is in front, so there the gateway sees no app fail.

A block taken back never comes again. Sometimes the app failed for another reason in the same minutes, and a good block is lost. Its proposal is still there for you to read.

The gateway cannot see a fault inside an app that did start, such as one missing picture or a search that stays empty. If you meet one, look at the list below and take the block out.

### See what it did

To see the blocks the gateway added, and the ones it took back, on the gateway:

```sh
sudo tvgw machine
```

The brief says it too, on the day it happens.

### Have proposals only

In the settings file, change `auto` in the line above to `off`. The next nightly run reads it, and from then on the analyst only proposes. The blocks already added stay until you take them out, and the gateway keeps watching them.

## Taking a rule out

You have three ways to take out a block the gateway added. Whichever you use, the gateway does not add it again.

On your phone, open the name's own page and press the button that allows it. The [page on your phone](daily-brief.md#when-an-app-stops-working) must be on, with its buttons.

To let a name through, whatever the shared lists say of it, run on the gateway:

```sh
sudo tvgw allow <name>
```

```text
tvgw allow: the gateway's own rule ||<name>^ is out too
```

To take the gateway's block out and leave the rest as it is:

```sh
sudo tvgw machine take-back <name>
```

```text
tvgw machine: the gateway's own block of <name> is out; it will not add it again
```

After a block comes out, the TV may keep the blocked answer for up to 60 seconds. Wait a minute before you retry the app.

## Check what it did

On the gateway:

```sh
sudo tvgw analyst --show                   # the proposals written last
journalctl -u tvgw-analyst --since today   # the nightly run's log
```

## Cost

The analyst records the cost of every request, at Anthropic's list prices of 2026-10, in dollars per million tokens:

| Model | Input | Output |
|---|---|---|
| `claude-opus-5-5` | $4.00 | $20.00 |
| `claude-sonnet-5-5` | $2.00 | $10.00 |
| `claude-haiku-5-5` | $0.10 | $0.50 |
| `claude-fable-5-1` | $10.00 | $50.00 |
| `claude-fable-5-2` | $8.00 | $40.00 |
| `claude-opus-5` | $5.00 | $25.00 |

As of 2026-10, a day costs about $0.07 with the default daily model, `claude-opus-5-5`. A weekly pass with the default weekly model, `claude-fable-5-1`, costs about $0.40 to $0.60. A quiet day sends nothing and costs nothing. With the gateway blocking by itself, a day on which a block passes its checks sends one short request more.

Each day's proposals end with the tokens used and the cost, to the cent. To see what the passes have cost so far, on the gateway:

```sh
sudo jq '.usage' /var/lib/tvgw/reports/proposals/2026-1*.json
```

A model that is not in the table has no price on file, and its proposals say so.
