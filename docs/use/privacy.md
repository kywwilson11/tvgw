# Your household's privacy

You can see here what the gateway keeps about your household's viewing, and keep less of it. You can also choose who answers the TV's lookups, delete the record, and tell your household about it with a notice you print.

## What the gateway keeps

The gateway records what the TV does on the network, so that it can report it and find new tracking. The record stays on the gateway. With the default settings it keeps:

| Record | Kept |
|---|---|
| The detailed record of names, connections and times | 365 days |
| The list of every name the TV ever used, with when each was first and last seen | until you delete the record |
| Raw captures of the TV's traffic | 7 days once read, at most 14 |
| The gateway's own logs | up to 3 weeks |
| The hourly record of whether the TV was on, and which app was in front | 365 days |
| On a paired LG TV, the moment the app in front or the power changes | 14 days, and up to 7 more in the copies kept for recovery |
| The TV's settings history | with no limit, even after you delete the record |
| The computer's system log | 14 days |
| The daily and weekly summaries | until deleted |
| Copies of the record kept for recovery | 7 days |
| A day-by-day file of the tracking services the TV tried to reach or reached, its privacy settings and how much it was used each day, if you make one | until you delete it or the record; it is never trimmed, so it outlives the detailed record |
| Letters to the companies the TV reached, if you ask the gateway to draft them | until you delete them or the record |

Every file, where it lives and who can read it is in [privacy and retention](../how-it-works/privacy-and-retention.md).

## Keep less

Each setting below keeps less of the record. The ones that cost nothing are always on. The others trade something you may want, so each keeps today's behaviour until you change it.

| What | Setting and default | What it does | What it costs |
|---|---|---|---|
| No host name or hardware addresses in stored firewall lines | always on | Firewall log lines are stored without the gateway's name and with hardware addresses emptied. | Nothing. |
| Shorter logs | always on | The connection and filter logs keep up to 3 weeks instead of 12, and the TV readings 35 days instead of forever. | Less margin after a long outage. |
| The system log's span | `JOURNAL_DAYS=14` | How many days the computer's system log keeps, for every service on it. It replaces a longer span you set yourself. | Older lines of every service go after 14 days. Set your old span, or `off`, to keep it. |
| The detailed record | `DB_DAYS=365` | Rows older than this go at the next hourly run. | Nothing the brief needs: it looks back 14 days. 90 keeps every weekly report reproducible for a quarter. |
| The app in front, to the second | `TV_EVENTS_DAYS=14` | Kept on a gateway paired with an LG TV, unless you turn the live reading off ([what the TV reached while each app was in front](receipt.md)). Older rows go at the next hourly run. | A receipt older than this is timed by the hourly readings again. |
| What a plain web request asked for | `URI_VALUES=keep` | `lengths` stores each value of a plain web request as its length only. | You can no longer read what such a request asked for. Nothing in tvgw needs it. |
| Names that carry what you watch | `NAME_HMAC=off` | `on` stores the names of the free-channel services, which carry the show in the name, as a tag that cannot be read back, with a new key every 90 days. | The brief shows a tag instead of a show, and such a name can only be blocked as a whole service, by hand. |
| The filter's own log | `QUERYLOG_DAYS=90` | How long the filter (AdGuard Home) keeps every lookup. tvgw reads it every hour and needs only a few days of it. | The log can hold up to twice this span. |
| The weekly analyst's model | `ANALYST_WEEKLY_MODEL=claude-fable-5-1` | `claude-opus-5-5` sends each week's summary to a model with the standard retention. | The weekly proposals may change. |
| Deleting everything | `sudo tvgw forget` | Deletes the whole viewing record at once, as the next section says. | The brief and the analyst start again from nothing. |

To change a setting, edit the settings file on the gateway. Each setting's details, and what to run after a change, are in [the settings](../reference/settings.md).

```sh
sudoedit /etc/tvgw/tvgw.conf      # for example DB_DAYS=90
```

## Who sees the TV's lookups

Before the TV connects to a service, it asks for the service's address by name. The gateway's filter answers the names it blocks itself. It sends every other name to one outside service, over an encrypted connection. That service sees each name the TV looks up, with your home's internet address. When the gateway uses a VPN, the service sees the VPN's address instead.

The gateway uses Cloudflare unless you choose another. None of the services it offers blocks anything, so the gateway stays the only filter. Each one keeps something different about what it sees.

To see the choices, what each one keeps and which answers now, on the gateway:

```sh
tvgw resolver list
tvgw resolver show
```

To change it, give a name from the list:

```sh
sudo tvgw resolver set google
```

The gateway first checks that the new service answers. Then it switches and looks up the names the TV needs through it. If any step fails, it puts the old service back and says so. So the TV is never left without one. Setup asks the same question when you install, and pressing Enter keeps the one you have.

If you run a lookup service of your own, `sudo tvgw resolver set custom https://<address>/dns-query` uses it, by its address. [Who answers the lookups](../how-it-works/adguard.md#who-answers-the-lookups) explains each step.

## The page on your phone

When you turn on the page that shows the brief on your phone ([read it on your phone](daily-brief.md#read-it-on-your-phone)), anyone on your home network who has its password can read what it shows. It shows each day's brief, a table of 14 days, and what the gateway has seen of a name. It says how many of your apps' privacy switches are not marked done, and never which app was in front, or when.

The page is encrypted, so others on your Wi-Fi cannot read it on the way. It answers only addresses inside your home network, never the TV and never the internet. It keeps no record of who read it: the gateway notes only that someone signed in, or that a sign-in failed, and when. When you last looked is kept in your browser alone.

The page is off until you say yes to it, at the end of setup or with `sudo tvgw web on`.

On a new gateway the page comes with two buttons, and `sudo tvgw web on --no-actions` leaves them out. With them, whoever has its password may pause the shared tracker lists for 15 minutes. They may also allow one name that those lists refused the TV, or that the gateway blocked by itself. Each works at most 3 times in 24 hours.

The page can never allow a name that your TV's profile or your own rules block. The gateway's system log notes each request, with the name.

## The services' own accounts

The gateway cannot touch what an app sends to its own company's servers: that traffic is the service. What limits its use is in your account with the service: its own privacy switches, and the opt-outs the law gives you, such as "do not sell or share my personal information".

`sudo tvgw privacy` lists the switches recorded for the apps that were in front in the last 30 days. Each one says what it stops and where to find it in the service's own account. It also says whether it is an account switch or a legal opt-out, which page it was read from and on what day. `--all` lists every service in the list.

Each switch has a number. `sudo tvgw privacy --done SERVICE N` marks it as done, and `--undone` takes the mark off. The marks are only for you to keep track. The gateway never signs in anywhere, opens a service's page or changes a setting for you.

A row read more than 180 days ago says `may have moved`, because a service can rename a menu. An app that was in front for over an hour and has no row says so. The weekly report says how many listed switches are not marked done, when there are any ([the weekly report's line](../reference/brief-sections.md#account-privacy)).

The list is short on purpose. A switch is in it only when it was read on the service's own help or privacy page on the day it was written. A service whose pages could not be read has no rows, so an empty answer means "not recorded", never "nothing to switch off".

## What the gateway notes of your home network

Your phones and laptops are not in the gateway's record. One setting notes something of them. With [the home-side wall](home-side-wall.md) left to the gateway, as on a new one, it keeps a short list of its own programs that your home network used. Each line holds the port, the program's name and the day it was last used. The list also names the programs the wall refused, with the day you were told. It never holds which device it was.

## Forget the viewing record

`sudo tvgw forget` deletes the gateway's record of what your household watched, and keeps the gateway itself working. Use it when someone in the household asks, after guests, or before the gateway or its card changes hands. It is all or nothing: there is no way to delete one day or one name. The marks you made with `tvgw privacy` stay.

The blocks and allows the gateway made by itself stay too, each with its day alone: the time, the app and the reason go. So does the list of its programs that your home network used, without the days.

### What goes, and what stays

**What goes:** the detailed record, every capture, every report and proposal, the copies kept for recovery, and the gateway's logs of the TV. With `--querylog`, the filter's own log of lookups goes too.

**What stays:** the settings, the rules with your own allows and blocks and those the gateway made on its own, the results of the gateway's own checks, the TV's settings history and the pairing key. Three things stay for a while, or in part:

- Each of the firewall's counters keeps one total, dated the time of the delete, and no timeline. The counters grow only while the TV is on, so a timeline would show which hours it was.
- One number stays for two weeks: how many requests for the time the TV made in that span. The firewall needs it to know whether the TV uses the clock port.
- The capture being written right now cannot be deleted while it is open. The gateway notes its name, and the hourly clean-up deletes it within about two hours, once the capture has moved on and the gateway has read it.

When an app failed to start and the gateway allowed a name for it, it noted which app that was, and the time. The app goes and only the day stays. An allow that was still waiting to be proved then goes 14 days after that day, since nothing can show any more that it helped. The time each of its rules was made stays in one place, the gateway's history of its own rules, which names no app.

The exact lists are in [forgetting](../how-it-works/privacy-and-retention.md#forgetting).

### How to delete it

On the gateway:

1. See what would go. It prints counts and sizes, never a name:
    ```sh
    sudo tvgw forget --dry-run
    ```
2. Pick a time away from the analyst's runs, which by default start at 03:50 every day and at 04:10 on Mondays. A run that read the record before the delete writes its proposals after it.
3. Delete. It asks you to type `forget`:
    ```sh
    sudo tvgw forget
    ```
4. Check the result. The counts are near zero, and the record checks out as `ok`:
    ```sh
    tvgw size
    sudo tvgw sql "PRAGMA integrity_check"      # ok
    ```
5. If you ever copied backups of the gateway to your own computer, delete those copies too.

### What it cannot reach

It says this every time it runs:

- the computer's system log, which cannot delete chosen lines and keeps its own span;
- the capture's open file, for up to about two hours, as above;
- the filter's statistics, and its log of lookups unless you add `--querylog`;
- copies on your own computer;
- the analyst's requests at Anthropic: the daily ones are deleted there within 30 days, and the weekly model's are kept for 30 days ([at Anthropic](../how-it-works/privacy-and-retention.md#at-anthropic));
- the logs of the project's automated tests on GitHub, if a failing test there quoted a value from your gateway;
- the blocks of the memory card that once held the deleted files.

After a delete, the brief and the analyst start again from nothing. So do the ready or not ready answers of `tvgw ports`: their two weeks begin again.

## A notice for your household

This section is a template you can fill in, print and post where your household will see it, or give to each adult who lives in the house. It says in plain words what the gateway records about the TV, for how long, who can read it, what leaves the house, and how to have it deleted. Replace each `<...>` before posting it, and update it when you change a setting it names. It is not legal advice.

---

### The TV's network is recorded

The TV in `<room>` reaches the internet only through a small computer, the gateway, which blocks the TV's advertising and tracking. To do that it keeps a record of what the TV does on the network.

**What is recorded.**

- The names of the internet services the TV contacts, such as a streaming service or the TV maker's servers, and when.
- How much data each connection moved, and when it started and ended.
- Once an hour, whether the TV was on and which app was in front. On a paired LG TV, also the moment either changes.
- The TV's own settings, such as whether its viewing-data sharing (Live Plus) is off.

**What is not recorded.** What was said in the room, what was typed into an app's search, passwords, or the picture on screen. The gateway cannot read encrypted traffic. Phones, laptops and other devices on the home network are not in the record, `<unless they use the gateway's filter as their DNS resolver: then the filter's own log keeps the names they look up for up to 180 days>`.

**How long it is kept.**

| Record | Kept |
|---|---|
| The detailed record of names, connections and times | `<days of detail>` days |
| The list of every service name the TV ever used, with when each was first and last seen, and the AI's verdicts on some of them | until `tvgw forget` |
| Raw captures of the TV's traffic | 7 days once read, at most 14 |
| The gateway's logs | up to 3 weeks |
| The hourly on/off and app record | `<days of detail>` days; the log file 35 days |
| The moments the app or the power changed, on a paired LG TV | 14 days, and up to 7 more in the copies kept for recovery |
| The TV's settings history, its ZIP code and device name among them | with no limit, even after `tvgw forget`: the gateway checks it |
| The computer's system log | `<days of system log>` days |
| The daily summaries | until deleted |
| Copies of the record kept for recovery | 7 days on the gateway; `<where else, if any>` |
| The day-by-day file of the tracking services the TV tried to reach or reached, its privacy settings and how much it was used each day, if one is made | until deleted; it outlives the detailed record |
| Drafted letters to the companies the TV reached, if any | until deleted |

**Who can read it.** `<the owner's name or role>`, and anyone with an administrator account on the gateway: `<list them, or "no one else">`. `<If the page on your phone is on: "Anyone on the home network who has the page's password can read the daily summaries and the services the TV used, but not which app was in front.">`

**What leaves the house.** Each internet name the TV looks up and the gateway does not block goes, encrypted, to `<the lookup service>`, which sees it with the house's internet address. Once a day, and once a week, a short summary goes to an AI service (Anthropic's Claude) to find what to block. It says which internet names the TV used, how often, and which apps were in front. It never carries the house's addresses, the TV's name, the ZIP code or a timeline of the day. Anthropic keeps it for about 30 days, or at least 30 days for the weekly summary's model. `<If the analyst is off: "No summary goes to an AI service; it is turned off.">`

**Guests.** If you are visiting and would rather your viewing not be recorded, say so. A short version for a card by the TV: "This TV's network traffic is logged for privacy filtering: the detail and when it was on for `<days of detail>` days, the list of services it used until deleted. Ask `<the owner>` if you would like it deleted."

**Having it deleted.** Ask `<the owner>`. The gateway can delete its whole record of viewing at once (`tvgw forget`); it cannot delete one day or one show alone. It keeps the TV's settings history, which holds no viewing. What it cannot reach: the summaries already sent to the AI service, which expire there on their own, and the computer's system log, which expires after `<days of system log>` days.

**Questions.** `<how to reach the owner>`.

---

### Filling it in

| Blank | Where to find it |
|---|---|
| `<days of detail>` | The `DB_DAYS` line of `/etc/tvgw/tvgw.conf`: 365 unless you changed it |
| `<days of system log>` | The `JOURNAL_DAYS` line of the same file: 14 unless you changed it |
| Who can read it | `getent group adm` on the gateway lists the accounts that can read the record |
| `<the lookup service>` | The first line of `tvgw resolver show` on the gateway names it |
| What leaves the house | Whether `/etc/tvgw/claude.key` exists; without it nothing is sent |
| The page on your phone | `sudo tvgw web status`: its first line says whether the page is on |
| Other devices | Whether any device besides the TV uses the gateway's filter: `sudo jq -r '.IP' /opt/AdGuardHome/data/querylog.json \| sort \| uniq -c` counts lookups per device address. Do not paste its output anywhere. If only the TV's address appears, delete the blank's sentence |

A setting from [keep less](#keep-less) that shortens the record makes the notice shorter too.
