# The brief, section by section

This page owns the daily brief and the reports built from the same data: what each line counts, in the order it prints, the thresholds behind it, and the JSON. It is for anyone interpreting a brief, a report or its JSON; the daily check and what to do about each red line are in [read your daily brief](../use/daily-brief.md). The terms it uses are defined in [the glossary](glossary.md).

## The plain brief

The plain brief is the day in seven lines, for a reader who gives it five seconds ([design decision 58](../design-decisions.md#58-the-brief-has-a-plain-form-with-three-tiers-the-login-message-shows-its-status-and-action-and-tvgw-doctor-explains-every-check)). `tvgw brief --plain` prints it. With `BRIEF_STYLE=plain`, which the settings template sets for new installs, `tvgw brief` prints it and `tvgw brief --full` prints the engineering brief below it on this page. With the key absent, as on a gateway set up before it, or with `full`, `tvgw brief` prints the engineering brief as before ([settings](settings.md)). `plain_brief()` in src/tvgw/plain.py writes it from the same data as the engineering brief, so the two never disagree.

```text
tvgw brief, Wednesday 4 November (yesterday, 24 hours)
  Protection: held all day (144 of 144 checks passed).
  The TV: on about 5 hours. It asked for known tracking services 4,029 times; every one was refused.
  Blocked most: other advertisers, device fingerprinting, LG usage reporting.
  New: nothing new.
  Action: nothing needs your attention.
Engineering report: tvgw brief --full
```

The lookup counts are one measured day of the LG CX ([what an LG CX does, measured](../tv/lg-cx-measured.md)); the hours and the check count are the illustration in tests/unit/test_plain.py.

| Line | What it says | From the report's |
|---|---|---|
| Title | The day, `yesterday` when it is, and its length: 23 or 25 hours on the days the clocks change. | `day`, `since`, `until`, `generated` |
| Protection | `held all day` when every recorded `tvgw verify` run passed and at least 90% of the runs owed were recorded (`HELD_ALL_DAY = 0.9`); `held whenever it was checked` when fewer were; `held most of the day` or `failed for most of the day` with the count of failed runs; `not checked` with none. It adds `Part of the day's record is missing.` when Coverage lists a source as `NOT ASSESSED`, other than `tvstate` and `verify` (`NOT_A_GAP`). | `firewall`, `coverage` |
| The TV | The hours on: the clock hours with a reading that says `Active`, `Screen Off` or `Screen Saver`, so the extra readings of a deploy or a reading by hand add no hour. (activity) When no reading says anything (no LAN-API reader, or not paired), the hours the TV port's counters show streaming or awake, marked `(estimated from its traffic)`, and left out when the gateway has no samples of the day either. Then the lookups in the known tracking categories, with the lookups a blocklist refused in any other category, and how many were refused ([design decision 113](../design-decisions.md#113-nothing-after-the-last-ingest-is-judged-a-reading-inside-a-session-the-live-reading-held-is-stored-as-it-had-it-every-refused-lookup-counts-on-the-tv-line-and-an-address-change-that-cut-nothing-is-news)). (namebound) Then, on a day the TV sent anything, `The gateway could read the server's name for N% of what it sent, and match M% more to the TV's lookups.`: N is the share of its bytes up whose connection's own hello named the server, M the share that only the answers of a single service to its address name ([server names](#server-names-against-the-filters-answers)), each rounded down; the second part is left out at 0, and `for everything it sent` stands at 100%; the clause is left out on a day with a connection the answers could not assess. | `tvstate`, `categories`, `names` |
| Blocked most | The three categories with the most blocked lookups, in plain words. A category outside the tracking ones is named for what a blocklist refused in it (`REFUSED_PLAIN`): `streaming services' own reporting` for `Streaming`, `other names on a blocklist` for `Other`, and `<its plain words> names on a blocklist` for any other, such as `voice services names on a blocklist`. | `categories` |
| New | A firmware update; the new registrable domains, up to three by name; a list update that took away a name the TV downloaded from. A new name under a domain seen before is churn, a rotating video node most days, and is left out. (companies) Each name it shows carries the company behind it in parentheses, `alphonso.tv (LG Group)`, where the shipped snapshot of AdGuard's companies database lists the name or a domain above it (`plain.named()`, [the data folder](../../src/tvgw/data/README.md)); a name it does not list is shown alone, as before. (threats) A new domain on a newly-registered list in the window's [newly registered names](#newly-registered-names) carries a tag worded by the day of the list's copy and its band (`threats.band_words()`): `, registered in the 7 days before 7 November`, `, registered 8 to 14 days before 7 November`, or `, on a list of newly registered names of 7 November` when the list's file name gives no band; the names are then separated by semicolons: `the TV used 2 new services (new.example, registered in the 7 days before 7 November; other.example)`. (updates) `tvgw <version> is available` on the day the weekly check first saw a release newer than the tvgw that writes the brief, and every 7 days after while it is newer, never a pre-release; and `the gateway's system has security updates waiting, the oldest since <day>` once the oldest still waiting has waited more than 7 days, then every 7 days ([design decision 77](../design-decisions.md#77-the-gateway-installs-its-own-security-updates-in-the-quiet-window-checks-each-install-and-rolls-back-what-it-can), [109](../design-decisions.md#109-a-restart-after-an-automatic-update-comes-only-on-proof-a-new-tvgw-is-put-back-whatever-ends-its-check-and-the-store-goes-back-with-it)). (pause) Each pause of the shared lists that began in the window: "the shared blocklists were paused for 10 minutes at 20:14", the minutes it lasted once it ended, as asked before. (uplink) A day on which the router gave the gateway a new address and the change cut none of the TV's connections: `your router gave the gateway a new address at 03:12 while the TV had nothing open (a reservation in the router's settings stops this)`, with `, and again at 04:30` for a second change and `and N more times` after two ([design decision 113](../design-decisions.md#113-nothing-after-the-last-ingest-is-judged-a-reading-inside-a-session-the-live-reading-held-is-stored-as-it-had-it-every-refused-lookup-counts-on-the-tv-line-and-an-address-change-that-cut-nothing-is-news)). | `firmware_changes`, `new_hosts` (`new_domain`), `list_changes`, `threats`, (updates) `updates`, `pauses`, (uplink) `changes_in_effect` |
| Action | The first thing that needs a person, by [tier](#the-three-tiers), and how many more there are; `nothing needs your attention.` when there is none. (uplink) A day on which the router gave the gateway a new address and the change cut connections of the TV's is an act item too, after the act-tier red lines: `Your router gave the gateway a new address, and N of the TV's connections were cut. To stop this, reserve this computer's address in your router's settings.` (`uplink_moved()`). A change that cut none is on the New line. | `red_lines`, `coverage`, `changes_in_effect` |
| Not checked | After the Action line, one `Not checked:` line for each sentence in the report's `not_checked` list, where the report carries one: what the brief cannot vouch for, such as the TV's Wi-Fi when nothing reads it and the owner has not confirmed it off. It is never the Action, so `action.txt` never holds it. | `not_checked` |
| Known-bad | (threats) After the Not checked lines, on a window with an act-tier [known-bad red line](#red-lines), the names behind it, which the Action line leaves out: `Known-bad: The TV looked up bad.example 14 times, and the gateway let every one through. It is on a list of known malware and botnet servers (HaGeZi Threat Intelligence Feeds, copy of 2026-11-07).` With two or three names, `The TV looked up <N> names on a list ...`, then `The gateway let them through:` with each name and how often it was answered. Never in `action.txt` (`_threat_note()`). | `threats` |
| While off | (tripwire) After the Not checked lines and the [TV notes](#tv-notes), on a day the [While off or asleep](#while-off-or-asleep) line counts a lookup or a connection and the TV port's counters do not say the TV was in use then: `While off: Between two hourly checks that found it switched off, the TV went online: N lookups and C connections (<names>).`, then, with quiet counters, `The gateway saw too little traffic for anyone to have been watching, so it goes online while off.`, and with no samples, `Either it was switched on in between, or it goes online while it is off.` The names are up to three of `standby_names`, each as its registrable domain (a server's address as it is), then `and <N> more`. It follows the same three-days-running rule as Uploads, a new name counting as a change. It is never the Action ([design decision 66](../design-decisions.md#66-an-upload-budget-with-a-ceiling-set-once-count-only-and-the-names-of-a-tv-that-goes-online-while-off)). | `standby`, `standby_names`, `standby_notice` |
| Uploads | (budget) After them, on a day with a destination-hour over the [upload budget](#upload-budget)'s ceiling, late ones included: `Uploads: In one hour the TV sent <destination> <X> MB more than came back on the same connections, over the <C> MB upload budget for services outside its everyday ones. Nothing was stopped.` With several, `In <N> hours`, counting clock hours, `the TV sent <N> services (<up to three> and <M> more)` or the one destination. It adds `Part of it is from an earlier day: connections that ended only now.` for a late hour, and, when the TV's own clean hour reached the cap, `The TV's own uploads reached this size in the two weeks the budget was set from, so such hours are listed.` On the third calendar day running (`REPEAT_DAYS = 3`) it says `This has come 3 days running, so the short brief leaves it out until it changes (tvgw brief --full keeps it).`, and after that it is left out until a day without one or a new destination. It is never the Action. | `upload_budget` |
| Clock | (ports) After them, on a day the closed or narrowed clock port refused the TV's NTP (`clock port` in [Firewall held](#firewall-held)): `Clock: The gateway refused the TV's requests for the time N times, as the clock port setting asks. If the TV's clock drifts, sign-in and paid video can fail: set CLOCK_PORT=any in /etc/tvgw/tvgw.conf and run sudo tvgw-apply.` Never an action: the owner closed it ([design decision 71](../design-decisions.md#71-the-port-walls-are-ready-to-switch-the-probe-checks-them-and-tvgw-refused-reads-the-firewall)). | `firewall.activity` |
| Uplink | (uplink quality) After them, on a day the [Uplink](#uplink) section has a finding: what the gateway saw of its link to the router and of the TV's cable, then what to do if the TV buffered, in one line. Its words are in [the Uplink section](#uplink). It is never the Action. | `uplink` |
| Apps | (did it work) After them, on a day with an app start that may have failed ([Did it work](#did-it-work)). In a persisted brief (the daily file), counts only: `Apps: N app starts may have failed. In the minutes of K of them, the gateway refused a name worth a look: one the TV needs, one the app used before, or a refusal the gateway had not made before. Which app and which name: sudo tvgw receipt --since <day>`, or `The gateway refused nothing worth a look in those minutes.` when K is 0. In `tvgw brief --plain`, run by a person, the first one in full, as the receipt says it, then `N more: sudo tvgw receipt --since <day>`. It is never the Action. | `failed_starts` |
| Counting | (counting) After them, one line for each count-only mechanism whose two weeks ended in the window ([Counting](#counting)), on that day and the next two: `Counting: <the count> has two clean weeks, since <date>: <what they hold> across <exposure> on <days> days: fewer than 1 <unit> in <N> <what that rules out>.` and what the owner may now decide, ending `Nothing changes unless you decide it.`; or, when they are not clean or are the owner's to judge, `Counting: <the count> has counted for two weeks, since <date>: <what they hold>.` and where the numbers are. On the third day it adds the same once-only sentence as Uploads, and after that the engineering brief keeps it. It is never the Action. | `counting` |
| Names | (namebound) After them, on a day with a TLS connection to an address the filter answered only for other names ([server names](#server-names-against-the-filters-answers)): `Names: The TV reached a server once under a name the gateway had not given out for that server in the day before (<names>).`, or `reached servers N times under names the gateway had not given out for them in the day before`, then `A server shared by many sites can explain it, or an app that finds its servers on its own. Nothing was stopped.` The names are up to three registrable domains with their companies, as on the New line. It follows the same three-days-running rule as Uploads, a new name counting as a change. It is never the Action ([design decision 70](../design-decisions.md#70-each-tls-connection-is-checked-against-the-names-the-filter-answered-with-its-address-a-report-from-the-store-a-live-count-from-copies-and-nothing-refused)). | `names` |
| Screen saver and inputs | (attention) After Uploads, on a day the [Attention](#attention) section names a service outside the TV's essentials in the screen-saver or input states: `Screen saver and inputs: While the screen saver was on, the TV reached <N> services outside what it needs to work (<up to three> and <M> more). Nothing was stopped: the gateway is counting.`, with `an input such as HDMI was in front` in place of the screen saver, or both joined by `or`, as the day had them Each name carries its company as on the New line. It follows the same three-days-running rule as Uploads, a new service counting as a change. It is never the Action. | `attention` |
| Updates | (updates) After them, on a day the gateway installed, rolled back or restarted for an update, or checked itself after that restart: `Updates: At 03:52, the gateway installed 12 system updates (4 for security) and AdGuard Home 0.107.81; its checks held afterwards; it restarted to finish them.`, one sentence a run with its local time. A rollback reads `<name> <version> failed the gateway's checks, so <version> was put back`; the check after a restart `after its restart for an update, the gateway's checks held` or `found trouble (<checks>)`. (decision 109) A restart held back reads `a restart is still needed to finish them, held back because <reason>`, one that did not start `the restart to finish them did not start (<reason>)`, and a run that stopped before any step `the run stopped: <reason>`. A night it waited reads `the gateway waited: the TV was in use, or the night window had passed.`, on the first such night only, until a night does not wait. A night that installed nothing says nothing. It is never the Action ([design decision 77](../design-decisions.md#77-the-gateway-installs-its-own-security-updates-in-the-quiet-window-checks-each-install-and-rolls-back-what-it-can)). | `updates` |

The known tracking categories are `ACR` and every category whose name starts with `ACR`, `3rd-party ads`, and every category whose last word is `ads`, `telemetry` or `fingerprint`: a vendor's, and the LG profile's `App telemetry`, an app's own reporting (`is_tracking()`). Categories print in plain words from `CATEGORY_PLAIN` and the vendor suffixes in src/tvgw/plain.py (`LG telemetry` is `LG usage reporting`), or from the profile's `[category_labels]` table ([the profile format](profile-format.md#category_labels)). Text that came from the TV or from a server passes through `cli.clean()`, as in the engineering brief.

The TV line counts lookups in those categories and the lookups a blocklist refused in any other, and that is all it can count. Ads a server stitches into the stream, an app's own logging and matching by the home's public address never reach the gateway as a name, so a day without such lookups reads `asked for no known tracking service by name.`, and no line of either brief says that no tracking happened (`ABSENCE` in tests/unit/test_plain.py holds both forms to it). Those limits, and the titles in free channels' host names and the rhythm of a stream that the uplink's carrier can read, are owned by [what it cannot stop](../what-it-stops.md#what-it-cannot-stop).

### The three tiers

Each red line has a tier in the plain brief; [the red lines](#in-the-plain-brief) give each line's.

- **act**: a person at the TV or the router has something to do. The Action line says what. For Live Plus and the ACR lines the menu path comes from the profile's `[[privacy_setting]]` record for the TV's ACR switch: the record the LAN API reads as `option.livePlus`, else the first whose `controls` names ACR, a verified one first. A profile with no such record gets "On the TV: turn this setting off (tvgw brief --full names it)."
- **doctor**: the gateway's own trouble. The Action line ends `Run sudo tvgw doctor.`, which explains in plain words each check that did not pass and offers its fix (`doctor_action()`; [the doctor](verify-checks.md#the-doctor)). A red line that no row names is in this tier (`UNKNOWN_TIER`), never in detail, so a red line added later cannot vanish from the plain view. A source not read in the day is in it too.
- **detail**: engineering only, shown in the engineering brief alone: ingest warnings, Encrypted ClientHello, the gateway's own lookups outside the VPN and a machine rule's stalled trial.

The act tier comes first, then doctor, each in the red lines' order. `RED_LINE_PLAIN` in src/tvgw/plain.py holds one row per red line: its prefix, tier, plain sentence and action. tests/unit/test_plain.py fails when `queries.red_lines()` can write a line no row names, when a row names no line, and when an action names a command this version lacks.

### The first day

On a store younger than a day (`STORE_DAY = 86400` seconds after its first ingest run, `queries.first_ingest()`), or one nothing has ingested yet, the plain brief prints `Your first brief is ready tomorrow morning.` between its title and its footer, in place of a day that is mostly `NOT ASSESSED`. `tvgw forget` empties the ingest runs with the rest of the record, so the next brief is a first day again.

## The brief and the reports

`tvgw brief` covers one calendar day and `tvgw report` covers any window. Both print the same sections, from one function, `queries.window_report()`, which computes everything from the store when the command runs; with `BRIEF_STYLE=plain`, `tvgw brief` prints [the plain brief](#the-plain-brief) instead, and `--full` these sections. The syntax of both is in [Commands](commands.md).

| Command | Window | First line |
|---|---|---|
| `tvgw brief [DAY]` | One local calendar day, yesterday by default (`queries.brief()`). | `=== 2026-10-26: ...` |
| `tvgw report --day DAY` | The same day, with the same output. `--with-plain` prints the plain brief first, then a blank line. | `=== 2026-10-26: ...` |
| `tvgw report --week WEEK` | One ISO week, Monday 00:00 to Monday 00:00 (`queries.weekly()`), with a By day table and (rule use) [Rule use](#rule-use) at the end. | `=== week 2026-W44 (2026-10-26 .. 2026-11-01): ...` |
| `tvgw report` | The last 24 h up to now (`queries.latest()`). | `=== last 24 h to 2026-10-26 10:00: ...` |
| `tvgw report --since SINCE [--until UNTIL]` | Any window. | `=== 2026-10-26 00:00 .. 2026-10-27 00:00: ...` |

Days are the gateway's local calendar days, so a day on which the clocks change has 23 or 25 hours, and the ISO week 2026-W44 has 169 hours. Times are the gateway's local time. `cli.hb()` prints every size in powers of 1024 with a one-letter unit: `B`, `K`, `M` or `G`, as in `2.2K`.

### The files the hourly job writes

`tvgw-analyze` writes the same reports, as text and as JSON, under `/var/lib/tvgw/reports/` ([where it lives and who can read it](../how-it-works/privacy-and-retention.md#where-it-lives-and-who-can-read-it)). How it decides is in [the shell jobs](../../deploy/bin/README.md).

| Files | Window | When they appear |
|---|---|---|
| `latest.txt`, `latest.json` | The last 24 h. | At every run, replacing the previous pair. |
| `daily/<day>.txt`, `daily/<day>.json` | One finished calendar day. With `BRIEF_STYLE=plain` the text starts with the plain brief and a blank line; with the key absent or `full` it is the engineering brief alone, as before. The JSON carries the plain brief as `plain` either way. | Once, at the first run at least `SETTLE=10800` (3 h, in deploy/bin/tvgw-analyze) after the day ends: 03:20 with the shipped timer. Any of the last 14 finished days that has data in the store and no file yet is written at the next run. |
| `weekly/<week>.txt`, `weekly/<week>.json` | The last finished ISO week. | Once, on the same rule, from Monday 03:20. Older weeks are not written later. |
| `action.txt` | The plain brief's Action for the newest daily file, for the login message: one line, the tier (`act` or `doctor`), a tab and the text, or empty when nothing needs a person. It never holds a name, an address or a time from the record. | With that daily file, and again whenever the daily file is newer (`tvgw brief DAY --action`). |

A daily or weekly file is never rewritten, and its evidence keeps arriving after it is written: conntrack reports an idle connection 7440 seconds (2 hours 4 minutes) after its last packet, and dumpcap closes each pcap only when its clock hour ends. The archived file can therefore list a day's last connections as unnamed while `tvgw brief DAY`, computed again from the store, names them.

The analyst's proposals are not part of the brief. They are separate files in `reports/proposals/`, described in [the analyst and autonomy](../how-it-works/analyst-and-autonomy.md).

## Coverage

The Coverage line says whether the pipeline looked. It names each source with the rows it put in the window, then the AdGuard Home version once `tvgw verify --record` has recorded one, then PIA's state (`PIA Connected`, from `piactl get connectionstate` at the last recorded `verify` run) on a gateway where that command answers, then the time of the last ingest run. Under it come the `NOT ASSESSED` line, when a source qualifies; `flow record: 99% of the TV port's bytes; holes: none`, when the sampler's byte counters of the TV port cover part of the window, with the share of the bytes the port carried to the TV that the connections the flow record ended in the window hold, and as holes the stretches in which the port carried more than `RECONCILE_FLOOR = 50_000_000` bytes (in src/tvgw/coverage.py) to the TV in one sampler interval with no connection in the record; one line for each source whose record cannot vouch for part of the window, `dns: not known from 19:20 to 20:40` (`dns`, `flows`, `tvlive`), each stretch with its weekday on a window across more than one day; and one `ingest warning:` line per warning. Each source is judged over the window the brief covers, so an older day's brief shows that day's gaps ([design decision 100](../design-decisions.md#100-a-sentence-that-claims-an-absence-is-printed-only-where-the-record-was-looking-and-each-sources-gaps-are-computed-per-window)). Nothing after the last ingest run is judged: the live reading's heartbeats and the TV's connections reach the store only at a run, so a quiet of the live reading ends at that run, not at now, and a sampler interval that ends after it is no hole until the next run has read its connections. A brief run by hand between two runs therefore does not read the wait for the next one as silence ([design decision 113](../design-decisions.md#113-nothing-after-the-last-ingest-is-judged-a-reading-inside-a-session-the-live-reading-held-is-stored-as-it-had-it-every-refused-lookup-counts-on-the-tv-line-and-an-address-change-that-cut-nothing-is-news)).

```text
Coverage: flows 2, dns 2, pcaps 1, gfts 2, tvstate 2, oddport 1, gate 0, verify 0; last ingest 10-26 10:00
NOT ASSESSED (source not read recently): verify
```

| Source | Rows it counts in the window | Its last read |
|---|---|---|
| `flows` | Connections whose conntrack report (`t_end`) falls in the window. | The last ingest run that read `flows.log` without failing. |
| `dns` | The TV's lookups. | The same, for AdGuard's query log. |
| `pcaps` | Captures read without error whose `done_at` falls in the window. | The same, for the pcap directory. |
| `gfts` | URL-filter requests from nginx's log. | The same, for `gfts.log`. |
| `tvstate` | The TV's hourly power readings. | The same, for `tvcheck-history.log`. |
| `oddport` | The unexpected-port rule's kernel-log lines. | The same, for the kernel log. |
| `gate` | The DNS gate's logged samples. | The same, for the kernel log. |
| `verify` | Recorded `tvgw verify` runs. | The last run recorded before the window's end. |

### The NOT ASSESSED rule

An ingest step stamps its source as read only when its input exists and the step finishes without failing, so a source that failed or is missing is never stamped ([design decision 14](../design-decisions.md#14-red-lines-are-the-alarm-model)). A source is `NOT ASSESSED` when it was never read, or when its last read is more than `STALE = 7200` seconds (2 hours, in src/tvgw/queries.py) before the end of the window, or before now while the window is still open. A source that is assessed with 0 rows was read and was empty.

Two sources behave differently:

- **`tvstate` on a profile without a LAN-API reader.** The history file never exists, ingest does not warn about it (`OPTIONAL_SOURCES` in src/tvgw/ingest.py), and the source is `NOT ASSESSED` every day.
- **`pcaps` in a run that could read none of them.** When ingest cannot tell which file the capture holds open, or every pending file failed, it warns and raises `SourceSkipped`, so the source is not stamped as read and becomes `NOT ASSESSED` once its last read is `STALE`, rather than an assessed hour with no rows. The warning and its red line carry the news meanwhile.

### The verify runs

The `verify` count is the `tvgw verify --record` runs recorded in the window. The brief also works out how many it should hold: one per 600 seconds of the observed window, which runs from the later of the window's start and the first run the store ever recorded, to the earlier of the window's end and now (`window_report()` in src/tvgw/queries.py). A store that never recorded a run therefore owes none: `verify` shows as `NOT ASSESSED` and no red line follows. The red lines below compare the two numbers.

### Ingest warnings

Each `ingest warning:` line is one distinct warning from the ingest runs that fed the window: the runs that started inside it or within `STALE` after its end, or after now while it is open. A brief for yesterday therefore carries the warnings of the runs up to 02:00 today, and not this morning's.

## Red lines

Each `RED LINE:` line is a sentence that must never be true ([design decision 14](../design-decisions.md#14-red-lines-are-the-alarm-model)). `queries.red_lines()` writes them in the order to act on them: the TV's needs first, then what the firewall and its watchdog say, then the pipeline. What each line means and what to do about it is in [the red lines](../use/daily-brief.md#red-lines). Each line's [tier](#the-three-tiers) in the plain brief, and its plain words, are [in the plain brief](#in-the-plain-brief) below: `act` puts it on the Action line with what to do at the TV or the router, `doctor` sends the reader to `sudo tvgw doctor`, and `detail` leaves it to the engineering brief.

| Order | The line begins | What puts it there |
|---|---|---|
| 1 | `must-allow name blocked:` | A lookup of a `[must_allow]` host came back blocked in the window. One line per name, with the count and the rule. |
| 1 | `a list update newly blocks` | (lists) A row of [List changes](#list-changes) marked `CARRIED CONTENT`: a list blocked a name for the first time that the TV had resolved, and the name's connections in the 14 days before that block carried more than 2 MB down, or a median over 16 KB per connection (decision 20's payload limits, `LIST_CONTENT_TOTAL` and `LIST_CONTENT_MEDIAN` in src/tvgw/queries.py). One line per name. |
| 1 | `a list can refuse what the TV needs:` | (listguard) A line of a subscribed list, first seen by the hourly scan in the window, that deletes a must-allow exception, an owner's allow or the URL filter's rewrite (`$badfilter`), cancels that rewrite (`@@...$dnsrewrite`) or rewrites a must-allow name (`$dnsrewrite`): [List guard](#list-guard)'s `can refuse` rows, on the day each appears. One line per line and rule. |
| 1 | `a list lifts` | (listguard) A line of a subscribed list, first seen in the window, that lifts a block of the profile (`the profile's block`) or of the owner (`your block`): an exception that, on at least one name the block reaches, outranks every block of the TV's there, or a `$badfilter` that deletes it ([design decision 68](../design-decisions.md#68-a-lists-plain-exception-no-longer-lifts-the-profiles-red-line-blocks-the-lists-are-scanned-for-lines-that-act-on-the-tvs-rules-each-update-is-previewed-against-the-tvs-lookups-and-a-doh-list-refresh-that-drops-more-than-a-set-share-is-held-back)). A plain exception over a block the profile holds with `$important` is `held off`, listed and not a red line. One line per line and rule. |
| 2 | `Live Plus (ACR) is` | The last Live Plus reading before the window's end (`ACR_KEY` in src/tvgw/lgwebos.py) is neither `off` nor a read error. The reading may be older than the window, so the line stays on every brief until a reading says `off`. |
| 3 | `TV has a second network path:` | The last reading of a path in `SECOND_PATHS` (src/tvgw/lgwebos.py) before the window's end says Wi-Fi or Wi-Fi Direct is not `disconnected`, or Wi-Fi or Bluetooth tethering is on. One line per path. (samsung) A Samsung's reading reports Wi-Fi alone: `connected` when its reply says `networkType` wireless or carries `ssid`. |
| 3 | `known-bad name answered:` | (threats) A name of the window on a threat list (the `tif` kind) that the filter answered with a public address at least once, with no doubt (`threats.doubt_of()`), when there are at most `MAX_NAMED` (3) such names: the TV or an app on it may be infected ([design decision 80](../design-decisions.md#80-threat-and-newly-registered-domain-lists-are-downloaded-and-matched-on-the-gateway-counted-only-a-red-line-when-the-filter-answered-a-known-bad-name)). One line per name, with the answered and all lookups, the list and its copy's day. A refused name, and a name answered only with `0.0.0.0` or no address, stay in [Known-bad names](#known-bad-names). |
| 3 | `threat list may be wrong:` | (threats) The answered threat-list names with a doubt (a must-allow host, an expected category, a zone never blocked at its apex, an answer under an allow rule, or a name looked up on at least 8 of the 14 days before), and every answered one when more than three without a doubt came at once: one line, the list, its copy, and up to three names with why each is doubted, or `one of N at once` (`threats.doubt_line()`). `sudo tvgw doctor` explains it. The analyst's pack leaves both threat lines out (`threats.RED_LINE`, `threats.DOUBT_LINE`). |
| 4 | `clock host lookups blocked:` | A lookup matching the profile's `clock_hosts` was blocked in the window, and the profile's `[clock] model` is not `none`. |
| 5 | `TV was on but never looked up its clock host` | The profile's `[clock] model` is not `none`, no lookup matched `clock_hosts`, the TV had an `Active`, `Screen Off` or `Screen Saver` reading (`AWAKE` in src/tvgw/queries.py), and the window is at least 82800 s (23 h) long, so the day the clocks go forward counts as a whole day. Not shown with line 3. (ntp) When [the NTP count](#clock-servers) saw requests in the window, the line reads `..., though it sent <N> NTP requests (...)`: the gateway saw no lookup of the clock hosts, and the TV may have set its clock by NTP. |
| 6 | `firewall checks failed` | At least one recorded `tvgw verify` run failed. The line ends with the last failure's checks. |
| 7 | `firewall checks ran` | The window owed at least 6 runs and fewer than half were recorded. |
| 8 | `ACR-shaped upload:` | `acr_uploader()` in src/tvgw/queries.py found a cell, the registrable domain of the connections' TLS name or the server's /24 when no hello named them, with the server port, that is outside `expected_categories` and uploaded at least `ACR_DAILY = (1_000_000, 4.0, 24)` in a local day (payload bytes up, times the payload down, connections) or `ACR_HOURLY = (500_000, 4.0, 5)` in a clock hour. Flows count by their start. One line per cell and day: the day when it passes, else its busiest hour, with how many hours passed. The line ends with the last Live Plus reading. This is red line 7 of the November report ([design decision 45](../design-decisions.md#45-the-acr-red-line-is-an-upload-test-and-a-port-wall)). |
| 8 | `ACR port attempts:` | The `LG adtech port` counter rose in the window, or `tvgw-adport` samples were logged in it: the TV tried TCP 4001, 4431, 4445, 4447, 8180 or 8883 and was reset. The count is the counter's increase, never below the samples. The line names the sampled ports, and the names whose A answers in the `KNOWN_DAYS = 7` days before named a sampled address, or `no lookup`. |
| 9 | `Encrypted ClientHello in` | A TLS hello in the window carried the ECH extension (`ECH_EXTENSION = 0xFE0D` in src/tvgw/tshark.py) under a known ECH public name (`ECH_PUBLIC_NAMES`: `cloudflare-ech.com` and `vercel-ech.com`), whatever the TV looked up, or under an outer name the TV never looked up in the window or the 86400 s before it: real ECH, whose outer name is the provider's public name (`ech_seen()` in src/tvgw/queries.py). Any other hello whose name the TV did look up is GREASE, the extension with random bytes and the real name outside, which Chromium 117 and later send whenever they have no ECH config; it is counted apart as `grease` and raises nothing. The line names up to 5 of the outer names. |
| 10 | `the Pi's own lookups left outside the VPN:` | The gateway's own new connections to a DoH resolver on TCP 443 or to port 53 left by `WAN_IF` in the window (the `pi leak:` counters of `post_leaks`), on a gateway with a VPN: the last recorded `verify` run found a tunnel or PIA's state, `VPN_IF` names one, or a recorded run in the 30 days before the window's end saw one, and `VPN_IF` is not `none` ([design decision 44](../design-decisions.md#44-the-tunnel-is-a-setting-and-the-pis-own-leaks-are-counted)). The counters are not in Firewall held. |
| 10 | `gateway hardware:` | (reliability) The window's gateway samples hold a finding of `health.findings()`, each said in the line: `the firmware slowed the gateway: <conditions>` (a condition the Raspberry Pi firmware reported holding at a sample, or newly happened since boot), `the disk that holds the record (<disk>) logged <N> read or write errors`, `another disk logged <N> read or write errors, up from <M>` and `a USB device was reset <N> times, up from <M>` (more than twice the window as long before it, `health.rising()`, so a disk known to fail at its own pace is shown and not raised every day) ([Gateway health](#gateway-health)). |
| 11 | `TV consent flag` | A flag of the TV's consent record (`eula.<flag>` in the `tvsettings` table) read `true` in the window, and its last reading of `true` or `false` before that was `false` (`consent_flips()` in src/tvgw/queries.py): an agreement accepted on the TV. A flag first read as `true` is not a flip. One line per flag. |
| 12 | `machine rule` | (ledger) A machine rule on trial whose verdict is still watching or passed has fewer clean TV hours than it needs, more than half of judge v2's 14-day ceiling (`CEILING`) after it was added: a line of [Changes in effect](#changes-in-effect) (`section()` in src/tvgw/ledger.py). |
| 13 | `TV was on but no lookups were recorded` | The TV had an `Active`, `Screen Off` or `Screen Saver` reading, at least 3600 s (1 h) of the window has passed, and the window holds no `dns` row. |
| 13 | `TV was on but no connections were recorded` | The same, with no `flows` row. |
| 13 | `the live reading has been silent since` | (coverage) The live reading sent no heartbeat for more than three of its periods (`LIVE_GAP = 3 * LIVE_BEAT`, 1,800 seconds, in src/tvgw/coverage.py) while an hourly reading in that stretch said the TV was on and no disconnect was recorded, and is still quiet when the brief is made ([design decision 100](../design-decisions.md#100-a-sentence-that-claims-an-absence-is-printed-only-where-the-record-was-looking-and-each-sources-gaps-are-computed-per-window)). The time is its last heartbeat, or the window's start. |
| 14 | `ingest warnings:` | Coverage lists at least one ingest warning. |

Three things look like alarms and are not red lines. Blocked names still reached over TLS is a section, because AdGuard gives blocked answers a 60-second TTL (`blocked_response_ttl` in src/tvgw/adguardcfg.py) and a rule that changes during the day would raise false alarms. A periodic connection is listed and raises nothing, whatever its interval: a timer is an attribute, since captive-portal probes, a Hue bridge's polling and streaming heartbeats all keep one. The DNS gate's count is evidence, not an alarm.

### In the plain brief

Each red line's tier and its plain words, in the order `queries.red_lines()` writes the lines, then what the lines about screen recognition ask on each profile (`RED_LINE_PLAIN` and `action_text()` in src/tvgw/plain.py; `tools/docgen.py` writes the tables).

<!-- generated:red-lines -->
| The line begins | Plain brief | What the plain brief says | What it asks |
|---|---|---|---|
| `must-allow name blocked:` | doctor | Something the TV needs in order to work was blocked. | Run `sudo tvgw doctor`. |
| `a list update newly blocks` | act | A blocklist update started blocking a service the TV downloaded from, so an app may have stopped working. | If one did, the full report names the service and how to let it through (`tvgw brief --full`). |
| `a list can refuse what the TV needs:` | detail | Nothing: the line stays in the engineering brief. | |
| `a list lifts` | detail | Nothing: the line stays in the engineering brief. | |
| `Live Plus (ACR) is` | act | Live Plus (LG's viewing-data collection) is on. | The menu path of the TV's screen-recognition setting, from its profile (below). |
| `TV has a second network path:` | act | The TV's Wi-Fi, or another of its radios, is on, so it can reach the internet around the gateway. | On the TV: switch Wi-Fi off, forget every saved network, and switch off Wi-Fi Direct and any tethering. |
| `known-bad name answered:` | act | The TV looked up a name on a list of known malware and botnet servers, and the gateway let it through. This can mean the TV or an app on it is infected, but such lists are sometimes wrong. | If you installed an app recently, remove it. Look for a TV software update. If this is an inexpensive streaming box, unplug it until you know more. |
| `threat list may be wrong:` | doctor | A list of malware servers names services the TV uses on purpose, or many at once, so the list is probably wrong. Nothing was blocked. | Run `sudo tvgw doctor`. |
| `clock host lookups blocked:` | doctor | The gateway blocked the TV's lookups of its clock service, so its clock may be wrong and its apps may fail to connect. | Run `sudo tvgw doctor`. |
| `TV was on but never looked up its clock host, though it sent` | doctor | The gateway saw no lookup of the TV's clock service while the TV was on, though the TV asked a time server, so its clock may still be right. | Run `sudo tvgw doctor`. |
| `TV was on but never looked up its clock host` | doctor | The gateway saw no lookup of the TV's clock service while the TV was on. | Run `sudo tvgw doctor`. |
| `firewall checks failed` | doctor | The gateway's self-check failed at least once. | Run `sudo tvgw doctor`. |
| `firewall checks ran` | doctor | The gateway's self-check did not run as often as it should. | Run `sudo tvgw doctor`. |
| `ACR-shaped upload:` | act | The TV sent what looks like screen fingerprints to the internet. | The menu path of the TV's screen-recognition setting, from its profile (below). |
| `ACR port attempts:` | act | The TV tried to send viewing data on ports the gateway keeps closed, and was stopped. | The menu path of the TV's screen-recognition setting, from its profile (below). |
| `Encrypted ClientHello in` | detail | Nothing: the line stays in the engineering brief. | |
| `the Pi's own lookups left outside the VPN:` | detail | Nothing: the line stays in the engineering brief. | |
| `gateway hardware:` | doctor | The gateway's own hardware reported trouble: it slowed itself down, or a disk or a USB device reported errors. | Run `sudo tvgw doctor`. |
| `TV agreement` | act | One of the TV's data agreements was accepted, at the remote or by a software update. | On the TV: open its privacy or user-agreement settings and decline it again (`tvgw brief --full` names it). |
| `TV consent flag` | act | One of the TV's data agreements was accepted, at the remote or by a software update. | On the TV: open its privacy or user-agreement settings and decline it again (`tvgw brief --full` names it). |
| `machine rule` | detail | Nothing: the line stays in the engineering brief. | |
| `TV was on but no` | doctor | Part of the gateway's record stopped while the TV was on. | Run `sudo tvgw doctor`. |
| `the live reading has been silent since` | act | The live reading, which tells the gateway which app is in front, went quiet while the TV was on. | Restart it on the gateway: sudo systemctl restart tvgw-tvlive |
| `ingest warnings:` | detail | Nothing: the line stays in the engineering brief. | |

| Profile | What the Live Plus and ACR lines ask |
|---|---|
| `lg-webos` | On the TV: Settings > General > Additional Settings > Live Plus: off. |
| `samsung-tizen` | On the TV: Settings > All Settings > General & Privacy > Terms & Privacy > Privacy Choices > Viewing Information Services: off. |
| `roku` | On the TV: Settings > Privacy > Smart TV experience > Use info from TV inputs: off. |
| `vizio-smartcast` | On the TV: Menu > Admin & Privacy > Viewing Data: off. |
| `generic-tv` | On the TV: turn this setting off (`tvgw brief --full` names it). |
<!-- /generated:red-lines -->

### Looking into a red line

What each line means and what the household does about it is in [the red lines](../use/daily-brief.md#red-lines). These are the commands an engineer runs to look deeper, in the brief's order.

| The line | What an engineer looks at |
|---|---|
| `must-allow name blocked: <name> x<N> by <rule>` | `tvgw host <name>` shows the rule. Run `sudo tvgw adguard diff`; on drift, run `sudo tvgw adguard apply`. With no drift, run `tvgw profile` for the lint, then read the answer's CNAME chain with `tvgw sql "select answers, rule from dns where qname='<name>' and blocked=1 order by t desc limit 1"`: AdGuard matches a rule against CNAME targets too (`src/tvgw/profiles/lg-webos.toml`). Fix the rule in the profile and deploy ([block or unblock something](../use/blocking.md)). |
| `a list update newly blocks <name>, which carried content (list <id>, <bytes> down over <N> connections in the 14 days before, median <bytes>): if the TV needs it, add it to must_allow` | Find what broke: `tvgw host <name>` shows the rule and the apps on at the time. If an app the household uses depends on the name, run `sudo tvgw allow <name>` on the gateway ([your own rules](../use/blocking.md#your-own-rules)), or add it to the profile's `[must_allow]` with the reason and deploy; either exception carries `$important` and beats the list. If nothing broke, leave it and note it. Look up the list with `sudo grep -B1 -A3 'id: <id>' /opt/AdGuardHome/AdGuardHome.yaml`, and report a false positive to its maintainer. |
| `a list can refuse what the TV needs: <list> carries <line>, which overrides <rule> (first seen <time>)` | `tvgw lists` shows the line beside every other the list carries. Nothing is refused yet unless a list also blocks the name: `tvgw check <name>` says what AdGuard Home answers now. A `$badfilter` or `$dnsrewrite` in a blocklist is unusual; report it to the list's maintainers, and to the project. If the TV loses its clock or its store meanwhile, the must-allow red line follows. |
| `a list lifts the profile's block <rule>: <list> carries <line> (first seen <time>)` | `tvgw lists` shows the line and since when the list's version carries it. For a block outside the red-line categories, decide whether the profile should hold it ([design decision 68](../design-decisions.md#68-a-lists-plain-exception-no-longer-lifts-the-profiles-red-line-blocks-the-lists-are-scanned-for-lines-that-act-on-the-tvs-rules-each-update-is-previewed-against-the-tvs-lookups-and-a-doh-list-refresh-that-drops-more-than-a-set-share-is-held-back)'s owner decisions); for a held block, the list's line carries `$important` or a `$badfilter` naming the rule, which no blocklist should, and the list's maintainers want to hear of it. `your block` is the owner's own `tvgw block`, which a list's exception outranks. |
| `Live Plus (ACR) is <value> on the TV (since <time>): General > Additional Settings` | Turn Live Plus off with the remote, under General > Additional Settings; the CX's LAN API refuses writes ([design decision 4](../design-decisions.md#4-no-rooting-of-the-tv)). `tvgw tvstate 2d` shows when it changed, and `sudo tvgw tvcheck` reads it again now. |
| `TV has a second network path: <path> is <state> (since <time>): traffic can leave around the gateway; turn it off under Settings > Network` | On the TV: Settings > Network: turn Wi-Fi off and delete the saved network, turn Wi-Fi Direct (Screen Share) off. Then `sudo tvgw tvcheck` must print no second-path warning. If the TV did this on its own, after an update or a reset, write it in [the incident log](../incidents.md). |
| `known-bad name answered: <name> x<A> of <N> lookups, on <list> (copy of <day>): see Known-bad names` | `tvgw threats 7d` shows the days it came, and `sudo tvgw check <name>` what the filter does with it and which list names it. `tvgw host <name>` shows its connections and the apps on at the time. A name a profile's must-allow list should hold is the list's error: report it to the list. Otherwise follow the plain brief's steps: remove a recently installed app, look for a TV software update, and on an inexpensive streaming box, unplug it. Blocking it is `sudo tvgw block <name>`, the owner's choice; nothing here blocks on its own. |
| `threat list may be wrong: <list> (copy of <day>) names <N> names the filter answered that the TV uses on purpose or that came too many at once: <name> (<why>), ...; see Known-bad names` | `sudo tvgw doctor` lists each name and why the list is doubted. `sudo tvgw check <name>` shows what the filter does with it. If the list keeps naming a service the household uses, point `THREAT_LIST_URLS` at another list or report the name to the list's maintainer; nothing is blocked either way. Many names at once with no doubt is the rarer case to look at closely: `tvgw threats 7d` shows whether they came before. |
| `clock host lookups blocked: <N> (the TV's clock comes from them)` | Do what the must-allow row says for the clock host, then restart the TV so it asks again. |
| `TV was on but never looked up its clock host (check the SDP hosts are reachable)` | Check other days with `tvgw host <clock-host>`. If lookups appear there, watch the next day. If they never appear, the pattern does not match this firmware's host: `tvgw profile --webos <version>` lists the generation's clock hosts and `tvgw new-hosts 7d` the recent names. Fix `clock_hosts` in the profile and deploy. |
| `firewall checks failed <N> of <M> times; last: <failures>` | Run `sudo tvgw verify` and act on each FAIL ([what tvgw verify checks](verify-checks.md)). If it passes now, find when it failed with `tvgw sql "select datetime(t,'unixepoch','localtime'), failures from verify where ok=0 order by t desc limit 10"`. Treat every FAIL after a deploy as an outage ([incidents](../incidents.md)). |
| `firewall checks ran <N> of ~<M> times (is tvgw-verify.timer alive?)` | `systemctl list-timers 'tvgw-*'` must show `tvgw-verify.timer` with a next run. Read `journalctl -u tvgw-verify -n 20`. If the timer runs, look in that journal for `tvgw verify: could not record the run`. |
| `ACR-shaped upload: <cell>:<port> sent <X> MB up (<R>x down) in <N> connections <on day \| in hour HH of day>; Live Plus reads <state>` | Confirm Live Plus with `sudo tvgw tvcheck`; if it reads anything but `off`, turn it off with the remote as for the Live Plus line. Look the cell up: `tvgw host <name>` for a domain, or for a /24 `tvgw sql "select dst, dport, count(*), sum(bytes_up) from flows where dst like '<a.b.c>.%' and dport=<port> group by 1 order by 4 desc limit 5"` and `tvgw host` on the top address. A tracker or ACR host: block it in the profile's `.rules` file (by address in `block4.txt` when it has no name) and deploy. A streaming app's own upload: add its name to the right expected category. |
| `ACR port attempts: <N> connections to TCP <ports> rejected (<names>)` | `sudo journalctl -k -g tvgw-adport -n 20` shows the samples. Look up each address with `tvgw host <address>` and `tvgw sql "select qname, datetime(t,'unixepoch','localtime') from dns where answers like '%A:<address>%' order by t desc limit 5"`. A name that was not blocked is a rule gap: add it to the profile's `.rules` file and deploy. If a feature the household uses broke at the same time, set `ADTECH_PORT_WALL=no`, run `sudo tvgw-apply`, and write it in [the incident log](../incidents.md). |
| `Encrypted ClientHello in <N> handshakes since <time> (outer names: <names>): per-connection TLS naming is going dark; keep HTTPS records stripped` | Run `sudo tvgw adguard diff` and confirm it exits 0, so the generated rule that withholds HTTPS and SVCB records from the TV is live (`[adguard] strip_qtypes`). Look up each outer name with `tvgw host <name>`, and watch whether the count grows. |
| `the Pi's own lookups left outside the VPN: <what> <N> time(s), ... (was the tunnel down? see Coverage)` | Run `piactl get connectionstate` and `ip -br link \| grep -E 'tun0\|wgpia0'`. If PIA was disconnected or restarting at the time, the line is that window, and it ends once PIA connects. If PIA reports `Connected` and the DNS count still rises, check PIA's remote port: an OpenVPN transport on port 53 is counted as DNS. `sudo nft list chain inet tvgw post_leaks` shows the counters. |
| `TV consent flag <flag> turned on (at <time>): an agreement was accepted on the TV` | `tvgw tvstate 2d` shows the change. Decline the agreement again with the remote under Settings > General > System > Additional Settings > User Agreements, and write it in [the incident log](../incidents.md) if nobody in the household did it. |
| `machine rule <rule> has spent more than half of judge v2's 14-day ceiling with <N> of <K> clean TV hours` | Read "Changes in effect" for what confounded the hours. Nothing to do while v2 is in shadow; the line is the evidence for [the owner's decision on judge v2](../how-it-works/analyst-and-autonomy.md#judge-v2-in-shadow). |
| `TV was on but no lookups were recorded (is the AdGuard query log being read?)` | In Coverage, check whether `dns` is `NOT ASSESSED`. Read `journalctl -u tvgw-analyze -n 50` for the ingest step. Check `sudo ls -l /opt/AdGuardHome/data/querylog.json` and `systemctl status AdGuardHome`. `sudo tvgw adguard diff` shows whether the query-log settings drifted. |
| `TV was on but no connections were recorded (is the flow log being read?)` | Run `systemctl status tvgw-flowlog`. `tail /var/log/tvgw/flows.log` must be growing. Coverage says whether `flows` was read. |
| `ingest warnings: <N>` | Look each text up in [ingest warnings](../use/troubleshooting.md#ingest-warnings). `sudo tvgw ingest` runs ingest now and prints its warnings to stderr. The same warning every hour is a real fault. |

## Sections

Every section, in the order `cli.render_brief()` prints it. A section marked "always" prints `(none)` or `none` when it has nothing to show; the others are left out. Every string that came from the TV or from a server passes through `cli.clean()`, which escapes control and formatting characters before they reach the terminal.

### The header line

Always. `=== <label>: N lookups (B blocked, D names), C connections, up X down Y`. The lookups, the blocked lookups and the distinct names come from the TV's DNS rows in the window. The connections and bytes come from the connections conntrack reported in it, by `t_end`, which runs late by the idle timeout ([the tables](data-model.md#tables)). Up is what the TV sent; down is what it received.

### The coverage block

Always. The Coverage line, the `NOT ASSESSED` line and the `ingest warning:` lines, described in [Coverage](#coverage).

### The red-line block

When any line qualifies. One `RED LINE:` line each, in the order of [Red lines](#red-lines).

### Not checked

(depth) After the red lines, when the brief cannot vouch for something. Today one line, `Not checked: the TV's Wi-Fi. When you have switched it off on the TV, run: sudo tvgw tv confirm wifi-forgotten yes`, printed when no TV reading before the window's end reports the TV's network paths (no reader for the TV, not paired, firmware that does not answer, or (samsung) a Samsung not yet read, or whose reply gave no network type) and the owner's latest answer for `onscreen.wifi-forgotten` is not a current `yes`: no answer, `no`, `unknown`, or a `yes` older than the TV's last firmware change, which gets its own wording asking for the check again (`queries.not_checked`, [design decision 57](../design-decisions.md#57-consent-the-tv-will-not-report-is-the-owners-dated-word-including-unknown-asked-again-after-a-software-download-samsung-is-read-without-pairing)). A gateway whose TV reports its paths, the reference among them, never prints it. (tripwire) A second line, `Not checked: whether the TV went online while it was off, in <N> hours when the hourly check could not tell whether it was on`, names the hours between readings whose power state could not be read (`unknown`, or none), which the [While off or asleep](#while-off-or-asleep) line cannot judge (`standby_unread()`). The JSON carries both as `not_checked`, an empty list when there is nothing to say.

### TV notes

(W12) After the Not checked lines, the lines about the TV that are neither red lines nor "Not checked" (`cli.tv_notes`), each when its data is there: `Pairing: the gateway can no longer read the TV since <date>: run sudo tvgw tv pair`, from the key store's refusal as the ingest copies it (`lan_api.pairing`); `Standby: <switches> on: the TV keeps its network up while the screen is off`, the standby switches the TV last reported on (Always Ready, Quick Start+, TV On With Mobile: `STANDBY_KEYS` in src/tvgw/lgwebos.py), which explain a non-zero "While off or asleep" line; `Agreements: the TV asks you to accept <agreement> again; it is not accepted`, from the per-document consent record (`agreement.<id>.updated` true and `eula.doc.<id>` not true); and `TV country: the TV reports <country> (<cc>); <host> is not on the must-allow list: run sudo tvgw allow <host>, or set TV_COUNTRY=<cc> ...`, when the TV reports a country whose hosts the profile as loaded does not name. The plain brief carries each as its own line after Not checked (`plain._tv_notes`); none is an action.

### Firewall held

Always. `Firewall held: <label> <packets>, ...; N checks, F failed`, or `Firewall held from 06:40:` when the counts begin at the window's first snapshot. Each count is the packets a counted firewall rule matched in the window: the sum of the positive steps between the counter snapshots `tvgw verify --record` takes. A re-apply zeroes the counters, but `tvgw-apply` lists them just before and just after its reload and the next `verify --record` stores both listings as snapshots, so the reset costs nothing unless a second apply follows within the same 10 minutes ([design decision 13](../design-decisions.md#13-counters-not-logs-prove-the-firewall-held)). The first step is taken from the last snapshot in the `FW_BASELINE = 3600` seconds (in src/tvgw/queries.py) before the window, or, when there is none, from the window's own first snapshot, so days nobody recorded are not credited to the window after them. The gate's count, `to addresses DNS never gave`, is never below the samples the gate logged in the window, since the rule counts a connection before it samples it. `FW_LINES` in src/tvgw/queries.py turns a rule's comment into its label: the first prefix that matches wins, labels print in `FW_LINES` order, and a rule that had a snapshot in the window shows even at 0. `no counter snapshots yet` means no snapshot fell in the window, and `no checks recorded` means no run did. What each rule does is in [the firewall](../../deploy/nftables/README.md).

| Label | Counter comment begins |
|---|---|
| `DNS forced to AdGuard` | `TV DNS aimed elsewhere` |
| `DNS to AdGuard` | `TV DNS to the gateway` |
| `DoT/DoQ` | `DoT/DoQ` |
| `QUIC` | `QUIC` |
| `DoH` | `DoH resolvers` |
| `LAN` | `TV may not reach the home LAN` |
| `IP blocks` | `manual IP blocks` |
| `invalid` | `invalid` |
| `foreign source` | `TV source outside its subnet` |
| `second TV address` <!-- (fin-release) --> | `TV source is not the TV` |
| `off the TV port` | `TV subnet off the TV port` |
| `tunnels` | `no GRE/ESP/6in4` |
| `ICMP` | `no ICMP tunnels` |
| `adtech ports` | `LG adtech port` |
| `clock port` <!-- (ports) --> | `clock port` |
| `odd ports` | `STRICT_PORTS` |
| `LG 8080 fallback` | `LG firmware fallback path` |
| `to other Pi addresses` | `TV talks to the gateway address only` |
| `other Pi services` | `TV may not reach other Pi services` |
| `guard` <!-- (fin-release) --> | `guard: TV may not reach other Pi services` |
| `Pi chatter` | `no NetBIOS/SSDP chatter` |
| `from VPN` | `nothing unsolicited from the VPN` |
| `other forward drops` | `nothing else into or out of the TV subnet` |
| `wrong uplink` | `only via the chosen uplink` |
| `IPv6` | `no IPv6 from the TV` |
| `to addresses DNS never gave` | `TV to an address DNS never returned` |

`DNS to AdGuard` and `LG 8080 fallback` count traffic the firewall accepts, `odd ports` counts accepted traffic while `STRICT_PORTS=no`, and `to addresses DNS never gave` counts without dropping anything. The rest count packets the firewall dropped, rejected or redirected. <!-- (fin-release) --> `guard` is the final input drop of the guard's own table, `inet tvgw_guard`, and stays at 0 while `inet tvgw` is loaded, because `inet tvgw` drops first; a count there means `inet tvgw` let something through that the guard refused (`guard_quiet` in [troubleshooting](verify-checks.md)).

### DoH list

(listguard) After Firewall held, when a refresh of the DoH list was held back at some time of the window. `DoH list: refreshes held back since <time>: the one of <time> would drop <N> of the <M> entries of the last refresh taken (<P>%, over <max>%); they stay blocked and its new entries are added`, then `; a refresh was taken at <time>` once one was. `tvgw-doh-update` holds a refresh back when it would drop more than `DOH_DROP_MAX` percent of the last refresh taken ([the settings](settings.md#every-key)); `tvgw verify --record` copies its record to `meta.doh_hold` (`queries.doh_hold()`), and `tvgw verify` warns `doh4_held` meanwhile ([the checks](verify-checks.md)).

### Admission check

(admit) After the DoH list line, when the admission check wrote an `admit` row to the change ledger in the window ([the admission check](../how-it-works/adguard.md#the-admission-check), `ADMIT=report`). ``Admission check (report only, nothing was refused): <N> changes would have been refused, <M> changes could not be judged; the first: <line>``, each count only when it is not 0, and the first line the check wrote, a refusal's before a fault's: ``would refuse: `||net^` blocks aws-prd.net, a zone the profile never blocks whole``. Nothing was refused: every change applied as it would have without the check (`queries._admit_key`, `cli.admission_line`). The rows themselves, with up to 10 lines each, are in the change ledger's `detail` ([the data model](data-model.md#tables)).

### Clock hosts

When the profile has `clock_hosts`. `Clock hosts: N lookups (B blocked), first at HH:MM`: the lookups whose name matches a `clock_hosts` pattern (`*` matches any run of characters, `?` one character), how many of them were blocked, and the time of the first. webOS sets its clock from LG's SDP reply, which follows these lookups, so a blocked one is red line 4, and a whole day with the TV on and none is red line 5.

### Clock port closed

(ports) On a day the clock port, closed or narrowed (`CLOCK_PORT`, [design decision 71](../design-decisions.md#71-the-port-walls-are-ready-to-switch-the-probe-checks-them-and-tvgw-refused-reads-the-firewall)), refused the TV's NTP, a line after Clock servers: `Clock port closed: it refused the TV's NTP N times; the TV's clock may drift, and sign-in and paid video can then fail (sudo tvgw refused names the servers; CLOCK_PORT=any, then sudo tvgw-apply, opens it)`. N is what [Firewall held](#firewall-held) counts as `clock port`, which beside the walls that held would read as one more success; the count refused is the TV's clock, so it is said on its own (`queries.clock_port_refusals()`). Without a refusal in the window, the line is left out.

### Clock servers

(ntp) When the TV sent NTP in the window, or when the gateway checked itself in it and nothing counted NTP. `Clock servers (NTP): R requests to N addresses: <address> (<name>) <requests>, ...`: the requests the TV sent to UDP 123, how many stored addresses they went to, and the `NTP_TOP = 3` most used (in src/tvgw/queries.py), `, M more` counting the rest. Each address shows one name: of the names the TV's A answers of the `KNOWN_DAYS = 7` days before the window's end gave it, a clock host of the profile first, then one of its must-allow hosts or a name under one, then the most recently answered, with `+K` for the K others; on a shared address some of those may be unrelated hosts. `no lookup` marks an address no answer named: a server written into the TV's software, or a lookup the gateway did not see. The counts come from `inet tvgw_ntp`, which counts each address in a dynamic set with a counter per element and refuses nothing ([the NTP count table](../../deploy/nftables/README.md#the-ntp-count-table)). At each snapshot `tvgw verify --record` stores the rule's total, a row with how many addresses the set holds and its size, and the `NTP_STORED = 32` most recently requested addresses (the latest expiries, since each request starts an address's timeout again), each with its count and its seconds to expiry ([the tables](data-model.md#fw_counters)). `queries.ntp_servers()` adds up each address's increases between the snapshots that stored it. An address counts its whole count when it was made again: its count went down, or stayed the same while its expiry moved more than `NTP_EXPIRY_SLACK = 3600` seconds later, since an unused address keeps its expiry (give or take the seconds between a snapshot's time and its listing) and a request to an element still in the set raises its count. One that a whole snapshot no longer holds has left the set and counts from zero when it comes back. R is the rule's own total between the first and the last snapshot the window reads, which tvgw-apply's listings either side of a reload in between keep whole; a reload after the last snapshot is the next window's. The addresses never add up to more than R: a sum above it is scaled down to it, each address its share. When R is more than the addresses account for, the line ends `; U of them to addresses the count did not keep`, and `(its set is full)` when a snapshot held the set's size. The first step is taken from the last snapshot in the `FW_BASELINE = 3600` seconds before the window, or from the window's own first one, as in [Firewall held](#firewall-held). When `tvgw verify` recorded a run in the window and no snapshot listed the set (the table missing, or one nft refused), the line reads `Clock servers (NTP): not counted: no snapshot of the count's table in the window (sudo tvgw-apply loads it, and says why when it cannot)`. The count is not firewall evidence, since the filter accepts NTP by design ([design decision 17](../design-decisions.md#17-strict_ports-stays-off-until-two-clean-weeks)): it is not in Firewall held, in `firewall.activity` or in the analyst's pack. Without NTP in the window, on a day the count was taken, the line is left out.

### Gateway health

(reliability) When a gateway sample in the window carries a health field ([`gw_samples`](data-model.md#gw_samples), schema 14). `Gateway health: SoC <T> °C at most, not slowed; <disk> took <size> of writes; at least <P>% of memory free; <N> disk errors, <M> USB resets`, each part only where the samples carry it: the hottest thermal zone's highest reading, `not slowed` or `slowed: <conditions>` from the Raspberry Pi firmware's flags, the bytes the disk that holds the record took (the rises of its counter within one boot), the lowest share of memory available, and the kernel's disk errors and USB resets (`cli.health_line()`). What needs the owner is the red line `gateway hardware:` below, from `health.findings()` ([design decision 73](../design-decisions.md#73-the-store-refuses-a-newer-version-and-commits-durably-the-gateway-samples-its-own-health-the-quic-refusal-is-watched-an-encrypted-copy-leaves-the-box)): the firmware slowing the gateway, any disk error on the record's disk, and disk errors elsewhere or USB resets more than twice the window as long before. Temperature, writes and memory are shown and never a red line.

### QUIC fallback

(reliability) When the window holds a QUIC attempt and the QUIC rule's counter refused something in it, so not with `BLOCK_QUIC=no`. `QUIC refused: <N> attempts to <M> names, <K> followed by TCP within 10 s; never fell back: <name> (<attempts>), ...` (`cli.quic_line()`, `queries.quic_fallback()`). The capture sees the TV's QUIC Initial before the firewall refuses it with `BLOCK_QUIC=yes`, and the extractor stores its hello with `tls.transport` `quic`; an attempt is one address and source port, its retransmissions one attempt, named by the registrable domain of its hello. It fell back when the TV reached the same server by TCP: a TCP 443 connection to the same address open at the attempt or opened within `FALLBACK_WINDOW` (10 s), a TCP hello naming the same registrable domain within the window, or one sent up to `OPEN_LOOKBACK` (2 hours) before on a connection still open at the attempt, since an app that keeps its TCP connection needs no fallback. Two limits: an address a CDN shares counts another app's connection to it, which can hide a failure, and a hello whose connection the flow log never recorded counts as open for those 2 hours. `never fell back` lists up to `QUIC_SHOWN` (5) domains with at least `NEVER_MIN` (3) attempts and none followed: an app that does not fall back may fail while the refusal stands, as Media over QUIC can ([design decision 73](../design-decisions.md#73-the-store-refuses-a-newer-version-and-commits-durably-the-gateway-samples-its-own-health-the-quic-refusal-is-watched-an-encrypted-copy-leaves-the-box)). It is never a red line; `tvgw verify`'s `quic_fallback` warns over the last week.

### While off or asleep

When the window holds an off hour. `While off/asleep (H h): N lookups, C connections, up X`, then `; names: <name> xN, ...` when it counts anything. An off interval lies between two consecutive readings that are both outside `AWAKE` (`Active`, `Screen Off` and `Screen Saver`, in src/tvgw/queries.py: a screen saver is the TV on and idle with its app still in front, and Screen Off is the TV on with its panel dark, an app or its sound still running) and outside `NO_POWER` (`unknown` and no power at all), so `Active Standby`, `Suspend` and `unreachable` count as off, and that are at most `STANDBY_GAP = 5400` seconds (90 minutes, in src/tvgw/queries.py) apart, so a missed reading never makes an hour look off. (tripwire) `unknown` is a TV that answered without a power state, or one nothing could be asked of (not paired, or its key refused), which may well be on: an hour with it at either end is not off. Until 2026-11-05 it was. `H` is the time those intervals span, not how many there are, so the extra readings a deploy or a run by hand adds do not inflate it. The line counts the lookups made in those hours, the connections opened in them (by `t_start`, which the idle timeout does not inflate) and the bytes those connections sent. With instant-on off this is nothing at all; a connection the TV opens while it says it is asleep is the evidence.

(tripwire) When it counts anything, the line names up to `STANDBY_NAMES = 5` (in src/tvgw/queries.py) of what the TV reached in those hours, most first, each with its lookups and connections added up: the names it looked up, and each connection's TLS name, or its server's address when no hello named it (`standby_names()`). It then adds `; the TV port's counters show it in use then` when a 10-minute sample of the TV port overlapping a stretch it talked in carried at least `AWAKE_BYTES = 200_000` bytes (in src/tvgw/activity.py) to the TV (`standby_port()`), and `; <N> days running` from the second calendar day running. The plain brief carries one `While off:` line unless those counters say the TV was in use ([the plain brief](#the-plain-brief)). It is not a red line: the hourly readings miss a short session, and a TV whose LAN API stops answering while it is on reads unreachable ([design decision 66](../design-decisions.md#66-an-upload-budget-with-a-ceiling-set-once-count-only-and-the-names-of-a-tv-that-goes-online-while-off)). Hours between two readings with `unknown` or no power at either end are listed under [Not checked](#not-checked): `whether the TV went online while it was off, in <N> hours when the hourly check could not tell whether it was on`. On the reference CX it has read 0 lookups and 0 connections ([what an LG CX does, measured](../tv/lg-cx-measured.md#the-week-in-numbers)).

(activity) The hourly readings miss a short session two times in three, and its traffic then reads as the TV's own while off. Once the TV port's byte counters are calibrated against the readings (`tvgw activity calibrate` meets its bars, each share at 95% with a lower bound of 90%, over the 14 days before the window's end, [passive TV activity](../how-it-works/analyst-and-autonomy.md#passive-tv-activity)), a 10-minute interval in which the TV downloaded at least 5 MB inside such an hour is left out: its time, lookups, connections and names, and the line ends `; S h of streaming between readings left out`. On a store that does not meet the bars the line is what it was.

### Private reverse lookups

When any. `Private reverse lookups (LAN inventory): N for D names`: PTR lookups for addresses in the firewall's `lan4` set (`LAN_NETS` in src/tvgw/names.py). This is the TV taking inventory of the network around it.

### Counting

(counting) Once a count-only mechanism counts or has counted (`cli.render_counting()`), so a store where none ever did prints nothing here: `Counting (each refuses nothing; whether a wall refuses after two clean weeks is the owner's decision):`, then one line for each mechanism in `counting.MECHANISMS` (src/tvgw/counting.py), in its order: the NTP count, the upload budget, the in-path filler, (mint) the minted-address shadow, the probe from the TV's position, the live reading, (trials) the trial record ([design decision 72](../design-decisions.md#72-did-it-work-a-failed-app-start-is-read-from-the-tvs-own-account-and-joined-with-what-was-refused-in-its-minutes-a-wall-on-probation-asks-one-question-what-is-counting-since-when-and-when-its-two-weeks-end)). Each line is one of:

| State | The line ends |
|---|---|
| Off | `off (<setting> starts it)`: nothing has shown it counting |
| Waiting | `waiting: its ceiling is set after <date>`: the upload budget before the hourly ingest sets its ceiling |
| Stopped | `stopped, last seen <date>; its two weeks start again when it next runs`: nothing showed it for `RUN_GAP` (12 hours), or the live reading stood down |
| Counting | `counting since <date>; two weeks end <date>` |
| Reached | `counting since <date>; two weeks ended <date>: <what they hold>`, then `(clean)`, `(not clean)` or `(the owner judges)` |

A mechanism's run is what `tvgw verify --record` saw of it every 10 minutes, kept in `meta.counting` ([the data model](data-model.md#meta)); twelve hours with nothing showing it break the run, a stand-down of the live reading breaks it at once, and the next sight starts a new one. The live reading's run starts at the first record that sees it on, never at an event of the TV's. What two weeks hold is judged over the run's two weeks, once ([design decision 97](../design-decisions.md#97-every-judgement-states-its-exposure-and-the-rate-it-rules-out-and-each-runs-two-weeks-are-judged-once)): `tvgw verify --record` keeps the judgement beside the run in `meta.counting` once the last of their connections has settled and the hourly ingest has read past it, and every report reads it back; before that a report judges the same two weeks itself. A clean two weeks is also held to the 3 days after them, as long as the plain brief says them: an event since they ended makes them `(not clean)`, "since they ended". Each judgement states the events a wall would have refused, the exposure in the mechanism's unit and the local days it fell on, then, with no event, the rate the count rules out: `0 requests; 70 starts on 14 days of 15: fewer than 1 start in 23`. The NTP count's unit is the TV's starts (a wake from standby the live reading heard, or else a loss and return of the TV port's link), the upload budget's on-hours, the in-path filler's connections and the probe's runs. The NTP count is clean with no request, the upload budget with no hour over its ceiling, and the probe with no failed test, no apply it would have undone and a passing run on every day; each only when the exposure fell on at least 7 local days and rules out 1 unit in 20 (`CLEAN_ONE_IN = 20` in src/tvgw/counting.py, about 60 units with no event), else `(the owner judges)` with what is missing. The in-path filler's misses and the answers the kernel passed without it, and the live reading's two weeks without a stand-down seen, whose bar `tvgw receipt --replay` reports, are always `(the owner judges)`, and so is the trial record, whose two weeks say how many days it measured and that nothing was refused. Every time is a date. The section shows the state as the report was built, whatever the window.

### Changes in effect

(ledger) What changed on the gateway in the window, grouped by where it acts (Gateway, Uplink, TV path, TV, Evidence), with the machine rules on trial and both judges' verdicts, and how many of the TV's hours were clean, confounded or without demand. The brief prints "Changes in effect" after the red lines and the summary lines, before the tables and before "Rules the gateway added on its own", so what changed is read before what the machine concluded ([design decision 48](../design-decisions.md#48-one-ledger-of-changes-one-hour-classifier-and-a-second-judge-that-only-watches)). It appears once the change ledger has anything for the window: a sample, a change, or a machine rule on trial. An example, with no real names:

```text
Changes in effect (11-02 00:00 .. 11-03 00:00; ~ marks a time known to 10 minutes):
  On trial   ||beacon.example^   added 11-02 03:50; clean TV hours 3 of 6 needed; judge: watching; judge v2 (shadow): watching
  Gateway    ~03:50 AdGuard restart   14:05 deploy (metric-affecting)   DHCP change (wlan0) x12   apply (nm-dispatcher) x12
  Uplink     ~20:10-20:40 PIA not connected (Reconnecting)   21:02 VPN up (tun0)
  TV path    TV link flaps: 0   conntrack: max 262144, peak 3% full
  TV         firmware unchanged (04.64.00)
  Evidence   capture: no hour without names   conntrack lost events: 0 run(s)   connections cut early: 0
  Hours      TV on 6: clean 3, confounded 2 (PIA not connected 20h; Wi-Fi degraded 21h), no demand 1 (input or launcher in front 22h)
```

- **On trial**: each machine rule on probation in the window, with its clean TV hours toward judge v2's K, the shipped judge's state and judge v2's latest shadow verdict.
- **Gateway, Uplink, TV path**: class-A changes with their times (a `~` time comes from a 10-minute sample), class-B changes as counts with their trigger. Class A can move what the judge measures: an AdGuard restart, a deploy that changed the code, an apply that touched routing, a VPN or link event, a reboot, conntrack drops or pressure, (site rules) an owner's `tvgw allow`, `block`, `unallow` or `unblock`. Class B cannot: an apply that left routing alone, a DHCP renewal, a list refresh.
- **TV**: the firmware read in the window.
- **Evidence**: hours whose capture named nothing, ingest runs that reported lost conntrack events, and (plain) the connections cut early: the TV's connections the kernel destroyed while their timer still ran, each with its cause and the time of its first cut. The cause is the nearest class-A change within `max(30, its t_precision)` seconds before the time it was seen, or 30 seconds after it (`CUT_NEAR`); the changes that end connections by themselves (`CUT_CAUSES`: a reboot, the uplink's address or router, the uplink or the TV port going down or flapping, conntrack pressure or drops, the VPN going) come before every other kind, so an apply that reacted to an address change is never named for it. Among them the nearest wins, and at the same distance the first in that list. `cause unknown` means no change was near. On the reference gateway on 2026-11-02 the home router gave the gateway a new address at 19:46 and five of the TV's connections were cut, which the line reads as `connections cut early: 5 (uplink address changed 19:46)`; a reservation for the gateway's address in the router's settings stops it.
- **Hours**: the hour classifier's count of the window's TV hours, with the reason of up to four hours of each kind. Only clean hours can judge a rule.

`tvgw changes 1d` lists the rows behind it, and `tvgw sql "select * from gw_samples order by t desc limit 3"` the latest samples. A line `(no gateway samples in this window: ...)` means `tvgw verify --record` did not sample: check `LEDGER` and `systemctl list-timers tvgw-verify.timer`.

### Uplink

(uplink quality) The gateway's own link to the router, and the TV's cable to the gateway, while the TV was in use, from the [change ledger's](#changes-in-effect) 10-minute samples (`uplink.judge()` in src/tvgw/uplink.py, [design decision 78](../design-decisions.md#78-the-uplink-is-judged-passively-from-the-gateways-own-samples-no-speed-test-a-warning-at-most-a-plain-line-only-when-a-person-can-act)). It prints after "Changes in effect" when the window holds a sample, and with `LEDGER=off` as one line, `Uplink: no samples (LEDGER=off: the gateway keeps no 10-minute samples)`. Nothing here is a red line, and nothing is sent to find it: there is no speed test and no ping. An example, with no real names:

```text
Uplink (Wi-Fi, wlan0; 144 samples; TV in use 5.0 h by its port's traffic): dropped, weak, near its limit
  Signal: weakest -79 dBm, median -70 dBm; under -72 dBm for 120 min
  Receive link rate: slowest 24 Mbit/s of the readings over 12; failed sends +312
  Link drops: uplink 1, TV port 0
  TV download: busiest interval 18 Mbit/s on average; most of the link used 14 of 24 Mbit/s (58%)
```

- **The header**: the link (`Wi-Fi` when a sample of the window has a Wi-Fi reading or `/sys/class/net/<WAN_IF>/wireless` exists; `cable` with its speed read now from `/sys/class/net/<WAN_IF>/speed`, shown and used only for a window that ended at most `CABLE_FRESH = 86400` seconds (1 day) before), the samples in the window, the time the TV was in use, and the verdict: the findings in order, `good`, or `TV not in use`, which prints the header alone.
- **In use.** Two consecutive samples of one boot, at most 1800 seconds apart (`activity.MAX_GAP`), are an interval. It counts when the TV port's counters label it streaming or awake ([passive TV activity](../how-it-works/analyst-and-autonomy.md#passive-tv-activity)), the labels read up to 1800 seconds either side of the window so an interval at its edge keeps its own, and when no label is known for it, which the header says as `TV use not known: every interval counts`. The readings in use are the samples at either end of an interval in use.
- **Signal**: the weakest and the median reading in use, and the minutes of intervals in use whose two readings were both under `WEAK_DBM = -72.0`. Wi-Fi only.
- **Receive link rate**: the slowest receive link rate in use of the readings over `BASIC_RATE = 12.0` Mbit/s (a rate at or under it is likely a broadcast or management frame's, the last heard between a stream's bursts), and the growth of the failed sends over the intervals in use, which no finding reads.
- **Link drops**: the uplink's and the TV port's carrier changes as drops, two changes to a drop and an odd count rounded up (`uplink.drops()`). The uplink's count in an interval in use or right after one, since an outage stops the TV's traffic; the TV port's only in an interval in use whose neighbours on both sides were in use, since many TVs drop the link when switched off. A reboot between two samples is no interval.
- **TV download**: the busiest interval of the bytes the gateway sent out of `TV_IF`, and the interval in which the TV used the most of the link: its rate against the fastest of the interval's two receive and two send rates over `BASIC_RATE`, or a cable's speed. An interval whose every rate is at or under `BASIC_RATE` has no link rate and is not judged.

The findings, in this order (`FINDINGS`):

| Finding | When |
|---|---|
| `dropped` | The uplink dropped at least `WAN_DROPS = 1` time. |
| `weak` | The weak intervals add up to at least `WEAK_MINUTES = 30` minutes. |
| `near its limit` | The TV's download in one interval was over `NEAR_SHARE = 0.5` of the Wi-Fi link rate, or over `WIRED_SHARE = 0.8` of a cable's speed. |
| `TV cable dropped` | The TV port dropped at least `TV_DROPS = 2` times. |

In the plain brief a day with a finding gets one note line, `Uplink:`, after the other notes and before the footer (`plain._uplink_note()`). It is never the Action, never counted in "N more things need a look", and never in `action.txt`: one drop can be a transient, the gateway cannot see a stream buffer, and the lines are new ([design decision 78](../design-decisions.md#78-the-uplink-is-judged-passively-from-the-gateways-own-samples-no-speed-test-a-warning-at-most-a-plain-line-only-when-a-person-can-act)). The line gives each finding's sentence in order, then each piece of advice once. `<link>` is `Wi-Fi`, `cable` or, when neither is known, `connection`; `<while>` is `while the TV was on`, or `during the day` when nothing said when the TV was in use. A good day adds nothing.

| Finding | Sentence | Advice |
|---|---|---|
| `dropped` | `The gateway's <link> to your router lost its connection <once, or N times> while the TV was on or just after.` | On a cable: `Check the gateway's cable to the router at both ends, or try another.` On Wi-Fi with every reading in use at or above -72 dBm: `The signal itself was fine, so if the TV stopped or buffered then, look at the router first.` Otherwise on Wi-Fi: `If the TV buffered, move the gateway closer to the router or connect it to the router by cable.` With neither known: `If the TV stopped then, check how the gateway connects to the router.` |
| `weak` | `The gateway's Wi-Fi to your router was weak for <minutes, or about N hours> <while> (as low as <weakest> dBm).` | `If the TV buffered, move the gateway closer to the router or connect it to the router by cable.` |
| `near its limit` | `Over <minutes> the TV downloaded <X> Mbit/s on average, more than half the rate the gateway's Wi-Fi to your router last reported (<rate> Mbit/s), so that link may have been near its limit.` On a cable: `..., close to the speed the gateway's cable to your router runs at now (<speed> Mbit/s), ...` | On Wi-Fi as for `dropped`. On a cable: `If the TV buffered then, try another cable or another port on your router.` |
| `TV cable dropped` | `The TV's cable to the gateway lost its connection <N times> <while>.` | `If nobody switched the TV off or restarted it then, check the TV's cable at both ends, or try another.` |

`tvgw uplink` prints the same figures one row per day ([commands](commands.md)). The verify check `uplink_quality` reads the last hour of the same samples ([what tvgw verify checks](verify-checks.md#the-checks)).

### By day

Weekly reports only. One row per local day: lookups, blocked lookups, connections, bytes up and bytes down. A day with connections and no lookups still has a row, and the rows add up to the header.

### By category

When the window has a lookup or a connection. One row per profile category, in the profile's order, then `Other`, `Unresolved` and `Gateway`: lookups, blocked lookups, distinct names, connections, bytes up and bytes down. A lookup takes the category of its name. A connection takes the category of the TLS name in its own hello ([naming a connection](../how-it-works/architecture.md#naming-a-connection), [design decision 12](../design-decisions.md#12-each-flow-is-named-by-its-own-tls-hello)). `Unresolved` holds the connections no hello named: UDP, plain HTTP, a missed packet, or a pcap not ingested yet. `Gateway` holds the connections to the gateway itself.

### DNS sent to other resolvers

When any. `DNS sent to other resolvers (redirected to AdGuard): <address> xN, ...`: connections the TV opened to port 53 of an address other than the gateway, by address. The firewall redirected them to AdGuard, so they are attempts, not leaks.

### New hosts

Always. `New hosts (N):`, one row per name first seen in the window, in first-seen order: category, the `dns`, `tls` and `http` counters, state, and `new domain` when no name under the same registrable domain was seen earlier. The counters are the `hosts` table's and count every row the store holds for the name, not only the window's. The state is `BLOCKED` or `allowed` from the name's last lookup, and `?` for a name seen only in a hello or a plain-HTTP request. A new name is where change shows first, and `new domain` most of all.

### Known-bad names

(threats) With `THREAT_LISTS=count` ([design decision 80](../design-decisions.md#80-threat-and-newly-registered-domain-lists-are-downloaded-and-matched-on-the-gateway-counted-only-a-red-line-when-the-filter-answered-a-known-bad-name)), and on a gateway that has matched a day or holds a row: nothing otherwise, so a brief there is what it was. The window's threat-list rows of [`threat_hits`](data-model.md#threat_hits), one per name, summed over its days, from the hourly ingest's match of each day against the lists' local copies, 3 hours after the day ends (`threats.SETTLE`). Count-only: nothing is blocked, and no name was sent anywhere to be matched.

```text
Known-bad names (count-only; matched on the gateway against downloaded lists): 2 on a threat list
  lists: HaGeZi Threat Intelligence Feeds (copy of 2026-11-07, 188,782 names)
name                 lookups  answered  first        last         note
bad.example          14       14        11-07 19:02  11-07 21:40
rr1.googlevideo.com  300      300       11-07 20:00  11-07 23:10  under googlevideo.com, its profile expects it (Streaming)
```

- **Lists.** Each copy the newest matched day of the window was matched against: its label, the day it was downloaded and its names. `the oldest copy is from <day>, over a week old` when a copy is older than `STALE_DAYS` (8) days: the daily download has failed for a week.
- **Rows.** Names with no doubt first, then by answered lookups. `answered` counts the lookups the filter answered with a public address; a refused lookup, and one answered with `0.0.0.0` or no address at all (a sinkhole, NXDOMAIN, SERVFAIL), never reached the server and is not counted. The note says `under <entry>` when the list names a domain above the name, and why the list is doubted (`threats.why()`): `kept reachable on purpose` (a must-allow host), `its profile expects it (<category>)`, `under <apex>, never blocked at its apex`, `let through by an allow rule`, or `looked up on <N> of the 14 days before`. At most `SHOWN_THREATS` (20) rows, then `and N more: tvgw threats`.
- **Not matched.** `not matched yet; each day is matched once, 3 h after it ends` for a window none of whose days was matched, such as today; in a longer window, the days not matched yet are listed.
- **Red lines.** An answered name with no doubt is a [red line](#red-lines) of the `act` tier, up to three of them; a doubted one, or more than three at once, the one `threat list may be wrong:` line of the `doctor` tier.

### Newly registered names

(threats) Only where `THREAT_LIST_URLS` names a newly-registered list (the `nrd` kind) and a window's match read it, or a row of one is in the window. The same table for its hits, kept apart from Known-bad names, since a new domain is not a known-bad one, with the band in the note, worded by the day of the list's copy: `registered in the 7 days before 2026-11-07`, `registered 8 to 14 days before 2026-11-07`. Never a red line; the plain New line tags such a service.

### Blocked and still retried

Always. The 15 blocked names the TV looked up most in the window, with the count and the rule that blocked each. Most of this is the rules working while the TV keeps asking.

### Blocked names still reached over TLS

When any. Up to 20 names the TV sent a TLS hello for in the window while a lookup of the same name was blocked in it: hellos, blocked lookups and allowed lookups. The TV used a cached or hardcoded answer, or the rule changed during the window; an allowed count above 0 says the rule changed. Why this is not a red line is under [Red lines](#red-lines).

### Allowed, outside the expected categories

Always. Up to 25 allowed public names whose category is not among the profile's `expected_categories`, most looked up first. A name in a blocked category here is a gap in the rules; a name in `Other` is a candidate for a rule or for a category.

### Top upload

Always. The 12 destinations the TV sent the most bytes to, with the gateway left out, grouped by the TLS name of each connection's own hello, or by address when no hello named it (`(no TLS name)`), and by port. `+N` after an address counts the further addresses under one name. `payload<=` is the most the TV can have sent as data: conntrack's bytes less `HEADER_BYTES = 40` (in src/tvgw/queries.py) per packet for the IPv4 and TCP headers, never below 0, and `?` when the packet count is unknown (`payload_bound()`). A download's own ACKs count as bytes up, and `payload<=` takes them out.

### Upload budget

(budget) Once the ceiling is set, or `UPLOAD_CEILING` names one; before that, only on a window with an hour over the floor. A fixed ceiling on what the TV sends one destination outside the profile's `expected_categories` in one local clock hour beyond what came back on the same connections, count-only: nothing is capped ([design decision 66](../design-decisions.md#66-an-upload-budget-with-a-ceiling-set-once-count-only-and-the-names-of-a-tv-that-goes-online-while-off)). `budget.report()` in src/tvgw/budget.py writes it. An example, with invented names and times:

```text
Upload budget (count-only; nothing is capped): ceiling 1.3M net per destination-hour outside the expected categories (net: what each connection sent beyond what came back)
  set 03-15 03:20 from the 14 days 03-01 .. 03-14: 2 x 665.1K, the largest clean destination-hour (collector.example.net, 03-09 19:00)
  would have capped:
destination                   hour         net   payload<=  conns  ports
203.0.113.0/24 (no TLS name)  03-18 20:00  3.4M  3.8M       60     4431
```

- **What counts.** A connection to a public address whose TLS name is outside `expected_categories`, or that no hello named, in the hour it opened in. A must-allow host is never counted, by its name or a name under it, nor at an address an A answer for it returned in the window or the day before. A destination is the registrable domain of the TLS name, or the server's /24 marked `(no TLS name)`, as the ACR test groups them (`acr_cell()`). An upload spread across hours, across destinations, across registrable domains that rotate or, unnamed, across several /24s counts as several smaller ones, each judged alone. `tvgw host` takes a destination as the section prints it ([commands](commands.md)).
- **Net, per connection.** Each connection's [Top upload](#top-upload) `payload<=` less the same bound of what came back on it, never below 0 (`net_up()`), summed over the destination-hour. The gross `payload<=` is the column beside it. A download nets nothing however many options its acknowledgements carry, where its gross bound can read tens of megabytes "up"; a download on another connection never offsets an upload, so an hour can net more than the destination as a whole sent beyond what it returned. A connection whose packet count is unknown counts its bytes whole. An upload inside a connection that returns as many bytes is not seen.
- **The ceiling.** `ceiling_for()` the largest clean destination-hour of the `BUDGET_DAYS = 14` whole local days before the day it was set: `BUDGET_TIMES = 2` times it, never under `BUDGET_FLOOR`, 512 KiB, and never over `BUDGET_CAP`, half of `ACR_HOUR_NET`, 2,930,000 bytes, an estimate of what the quietest hour of LG's screen recognition IMC 2024 published nets (all in src/tvgw/budget.py; the estimate's two assumptions are in the decision). A destination-hour is clean unless the ACR test flagged that destination on that day; a connection under a known tracking category adds nothing to it. The hourly ingest sets it once, at its first run `SETTLE` (3 hours) after a midnight that ends 14 whole days its record covers, each of them with flows and at least `CAPTURE_NAMED` (90%) of its TCP 443 connections named, and records the rule, the measure, the profile and the TV's model with it ([the store's meta](data-model.md#meta)). A row of another rule, profile or TV is not honoured, nor a stored ceiling above the cap. `sudo tvgw budget --rederive` sets it again from the 14 days before today ([commands](commands.md)).
- **How it was set.** The second line says: from which days and which destination-hour (`2 x <net>`), `the floor, since ... is less`, `the cap, since ... is more`, or, when the largest clean hour itself reached the cap, `the cap: this TV's own uploads reach the size the budget watches for, <net> net in its largest clean destination-hour (<destination>, <hour>), and every hour like it is listed; look at it`. Or `set by the owner (UPLOAD_CEILING)`; or the floor while the ingest has not set it, with why: `until the hourly ingest sets the ceiling from 14 whole days of the record, after <time>` (adding `for the new profile`, `for the new TV` or `again, as asked`), `<N> of the 14 days before the last hourly run have no flows, or under 90% of their TCP 443 connections named`, `the stored ceiling was set by another rule`, or `the store keeps too few days (DB_DAYS)`. A third line, `at or above 2.8M, ...`, appears only for an owner's ceiling of at least `ACR_HOUR_NET`: an hour of LG's screen recognition would not count.
- **Would have capped.** Every destination-hour whose net is over the ceiling, most first: the destination, the hour, the net, the gross `payload<=`, the connections and the server ports. `none` when there is none. The hour the clocks go back comes twice and carries its zone (`01:00 CDT`, `01:00 CST`). It is never a red line, and the plain brief carries one `Uploads:` line for them ([the plain brief](#the-plain-brief)).
- **Late.** A connection reaches the store only when it ends, and each daily file is written once, 3 hours after its day ends. Every connection that ended in the window after its own day's file was written, however long ago it opened, puts its destination-hour under `late:` when the hour's whole net, now known, is over the ceiling, with the part that came late in a last column.

### Attention

(attention) Only where the window holds the attention count: a sample, or a counter `tvgw verify --record` stored ([the attention count](../how-it-works/app-in-front.md#the-attention-count), [design decision 69](../design-decisions.md#69-the-tvs-own-state-held-by-entries-that-expire-and-a-count-of-what-a-wall-keyed-to-it-would-refuse)). Count-only: nothing is refused. `attention.report()` in src/tvgw/attention.py writes it, and `cli.render_attention()` prints it. An example, with invented names:

```text
Attention (count-only; nothing is refused): new connections outside the TV's essentials by the state the TV said it was in
  screen saver on: 3 h 00 min; 7 counted, 6 sampled, 1.0M
service          company  class             conns  bytes  just looked up  before a change
lge.com                   platform ESSENTIAL  1      9.8K   1               0
doubleclick.net  Google   tracking          2      19.5K  0               0
```

- **Per state.** One line for each of `screen saver on`, `an input in front (HDMI or another)` and `live TV in front` that the window has time, a count or a sample in: in an interactive brief only (`tvgw brief`), the time the live record has the TV in that state, which a report `tvgw-analyze` saves never carries, so the live record's time never outlives `TV_EVENTS_DAYS` in `reports/`; the kernel's count of new connections outside the essentials (the series of the state's counting rule, `attention.RULES`), the samples the store holds and their bytes, and, when there are any, the samples the live record puts in another state (the holder's lag).
- **The services.** Up to `SHOWN = 10` per state, then `and <N> more`: each a registrable domain, or a server's /24 where no name was seen, with the company behind it where the shipped snapshot knows one, its class (`appfront.classify`), its connections and bytes. A sample is named by the flow conntrack logged for it and that flow's hello, else by the newest A answer for its server in the 7 days before. An essential the gateway did not know is marked `ESSENTIAL` and listed first: a wall would have refused something the TV needs. `just looked up` counts connections within `FEEDER_LATE` (2 seconds) of the answer naming the address, the passive feeder's race; `before a change` counts connections within `LEAD` (3 seconds, `appfront.LEAD_SECONDS`) before the TV said the state ended.
- **The plain line.** The services a wall would have refused in the screen-saver and input states, essentials and connections only just before a change left out, give the plain brief's `Screen saver and inputs:` line ([the plain brief](#the-plain-brief)).
- **What it says, and no more.** Counts per state and service for the window; never a time of day, and the time in each state only for an interactive brief. The samples it reads are kept as long as the live record (`TV_EVENTS_DAYS`).

### DNS-gated egress

When the gate counted a connection or logged a sample. `DNS-gated egress (count-only): N new connections to addresses no lookup had returned`. N is the window's count on the gate's rule (`GATE_RULE` in src/tvgw/queries.py), floored at the samples it logged: new connections the TV opened to an address that is not among those its lookups returned within the set's timeout (`TTL = 86400` in src/tvgw/dnsgate.py, one day), each flow's tuple counted once in two minutes (`seen4`) ([design decision 18](../design-decisions.md#18-dns-gated-egress-starts-as-a-count-in-its-own-table)). The table lists up to 10 of the samples the firewall logged, by address and port, with the columns `address`, `port`, `samples`, `just looked up`, `first` and `TLS name seen`. `just looked up` counts the samples that came within `FEEDER_LATE = 2.0` seconds (in src/tvgw/queries.py) of an A answer naming the address exactly: the feeder adds an address a few milliseconds after the answer leaves the gateway, and the TV connected sooner. Of the rest, a TLS name means a lookup the gate had forgotten, a day old or from before the gateway last booted; `(none)` is a hardcoded server or a resolver bypass. Nothing is blocked. When any sample is neither `just looked up` nor explained by an A answer naming its address in the 7 days before it (`KNOWN_DAYS` in src/tvgw/queries.py), a second table follows, headed `unexplained:`, with `address`, `port`, `samples`, `first` and `TLS name seen` (`gate_unexplained`): these are the gate's own finding, and the only gate evidence that buys the analyst a request ([design decision 22](../design-decisions.md#22-a-pass-that-proposes-nothing-is-remembered)).

(inpath) With `DNSGATE_FILL=inpath` the section also carries the gate's second count ([design decision 64](../design-decisions.md#64-the-gates-second-set-is-filled-in-the-path-of-the-answer-beside-the-passive-feeder-and-still-only-counts)), on one line: `in-path filler (count-only, beside the passive feeder): passive feeder N misses, in-path M misses; answers offered A: held H, released at once K, late L, unadded F, not parsed U, passed by the kernel P`. N is the count above. M is the window's count on the second rule (`inpath.MISS_RULE`), floored at its samples: new connections to an address the in-path set did not hold. A is what the two queue rules handed the filler's queue, and the rest is what the filler itself counted, from the series `tvgw verify --record` stores (`inpath.SERIES`): answers held until their addresses were added, answers released at once because every address had been added within the last minute, answers released before their add finished, answers the kernel refused the add for, answers the filler would not read, and P, the difference between A and what the filler received; the store also keeps, under the same prefix, the verdicts the kernel refused (answers it had dropped: a hook removed while they waited), the adds it refused, the adds not tried and the filler's internal errors, which the brief does not show; which the kernel passed on its own because no filler was bound or its queue was full. When the second rule logged samples, a table of up to 10 follows, with the same columns as the first; there `just looked up` counts the samples that came within two seconds of an answer naming the address, which for this count is an answer the filler did not hold. The line is shown whenever the window holds a snapshot of the second rule's counter, with M at 0 too, since a passive count beside an in-path count of 0 is the comparison the setting is for. Nothing is refused by either rule.

### Server names against the filter's answers

(namebound) When the window holds a TLS connection the answers can assess, a byte the TV sent, a DoH-shaped connection or the live count. `Server names against the filter's answers (count-only; each connection against the 24 h before it): N TLS connections: B name-bound, ...` ([design decision 70](../design-decisions.md#70-each-tls-connection-is-checked-against-the-names-the-filter-answered-with-its-address-a-report-from-the-store-a-live-count-from-copies-and-nothing-refused)). Each TLS connection the capture saw, over TCP to a public address that is not the gateway's, is in one class: `name-bound` (its hello's name is a name the filter answered with that address in the day before it, the question or any name of the answer's CNAME chain); `to an address answered for another name` (the address was answered in that day, only for other names); `to an address never answered` (what the DNS gate counts); `without a name` (`tls_noname`); `ECH` (the test of the ECH red line, row 9 of [red lines](#red-lines)); and `not assessed (the answers do not reach back a day)` for a connection that is not name-bound and whose day before reaches past the table's coverage (`meta.answer_ip_since`). The day is the gate's, `TTL = 86400` in src/tvgw/dnsgate.py, whatever the answer's own lifetime; a hello may come at most `SLACK = 1.0` second before AdGuard's time for its answer (src/tvgw/namebound.py). A class with no connection is left out of the line, `name-bound` never.

Two tables follow when they have rows, up to 10 each (`SAMPLES`), by name, address and port, most first: `to an address answered for another name`, with `answered for` (the names, up to three, then `+N`) and `first`; and `to an address never answered`. Their `note` says what explains a row: `same site` (one of the names it was answered for shares the hello's registrable domain), `name blocked` or `name answered elsewhere` (the hello's own name was blocked, or answered with other addresses, in the day before), `given this address <N> h before` (an older answer gave this name this address: a cache past the gate's day; a persisted report, which keeps no time of a connection, says `given this address before`), and `must-allow` (a name the profile keeps reachable).

`bytes up <size>, named by their hello <a>%, by the answers of one service <b>%, at addresses shared by services <c>%, unnamed <d>%, not assessed <e>%` splits the window's bytes up of connections to public addresses. A connection without a hello is named by the newest question answered with its address in the day before it began, only when every question answered with that address there sits under one registrable domain (`SHARED_FROM = 2`); such a name appears in this section alone, never in By category, Top upload, the upload budget or the analyst's pack (`name_flows()`).

`DoH-shaped` lists, up to 10, the connections to TCP 443 longer than `DOH_SECONDS = 600`, with more than `DOH_PACKETS = 500` packets each way, averaging under `DOH_BYTES = 300` bytes a packet each way: `name` (its hello's, or `(by its answers)`), `address`, `min`, `packets up/down`, `per packet` and `name blocked` when that name's lookups were blocked in the window. The DoH wall resets port 443 to every listed resolver address, so these reached addresses the list does not hold.

The interactive brief (`tvgw brief`) shows each sample's first time; a persisted report (`tvgw report`, the daily files) carries no time of a connection, only the names and counts (`TIMES` in src/tvgw/namebound.py).

With `NAME_BINDING=count`, a last line gives the live count of the same classes from the window's series (`nametap.window()`): `live count (stage 2, from the firewall's copies as they happened): N TLS connections: ...; A DNS answers read, R not read, copies lost L times, U other copies not read`. Its connections not assessed carry their own reasons, not the store's: `its memory short of a day` (its first read of the query log, or an address no live copy showed in its first 15 minutes), `after a copy lost or an answer not read` (the hour after one, `LOSS_PROTECT`), and `an address of too many names` (src/tvgw/nametap.py). The section is count-only and never a red line; a failure to compute it is a `report warning:` and the rest of the brief prints.

### Rules the gateway added on its own

When a machine rule was added or decided in the window, when a rule is on probation untested, or when a block waits its turn. One row per rule: the rule, when it was added, its state (`on probation` until it is decided, `on probation, canary armed` while its canary waits for the TV to be watched, then `passed` or `reverted`; `on probation, untested` for a trial that ran out of days without TV hours with demand, listed every day until the owner decides), and why, cut to 70 characters: the decision's reason, or else the second model's. Waiting blocks follow as `queued`, with when they were queued. The heading names `tvgw undo`, which takes the newest out. The watches that judge these rules are in [the analyst and autonomy](../how-it-works/analyst-and-autonomy.md) and [design decision 20](../design-decisions.md#20-the-gateway-blocks-on-its-own-under-three-watches).

### List changes

(lists) When a list's own update changed what the TV gets ([lists change on their own](../how-it-works/adguard.md#lists-change-on-their-own)). `List changes (a list's own update; 14-day shape before the first block):`, then one row per name, columns `change`, `name`, `by`, `since`, `lookups`, `shape` and a mark:

- `newly blocks`: a list (`by list <filter_id>`, never the custom rules, which are 0) blocked the name for the first time in the window (`since`), and the TV had resolved it to an address in the 30 days before (`LIST_USED_BEFORE` in src/tvgw/queries.py; `lookups` counts those answers). `shape` is the TV's connections to the name, named by their TLS hello, in the 14 days before the block (`LIST_SHAPE_DAYS`): bytes down, connections and the median per connection. `CARRIED CONTENT` marks one over 2 MB down or a median over 16 KB, which is also a red line. Content rows first, then the most used, up to 30 (`list_newly_blocked()`).
- `newly allows`: a list blocked the name in the 30 days before the window, and the window answered it with an address and no rule at all, so neither the profile's exceptions nor the machine let it through (`list_newly_allowed()`). `since` is the first such answer and `shape` when a list last blocked it.

The name in each row came from the TV, through `clean()`. The JSON carries both lists under `list_changes`.

### List guard

(listguard) When a line of a subscribed list acted on one of the TV's own rules at some time of the window ([the list guard](../how-it-works/adguard.md#the-list-guard), [design decision 68](../design-decisions.md#68-a-lists-plain-exception-no-longer-lifts-the-profiles-red-line-blocks-the-lists-are-scanned-for-lines-that-act-on-the-tvs-rules-each-update-is-previewed-against-the-tvs-lookups-and-a-doh-list-refresh-that-drops-more-than-a-set-share-is-held-back)). `List guard (lines of the subscribed lists that act on the TV's own rules; scanned <time>):`, then one row per line and rule, columns `effect`, `list`, `line`, `the TV's rule` (`(yours)` for the owner's), `first seen` and, for a line no list carries any more, `gone <time>`:

- `can refuse`: a `$badfilter` that deletes a must-allow exception, an owner's allow or the URL filter's rewrite, an `@@...$dnsrewrite` that cancels that rewrite, or a `$dnsrewrite` of a must-allow name or a URL-filter name. A red line on the day it appears.
- `lifts it`: an exception that, on at least one name the block reaches, outranks every block of the TV's that holds that name (a plain one only plain blocks, one carrying `$important` any), or a `$badfilter` that deletes it. A red line on the day it appears.
- `held off`: a plain exception over a block the profile holds with `$important`, or over a plain block a wider held block still covers. AdGuard answers the block; the row says which names a list wanted through, which may be a list's fix for something a newer set needs.

An exception is judged on the A, HTTPS and SVCB lookups it is for, against what the TV's own rules answer each name today: a name the owner's allow or a must-allow exception already lets through gives no row. The rows come from `meta.list_guard` (`listguard.brief_view()`): every finding first seen before the window's end that a list still carries, or that went in it or after its start. The JSON carries them under `list_guard.findings`, those first seen in the window under `list_guard.new`.

### List update preview

(listguard) When a subscribed list's file changed in the window and a copy of the version before it was kept. `List update preview (the names the TV looked up in the 14 days before each update, judged against the list before and after it):`, then one row per name, columns `update` (when the hourly step saw the change, the list and how many names it judged), `change` (`newly blocks` or `newly allows`), `name`, `lookups` (in those 14 days), `rule` (the rule that blocks it now, or that blocked it before) and `CARRIED CONTENT` on a newly blocked name whose connections carried content in the 14 days before, by [List changes](#list-changes)' limits (the first `PREVIEW_SHAPES = 10` of each update, in src/tvgw/queries.py). `and <N> more` follows a direction cut at 50 names; `no change` an update that changed no verdict. Every other rule, the profile's, the owner's, the machine's and the other lists', is taken as it stands. A report: no red line. The JSON carries them under `list_guard.previews`.

### Periodic connections

When any. Up to 12 names the TV connects to on a timer, or addresses marked `(no TLS name)` when no hello named them, most regular first: category, connections, the median start-to-start interval (`every`), the jitter, the median payload per connection (`payload<=`) and the `ACR-like` mark. All the constants are in src/tvgw/queries.py:

- connections opened within `BURST_GAP = 5.0` seconds of an event's first start belong to that event, so a page load is one event, not a timer;
- the name needs at least `BEACON_MIN = 12` events in the window;
- the jitter, the median absolute deviation of the intervals divided by their median, must be under `PERIODIC_JITTER = 0.15`, which is 15%; random arrivals, a Poisson stream, sit near 0.5 and never pass;
- the median interval must fall within `PERIOD_RANGE = (10.0, 86400.0)`, from 10 seconds to a day;
- `ACR-like` marks a row whose name (its registrable domain, or the address's /24 when it has no TLS name) and one of whose ports are a cell red line 8 named as an ACR-shaped upload in the window. The timer itself marks nothing: LG's ACR client uploads every 14 to 15 s inside connections that open about once a minute, so its cadence never shows between connection starts.

A regular timer with small payloads under a name that is not the TV doing its job is how telemetry looks. It is a row to read, never a red line, and it never asks the analyst anything on its own.

### GFTS URL filter

Always. `status biz_code: requests` for the requests the URL filter's nginx logged in the window, by HTTP status and `biz_code`, with `(other)` for a URI that carries no `biz_code`. A 403 for a code the profile's `block_regex` names is the filter refusing a side channel; a 200 is a download that passed ([design decision 8](../design-decisions.md#8-a-url-filter-for-lgs-file-service-instead-of-a-dns-block)).

### Plain HTTP

When any. Up to 30 groups of unencrypted requests the TV made to the internet, read from the pcaps, by host, method and path without its query string (the path cut to 120 characters), with the count and the user agents, each cut to 60 characters. The vendor file service, which is the URL filter's hosts, and names that are not public, such as SSDP's, are left out.

### Unexpected ports

Always. `Unexpected ports: <PROTO>/<port> -> <address> xN, ...`, or `none`: the kernel-log lines of the firewall's unexpected-port rule, by protocol, port and address ([the firewall](../../deploy/nftables/README.md)). `none` is the goal, and two weeks of it is the evidence [design decision 17](../design-decisions.md#17-strict_ports-stays-off-until-two-clean-weeks) asks for before `STRICT_PORTS` changes.

### LAN probes

Always. `LAN probes (dropped): <address>:<port> xN, ...`, or `none`: TCP connection attempts from the TV, read from the pcaps, to an address no internet host answers from, other than the gateway: the home-LAN ranges, loopback, multicast and broadcast (`is_local_address()` in src/tvgw/names.py). A retransmitted SYN is the same attempt. The first 12 print, then `+N more`. The firewall dropped them, and this is the evidence that it had to.

### Unresolved flows

When any. Up to 20 TCP destinations, by address and port, that the TV reached in the window with no TLS hello to that address ever and no A answer naming it in the window or the 86400 seconds (one day) before. Only public addresses count, and the gateway is left out. Each is a hardcoded address or a DNS bypass. The section is stricter than the `Unresolved` category, which only means that no hello named the connection.

### Firmware

One block per firmware reading in the window whose version differs from the reading before it (`firmware_changes()` in src/tvgw/queries.py): the first firmware reading a store holds has nothing to differ from, so it is no update, and the TV settings section lists it instead. (W12) The release the TV reports in its `hello` reply (`webos.release`) counts the same way, for a TV whose software call answers 401 (webOS 26 with the unsigned manifest): its block reads `Firmware webOS 11.2.0 seen ...`, and a reading in which both change is one block, named by the firmware. Each block reads `Firmware <version> seen <time>; new names from the hour before to 72 h after:`, then the names first seen from 3600 seconds before the reading to 72 hours after it, or `(none yet)`. The hourly reading sees an update made since the reading before, so the new firmware's first names fall in the hour before it. New endpoints arrive with updates ([design decision 4](../design-decisions.md#4-no-rooting-of-the-tv)).

### DNS oddities

When any. Names outside the expected categories that look like data rather than names. All the constants are in src/tvgw/queries.py:

- `long name`: a name over `LONG_NAME = 100` characters;
- `random label`: a label of at least 16 characters (`RANDOM_LABEL = (16, 3.6)`) that is all hexadecimal with a digit, or that carries at least 3.6 bits of entropy per character;
- `fan-out`: a registrable domain with more than `FANOUT = 200` distinct names per day of the window.

Tunnelled data and tracking identifiers look like this.

### TV

Always. `TV:` and the hourly power readings collapsed into runs, as in `08:20=unreachable, 09:19=Active`. (W12) When the readings have named the TV, the line carries it in parentheses, `TV (OLED55CXPUA, webOS 5 (5.6.2), firmware 04.64.00):` (`tv_card`: the last `model`, `webos.generation`, `webos.release` and `firmware` values). In a window longer than 90000 seconds (25 hours) the times carry the date, as in `10-26 08:20`. `unreachable` means the TV did not answer and `unknown` that it answered without a power state. `no readings` means the window has none, which is every day on a profile without a LAN-API reader.

### App in front

Only when the store holds a live record of the TV (`tv_events` has a row), so a gateway that never set `LIVE_READING=on` prints nothing here, and the plain brief then gains one line pointing at `tvgw receipt`. `App in front (which app was in front when each connection started; exact times where the TV reported them, else the readings an hour apart that saw it):`, then one line for each of the first `BRIEF_MAX = 8` sessions (src/tvgw/receipt.py): for an exact session the times, the app, how long and `(exact)`; for one from the readings the two reading times and `(to the hour)`, never a duration; then the connections that started under it and the bytes down, `new for it:` with up to three sites, `no name new for it`, or `too few days to call anything new`, and the count of advertising or measurement names reached. `still settling` marks a session whose connections are still being logged. The last line names the command that prints each session's receipt. What a session is and what "new" means are in [the app in front](../how-it-works/app-in-front.md).

### Did it work

(did it work) On a window with an app start that may have failed ([the app in front](../how-it-works/app-in-front.md#did-it-work), [design decision 72](../design-decisions.md#72-did-it-work-a-failed-app-start-is-read-from-the-tvs-own-account-and-joined-with-what-was-refused-in-its-minutes-a-wall-on-probation-asks-one-question-what-is-counting-since-when-and-when-its-two-weeks-end)), after App in front: `Did it work (app starts that may have failed; a report, nothing changes on its own):`. In a persisted report, one line of counts that names no app, no time and no name, as the plain brief's `Apps:` line says it. In `tvgw brief`, run by a person, one line for each, as `tvgw receipt` prints it: the app, when, how many times and how long, how much came down, and the first likely cause with the command that says why it was refused, or that the gateway refused nothing then. A day without one prints nothing.

### TV settings

When any. Each setting first read or changed in the window, with the time of the reading: `option.livePlus` (Live Plus) and the other keys the TV's LAN API reports. A read error is not a value and is not stored. Red line 2 reads the last Live Plus reading before the window's end, not this list.

### Rule changes

When any. The rules added or removed in the window: the kind (`adguard`, `gfts-block` or `block4`), the rule, when it was added and when it was removed. Ingest reads the rule history each run from AdGuard's `user_rules`, the nginx regex and `block4.txt`, so a rule appears here in the hour ingest first or last saw it. (pause) Each pause of the shared tracker lists that began or ended in the window is a row of kind `pause`, from the change ledger's `owner_pause` lines: `shared blocklists paused (10 min, ended by its timer)`, with its start and end, or `(10 min asked; no end recorded yet)` before the ledger holds its end ([pausing the shared lists](../how-it-works/adguard.md#pausing-the-shared-lists)). A lookup answered while a pause had the lists off is left out of [List changes](#list-changes): the list blocking it again afterwards is no update of the list.

### Rule use

(rule use) Weekly reports only, last ([design decision 82](../design-decisions.md#82-each-rule-and-list-is-counted-from-the-store-an-allow-unused-for-30-days-is-named-with-the-command-that-removes-it-never-removed)). `Rule use (what each list and rule refused this week; tvgw lists and tvgw rules --local say more; nothing is removed on its own):`, then:

- one line for each of the owner's allows that let nothing through in the 30 days before the week's end (`STALE_DAYS` in src/tvgw/rulestats.py), in force for all of them: `Your allow of <name> let nothing through in 30 days. If no app needs it any more, remove it: sudo tvgw unallow <name>`. Without one, `No allow is called unused yet:` and why, when the record does not cover the 30 days, or `Each of your allows let something through in the last 30 days.` when each did. Nothing when there are no allows;
- the refusals by list of `tvgw lists` over the week: `From <start> to <end> (7 days), the filter refused N lookups of the TV's M.`, then one sentence for each list AdGuard's settings switch on, then for the profile's own rules, the owner's and the gateway's own, each with its five most refused names and their companies, or `refused nothing the TV asked for`. How each refusal is given to a row is in [what each rule and list did](../how-it-works/adguard.md#what-each-rule-and-list-did).

Computed by `cli.cmd_report` from the store, `LOCAL_RULES`, `AUTO_RULES` and AdGuard's settings file, as root in `tvgw-analyze`. When it cannot be computed, a `report warning:` line takes its place. The names came from the TV, through `clean()`.

## JSON output

`--json` on `tvgw brief` and `tvgw report` prints the dict `window_report()` built, as `json.dumps(o, indent=1)`: the same data the text renders, before any formatting. `tvgw-analyze` writes it beside each text report. `tvgw report --day DAY --json`, which writes the daily JSON, adds the key `plain`, the plain brief's lines; `tvgw brief --json` does not. It differs from the text in four ways:

- Times are epoch seconds, except `tvstate[].time`, which is the formatted local time the TV line uses.
- Bytes are integers, not `cli.hb()` text.
- Lists are whole where the text shortens them: every LAN probe, every TV reading, and the firewall counters by rule comment rather than by label.
- Some keys reach the text only through a red line or not at all, such as `must_allow_blocked`, `acr`, `acr_upload`, `acr_port`, `ech` and `autonomous.pending`.

The JSON is not minimized. It holds the LAN probe targets and the TV's settings, so treat a JSON report as private as the store. The analyst's evidence pack is built from the same report and minimized: [the analyst and autonomy](../how-it-works/analyst-and-autonomy.md).

The keys, in the order `window_report()` adds them:

| Key | Holds |
|---|---|
| `day` | The day; `tvgw brief` and `report --day` only, as the first key. |
| `label` | The window's name on the first line. |
| `since`, `until`, `generated` | The window's bounds and when the report was built. |
| `coverage` | `last_run`, `warnings`, `sources` (per source `rows`, `last_read`, `assessed`), `not_assessed` and `adguard_version`. |
| `categories` | The By category rows. |
| `plain_http` | The Plain HTTP groups: `host`, `method`, `path`, `requests`, `agents`. |
| `dns_bypass` | DNS sent to other resolvers: `dst`, `flows`, `pkts`. |
| `dns` | The header's `lookups`, `blocked` and `names`. |
| `flows` | The header's `conns`, `bytes_up` and `bytes_down`. |
| `new_hosts` | New hosts, with `new_domain`. |
| `blocked_retries` | Blocked and still retried. |
| `blocked_reached` | Blocked names still reached over TLS: `hellos`, `blocked`, `allowed`. |
| `allowed_unexpected` | Allowed, outside the expected categories. |
| `top_upload` | Top upload, with `pkts_up` for the payload bound. |
| `beacons` | Periodic connections, with `period`, `jitter`, `payload`, `dports`, `first`, `last` and `acr_like`. |
| `acr_upload` | The ACR-shaped upload cells behind red line 8: `key`, `named`, `dport`, `bucket` (`day` or `hour`), `start`, `day`, `conns`, `payload_up`, `payload_down`, `ratio` (`null` when nothing went down) and `hours`. |
| `gfts` | GFTS URL filter: `status`, `biz_code`, `requests`, `bytes`. |
| `oddports` | Unexpected ports. |
| `lan_probes` | Every LAN probe. |
| `dns_anomalies` | DNS oddities: `kind`, `name`, `lookups`, `blocked`, `detail`. |
| `must_allow_blocked` | The names behind red line 1. |
| `clock` | Clock hosts: `lookups`, `blocked`, `first`, `hosts`. |
| `ntp` | (ntp) Clock servers: `counted` (a snapshot in the window listed the set), `checked` (`tvgw verify` recorded a run in it), `requests`, `placed` (what the stored addresses account for), `unplaced`, `full`, `addresses`, and `servers`, every stored address the TV sent NTP to in the window, the most used first, each with `dst`, `requests`, up to 5 `names` and `names_n`, how many names its answers gave. |
| `firewall` | `runs`, `failed`, `last_failure_t`, `last_failures`, `activity` (a list of `rule` and `packets` per counter comment, the gate's floored at its samples) and `expected`. |
| `capture_counters` | (capture) The headers capture's counters, `rule` and `packets`: what the firewall handed to NFLOG with `CAPTURE_MODE=headers` ([the capture](../how-it-works/capture.md)). A measure of the capture, so it is not in `firewall.activity` or the analyst's pack. Empty in full mode. |
| `acr_port` | (acr) The adtech port wall behind red line 8's second form: `attempts` (the counter's increase, floored at the samples), `samples`, `ports`, `names`, `unnamed` (sampled addresses no answer named) and up to 5 `examples` by address and port, each with `n`, `first`, `last` and its `names`. |
| `unresolved` | Unresolved flows. |
| `ptr` | Private reverse lookups: `lookups`, `names`. |
| `firmware_changes` | Firmware: `t`, `firmware`, `new_hosts`; (W12) `source` (`firmware` or `webos.release`) and, when both changed in one reading, `release`. |
| `standby` | While off or asleep: `off_hours` (the time the off intervals span), `lookups`, `conns`, `bytes_up`; (activity) `streaming_left_out_hours`, only when calibrated streaming intervals were left out. |
| `standby_names` | (tripwire) What the TV reached in those hours, up to 5: `name`, `lookups`, `conns`; empty when the line counts nothing. Not in the analyst's pack. |
| `standby_notice` | (tripwire) `null` when the line counts nothing; else `port` (`active`, `quiet` or `unsampled`), `days_running` (on a calendar day, up to 4) and `new_names`. Not in the analyst's pack. |
| `tvstate` | Every reading: `time`, `power`, `app`. |
| `settings_changes` | TV settings: `t`, `key`, `value`. |
| `acr` | The last Live Plus reading before the window's end, `key`, `value` and `t`, or `null`. |
| `tv_card` | (W12) The TV as its readings name it: `model`, `generation`, `release`, `firmware`, each when read. |
| `pairing` | (W12) `state` (`ok` or `refused`) and `t` from the key store's record as the ingest copies it, or `null`. |
| `standby_features` | (W12) The standby switches last read on: `key`, `label`, `value`, `t`. |
| `agreements_pending` | (W12) The agreements the TV marks updated and not accepted: `doc`, `name`, `t`. |
| `tv_country` | (W12) `reported`, `code`, `t`, `missing` (the must-allow hosts for that country the profile does not name) and `allow` (the command), or `null`. |
| `rule_changes` | Rule changes: `kind`, `text`, `added`, `removed`; (pause) a pause is kind `pause`, `removed` its end or null. |
| `pauses` | (pause) The pauses of the shared lists that overlap the window: `start`, `end` (null before the ledger holds it), `until` (the planned end), `minutes` and `ended` (how: `timer`, `early`, `fallback`). |
| `ech` | `count`, `first` and `outer_names` behind red line 9, and `grease`, the hellos with the extension whose name the TV looked up. |
| `autonomous` | `blocked` and `decided`, the machine-rule rows, and `pending`. |
| `gate` | `new_connections` (floored at the samples), `examples` for DNS-gated egress, each with `dst`, `dport`, `n`, `first`, `last`, `name` and `late`, the samples counted under `just looked up`, and `unexplained`, the samples neither late nor explained by an answer of the week before, with `dst`, `dport`, `n`, `first`, `last` and `name`. (inpath) `inpath`, present only when the window holds the second count: `new_connections`, `offered`, `filler` (`received`, `held`, `known`, `late`, `failed`, `unparsed`, `kernel_passed`) and `examples`, shaped as the first. |
| `upload_budget` | (budget) The upload budget: `ceiling` (bytes net in a destination-hour), `source` (`fixed`, `owner` or `floor`), `fixed` (the stored derivation: `ceiling`, `largest`, `key`, `hour`, `at_cap`, `since`, `until`, `days`, `times`, `floor`, `cap`, `acr_days`, `set_t`, `rule`, `measure`, `profile`, `tv`, and `previous` after a rederive) or `null`, `pending` (`due`, `since`, `why`, `after`, `uncovered` as they apply, while the ingest has not set it) or `null`, `events`, the destination-hours whose net is over the ceiling, each with `key`, `hour`, `net_up`, `payload_up` (the gross bound), `conns`, `ports` and `named`, `late`, the same for the late hours with `late_net`, and on a calendar day with any, `days_running` and `new_keys`. `null` when it could not be computed, with a report warning. Not in the analyst's pack. |
| `uplink` | (uplink quality) [Uplink](#uplink): `ledger` (whether `LEDGER=on`), `interface` (`WAN_IF`), `kind` (`wireless`, `wired` or `null`), `samples` (in the window), `use_known`, `in_use_minutes`, `signal_min`, `signal_median`, `weak_minutes`, `rx_min_mbps`, `tx_failed`, `wan_drops`, `tv_drops`, `tv_busiest_mbps`, `peak_mbps`, `peak_link_mbps`, `peak_share` and `peak_minutes` (the interval in which the TV used the most of the link, and its length), `wired_mbps` (a cable's speed, read when the report is made, for a window that ended at most a day before), `findings` and `verdict` (`no samples` with none). `null` when it could not be computed, with a report warning. Not in the analyst's pack. |
| `threats` | (threats) [Known-bad names](#known-bad-names) and [newly registered names](#newly-registered-names): `hits`, one per name and list over the window, each with `name`, `list` (`tif` or `nrd`), `entry`, `source`, `copy`, `band` (`1-7`, `8-14` or `null`), `lookups`, `answered` (with a public address), `first`, `last` and `doubt` (`must-allow`, `expected:<category>`, `apex:<zone>`, `allow-rule`, `familiar:<days>` or `null`); `days`, the window's local days; `matched`, those matched; `copies`, the copies the newest of them was matched against, each with `list`, `file`, `copy`, `names` and `source`; and `stale`. `null` on a gateway that never matched and has no row, or when it could not be computed, with a report warning. Its red lines are not in the analyst's pack. |
| `list_guard` | (listguard) Present once the hourly step has scanned: `scanned`, `lists` (`id`, `name`, `state`, `exceptions`, `unread`, `since`), `findings` and `new` (each `kind`, `list`, `url`, `line`, `target`, `source`, `first`, `last` and, once gone, `gone`), and `previews` (each `t`, `id`, `list`, `url`, `names`, `newly_blocked` and `newly_allowed`, whose rows carry `name`, `lookups`, `rule`, `by` and, for the first ten newly blocked, `conns`, `down`, `median_down` and `content`, then `more_blocked`, `more_allowed`). |
| `doh_hold` | (listguard) Present when a DoH list refresh was held back in the window: `since`, `t`, `accepted`, `in_force`, `fetched`, `dropped`, `max` and `cleared`. |
| `admission` | (admit) Present when the admission check wrote a row in the window: `refused` and `unjudged`, the changes of each outcome, and `first`, the first line it wrote. Not in the analyst's pack. |
| `failed_starts` | (did it work) `starts`, `with_cause` (with a cause that counts for it in its minutes) and `hourly` (from the hourly readings); `lines`, one sentence each with the app, the time and the name, only in `tvgw brief`'s own report, never in a persisted one. `null` when it could not be computed, with a report warning. Not in the analyst's pack. |
| `counting` | (counting) One row per mechanism of [Counting](#counting): `key`, `label`, `plain`, `setting`, `state`, `since`, `last` and `ends` (dates, `YYYY-MM-DD`, never a time of day), and, once reached, `days_past_end`, `clean`, `found` and `said`; `note` for a budget waiting. `null` when it could not be computed, with a report warning. Not in the analyst's pack. |
| `updates` | (updates) From the store's meta alone: `runs`, the runs of the installs in the window as `meta.update_runs` holds them ([the data model](data-model.md)); `previous`, the last run before the window, or `null`; `running`, the version of the tvgw that wrote the report; `latest` and `latest_seen_t`, what the weekly check found and when it first saw it; `security` and `security_since`, the system's security updates waiting and since when the oldest of them has waited ([design decision 109](../design-decisions.md#109-a-restart-after-an-automatic-update-comes-only-on-proof-a-new-tvgw-is-put-back-whatever-ends-its-check-and-the-store-goes-back-with-it)). `null` when it could not be read, with a report warning. Not in the analyst's pack. |
| `red_lines` | The red lines, as strings. |
| `week`, `by_day` | Weekly reports only: the week and the By day rows. |
| `rule_use` | (rule use) Weekly reports only, as the last key, added by `cli.cmd_report`: `allows`, `allows_used`, `stale_allows` (each `name`, `line`, `remove`), `stale_not_judged` (why no allow is judged, or `null`) and `lists`, the JSON of `tvgw lists` over the week (`since`, `until`, `lookups`, `refused`, `named`, `rows`, each with `source`, `label`, `refused`, `names` and `top`, and for a list `id` and `sentinel`, and `notes`). `null`, with a report warning, when it could not be computed. Not in the analyst's pack. |
| `plain` | (plain) `tvgw report --day` only, as the last key: [the plain brief](#the-plain-brief), one string per line. |
