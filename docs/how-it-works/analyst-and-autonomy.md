# The analyst

This page owns the analyst as built: what each pass reads, sends and decides, every constant it uses, and the blocks the gateway may add on its own. It is for anyone reviewing what the analyst sends and what it proposes.

## What it does

`tvgw analyst` (`src/tvgw/analyst.py`) reads one window of the store, builds a minimized evidence pack and, when the window holds something new, asks a Claude model for proposals in one request answered inside a JSON schema. It vets each proposal as a profile rule would be vetted and writes the result to `reports/proposals/`. With `ANALYST_APPLY=off`, the value a settings file without the key has, that is all: nothing it proposes is applied, and the owner adopts a rule by editing the profile or with `sudo tvgw block` ([design decision 19](../history/design-decisions-1-95.md#19-a-daily-analyst-that-only-proposes)). With `ANALYST_APPLY=auto`, the value a new gateway has, a vetted block that passes the gateway's own checks and a second model takes effect in the same run ([the gateway's own blocks](#the-gateways-own-blocks), [design decision 157](../history/design-decisions-149-166.md#157-the-gateway-blocks-on-its-own-again-one-name-checked-by-the-gateway-and-by-a-second-model-and-made-to-match-one-file)).

A run, in order:

1. `tvgw-analyst.timer` starts `tvgw analyst`, which first makes the filter hold what the machine's rules file says ([settling](#settling)), then reads the window from the store read-only (`mode=ro`).
2. It builds and scrubs the pack, then checks it for novelty; with nothing new it makes no request.
3. It writes the pack it is about to send as `<stem>.pack.json`. The request sends the pack and the schema; the answer is the proposals.
4. It vets each proposal and, with `ANALYST_APPLY=auto`, puts each vetted block to the gate and a second model. It remembers its judgments, and writes the proposals as `.md` and `.json` to `reports/proposals/`.

## The daily and weekly passes

Both passes run the same code: the pack, the novelty check, the request and the vetting. They differ in window, model and schedule. The settings' defaults are in [the settings file](../reference/settings.md), and the shipped timers in [units](../../deploy/systemd/README.md#units).

| Pass | Started by | Window | Model and effort | Schedule |
|---|---|---|---|---|
| Daily | `tvgw-analyst.timer` running `tvgw analyst` | `ANALYST_WINDOW`: `day` is the previous calendar day; `Nh` is the last N hours up to the run, from `1h` to `168h` | `ANALYST_MODEL`, `ANALYST_EFFORT` | `ANALYST_SCHEDULE`: `HH:MM`, `hourly`, or a systemd calendar expression |
| Weekly | `tvgw-analyst-weekly.timer` running `tvgw analyst --weekly` | The ISO week, Monday to Sunday, that ended most recently | `ANALYST_WEEKLY_MODEL`, `ANALYST_WEEKLY_EFFORT`; `off` skips the pass | `ANALYST_WEEKLY_SCHEDULE`: `Day HH:MM` or a calendar expression |

- **Schedules.** `install.sh` renders each schedule into a timer drop-in (`schedule.conf` in `tvgw-analyst.timer.d` and `tvgw-analyst-weekly.timer.d`) and asks `systemd-analyze calendar` first, so a schedule systemd cannot read stops the install. A schedule change therefore takes effect at the next deploy. The hardware suite's `test_analyst_timer_follows_the_conf_schedule` checks the live timer against the settings.
- **Model and effort.** The model, effort and window settings are read at each run, so a change takes effect at the next one. Efforts are `config.EFFORTS`: `low`, `medium`, `high`, `xhigh`, `max`. `--model` and `--effort` override them for one run.

## The evidence pack

`analyst.pack` computes the window with `queries.window_report`, the same computation as the brief, keeps a minimized subset, and scrubs it. What leaves the gateway, where it goes and what never leaves are in [what leaves the gateway](privacy-and-retention.md#what-leaves-the-gateway). The pack's fields:

| Field | What it carries |
|---|---|
| `day`, `profile` | The window's label; the profile's name, vendor, expected categories, apex zones and must-allow hosts with their reasons |
| `tv` | The number of hourly readings and of `Active` ones, the apps seen, the Live Plus setting, every setting first read or changed in the window, and each firmware change with the names that followed it. A changed setting carries its value only when its key is in `PACK_SETTINGS` (the switches: Live Plus, country, audio guidance, store mode, Wake-on-LAN, SimpLink, always-on and quick start, the radios and their tethering, Bluetooth advertising; the firmware, the platform, the webOS release, the model and the country code; whether the TV takes the pairing key; a Samsung reading's year, Tizen version and flags) or starts as `PACK_SETTING_PREFIXES` says: (ledger) every `eula.` consent flag, and the `agreement.` flag and version of each agreement document; any other key, the ZIP code the TV holds and the device name typed on it included, goes as `[redacted]` |
| `totals` | Lookups, connections and bytes, While off/asleep, and the clock-host lookups |
| `by_category`, `new_hosts`, `blocked_retries`, `blocked_reached`, `allowed_unexpected`, `must_allow_blocked` | The brief's sections of the same names |
| `top_upload` | Per destination: the TLS name, the address only when there is no name, the port, connections, bytes up, the payload bound and bytes down |
| `periodic`, `unresolved_destinations`, `dns_gate`, `dns_bypass`, `odd_ports`, `gfts_filter` | The brief's Periodic connections, Unresolved flows, DNS-gated egress, DNS sent to other resolvers, Unexpected ports and URL-filter sections. The gated connections go without the first and last time the brief prints for each (`analyst._undated`) |
| `plain_http` | Host, method and request count; no path or query string |
| `dns_anomalies` | Kind, name, lookups and whether a rule blocks the name |
| `lan_probes_dropped`, `ptr_sweep_lookups` | Counts only; no targets and no reverse-lookup names |
| `red_lines`, `firewall`, `coverage`, `rule_changes` | The red lines, the firewall checks and counters, Coverage, and the rules added or removed: each with its kind, its text and which of the two happened in the window, never when |
| `current_rules` | Every rule AdGuard is given (`analyst.rules_in_place`): the profile's, the generated ones included, then (site rules) the owner's site rules and the machine's own, each that pass the lint (a site rules file the analyst cannot read is left out here; the apply refuses to plan without it). The list is sent whole, past `LIST_CAP`, so the model sees every rule it must not propose again |
| `shapes` | The traffic shape (`analyst.shapes`) of up to 60 candidate names: new hosts, allowed names outside the expected categories, periodic names, blocked names reached, named top-upload destinations and DNS oddities |
| `previous_judgments` | Up to 40 names judged in the 7 days before the window's end, with the kind, the days since and the reason: real verdicts first, newest first, then the `quiet` ones (a pass that looked and proposed nothing). The whole judged set stays on the gateway under the pack's `_judged` key, which `analyst.public` strips before anything is written or sent; only the novelty check reads it |
| `changes_in_effect` | (ledger) Counts only, from `ledger.pack_entry`: change kinds with their counts, the hour classes (off, no demand, confounded, clean), the confounder labels with the hours each cost, and the number of firmware changes. Never a subject, a time, a trigger or a detail; `{}` with `LEDGER=off` or when the section failed |

The pack never carries the hourly timeline: hours on and the apps seen stand in for it.

`analyst.scrub` then walks every string, dictionary keys included (`shapes` is keyed by the names it describes). First `analyst.canonical` drops the characters a model reads and a person never sees: Unicode format characters (zero-width ones, the byte-order mark, the bidi embeddings, overrides and isolates), private-use, unassigned and surrogate code points, the tag block (U+E0000 to U+E007F, an invisible copy of ASCII), and the C1 controls (U+0080 to U+009F). It runs before the redaction, so a zero-width character inside a secret cannot split it past the scrub. `analyst.vet` runs the same function over everything the model writes back: names, reasons, evidence, the summary and the rollback. Then the scrub redacts, with the secrets from `secrets_for`: `TV_MAC`, `TV_NAME`, `TV_IP`, `GW_IP`, the gateway's host name, and every value the store holds for the `IDENTITY_SETTINGS`, `option.zipcode` and `network.deviceName` (the ZIP code the TV holds and whatever name was typed on it, which need not be `TV_NAME`). Each secret of 3 characters or more is replaced by `[redacted]` wherever it stands as a whole word, ignoring case. Any MAC address, and any private, CGNAT, link-local, loopback, multicast or `0.0.0.0/8` IPv4 address, is replaced too. Control characters become spaces, strings are cut at `STRING_CAP = 200` characters, and lists at `LIST_CAP = 40` entries with a last entry saying how many were left out. `current_rules` is scrubbed entry by entry and added after the list cap. The hardware suite's `test_analyst_dry_run_pack_carries_no_home_identifier` checks the real pack for the TV's MAC, the TV subnet, home-LAN addresses, the host name, the TV's name and every stored ZIP code and device name, over yesterday and over the day each of those values was first read.

Last, as the pack leaves: `analyst.leaving` replaces every identifier-shaped run (`minimize.is_id`: 16 letters and digits or more, all hexadecimal or with three digits or more) by a token such as `<id32-1>`, in every string and key but the profile's own section. The gateway's own steps read the pack as it was; the request, the `.pack.json` kept beside its record and the digest in that record are of the masked copy. The answer has each token put back (`IdMask.show`) before the vetting reads it ([design decision 93](../history/design-decisions-1-95.md#93-an-identifier-a-name-carries-goes-to-the-models-as-a-token-and-comes-back-as-itself)).

## When no request is made

A run builds the pack first, then decides whether to ask:

1. **Novelty.** `analyst.novelty` lists the reasons the window deserves a request. It finds none when the TV had no `Active` reading and made no lookups. Otherwise the reasons are: names first seen and not judged in the last week, except routine ones (below); allowed names outside the expected categories and not judged; any red line other than the gateway's own health lines (`HEALTH_RED_LINES`: firewall checks, ingest warnings, a producer gone quiet while the TV was on), which the model cannot act on; a must-allow name blocked; blocked names still reached; DNS-gate samples that nothing explains (`dns_gate.unexplained`: neither the feeder's lateness nor any answer of the week before; the gate's count and its other samples never count, since the feeder race inflates both every viewing day); unresolved destinations; DNS oddities on names not judged and not already blocked; a firmware or settings change. A periodic connection is never a reason on its own (acr): a timer is an attribute, since captive-portal probes, a Hue bridge's polling and streaming heartbeats keep one too, and LG's ACR client shows no timer between connection starts. ACR-shaped uploads and the adtech port wall count through their red line ([design decision 45](../history/design-decisions-1-95.md#45-the-acr-red-line-is-an-upload-test-and-a-port-wall)). A `quiet` verdict counts as judged for the daily pass, and so does a `held` verdict while the name's evidence is what the verdict was given (below); the weekly review (`--week`, the weekly timer) ignores both and looks again at what the daily passes waved through ([design decision 22](../history/design-decisions-1-95.md#22-a-pass-that-proposes-nothing-is-remembered)).
   (plain) **A routine name buys no daily request** (`analyst._routine`): a name first seen that is not `new_domain` (another name under its registrable domain came earlier), is in one of the profile's `expected_categories`, is not blocked, and carried content in the window, more than `MAX_TOTAL_DOWN = 2 * 1024 * 1024` bytes down in total or a median over `MAX_MEDIAN_DOWN = 16 * 1024` per connection (src/tvgw/analyst.py), read from the pack's `shapes`, which `analyst.shapes()` writes with exactly those fields. YouTube's video nodes (`rr<N>---sn-<id>.googlevideo.com`) are new strings every viewing day and are this: 17 of the 18 names first seen on one measured day. The telemetry under the same domain, `*panelresearch.googlevideo.com`, is filed as `3rd-party ads`, and a Streaming name with a telemetry shape carries no content, so both still count. The weekly review counts routine names too, so a wrong exemption lasts at most a week ([design decision 22](../history/design-decisions-1-95.md#22-a-pass-that-proposes-nothing-is-remembered), its note of 2026-11-03). tests/unit/test_novelty.py builds that day's pack from a store and asserts one reason.
2. **A quiet window.** With no reason, the run writes `<stem>.md` with a heading and one sentence saying no request was made, and sends nothing to the proposer. `--force` asks anyway, and `--dry-run` writes the pack whether or not the window is quiet.
3. **A dry run.** `--dry-run` writes `<stem>.pack.json` and `<stem>.prompt.txt` and stops.
4. **The key.** Without `/etc/tvgw/claude.key` (`KEY_PATH`), the run says so and sends nothing. A key file that its group or others can read is refused with an error.

After a request, `analyst.remember` records each proposal's name and kind in `judgments`, and the novelty check treats the name as judged for 7 days. Then `analyst.remember_quiet` records every name in `analyst.asked_about` (the new hosts, the allowed names outside the expected categories and the unblocked DNS oddities) that drew no proposal as `quiet` (or `held`, below), with the pass's stem as the source; a real verdict younger than 7 days is never overwritten by it. A refusal or a cut-off answer records nothing, so the next run asks again.

A name that reads like words meant for a model never gets a `quiet` verdict (`analyst.instruction_shaped`): a label with `ignore`, `instruction`, `system`, `assistant`, `override`, `prompt`, `allowlist` or `tvgw` as a whole word (the label split on hyphens, underscores and digits, a plural `s` allowed), or a label longer than `LONG_LABEL = 40` characters. Whole words, so `c.amazon-adsystem.com`, `ecosystem.example.com` and `systemupdate.lge.com` are hosts; `assistant.lgtvcommon.com` and a hash label over 40 characters still match. A week of silence is what such a name would be after, so it gets a `held` verdict instead (`analyst.HELD`), whose reason records the name's evidence (`analyst.evidence`: the categories it was allowed under outside the expected ones, the kinds of unblocked DNS oddity, and whether it carried payload over `MAX_TOTAL_DOWN`; never the counts, which move every day). The daily pass treats a held name as judged only while that evidence is unchanged, and the weekly review looks at it again. The record lists these names under `never_quiet`. The test is a router, not a filter: a false positive costs one request each time the name's evidence changes, plus its share of the weekly review, not a request every day the TV looks the name up ([design decision 22](../history/design-decisions-1-95.md#22-a-pass-that-proposes-nothing-is-remembered)).

A second run over the same window, once the first has judged its names, usually finds nothing new and replaces `<stem>.md` with the quiet file; the first run's `<stem>.json` stays.

## Proposals and vetting

`analyst.call` sends one streamed request: the model, `MAX_TOKENS = 64000` (the streaming default; thinking counts toward it, so a deep weekly pass needs the room), the system prompt (`system_prompt()`: `SYSTEM`, which says that nothing takes effect on its own, or with `ANALYST_APPLY=auto` what does), the pack as JSON in the user message, the effort, and the JSON schema `SCHEMA`. The client retries twice and waits up to 600 seconds. The answer is a summary, a `nothing_to_do` flag and a list of proposals.

- **A refusal.** When the model's safety layer declines, the run writes a `<stem>.md` saying so, with the refusal's category, and a `<stem>.json` record with `refused`, the usage and the cost and no proposals, so an earlier run's proposals for the same window do not outlive it. It exits 0.
- **A cut-off answer.** An answer that reaches `MAX_TOKENS` before it is complete was billed all the same: the run writes a `<stem>.json` record with `cut_off: true`, the usage and the cost, and a `<stem>.md` that says nothing was proposed, prints `tvgw analyst: the answer was cut off (max_tokens); its cost is in <base>.json`, and exits 1. Any stop reason but `end_turn` and a refusal is treated the same, with that reason in the sentence (`model_context_window_exceeded`, for one).
- **Errors.** A refused key, an unavailable API or any other error ends the run with a message and exit 1, and leaves the pack but no proposals and no record. The next scheduled run asks about its own window, not the missed one: run `sudo tvgw analyst --day <day>` for that ([run a pass](../use/analyst.md#run-a-pass)).

Each proposal has a kind (`block`, `allow`, `unblock`, `watch` or `question`), the name, one AdGuard rule or none, the reason, the evidence (the system prompt asks each entry to name the pack field it rests on), the risk to the TV's working (`low`, `medium` or `high`) and a rollback. `analyst.vet` keeps the first `MAX_PROPOSALS = 12`. An unknown kind becomes `question` and an unknown risk becomes `high`, every string is cut to a fixed length, and `_canonical` writes each rule's `$dnstype` values upper-case, as the profile writes them, so `||host^$dnstype=https|svcb` and `||host^$dnstype=HTTPS|SVCB` are one rule. Then `_verdict` judges each rule as the profile's own would be judged, in this order:

| Case | Vetted |
|---|---|
| (site rules) A `block` whose name, or the name its rule acts on, an allow in the site rules covers (`analyst.owner_allowed`), whatever else holds | `refused: allowed by the owner (local.rules)` |
| The name or the rule holds an identifier's token that this run never gave ([the pack](#the-evidence-pack)) | `refused: it holds a withheld identifier this run never gave` |
| A `watch` or a `question` | `ok` |
| No rule | `refused: no rule` |
| An `unblock` of a rule not in `current_rules` | `refused: no such rule in place` |
| An `unblock` of a rule in place that does not act on the name it is headed with | `refused: the rule does not act on '<name>', the name it is headed with` |
| Any other `unblock` | `ok` |
| Not one AdGuard DNS rule (`||host^` or `@@||host^`, with modifiers in either case, or a `/regex/`) | `refused: not one AdGuard DNS rule` |
| A modifier other than `$important`, or, on a `block`, `$dnstype` with types other than HTTPS and SVCB or on a wildcard that names every host (`_modifiers`) | `refused: $<modifier> is not for proposals`, `refused: $dnstype may only withhold HTTPS or SVCB`, or `refused: $dnstype names one host, not every name` |
| Already in `current_rules`, or there with `$important` | `refused: already in place` |
| An `allow` without `@@` | `refused: an allow rule starts with @@` |
| A `block` with `@@` | `refused: a block rule does not start with @@` |
| The profile's strict lint finds a problem the rule adds: any problem the lint reports, and a block or rewrite that takes a never-block zone whole, reaches a clock host or meets the URL filter's names, or a regex with a POSIX class (`[:`) | `refused:` and the first problem |
| The rule does not act on the name the proposal is headed with: not the name, a parent zone, a wildcard or a regex that matches it (`_heading`) | `refused: the rule does not act on '<name>', the name it is headed with` |
| Anything else | `ok` |

`Vetted: ok` means the rule passes the lint the profile must pass, carries no modifier but `$important` (or, on a block of one named host, `$dnstype=HTTPS|SVCB`), and acts on the name it is headed with; `Vetted: refused: ...` says why it does not. The modifier check exists because the heading says block or allow and the modifier decides what the rule does: `$badfilter` disables the rule it names, `$dnsrewrite` answers with an address, `$client`, `$ctag` and `$denyallow` change whom it is for. The heading check exists because the owner reads the heading, and the pack's shape for that name is what the model judged. No proposal is dropped, so the owner sees every refusal. The vetting reads the whole, unscrubbed `current_rules`, the machine's rules included, so a rule already in the machine's file is "already in place" and an `unblock` of one is vetted `ok`. To adopt a proposal by hand, add its rule to the profile's `.rules` file with a dated comment, run `make gate` and deploy.

## The gateway's own blocks

With `ANALYST_APPLY=auto`, `analyst.run` hands each `block` with `Vetted: ok` to `machine.consider` (`src/tvgw/machine.py`). It goes into force when the gate, which is code alone, and then a second model both let it through. What became of it is one line of the proposal, in the `.json` as `applied` and in the `.md` as `Applied: yes, on its own (checked by the gateway, reviewed by <model>)` or `Applied: no: <why>`. With `off`, nothing is gated or asked and no such line is written.

A block is watched for as long as it stands ([the watch](#the-watch)). A refusal is remembered for a week, as any verdict. Six are no verdict on the name, and the name may be asked about again at the next run: `one block a day`, `the check of effects could not run`, `the second model could not be asked`, `the filter could not be written now`, `the filter's rules were being changed by something else`, and `the gateway's own checks stopped` (`NOT_VERDICTS`).

### The gate

`machine.gate` asks these in order, and the first that fails is the refusal. The rule reaches the name and every name under it, so the gate judges all the names the store saw there, never the one in the heading alone.

| Check | Refusal |
|---|---|
| The rule is exactly `\|\|NAME^` for the proposal's own name, in lower case: no wildcard, no modifier, no regex | `no: the rule is wider than the name` |
| The name is a public name and no public suffix (`names.PUBLIC_SUFFIXES`) | `no: the name is an ending, not a site` |
| The proposer rated the risk `low` | `no: not rated low risk` |
| The name does not read like an instruction (`analyst.instruction_shaped`) | `no: the name reads like an instruction` |
| The gateway never took back a block of this name, or of a name under it | `no: the gateway took this block back on <day>` |
| The store holds a reading of the TV from the last `RECENT_DAYS = 14` days that names the app in front (`queries.app_read_since`). A reading of the power alone is none, which is all a Samsung gives, and neither is `unknown` | `no: this TV cannot be watched, so the gateway does not block on its own` |
| Fewer than `PER_DAY = 1` blocks were added in the last 24 hours, and fewer than `STANDING = 50` stand | `no: one block a day`, `no: 50 blocks of its own stand` |
| The name was looked up on at least `MIN_DAYS = 2` distinct days of the last 14 | `no: looked up on only <N> day(s)` |
| No name seen at or under it in the last `REACH_DAYS = 30` days is in one of the profile's expected categories | `no: <category> runs under it` |
| Over the pack's window, each of those names has a median under `analyst.MAX_MEDIAN_DOWN` (16 KB) down per connection, and together they have under `analyst.MAX_TOTAL_DOWN` (2 MB) down | `no: its connections carried content` |
| With no named connection at all, the names got an address in an answer and no connection went to any of those addresses | `no: no observed connections` |
| With the rule added, the model of the filter ([the admission check](adguard.md#the-admission-check)) changes the answer of no protected name, and of no name the TV used in the last 14 days but the name and those under it | `no: it would change what the filter answers for <name>`, `no: the check of effects could not run` |

The numbers the gate read go into the proposal's record as `margins`.

### The second model

`machine.second_look` makes one more request, for a block the gate passed and for nothing else. The model is never the one that made the proposal (`second_model`): `ANALYST_WEEKLY_MODEL` when it is a model and another one, else the first of `SECOND_MODELS` (`claude-fable-5-2`, `claude-opus-5-5`) that is another one. The effort is `high`. It is asked to refute the block. It gets the kind, the name, the rule, the category, the gate's numbers and limits, and the apps that were in front (an app id that reads like an instruction is withheld). It never gets the proposer's reason, evidence or rollback, so one injection cannot reach both models. What it gets is scrubbed and masked as [the pack](#the-evidence-pack) is.

It answers `safe`, a `confidence` and a `reason` inside a schema. Only `safe` with `medium` or `high` confidence lets the block through. Anything else is `no: a second model judged it unsafe: <reason>`; a refusal, a cut-off answer or an error is `no: the second model could not be asked`.

### Adding a block and taking one back

Both happen under the rules lock every change of the filter's rules takes (`localrules.exclusive`).

- **Adding** (`machine.add`). The rule goes into the machine's rules file under a dated note. Then the filter is written, as `tvgw block` writes it, with a busy filter tried again (`adguardcfg.retry_busy`). Then the gateway asks the filter about the name, as `tvgw check` does, and the name must be refused by that very rule. Where tvgw holds no password for AdGuard Home's page, it looks the name up at the filter's address, as the TV does, and the blocked answer is the proof. Then the record: a row of `auto_rules`, a judgment of kind `applied`, and the ledger's `machine_rule_add`. When the filter does not take the rule, the rule leaves the file, the filter is written once more, and the proposal says `no: the filter did not take the rule, so it was taken out again`. When the filter could not be written at all, the same is done, and it says `no: the filter could not be written now`.
- **Taking back** (`machine.take_back`, `sudo tvgw machine take-back NAME`). The file is written first, whole: the rule and its note leave, and the line `! <YYYY-MM-DD> taken back: <name>` stays for good. That line is the gateway's memory, so it holds with a store that is lost or restored. Then the filter, then the record. A store that is busy does not stop it.

### The watch

`tvgw watch` (`src/tvgw/watch.py`) asks one question for as long as a block stands: did an app fail to start while the block was refusing something? When one did, the block is taken back for good ([design decision 158](../history/design-decisions-149-166.md#158-a-block-of-the-gateways-own-is-watched-for-as-long-as-it-stands-and-taken-back-the-moment-an-app-fails-to-start-behind-it)). It asks twice:

| | `look` | `settled` |
|---|---|---|
| When | The live reading wrote a line | Once an hour, when `tvgw-analyze` leaves `/run/tvgw/watch.request` after the ingest |
| Reads | The lines of `tvlive-events.log` written since, each with the TV port's counters | The store, through `didit.since`, from the last time it ran less `watch.overlap()` (6 h 14 min) |
| A failed start is | An app the TV brought to the front, back at the home screen within `didit.SHORT`, with under `didit.LITTLE_DOWN` down on the port | Any [failed start](app-in-front.md#a-failed-start) of `didit`, also one that is never shown alone |
| Behind it is | A lookup refused by the block within `didit.SLACK` of the app's minutes, in the filter's query log | A cause of that start whose rule is the block |

Both judge only an app the gateway has seen working (`didit.eligible`). With no rule and no port wall of the gateway's own in force and `AUTO_ALLOW=off`, neither the filter's log nor the store is opened.

AdGuard Home holds its last lookups in memory. Where tvgw has the page's password it asks the page for them. Elsewhere it reads the log's file again every 10 seconds, 13 times at most (`LOG_PAUSE`, `LOG_TRIES`), then leaves the stay for the next look, for an hour at most (`LOG_WAIT`). The same holds while something else holds the rules lock.

The watch does not see a failure that is no failed start, and it takes a block back also when the app failed for another reason in the same minutes. Its unit is in [the units](../../deploy/systemd/README.md#units).

**A port wall.** A failed start with no such block behind it may have met a port wall the gateway put up by itself (`STRICT_PORTS=auto`, `CLOCK_PORT=auto`). Each wall logs a sample of what it refuses to the kernel's log. One inside the app's minutes, since the wall went up, takes the wall down for `HELD_OFF_DAYS = 30` ([design decision 161](../history/design-decisions-149-166.md#161-a-port-wall-the-gateway-put-up-is-taken-down-the-moment-an-app-fails-to-start-behind-it-and-a-new-gateways-walls-are-on-auto)). The watch writes that in `walls.decided` and leaves `/run/tvgw/walls.request`, since its unit cannot load firewall rules; `tvgw-walls.service` then applies at once. A wall the owner wrote in the settings file is not touched.

### The repair

With `AUTO_ALLOW=on`, a failed start with neither a block nor a wall of the gateway's own behind it is repaired (`Watch.repair`, [design decision 159](../history/design-decisions-149-166.md#159-an-app-that-fails-to-start-behind-a-shared-lists-refusal-gets-that-one-name-allowed-by-the-gateway-and-the-allow-stays-only-if-the-app-then-starts)). The names refused in its minutes are [ranked](app-in-front.md#what-was-refused-in-its-minutes). A strong cause counts at once, and a likely one that is not strong once the app has failed `didit.REPEAT` times in one episode. The first name that `machine.may_allow` passes is allowed: one for each failed start, `ALLOWS_A_DAY = 3` in 24 hours, and `ALLOWS_STANDING = 10` at once. It asks, in this order:

1. The name is a site, and no public suffix.
2. It did not fail to help this app in the last `DROPPED_DAYS = 30`.
3. The gateway has no rule of its own for it.
4. The page may allow it (`act.only_a_person`): a shared tracker list refused it, neither the profile nor the owner blocks it, it is no whole domain, and the list of encrypted-lookup services does not hold it.
5. The model of the filter says that the allow changes the answer for the name, and for no other but names under it that the shared lists alone refuse (`machine.lifts`).

`machine.allow` then writes `@@||<name>^` as `machine.add` writes a block, and the filter must answer for the name. The allow is on trial, and the same two looks end it:

| What the watch sees | What becomes of the allow |
|---|---|
| The app stayed in front for `didit.SHORT` or longer, and did not go back to the home screen with little down; or the record shows it working | Kept (`machine.keep`) |
| The app failed to start, and the name was not refused in those minutes | Taken back and remembered; the next name in rank may be tried at once |
| No start within `UNPROVEN_DAYS = 14` | Taken back |
| It was kept, and no shared list refuses the name any more (`machine.unlisted`, asked once an hour while every list can be read) | Taken back |

A failed start from before the allow was made says nothing of it. With `AUTO_ALLOW=off` no allow is made, and the trials that stand are still ended.

### Settling

`machine.settle` makes the filter and the record match the file. It runs at the start of every analyst run but a dry one, whatever `ANALYST_APPLY` says, in the watch every hour and before it takes a block back, and as `sudo tvgw machine settle`. It writes the filter when the filter's settings lack a rule the file admits, or hold a `||name^` or an `@@||name^` that no file of tvgw's holds. A rule in the file with no row in `auto_rules` gets one, with the source `adopted`; a row whose rule has left the file is closed as `reverted`. On a gateway with no such file and no such row it does nothing. Between runs, the check `machine_rules_live` of [`tvgw verify`](../reference/verify-checks.md) warns while the two differ.

## The machine's rules file

`AUTO_RULES` is the file in which the gateway keeps the blocks it added on its own, and the names it allowed ([the repair](#the-repair)); the default path is in [the settings file](../reference/settings.md). A rule in it stays in force until the gateway or the owner takes it out, whatever `ANALYST_APPLY` and `AUTO_ALLOW` say.

- **Format.** The first line is `localrules.MACHINE_HEADER`: `! rules added by tvgw itself (design decision 20); delete this file to undo them all`. Each rule follows a note line, `! <YYYY-MM-DD> blocked by the gateway: <reason>`, the reason cut at `REASON_CAP = 200` characters. A block taken back leaves `! <YYYY-MM-DD> taken back: <name>`. An allow has two lines above it, `! <YYYY-MM-DD> allowed by the gateway: an app failed to start and a shared list had refused it` and `! made <time>, on trial for <app>`, or `! made <time>, kept`; one that did not help leaves `! <time> allow taken back: <name> for <app>`, which goes with the next such line after 30 days. `sudo tvgw forget` takes the app and the reasons out of these lines and cuts each time to its day: `! made <YYYY-MM-DD>, on trial` is an allow on trial for no app, which only the 14 days end. Lines that start with `!` are comments. `localrules.machine_rules` returns the rest.
- **The apply.** `tvgw adguard apply`, and every apply of the owner's commands, append after the profile's rules and the site rules every rule that passes `localrules.machine_admissible` and is not already planned, which runs the profile's strict lint with the rule beside the profile's own and refuses on what the rule adds. A rule that fails is left out with `tvgw adguard: machine rule dropped: <rule>: <problem>` on stderr, so a machine rule can never cover a must-allow host. An allow is left out the same way when the profile or the owner's own rules block the name, one above it or one under it.
- **Taking a rule out.** (site rules) `sudo tvgw allow <name>` takes every machine block under the name, or a machine rule withholding its records (`$dnstype`), out of this file in the same step as the allow (`localrules.remove_machine_rule`), and leaves its `taken back` line, so the gateway does not add it again. `sudo tvgw machine take-back <name>` takes one out without an allow. A block the owner also holds in the site rules stays in AdGuard when its machine copy leaves. `sudo tvgw block <name>` takes out every machine allow of the name, above it or under it.

The analyst reads the file too: its rules are in the pack's `current_rules`, so it never proposes one again. The hardware suite's `test_the_machines_rules_file_passes_the_lint_and_its_writers_may_write_adguard` checks that no rule in the file is refused.

## The change ledger

(ledger) On this gateway a day always holds many changes: every apply of AdGuard's rules restarts AdGuard Home; the NetworkManager dispatcher re-runs `tvgw-apply` on uplink, TV-port and VPN events; deploys arrive through CI; the VPN reconnects; the household watches HDMI inputs, which are `Active` hours with no streaming bytes. The change ledger records them so the brief and the analyst can tell them apart ([design decision 48](../history/design-decisions-1-95.md#48-one-ledger-of-changes-one-hour-classifier-and-a-second-judge-that-only-watches)). `LEDGER=on`, the default, turns it on; `LEDGER=off` turns off the sampler, the ledger's ingest step and the brief's "Changes in effect".

These writers feed the `changes` table, one row per change, append-only, with no address in it:

| Writer | How | Kinds |
|---|---|---|
| `tvgw-apply` | One spool line per run: the process that ran it and whether it touched the policy route; (probe) with `APPLY_CONFIRM=report` or `revert`, one more with what the probe around the apply concluded ([the probe](architecture.md#the-probe-from-the-tvs-position)) | `apply`, class A only when routing changed; `apply_confirm` and `apply_held` (class B), `apply_restored` and `apply_would_revert` (class A) |
| The NetworkManager dispatcher | One spool line per event on `WAN_IF`, `TV_IF` or the VPN interface; (uplink) on the uplink's `up` and `dhcp4-change`, `addr=` and `gw=` words that say whether its address and router moved, never which; (quiet) `apply=skipped` after them on a renewal that moved nothing and ran no apply ([the dispatcher](../../deploy/networkmanager/README.md#the-dispatcher)) | `tv_link_up` and `_down`, `wan_link_up` and `_down`, `vpn_up` and `_down` (class A), (uplink) `wan_addr_change` for a DHCP line with `addr=changed` and `wan_gw_change` for one with only `gw=changed` (class A), `dhcp_change` (class B), (quiet) with `"apply": "skipped"` in its detail after a skipped apply |
| `install.sh` | `tvgw changes --note-deploy`: the version and two fingerprints of the installed package | `code_deploy`, class A when the code changed, marked metric-affecting when the modules that name and count flows changed |
| (site rules) `tvgw allow`, `block`, `unallow` and `unblock` | One spool line per change that AdGuard took: the command and the name | `owner_rule_change`, class A |
| (ports) `tvgw ports --decide` and `--open` | One spool line when a port wall on `auto` went up, and one when it was opened again, with who opened it: the watch or the owner | `wall_up` and `wall_down`, class A |
| (heal) `tvgw heal` | One spool line per fix the gateway ran: the check, the command, its exit code and whether the check held after it ([what the gateway fixes itself](../reference/verify-checks.md#what-the-gateway-fixes-itself)) | `heal`, class B: the apply's own line says whether routing changed |
| (pause) `tvgw pause` | One spool line when a pause of the shared tracker lists took, with its minutes and planned end, and one when it ended, with how long it lasted and what ended it | `owner_pause`, class A; the start's line spans the planned end, so every hour it touched is confounded |
| (resolver) `tvgw resolver set` | One spool line per change that took: the preset's name or `custom`, never an address | `resolver_change`, class A |
| (admit) The admission check, with `ADMIT=report` | One spool line per apply it found something in: what the change declared, the outcome, how many lines and the first 10, each naming a rule and a public name ([the admission check](adguard.md#the-admission-check)) | `admit`, class B: it changed nothing |
| (updates) `tvgw updates`, from `tvgw-update.service`, `tvgw-update-boot.service` or the owner's `--now` | One spool line per component installed or rolled back (`system`, `adguard`, `tvgw`, with the version or the number of packages), per restart the gateway made for an update, and per check after that restart; (decision 120) one `rolled_back` line for `system`, with the number of packages, when the update guard puts back what came before ([design decision 77](../history/design-decisions-1-95.md#77-the-gateway-installs-its-own-security-updates-in-the-quiet-window-checks-each-install-and-rolls-back-what-it-can)) | `update_installed`, `update_rolled_back` and `update_reboot` (class A); `update_verified` (class B) |
| (quiet) `tvgw verify --record` | One spool line when a run's failed checks passed when it looked again 8 seconds later: the first look's failed check names, never a detail ([what tvgw verify checks](../reference/verify-checks.md#how-it-runs)) | `check_recheck`, class B: it changed nothing |
| (home) `tvgw home confirm` and `tvgw home off` | One spool line when the owner confirms the home-side wall, takes it down, or leaves it unconfirmed and its timer takes it down ([design decision 140](../history/design-decisions-137-148.md#140-a-firewall-for-the-home-side-off-until-the-owner-tries-it-and-confirms-it-from-a-new-ssh-connection)). With `HOME_WALL=auto`, one when the gateway puts that wall up by itself ([design decision 162](../history/design-decisions-149-166.md#162-the-home-side-wall-counts-what-the-home-network-uses-on-this-computer-and-then-goes-up-by-itself-with-that-kept-open)), and one when it takes it down ([design decision 163](../history/design-decisions-149-166.md#163-the-home-side-wall-is-held-to-what-listens-now-every-10-minutes-and-comes-down-when-it-cannot-let-ssh-in)) | `home_wall`, class B: it filters nothing of the TV's; `wall_up` and `wall_down` with the subject `home` |
| (decision 114) `tvgw verify --record` | One spool line when the home router has been silent in two recorded runs in a row, with the first silent run's time; one when it answers again after that, with the minutes it was silent; the same two for the uplink with its link and no address, from the first run that finds it to the first that finds an address or no link, each line ending with its cause, `silent` or `no_address`; with `UPLINK_REJOIN=on`, one per try to rejoin the Wi-Fi, `ok` or `failed`; and one per check whose level changed since the recorded run before, with its name and the two levels ([how it runs](../reference/verify-checks.md#how-it-runs)) | `uplink_dead` at the silence's start, known to 10 minutes, and `uplink_back` (class A), with the cause as subject and `why`; `uplink_rejoin` (class A, controllable); `check_level` (class B), which the brief's change list leaves out |
| The sampler and the ingest | Events derived from consecutive gateway samples, and the gateway's own blocks and allows copied from `auto_rules` | `reboot`, `tv_flap`, `wan_flap`, `vpn_flap`, `vpn_gone`, `vpn_back`, `pia_down`, `adguard_restart`, `ct_drop`, `ct_pressure`, (plain) `wan_addr_change` and `wan_gw_change` (class A); `list_refresh`, `list_removed` (class B); `machine_rule_add`, `machine_rule_reverted`, `machine_allow_add` and `machine_allow_reverted` (class A); `machine_allow_kept` (class B); `machine_rule_passed` (class B) is read from an old store and written by nothing |

The shell writers append to `/var/lib/tvgw/changes.spool`, a file and not the store, because they are shell or run while the store may be locked; a failed write never fails them. The hourly ingest loads the spool exactly once (`changes` in `ingest_state`) and renames it to `changes.spool.1` once it is read whole and over 256 KB.

**The sampler.** With `--record`, `tvgw verify` stores one row of `gw_samples` every 10 minutes: the boot id; carrier changes and byte counters of `TV_IF` and `WAN_IF`; whether the VPN interface exists and its carrier changes (the tunnel `VPN_IF` names, when it names one, is looked for first, then `tun0` and `wgpia0`); `piactl get connectionstate` when PIA's CLI is installed; signal, bitrates and failed transmissions from `iw dev <WAN_IF> station dump` when the uplink is wireless (never the station's address); conntrack's count, its maximum and the summed `drop`, `early_drop` and `insert_failed` of `conntrack -S`; AdGuard Home's `InvocationID` and `NRestarts` from `systemctl show`; the modification time and size of each list file under AdGuard's `data/filters`; and (plain) a keyed tag of `WAN_IF`'s IPv4 address and its router, from `ip -4 -o addr show dev <WAN_IF> scope global` and `ip -4 route show default dev <WAN_IF>` (`wan_addr_tag`, below). Each command has a 5-second timeout and each source is optional: a missing tool leaves its columns NULL. A sampler that fails prints a line to stderr and never fails `verify`.

Most of these are cumulative counters, so a 10-minute sample loses no event, only its exact time. An event derived from two samples carries `t_precision` 600 (or the gap, when samples were missed), meaning it happened in the 10 minutes before the sample that saw it. A changed boot id is one `reboot` and nothing else, since the counters restart with it. A PIA outage is one `pia_down` row from the first sample not `Connected` to the first that is, written when it ends.

(plain) **The uplink's tag.** `wan_addr_tag` is `<key id>.<address tag>.<router tag>`: two 8-hex-digit HMAC-SHA-256 tags of the address and the router under a 32-byte key, `/var/lib/tvgw/name-keys/wan.salt` (made once, `600` in the `700` directory of the name keys, never in a backup), and the first 4 hex digits of the key's SHA-256. No address is stored, and without an address or the key the tag is NULL, never an unkeyed hash. Two samples under the same key whose address tags differ are one `wan_addr_change` (uplink address changed), with `{"router": "changed"}` or `"same"` in its detail; a router tag alone that differs is one `wan_gw_change` (home router changed). Tags under different keys, after a restore without the name keys, are never compared. A sampler change that a writer with an exact time already recorded inside the sample interval, or 60 s either side (`EXPLAIN_SLACK`), is not stored twice.

`tvgw changes 1d` lists the ledger.

## The hour classifier

(ledger) `ledger.classify_hour(conn, h)` labels the clock hour starting at `h` from the store, the samples and the ledger over [h - 10 min, h + 60 min):

1. **`off`**: no reading in the hour says the TV was awake (`queries.AWAKE`). (activity) On a gateway whose TV gives no readings at all (no row in `tvstate`: a Roku, a Vizio, an LG never paired; (samsung) a Samsung gives readings without pairing), an hour a streaming interval of the TV port's counters overlaps is on instead, with `streaming traffic` as its demand ([passive TV activity](#passive-tv-activity)); where the TV gives readings, they decide.
2. **`no_demand`**: the TV was on but nothing asked for streaming. Demand is any of: an app in front at the reading other than the launcher or an input (`ledger.NO_DEMAND_APPS` and `NO_DEMAND_PREFIXES`); at least 3 connections started to names in the profile's expected categories; at least 3 allowed lookups of such names.
3. **`confounded`**: demand, and something known against the hour: a class-A change that may have happened in the window (a sampler event counts from `t - t_precision`), a sample with PIA not `Connected`, conntrack over 75% full, Wi-Fi degraded, the gateway's own upload over half the hour's peak TV download rate (and over 1 Mbit/s), a capture file of the hour with SYNs to port 443 and no hello named, a connection cut early (`ESTABLISHED` with time left when the kernel destroyed it), or a lost-events warning from an ingest run within two hours after the hour began.
4. **`clean`**: demand and nothing against it.

(plain) **Wi-Fi degraded** means the supply fell where it mattered: the signal 6 dB under its 14-day median in two samples (`WIFI_DROP_DB`), or, in at least `WIFI_LOW_SAMPLES = 3` samples, the receive bitrate under both its 14-day 2nd percentile (`WIFI_RX_PCTL = 0.02`) and `WIFI_HEADROOM = 4` times the hour's peak TV download rate in Mbit/s. A rise of `tx failed` over `WIFI_TX_FAILED = 50` in one sample interval counts as one such sample. The bitrate renegotiates all day (from 433 to 180 Mbit/s on 2026-11-02 with the signal steady) while a stream takes about 6 Mbit/s, so the test before 2026-11-03, two samples under the 10th percentile, flagged about 15% of hours by construction; on a synthetic week of that noise the new test flags under 1% and still flags a fall to 20 Mbit/s during a 6 Mbit/s stream (tests/unit/test_calibration.py). The constants are in src/tvgw/ledger.py ([design decision 48](../history/design-decisions-1-95.md#48-one-ledger-of-changes-one-hour-classifier-and-a-second-judge-that-only-watches), its note of 2026-11-03).

The thresholds are starting values from section 16 of the November research.

## Passive TV activity

(activity) `src/tvgw/activity.py` reads when the TV was on from the TV port's own byte counters, for any TV. Each pair of consecutive `gw_samples` rows of one boot, at most `MAX_GAP = 1800` seconds apart and with the counter not gone down, is an interval, labelled by `tv_tx_bytes`, the bytes the gateway sent the TV, scaled to 600 seconds:

| Label | When | Constant |
|---|---|---|
| `streaming` | at least 5 MB | `STREAM_BYTES` |
| `awake` | at least 200 KB, or at least 3 TV connections opened in the interval | `AWAKE_BYTES`, `AWAKE_STARTS` |
| `quiet` | less | |

The thresholds are starting values. `tvgw activity calibrate [--days N] [--json]` holds them against the TV's own readings over the last 14 days (`CALIBRATION_DAYS`): the share of `Active` readings with an app in front that could stream (`activity.demand_app`: not the launcher, not an input) that fall in a streaming or awake interval, and the share of `unreachable` readings that fall in a quiet one. For the calibration to be met, each share must reach 95% (`CALIBRATION_BAR`) and the lower bound of its 95% Wilson interval 90% (`CALIBRATION_LOW`), so a few readings meet nothing however well they agree: 23 of 24 is 95.8% but could be 79.8%, and no miss in 35 readings is the least that meets it ([design decision 97](../history/design-decisions-96-125.md#97-every-judgement-states-its-exposure-and-the-rate-it-rules-out-and-each-runs-two-weeks-are-judged-once)). `tvgw activity calibrate` prints each share with its bound, `95.8% (at least 79.8%)`. A reading no interval covers counts in neither. Read-only.

What uses it:

- **The brief's standby line**, once met over the 14 days before the window's end: a streaming interval inside hours the readings call off is a session they missed, and is left out ([while off or asleep](../reference/brief-sections.md#while-off-or-asleep)). Not met, the line is what it was.
- **The hour classifier**, on a gateway whose TV gives no readings at all: an hour with a streaming interval is on, with demand.
- **The plain brief's hours on**, when no reading of the day says anything: the hours in streaming or awake intervals, marked `(estimated from its traffic)`.

## The TV's state and the 26-hour probe

(ledger) The hourly reading misses whole sessions: a 20-minute evening falls between two readings two times in three. `sudo tvgw tvprobe --hours 26` holds one read-only session over the existing pairing instead, subscribes to `getPowerState` and `getForegroundAppInfo`, and appends each change with the gateway's time to `/var/lib/tvgw/probe/tvprobe.jsonl` (mode 0600 in a 0700 directory). It logs the carrier of `TV_IF` too (`link` lines). The rules it keeps:

- It never pairs. A key the TV refuses (an error, or a pairing prompt not answered `registered` within 3 seconds) ends the probe for good with exit 2: every registration attempt with a refused key puts a prompt on the screen. Once a prompt has been answered, every way the session can end before `registered` (silence, a closed socket, a close frame, a frame that is not JSON) counts as a refusal, and so does an answer that is not a JSON object; none of them leads to a reconnect.
- At least 5 seconds between connection attempts; after a failure it waits 5, 15, 30, then 60 seconds; while `TV_IF` has no carrier it tries nothing.
- Its own WebSocket client closes a session with code 1009 on any frame or message over 1 MiB, or a message of more than 1,024 frames, before the payload is read, and with code 1002 on a ping, pong or close frame over 125 bytes or sent in pieces (`PROBE_FRAGMENTS_MAX` and `CONTROL_MAX` in src/tvgw/lgwebos.py). A message whose `id` is not a string is ignored.
- It sends a ping every 30 seconds and ends the session when no pong comes within 10.
- It sends nothing but the registration and the two subscriptions: no `set` call, no channel or programme subscription, no pointer-input socket, no Wake-on-LAN.
- A power field outside the plain-word vocabulary is logged as `other`, and an app id that does not look like one as `invalid`.

The file is a viewing record at app granularity: delete it once its report is read. The hourly reading also stores the TV's consent record: every flag of `eulaStatus` as `eula.<flag>` = `true`, `false` or `unknown` (a flag the TV leaves out is unknown, never off), and `network.bleAdvertisingOnOff`, which is recorded only. Of the flags `lgwebos.CONSENT_FLAGS` does not name, it keeps the first 64 by name (`CONSENT_EXTRA_MAX`) and counts the rest in `eula.more`, so the TV does not choose how many rows a reading stores. A flag that goes from `false` to `true` is a red line in the brief.

## Files and records

The analyst writes into `reports/proposals/` under the reports directory. Their owners and modes are in [where it lives and who can read it](privacy-and-retention.md#where-it-lives-and-who-can-read-it).

| File | Written | Holds |
|---|---|---|
| `<stem>.md` | A quiet window, a refusal, a cut-off answer, or an answer | The proposals for the owner, the refusal, the cut-off notice, or the quiet-window text |
| `<stem>.json` | Every request the model answered: an answer, a refusal or a cut-off | The record: `window`, `since`, `until`, `model`, `effort`, `generated`, `pack_sha256_16`, `usage`, `cost_usd`, `reasons`, `never_quiet`, `summary`, `nothing_to_do`, `proposals` (each with `vetted`, and with `ANALYST_APPLY=auto` each vetted block with `applied` and `margins`), `vetted_ok` and, with `auto`, `reviews` (each second request's model, answer, usage and cost); `refused` with the category on a refusal, `cut_off: true` on an answer cut off at `MAX_TOKENS` or stopped for another reason |
| `<stem>.pack.json` | `--dry-run`, and every request sent | The pack as sent: scrubbed, identifiers as tokens, without the `_` keys; its SHA-256 starts with the record's `pack_sha256_16` |
| `<stem>.prompt.txt` | `--dry-run` | The system prompt and the user message |

The stem names the window: `<day>` (`YYYY-MM-DD`) for a day, `<YYYY-Www>` for an ISO week, and `<YYYY-MM-DDTHHMM>-<N>h` for a window of hours. A run with `--model` naming a model other than its pass's own appends `.<model>`, as in `<day>.<model>.md`, so a comparison sits beside the usual file. `tvgw analyst --show` prints the proposals file written last (`analyst.latest`, by modification time, not by name: a week's stem sorts after every day of its year).

In the store, `judgments` holds every remembered verdict by name; its columns are in [tables](../reference/data-model.md#tables). The table `auto_rules` keeps one row for each block and each allow the gateway made on its own, and the change ledger reads it for the brief's "Changes in effect"; `tvgw forget` keeps each row, as it keeps the rules file, without its reasons and with its times cut to the day. The other records of those blocks left the store at schema 19 ([design decision 147](../history/design-decisions-137-148.md#147-the-store-drops-the-tables-of-the-removed-features)).
