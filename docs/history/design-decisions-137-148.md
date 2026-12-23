# Design decisions 137 to 148

This page holds decisions 137 to 148 of the design log, the choices released in 0.9.0, word for word as they were written; they moved here at release 0.9.0, as [decision 125](design-decisions-96-125.md#125-the-decision-log-keeps-the-decisions-in-force-since-the-last-release-and-three-readmes-are-indexes) has each release do. They are history: each still says why the code is as it is, and a later decision may have changed or removed what one decided, which its own note or the later decision says. The decisions since release 0.9.0 and the table that lists these are in [the design decisions](../design-decisions.md).

## 137. An update answers only for a check it broke, and thirteen checks are promoted

*2026-12-18. Batch E12, package UB.*

**Context.** `verify.FAIL_AFTER` names the level a new check takes once promoted, and `verify.PROMOTED` was empty: no check had ever been promoted. Thirteen of them were watched on the reference from 10 to 17 December 2026: 1,126 runs of the checks, none failed. Promoting them was planned for 0.8.0 and stopped, because of what a failed check did on the update path. After tvgw's own package was installed (`updates.tvgw_step`), any failing check put the old package and the old store back, so a full disk, an unsynced clock or a silent home router would have undone, every night, an update that broke nothing. After the system's updates, the run's `verify` said the checks "failed after the updates" when they had been failing before them. AdGuard Home's new binary was already judged by what it broke (`adguardcfg`, `failing_before` and `new_failures`): that is the model.

**Decision.**

- **tvgw's own package.** The failing checks are read once more right before `apt-get install` (`updates.failing_now`), after the downloads and the store's copy, so nothing between the reading and the install can change them. After the install the package is put back only for a check that held in that reading and fails now, and still fails when verify is asked once more (`updates.blamed`). The second ask is made only when the first found such a check, and a second ask that cannot be read holds nothing. When the reading before cannot be had (verify raised, or printed nothing to read), every failing check counts, as before.
- **Its words.** The put-back's reason stays `verify failed: a, b`, naming only the checks the update broke, and goes on ` (failing before the install too, and not counted: c, d)` when others failed before as after. An install kept while such checks fail records `c, d failed before the install as after it, so the update was kept` as its step's reason, and `tvgw updates` and the brief's Updates line show it after the version, as they show a failed step's reason.
- **The system's updates.** The same reading is taken before the system step, when unattended-upgrades is installed (the step runs only then). The run's `verify` (`updates.system_verdict`) is `held` when no check fails; `failed: a, b` for the checks that held before and fail after, with the run's `failing_before: [c, d]` naming the others; or `as before: c, d` when every failing check failed before too. `may_reboot` holds the night's restart in all but `held`, as before: a restart is judged by the checks after it, and a gateway that was already failing cannot be judged (the update guard would blame the new firmware for a router that was silent before). It says `the gateway's checks were failing before the updates as after them (c, d)`; `tvgw updates` and the brief say the same, and `afterwards the gateway's checks found trouble (a, b; c, d failing before the updates too)` when there are both kinds.
- **Thirteen checks are promoted** (`verify.PROMOTED`), with nothing else about them changed: `disk`, `clock_synced`, `store_backup`, `ingest_fresh`, `uplink_ipv4`, `uplink_router`, `wan_gateway`, `forward_policy`, `input_policy`, `web`, `cast`, `jobs` and `tv_side_others`. A finding of FAIL level from any of them now fails the run, where it was a warning held back (`verify.HELD`). The comment above `FAIL_AFTER` asked for one change per check after 7 days; these were promoted at once after 8 days, since the rule above is what made a failing check safe on the update path. Not promoted: `dnsgate_inpath` and `tv_probe`, which belong to counts whose end is not decided yet (the proposal numbered 132 never was), and every check whose `FAIL_AFTER` level is WARN, which never becomes more.
- **Unchanged.** The check after a restart (`updates.after_reboot`): a restart starts only when every check held, so nothing failed before it. AdGuard Home's binary: its path already has the rule. `install.sh` and the package's postinst: the installer reports a FAIL (exit 76) and puts nothing back. No new setting, and `settled_failures` keeps its wait for the settling checks in every reading.

**Consequences.**

- A night that installs tvgw asks verify two to four times instead of one or two: before, after, once more only when a check is new, and after a put-back. Each ask waits for the settling checks as before (`SETTLE_WAIT`, 300 seconds at most). A night of the system's updates asks once more, before them.
- An update that breaks a check that was already failing is not told apart: it keeps the update. The reading is taken as close to the install as it can be.
- A check that fails once and holds when asked again keeps the update; the second answer is not kept in the record.
- The change ledger and `tvgw status` say nothing new: the ledger keeps no update's reason (`since.update_words` never quotes one), and `tvgw status` reads no run's `verify`.
- A promoted check's failure now makes `tvgw verify` exit 1, so `install.sh` and the package's postinst report it (exit 76), `tvgw status` names it as failed, and the night's restart is held while it fails. On the reference none of the thirteen failed in 1,126 runs, so nothing is expected to change there.
- `tvgw status` still says "The gateway's own checks pass." while the home router is silent or has given no address, when the only failed checks are `uplink_router` and `uplink_ipv4`; a run that failed any other check leaves it out.
- Not built: a second ask after the system's updates, which put nothing back, so one reading after them is enough.

## 138. The units' `IOAccounting=yes` lines go

*2026-12-18. Package LO. It changes [decision 131](design-decisions-126-136.md#131-tvgw-writes-says-who-writes-to-the-system-disk-and-every-tvgw-service-is-counted-for-it) and the last point of [decision 134](design-decisions-126-136.md#134-tvgw-writes-reads-each-processs-own-count-and-every-tvgw-job-says-what-it-wrote-as-it-ends).*

**Context.** Decision 131 gave every tvgw service unit the line `IOAccounting=yes` so that `tvgw writes` could read each service's count from its cgroup's `io.stat`. Decision 134 found that count is 0 on a kernel started without the memory controller, read each process's own count instead, and left the lines, which nothing reads now.

**Decision.**

- **The line is removed** from the 24 service units under `deploy/systemd/`, and the page of the units no longer speaks of it. `deploy/install.sh` writes it into no drop-in. The test that held every unit to the line now holds that none has it.
- **Nothing else changes.** `tvgw writes` counts as decision 134 says; no unit's other lines move.

**Consequences.**

- With no unit asking for it, systemd no longer switches the `io` controller on for `system.slice` at the next start of a tvgw service. The controller was on only for numbers no one reads; a gateway that has it on keeps it until the next boot.
- Not built: anything that switches the controller off on a running gateway.

## 139. The 10-minute check writes less: one index goes, and the timed run prints only what did not pass

*2026-12-18. Package JW. It follows [decision 134](design-decisions-126-136.md#134-tvgw-writes-reads-each-processs-own-count-and-every-tvgw-job-says-what-it-wrote-as-it-ends), whose `tvgw writes` named this check as the one tvgw job that wrote most every day.*

**Context.** On the reference gateway, in one day, the 10-minute check (`tvgw-verify.service`, `tvgw verify --record`) wrote 138 MB in 114 runs: 1.2 MB a run, about 175 MB a day, more than any other tvgw job that runs every day. Two causes were the check's own.

- **An index that costs a page for every series, every run.** A run stores one row for each of 83 firewall-counter series in `fw_counters`. The table and its index by time grow at their ends, but the index `fw_counters_rule_t` on `(rule, t)` takes each row on a different page, one for each series, so a run rewrote about 83 pages of it, twice (the rollback journal, then the store). The index was 32.7 MB of a 163 MB store, larger than the table it serves (31.2 MB), and the daily backup copied it too.
- **A journal line for every check that passed.** A run prints 53 lines: 51 `OK`, one `WARN` and the verdict. In six hours the check wrote 1,873 of the journal's 3,210 lines (58%), and the journal is the second largest writer on the system disk. Nothing in tvgw reads those lines: the store keeps each run's verdict and failures, each check's level changes (`tvgw verify --levels`), and `/run/tvgw/status.txt` holds the last run.

**Decision.**

- **The index goes** (schema 18). `fw_counters_rule_t` leaves `SCHEMA`, and its name joins `DROPPED_INDEXES`, which a writer's open applies as `DROP INDEX IF EXISTS`, the way `dns_q`, `tls_dst` and `flows_dst` went. The rows and `fw_counters_t` are untouched, a new store never has the index, and no `VACUUM` runs: the freed pages are reused by the store's growth, and the backup (`VACUUM INTO`) is a compact copy already.
- **A tvgw put back goes back cleanly, as decision 109 made it.** The change raises the stored version to 18, so an update that is put back after its check fails finds the store above what the kept version knows: the migrated store is kept beside as `tvgw.db.from-<version>-<stamp>` and the copy made before the update takes its place, which has the index and version 17. A 0.8.0 tvgw put over the new store by hand refuses to write (`StoreTooNew`) until a copy from before is restored (`tvgw restore`). Nothing needs the index to answer, so a reader of either store reads the same.
- **`tvgw verify --quiet`** prints only the checks that did not pass: every `WARN` and `FAIL` line, byte for byte as without it, and no `OK` line. The exit status, what `--record` writes, the status file and `--json`, which ignores the flag, do not change, and without the flag nothing changes for anyone. `tvgw-verify.service` runs `tvgw verify --record --quiet`; no other unit, script or page that runs `tvgw verify` changes (`install.sh`'s closing verify still prints every check). The code prints no separate verdict line, so none is kept: a run's verdict is the unit's exit status (`systemctl --failed`, systemd's own lines in the journal), the store and `/run/tvgw/status.txt`.
- **Every reader answers the same.** `queries.py`, `walls.py`, `review.py`, `ingest.py`, `ports.py`, `counting.py`, `attention.py`, `nametap.py` and `forget.py` keep their queries. Each of the commands that read the table printed byte for byte the same on the two stores below.

**Measured.** A store of the reference's shape, made by a script: 8,787 snapshots ten minutes apart of 83 series (625,000 rows, the counters mostly staying, one reload pair a day, the counting meta row a check has kept), no `ANALYZE`. Three runs each, in seconds, on a Mac (a Pi is slower; the ratio is what carries), the process start included:

| Command | With the index | Without it |
| --- | --- | --- |
| `tvgw brief` | 0.44, 0.41, 0.41 | 0.42, 0.42, 0.42 |
| `tvgw brief --plain` | 0.43, 0.41, 0.40 | 0.44, 0.42, 0.42 |
| `tvgw status` | 0.36, 0.43, 0.38 | 0.41, 0.34, 0.77 |
| `tvgw review --days 30` | 1.27, 1.24, 2.35 | 1.31, 1.26, 1.81 |
| `tvgw review --days 7` | 0.58, 0.57, 0.91 | 0.56, 0.69, 1.44 |
| `tvgw ports` | 0.52, 0.56, 0.56 | 0.59, 0.58, 0.53 |
| `tvgw activity --days 30 calibrate` | 0.18, 0.20, 0.19 | 0.17, 0.19, 0.20 |
| `tvgw report --since 30d` | 0.96, 0.98, 0.92 | 1.40, 1.43, 1.37 |

(Some third runs were slow on both stores: the machine was shared.) One command is slower by more than 0.2 s: a month's report, +0.45 s (1.5 times), which reads a whole month of snapshots once through `fw_activity` and now sorts them instead of reading them in order. It asks once for every series already, so no query was changed; the day's brief and the other commands timed are not slower. On the reference's own store the same question, one series over one day, took 0.014 s through the index by time against 0.011 s by series, and over 30 days 0.097 s against 0.011 s.

**Consequences.**

- A run rewrites about 83 fewer pages of the index each time, twice over, and the store is 32.7 MB smaller after its backup is next made; the store's own file keeps its size until its growth reuses the pages.
- A series read alone over many days is a scan of its time range, not a seek: slower by milliseconds on the reference, and the thing to look at if a future command reads one series in a loop.
- A run that passes everything prints nothing, so the check's share of the journal's lines (58% on the reference) falls to the runs that had something to say. The lines were read by nobody in tvgw, and `sudo tvgw verify` shows every check on demand.
- Not built: a verdict line for the quiet run, a setting for the flag, `VACUUM` of the store, a different index (one on `(t, rule)` would still cost a page for each row of a run's end), and a change to any query.

## 140. A firewall for the home side, off until the owner tries it and confirms it from a new ssh connection

*2026-12-18. Package HF.*

**Context.** Everything tvgw loads faces the TV. From the home network the gateway accepts anything: `inet tvgw`'s input chain and the guard's both begin `iifname != "$TV_IF" accept`. [Decision 129](design-decisions-126-136.md#129-the-pis-other-programs-cannot-reach-what-tvgw-keeps) ends "Nothing here firewalls the home side of the gateway", and its `listeners` check can only name a service that listens there. The attacks on a box like this come from the home network: a device there that someone else controls reaches every service of the computer the gateway runs on. This is the first wall that can lock the owner out of the gateway, so it is off until switched on, and when switched on it comes down by itself unless the owner proves, from a new connection, that they still get in.

**Decision.**

- **Two settings.** `HOME_WALL=off` (`off` or `on`) and `HOME_PORTS=""`, a space-separated list of `tcp:<port>` and `udp:<port>` (1 to 65535) for the owner's other programs. `install.sh` and `config.load` refuse any other value, and name the bad entry.
- **The table**, `inet tvgw_home`, one input chain at priority `filter + 20`, from `deploy/nftables/home.nft.template`: loopback and the TV's side accepted whole, replies, invalid packets dropped, pings at 5 a second, IPv6's neighbour discovery, the home router's DHCP and DHCPv6 answers, ssh on every port `sshd -T` names, the page with `WEB=on` and `WEB_BIND=uplink`, the cast door's announcements with `CAST=airplay`, `HOME_PORTS`, and a final counted drop. A drop is final and an accept is not, so it only narrows what `inet tvgw` and the guard let through.
- **The installer renders it and loads nothing.** With `HOME_WALL=on` it writes `/etc/tvgw/home.nft`, checked with `nft -c`, and says when that is not what the owner confirmed. With `off` it removes the file, the table, the confirmation and the unit's enablement.
- **`tvgw home try`** first names each service listening on the home network that the rendered rules would refuse, by unit and port, and goes on: the list is information, so the owner hears of a file share or a remote desktop before the wall shuts it out. It is decision 129's reading for `listeners` (`ss -H -tulpn` and `/proc/<pid>/cgroup`), moved to `guard.home_listeners` so both read the same, less what the rules accept and what is bound to the TV's side. `tvgw home` alone prints the same list after its line with `HOME_WALL=on`. Then `try` arms a transient timer that runs `tvgw home off --timer` after 3 minutes, and loads the table only once the timer is armed. When the load fails it stops that timer again, which would otherwise take down a wall confirmed before, and its confirmation. It keeps the boot clock and the file's SHA-256 in `/run/tvgw/home.tried`, and after each load it and `boot` keep nft's listing of the table in `/run/tvgw/home.applied`, as `tvgw-guard.service` keeps the guard's. Its second line asks for a new ssh connection from another device on the home network: `ssh localhost` on the gateway arrives on loopback, which the wall accepts, and `confirm` cannot see a connection's source through `sudo`.
- **`tvgw home confirm`** takes as proof only an ssh connection opened after the try: the nearest parent process whose name begins `sshd` must have started after it. A connection already open proves nothing, since the kernel keeps an established connection through a new drop, and a keyboard on the gateway does not use ssh at all. It then stops the timer, keeps the SHA-256 in `/var/lib/tvgw/home.confirmed` and enables `tvgw-home.service`, which loads the file at every start while its SHA-256 is the confirmed one. `tvgw home off` takes it all down. Each confirmation and each take-down is a class B line in the change ledger.
- **The check `home_wall`** in `tvgw verify`, a WARN at most, for good: OK `off` with `HOME_WALL=off` and no table; with `on`, OK when the table is loaded, no try stands, the rendering's SHA-256 is the confirmed one and the live table is the listing kept at its load (no listing kept is no drift, as for the guard). Otherwise it warns that the wall is not up, that it is up but not confirmed, that its rules are not the ones in `/etc/tvgw/home.nft`, or, with `HOME_WALL=off`, that it is still loaded.
- **The package's removal** takes the wall down as `tvgw home off` does: the table, the try's, the confirmation's and the listing's files, `tvgw-home.service` and the try's timer.

**Consequences.**

- It filters nothing going out, nothing forwarded and nothing on the TV's side. A device on the home network can still reach ssh, and the page with `WEB=on`.
- The owner's other programs (a file share, a remote desktop) are refused on the home network until `HOME_PORTS` lists them.
- A rendering that changed since the confirmation (a new ssh port, a setting) is written and not loaded, and is not loaded at the next start either, until the owner tries and confirms it again.
- The owner's page is [close the gateway to your home network](../use/home-side-wall.md).
- The list `try` prints names system services only: a program a login started by hand has no unit to name, and is refused without being named.
- Not built: a wall on by default, and a list of who may connect.

## 141. The threat lists are removed

*2026-12-18. Package RB. The owner agreed to the removal on 2026-12-17. It changes [decision 80](design-decisions-1-95.md#80-threat-and-newly-registered-domain-lists-are-downloaded-and-matched-on-the-gateway-counted-only-a-red-line-when-the-filter-answered-a-known-bad-name).*

**Context.** `THREAT_LISTS` has been `off` by default since it was built. It only ever counted: a hit refused nothing. On the reference gateway its table holds no row, and the names it would have matched are what the filter's own lists are for. The code audit of December 2026 sized it: `src/tvgw/threats.py` of 899 lines, its test file of 949, two settings, one command, one unit and its timer, one table and eight modules that imported it.

**Decision.**

- **The feature goes.** `src/tvgw/threats.py` and its tests, the settings `THREAT_LISTS` and `THREAT_LIST_URLS`, `tvgw threats`, `tvgw-threat-update.service` and `.timer`, the hourly ingest's `threats` step, the brief's Known-bad names and Newly registered names sections, the plain brief's Known-bad line and New-line tag, the two red lines (`known-bad name answered:` and `threat list may be wrong:`), the lines of `tvgw check` and the doctor's notes about the lists, and the unit's place in `verify`'s timers and jobs.
- **A settings file that still has the keys loads.** `config.load` reads past a key it does not know, so one that sets `THREAT_LISTS` or `THREAT_LIST_URLS` to anything loads, an address the old check refused included. With `THREAT_LISTS` set to anything but `off`, `tvgw doctor` says once that it is no longer read.
- **An installed gateway is cleaned.** `install.sh` stops and disables the timer, removes both unit files and the lists' copies (`/var/lib/tvgw/threat` and `/run/tvgw-threat`).
- **The store keeps its layout.** `threat_hits` and the `meta` row `threat_matched` stay as they are, `tvgw forget` and the prune still treat them, and nothing reads or writes them. One later release drops every dead table in one step.
- **The sandbox the unit held** stays as the test's model for `tvgw-prune`, `tvgw-flowlog` and `tvgw-guard`, which start from it.

**Consequences.**

- An owner who switched the lists on loses the red line for a name on a public malware list and the two sections. The filter's lists still block those names, and the brief still shows each new name the TV used. A trail of the names matched stays in `threat_hits` until the store is pruned or forgotten.
- Not built: a second source of the same check; a table of retired keys, which the doctor's one already serves.

## 142. The analyst only proposes: the gateway no longer blocks on its own

*2026-12-18. Package RC. It removes [decision 20](design-decisions-1-95.md#20-the-gateway-blocks-on-its-own-under-three-watches) and [decision 41](design-decisions-1-95.md#41-the-autonomy-refuses-what-it-cannot-see-and-keeps-what-it-decided), the second judge of [decision 48](design-decisions-1-95.md#48-one-ledger-of-changes-one-hour-classifier-and-a-second-judge-that-only-watches), and the jobs check's FAIL for the hourly judge in [decision 92](design-decisions-1-95.md#92-a-finding-held-back-as-a-warning-still-reaches-tvgw-status-and-a-check-asks-how-the-timers-jobs-ended); [decision 19](design-decisions-1-95.md#19-a-daily-analyst-that-only-proposes) is again the whole of what the analyst does.*

**Context.** `ANALYST_APPLY` has been `off` by default and on the reference gateway since 2026-11-11: for five weeks nothing added or removed a filter rule by itself, and the reference's `auto_rules` and `auto_queue` tables are empty. Yet `tvgw-autoblock.timer` still ran `tvgw autoblock check` every hour. It was the only code in tvgw that could change what the filter refuses without the owner, behind a second model's judgement: about 2,450 lines that a gateway whose goal is the fewest parts that still refuse every known tracker does not need.

**Decision.**

- **The autonomy goes.** `autoblock.py`, `judge2.py`, the part of `analyst.py` that applied, watched, reverted and undid a block, the commands `tvgw autoblock` and `tvgw undo`, and `tvgw-autoblock.service` and its timer are removed. `deploy/install.sh` disables and deletes the two units on a gateway that has them.
- **Five settings go.** `ANALYST_APPLY`, `ANALYST_VERIFIER_MODEL`, `ANALYST_VERIFIER_EFFORT`, `DECISIONS_DAYS` and `JUDGE2_CLEAN_HOURS` are no longer read; a settings file that still sets one loads as before, and `tvgw doctor` says once that `ANALYST_APPLY` is no longer read when it is set to anything but `off`.
- **The analyst proposes, in words.** The daily and weekly passes, their reports and the brief's one suggestion line are unchanged. The prompt tells the model that nothing it proposes takes effect on its own.
- **The machine's rules file stays.** `AUTO_RULES` is still applied after the site rules under the same lint, and shown wherever rules are listed; nothing adds to it. An owner removes a machine rule with `sudo tvgw allow NAME`, which takes out every machine rule the allow covers, or by deleting its line from the file and running `sudo tvgw adguard apply`.
- **What the owner's own changes need stays, under new names.** The lock every rule change is made under is `rules.lock` in the state directory, kept by `localrules`. The pause's second way back, which the hourly check also ran, is `tvgw pause --fallback`, run hourly by `tvgw-pause-fallback.timer`.
- **The jobs check warns at most.** With no hourly judge, a failed job is a WARN whatever the record holds.
- **The record stays.** The tables `auto_rules`, `judgments`, `decisions`, `auto_queue` and `judge_shadow` stay in the store, and `tvgw forget` still empties them. The forget no longer keeps an owed push to AdGuard, because nothing pushes one.

**Consequences.**

- An owner who ran `ANALYST_APPLY=auto` loses the blocks the gateway would have added at night, the canary's watch and the hourly revert. A rule already in the machine's file stays in force until the owner takes it out as above.
- `tvgw undo` is gone; `sudo tvgw allow NAME` is the way back for a machine rule.
- The ledger still reads `auto_rules` and `judge_shadow`, so a store written by an older version keeps its history in `tvgw changes` and the brief.
- The `jobs` check, whose one FAIL was the hourly judge failing over a rule it watched, can no longer fail: `FAIL_AFTER["jobs"]` is `WARN` and `jobs` leaves `PROMOTED`, which holds the twelve others of [decision 137](#137-an-update-answers-only-for-a-check-it-broke-and-thirteen-checks-are-promoted).
- Not built: a move of the machine's rules into `/etc/tvgw/local.rules`, and a removal of the tables.

## 143. The upload budget and the trial record are removed: two counts that refuse nothing and have run their time

*2026-12-18. Package RE. It removes what [decision 66](design-decisions-1-95.md#66-an-upload-budget-with-a-ceiling-set-once-count-only-and-the-names-of-a-tv-that-goes-online-while-off) and [decision 98](design-decisions-96-125.md#98-the-trial-record-a-keyed-coin-for-each-viewing-day-drawn-before-it-begins-and-what-each-app-start-showed-with-nothing-refused) built.*

**Context.** Both are counts that refuse nothing and have run their time.

- The upload budget set a ceiling, once, from the gateway's own clean history, on what the TV sends one destination in a clock hour beyond what came back, and listed every hour over it. Nothing has been over it since 11 November 2026, and no published work was found that separates tracking from ordinary use by upload size, so a larger ceiling is no evidence of either. What each service was sent stays in the receipt and in the brief's own upload lines (Top upload and Sent most), which do not use the ceiling.
- The trial record was a keyed coin flipped at each app start and recorded, for an experiment (refusing by the flip) that was never switched on and will not be: `TRIAL` only ever took `off` and `record`, and the two values that would refuse (`one`, `several`) were refused by name until the stage landed. The reference gateway holds 71 recorded decisions.

**Decision.**

- **The budget is removed whole.** `src/tvgw/budget.py` and its tests go, with the command `tvgw budget`, the ingest's `budget` step, the review's `budget` section, the brief's Upload budget section and its `upload_budget` key, the short brief's `Uploads:` line, the counting mechanism (the counting list in `tvgw status` and the brief has one line fewer), the `waiting` state only it had, and the setting `UPLOAD_CEILING`. So does `tvgw host`'s reading of a registrable domain or a /24, which only the budget printed as a destination.
- **The trial record is removed whole.** `src/tvgw/trials.py` and its tests go, with the command `tvgw trial`, the ingest's `trials` step, the counting mechanism and the setting `TRIAL`, with `TRIAL_LATER`. `tvgw receipt --replay` is the receipt's own and stays.
- **The ACR meter keeps its measure.** `net_up()`, what one connection sent beyond what came back on it, moves into `experiments.py` unchanged; `tvgw experiment acr` is the only thing that used it besides the budget.
- **An old settings file loads.** `config.load` reads past `UPLOAD_CEILING` and `TRIAL` (`TRIAL=one` and `several`, once refused, load too); with any value but the default, `tvgw doctor` says once that the key is no longer read.
- **The store is not touched.** The budget kept one row in `meta`, `upload_budget`, and the record kept `decisions` rows of stage `trial` and `trial.key` in the name-key directory; nothing writes or reads them now, `tvgw forget` still removes them, and the retention of `decisions` is unchanged. A budget or trial run kept in `meta.counting`, and its line in `counting.txt`, are read past. The tables stay as `db.py` has them.

**Consequences.**

- An owner who set `UPLOAD_CEILING` loses the list of hours over it, and one who set `TRIAL=record` loses the coins and `tvgw trial`; the doctor says so once. The hours the TV sent most are still in Top upload and Sent most, and the app starts the live reading heard are still in the receipt.
- Nothing on the gateway changes at install: no unit, timer or firewall line belonged to either, and the next ingest no longer runs two steps.
- Not built: a replacement count of uploads, a coin-flip experiment, or anything that deletes the old rows and the key.

## 144. The attention count is removed

*2026-12-18. Package RF. The owner agreed to the removal on 2026-12-17. It changes [decision 69](design-decisions-1-95.md#69-the-tvs-own-state-held-by-entries-that-expire-and-a-count-of-what-a-wall-keyed-to-it-would-refuse).*

**Context.** The attention count (`ATTENTION_WALL=count`, the default) counted the TV's connections outside a short list of essentials while nobody was watching, by what the live reading said was on screen. It refused nothing: its refusing mode, `refuse`, was never allowed on a live gateway. In 0.9.0's review of every count, no filter was found, in products or in published work, that changes what it refuses by the app in front or the screen's state. What recognizes what is on screen is known by name, and the name walls refuse it whatever is on screen. A wall here would risk the background updates of apps. The count needed the LG live reading, so it could never serve a second TV system.

**Decision.**

- **The feature goes.** `src/tvgw/attention.py` and its tests, the setting `ATTENTION_WALL`, `tvgw attention` and `tvgw attention-hold`, `tvgw-attention.service`, the table `inet tvgw_attn` and its script, the `attention` check, the count's place in `tvgw status`'s list of counts, the hourly ingest's `attention` step, the brief's Attention section and the plain brief's `Screen saver and inputs:` line, and the review's attention series.
- **The DNS gate's fillers add nothing for it.** The in-path filler and the passive feeder no longer add an essential's addresses to the count's set. For every answer, what they write to the gate's set, the verdict and its time are what they were with `ATTENTION_WALL=off`; the in-path filler's status file loses `essential_hold_us`, `essentials`, `essentials_failed` and `held_essentials`.
- **The live reading stays.** `LIVE_READING` and `tvgw-tvlive` still record each change of power state and app for `tvgw receipt` and the brief. It no longer writes the state to `/run/tvgw-tvlive/attention`, and its unit no longer has a runtime directory.
- **A settings file that still has the key loads.** `config.load` reads past a key it does not know. With `ATTENTION_WALL` set to anything but `off`, `tvgw doctor` says once that it is no longer read.
- **An installed gateway is cleaned.** `install.sh` stops and disables the holder and removes its unit file, its runtime directory and the live reading's, `/run/tvgw-tvlive`. The next apply quiets the in-path queue and deletes `inet tvgw_attn` where an older version loaded it; that one line may go a release after 0.9.0.
- **The store keeps its layout.** The table `attention` and the counters named `attention:` stay, `tvgw forget` and the prune still treat them, and the brief still keeps those counters out of Firewall held while they age out. A run of the count that `meta.counting` holds is read past. One later release drops every dead table in one step.

**Consequences.**

- An owner who read the Attention section loses the count of what the TV reached with its screen saver on, an input in front or live TV in front. The brief still shows each service the TV reached and, with the live reading on, which app was in front.
- Not built: a wall keyed to the screen's state, a second source of the same count, a table of retired counts.

## 145. Five settings nothing reads are removed, and three paths stop being settings

*2026-12-19. Package RH. The owner agreed to the removal on 2026-12-17.*

**Context.** The settings file has 86 keys and an owner decides about twenty. The code audit of December 2026 found five that were settings in name only: `TV_PAIR_MANIFEST`, `TV_DHCP`, `BACKUP_KEEP`, `TV_PORT_MANAGER` and `NETWATCH`. No code outside `config.py`'s own validation reads any of them, the settings reference said of each "Nothing yet (Python checks it)", each stood commented out in the template, and what each was reserved for was never built. Three more were settings that could never safely be changed: `STATE_DIR`, `DB_PATH` and `REPORTS_DIR`. The reference said of each "Do not change it", because the shell scripts and the units hold `/var/lib/tvgw` fixed, so a gateway whose settings file moved one would have Python and the shell disagree about where the store is.

**Decision.**

- **The five keys go.** Each leaves `config.Settings`, `CONF_KEYS` and `MODES`, its validation, the template, the settings reference and the two lines in `install.sh` that only defaulted them, with the tests that named them.
- **A settings file that still has one loads.** `config.load` reads past a key it does not know. With one set to anything but `off`, `tvgw doctor` says once that it is no longer read, from the same table as the keys of decisions 123 and 141.
- **`tvgw backup --keep`** keeps its own default of 7 days.
- **The three paths leave the settings file.** `STATE_DIR`, `DB_PATH` and `REPORTS_DIR` leave `CONF_KEYS`, the template and the settings reference. The `Settings` fields `state_dir`, `db_path` and `reports_dir` stay with their defaults, because the code and the tests reach the paths through them; only the settings file's way in closes. `--db` still overrides the store for one command.
- **A settings file that still holds one is told so.** At the default it is a retired key like the rest. Set to anything else it is not ignored silently, since tvgw would open a different place than that file's owner expects: `tvgw doctor` and `install.sh` (as a WARNING) say `<KEY>=<value> in /etc/tvgw/tvgw.conf is no longer read: tvgw keeps <what> in <default>, where the units and scripts always had it. Remove the line.` Nothing refuses to run.

**Consequences.**

- An owner who set one of them loses nothing, because it changed nothing. The doctor tells them to remove the line.
- An owner whose settings file moved a path gets the sentence above and finds tvgw using the default place again; the shell side never used the moved one.
- Not built: a setting for any of the five features, which return with the release that reads them; a way to move the state directory, which would need the units, the scripts and the package to read it from one place.

## 146. Every count ends: it becomes a wall, a line in the brief, or it goes

*2026-12-21. Package CV1. It removes the count of clock servers that [decision 17](design-decisions-1-95.md#17-strict_ports-stays-off-until-two-clean-weeks)'s note of 2026-11-05 added, and gives an end to every count that [decision 112](design-decisions-96-125.md#112-what-is-counting-says-which-counts-no-setting-can-make-refuse-and-what-each-counted-and-lists-every-count-that-runs) lists.*

**Context.**

- On 17 December 2026 nine counts ran on the reference gateway, and none had ever concluded. A count that never ends costs code, firewall rules and a line in every brief that says it is still counting.
- Others find the same. Of 449 sites that ran a report-only content security policy, 251 never enforced it (Roth et al., NDSS 2020). Cloud firewall practice is one to two weeks of real traffic in a counting mode before a rule may refuse (the AWS WAF guidance). One open rule set fails a report-only policy older than 30 days and says to enable it or delete it (TenantLens, rule CA-004).
- The clock-server count answered its question. On 21 December 2026 the reference gateway's record held 7,202 samples of the count's total since 7 November, none above zero in 44 days. Its clock port has been closed (`CLOCK_PORT=none`) and refused 0 requests in the last 14 days, and the kernel's list of servers held 0 addresses. This TV does not use NTP. For a TV that does, what its owner needs before closing the port is whether the TV used it, and one counter on the clock port's own rule says that. The list of servers by address sat in a table of its own, with a set whose shape the script had to check at every apply, and it served no decision.

**Decision.**

- **The rule for every count.**
  1. A count ends at the later of 14 days and one pass of each behavior it must see: for a TV, each kind of use its owner has, a live event among them.
  2. At its end it becomes one of three things: a wall (it refuses), a line in the brief (it stays a reading, with no decision pending), or nothing (it is removed).
  3. A count with no verdict 30 days after it could have ended is removed.
  4. A wall made from a count starts on the probation the port walls already have: `tvgw ports` says what it refused in its first 14 days and how to undo it.
- **The verdicts.**

  | Count | Verdict | State |
  |---|---|---|
  | Upload budget | Removed | Decision 143 |
  | Trial record | Removed | Decision 143 |
  | Connections by what is on screen (the attention count) | Removed | Decision 144 |
  | Clock servers | Folded into the clock wall | This decision |
  | Server names against lookups (the name count) | A line in the brief | Built 2026-12-23 |
  | The test from the TV's place | Kept, and no longer a count: it confirms an apply and is a check | Built 2026-12-23 |
  | The reading of which app is in front | Kept; it never refused or proposed anything, and is not a count | Built 2026-12-23 |
  | Addresses the TV never looked up (the address check, and admission by name) | To decide on or after 26 December 2026 | Decided 2026-12-23, [decision 148](#148-the-hold-of-dns-answers-is-removed-and-the-addresses-the-tv-never-looked-up-stay-a-line-in-the-brief) |
  | The hold of DNS answers that serves it (the in-path filler) | To decide with it | Decided 2026-12-23, [decision 148](#148-the-hold-of-dns-answers-is-removed-and-the-addresses-the-tv-never-looked-up-stay-a-line-in-the-brief) |

- **The clock port counts on its own rule.** With `CLOCK_PORT=any`, and when `profile` resolves to `any`, a rule in `tv_out` counts the TV's UDP 123 under the comment `NTP from the TV, let through`, as the rule that refuses it with `none` does, and gives no verdict: every packet goes on down the chain as it did before, and the probe's twin, which copies no rule that only counts, has no copy of it. `tvgw verify --record` stores it with the other counters. What it counts is let through: the walls stand above it, and nothing below it refuses UDP 123. With `resolved` the rules stay in the gate's table as they were: one line there cannot count what is let through, since an address in either of the two sets of time servers' addresses is let through.
- **The count's table goes.** `inet tvgw_ntp`, its set of servers and its script go, with its place in the restore and in the record's list of tables. The next apply quiets the in-path queue and deletes the table where an older version loaded it; that line may go a release after 0.9.0. `counting.MECHANISMS` loses the count, and `tvgw brief --full` no longer lists the clock servers by address.
- **The hold forgets nothing.** `CLOCK_PORT=none` is still held back, and the port kept open, while the TV sent NTP in the last 14 days or the record of that cannot be read. The hold reads the open rule's live counter, the old set while that kernel still has it, the stored steps of the open rule and of the retired count, and what a `tvgw forget` kept. The old count's rows stay in the store until retention removes them, so a gateway upgraded today keeps its 14 days.

**Consequences.**

- An owner sees how many times the clock port let the TV's NTP through, and no longer which servers it asked. `tvgw ports` says the same sentences from the new counter.
- No key is added or retired, and `CLOCK_PORT` keeps its four values.
- Not built: a count on the `resolved` rules, a list of servers by address in the record, and a check that enforces the 30 days.

*Note of 2026-12-23.* The framework that tracked a count's two weeks is removed (`counting.py`): no mechanism counts toward a wall that it judges, so there is no run left to keep. An owner no longer sees `tvgw status`'s list of counts or the brief's `Counting` lines and section. The name count and admission by name keep their numbers in the brief as readings, and the reading of the app in front stays. A writer's open deletes the store's `counting` row, and the next recorded check removes `counting.txt`. `tv_probe` is promoted (`verify.PROMOTED`). On the reference gateway it had run 4,445 times since 22 November 2026. 6 runs failed, all on 25 November, two hours apart, each 6 to 10 seconds after the uplink renewed its lease and the firewall was applied again, so the apply's own test and the timed one ran back to back. The test has kept a spacing between runs since ([decision 111](design-decisions-96-125.md#111-a-renewal-that-moved-nothing-runs-no-apply-probe-runs-keep-seven-seconds-apart-and-a-recorded-failure-is-looked-at-once-more)), and no run failed in the 27 days after. The 11 runs that could not judge were 9 in the outage of 6 December and 2 single ones. A failed test now fails the recorded 10-minute run, which `tvgw status` names, where it was a warning held back. The update guard reads the checks without `--record`, which sends no test, so this check puts no package back and holds no restart ([decision 137](#137-an-update-answers-only-for-a-check-it-broke-and-thirteen-checks-are-promoted)). `APPLY_CONFIRM` and what it does are unchanged.

## 147. The store drops the tables of the removed features

*2026-12-22. Package ST9. It ends the rule that decisions [141](#141-the-threat-lists-are-removed) to [144](#144-the-attention-count-is-removed) followed: a removal leaves its tables in the store, so that one change of layout drops them all.*

**Context.** The releases' 0.9.0 removals left five tables that nothing writes: `threat_hits`, `auto_queue`, `decisions`, `judge_shadow` and `attention`. They held names the TV looked up and times it was idle, and the retention code and `tvgw forget` still had to treat them. The change ledger still read `judge_shadow`.

**Decision.** Schema 19 drops the five tables, with their indexes and the trigger, and deletes the attention count's `attention:` rows of `fw_counters`. The "On trial" line of the brief counts its clean hours itself and prints no second judge's verdict. The upgrade check expects exactly these drops from a release before schema 19.

**Consequences.** The first start of 0.9.0 deletes the rows of the removed features, and they cannot be brought back except from a backup made before it; the copies `tvgw backup` made before the upgrade still hold them. `auto_rules` stays: the machine's rules file is still applied, and this table says when and why each rule was added, which is policy. `judgments`, which the analyst writes, stays, as do `gate` and `gate_inpath`, whose verdict is not yet in. The retired clock count's rows stay for decision 146's 14 days. No `VACUUM` runs at the step.

## 148. The hold of DNS answers is removed, and the addresses the TV never looked up stay a line in the brief

*2026-12-23. Package CV3. It gives the last two counts of [decision 146](#146-every-count-ends-it-becomes-a-wall-a-line-in-the-brief-or-it-goes) their verdicts, and ends [decision 64](design-decisions-1-95.md#64-the-gates-second-set-is-filled-in-the-path-of-the-answer-beside-the-passive-feeder-and-still-only-counts) and the `resolved` value of [decision 71](design-decisions-1-95.md#71-the-port-walls-are-ready-to-switch-the-probe-checks-them-and-tvgw-refused-reads-the-firewall).*

**Context.** All numbers are counts measured on the reference gateway.

- Decision 146 left two counts to decide on or after 26 December 2026, after a live event with many viewers: the addresses the TV never looked up (the address check, and admission by name), and the hold of DNS answers that serves it (the in-path filler, decision 64).
- On 23 December 2026 the owner said that nobody will watch that event on this TV. A wall may be made only from a count that has seen each kind of use (decision 146, rule 1). So no wall can be made from these two, and the verdicts left are a line in the brief or removal. Waiting decides nothing more.
- The record holds 30 days to 21 December. Admission by name, in the two weeks that ended on 20 December, saw 16 connections to addresses the TV never looked up. All 16 had a server name whose lookup gives that address, and a wall admitting by name would refuse none. The filler received 212,713 packets, held 21,092 answers, released 5 late, and counted 135 connections to addresses it never added, on 6 days. The passive count beside it counted 1,252 packets and was above zero on 30 of 30 days. Nearly all of them are the race the filler was built to remove (decision 64).
- The filler is 1,007 lines, a unit, a queue in the path of every DNS answer to the TV, a second set and a second count. It existed to make a wall possible. With no wall, it serves a number.

**Decision.**

1. **Addresses the TV never looked up are a line in the brief, with no wall.** The reading that stays is the one the record already gives without the hold. The name count (`NAME_BINDING=count`, [decision 70](design-decisions-1-95.md#70-each-tls-connection-is-checked-against-the-names-the-filter-answered-with-its-address-a-report-from-the-store-a-live-count-from-copies-and-nothing-refused)) counts connections to an address no answer gave, and says whether the hello's name gives that address (admission by name, [decision 116](design-decisions-96-125.md#116-a-connection-to-an-address-the-tv-never-looked-up-is-held-to-the-name-its-hello-asked-for-counted-and-never-refused)). The passive address check (`DNSGATE=count`) stays as it was before decision 64, with its samples marked where they follow an answer by moments. No decision is pending on either. Their wording in the brief loses only the comparison with the hold's count.
2. **The hold of DNS answers is removed whole.** `DNSGATE_FILL` is retired. The queue rules, the sets `resolved4_inpath`, `seen4_inpath` and `inpath_live`, the second count and its log samples, the unit `tvgw-dnsgate-inpath.service`, the command `tvgw dnsgate-inpath`, the check `dnsgate_inpath`, `src/tvgw/inpath.py` and the store's table `gate_inpath` go. Schema 20 drops the table and deletes the hold's `in-path:` rows of `fw_counters`. `install.sh` stops and removes the unit, and the next apply takes the hold's chains and sets out of the gate's table, which stays as it is with its addresses.
3. **`CLOCK_PORT=resolved` goes with it.** It needed the hold and was held back on every live gateway, so it has never refused anything. A settings file that still says `resolved` is read as `profile`, the default. It never stops an apply, and `tvgw doctor` names it. `config.RETIRED_VALUES` holds the removed value, and `tvgw-apply` reads it the same way. A profile that still says `resolved` is read as `any`. No protection changes.
4. Decision 146's table says that both rows are decided here. Nothing else in it changes.

**Consequences.**

- An owner loses the comparison of the two counts, and `CLOCK_PORT=resolved`. The first start of this version deletes the hold's rows, which only a backup made before it still holds.
- The passive address check, the name count, admission by name and every wall stay as they were. Every DNS answer to the TV leaves without waiting for a program of tvgw's.
- Not built: a wall of any kind from these counts, and folding the passive check and the name count into one reading from the store. The second is a candidate for a later pass, with its own evidence.
