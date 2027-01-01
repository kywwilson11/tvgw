# Unit tests

This folder holds the unit suite: pytest on lines captured on the gateway, with site identifiers replaced, and fakes for everything that touches the gateway. It runs on every `make gate`, on your workstation and in CI's `test` job. The kinds of tests and the map of seams to fakes are in [the tests overview](../README.md).

## Running them

On your workstation:

```sh
make dev                                         # once: the package, editable, with the dev extras
make test                                        # python3 -m pytest over tests/unit
make gate                                        # the lint, the repository's checks and types, then pytest -q -n auto
python3 -m pytest tests/unit/test_profile.py -k lint    # one file, a subset of its tests
```

`pyproject.toml` sets `testpaths = ["tests/unit"]` and `addopts = "-q"`. Some tests skip on purpose:

- `test_capture_filter.py`, where tcpdump is not installed;
- `test_shell_syntax` in `test_deploy_lint.py`, for a shell the machine lacks;
- `test_an_unreadable_rules_file_does_not_load` in `test_profile.py` and the unreadable-settings test in `test_config.py`, when run as root, since root can read a mode-0 file;
- `test_cli_flags_override_the_conf_and_name_the_comparison_file` in `test_analyst.py`, without the `anthropic` package, which the `dev` extras do not install;
- in `test_corpora.py`, the tshark tests where tshark is not installed (it is on the gateway), the recorded-rows test until a `rows/tshark-<version>/` directory is committed, and the QUIC case's decryption without the `cryptography` package.
- `test_check_commands.py`'s tests on throwaway repositories, without git. The other tests that make repositories (the deploy window, the pull request's build, the link check, the page mover) need git and fail without it.

In [the platform check](../../docs/project/packaging.md#the-platform-check), the suite runs in each distribution's container as an unprivileged user, with git installed for it, so the root and git skips above do not apply there. Its summary lists every test that skipped, with the reason. Two tests skip there and not in CI's `test` job, because the container lacks a tool the package does not install:

- `test_the_tree_is_replaced_installed_and_tested_under_one_lock` in `test_deploy_files.py`, without rsync, which only installing from a checkout uses (`make deploy`);
- `test_the_rendered_installer_passes_shellcheck` in `test_get_sh.py`, without shellcheck, the gate's own lint.

## Picking the tests for a change

The whole suite is heavy, and a list of test files picked by hand misses some. `tools/pick_tests.py` builds the list from the tree, with nothing stored to go stale:

```sh
python3 -I tools/pick_tests.py                    # the files changed since origin/main, and in the working tree
python3 -I tools/pick_tests.py --base HEAD~1      # since another revision
python3 -I tools/pick_tests.py --files src/tvgw/quiet.py docs/x.md --explain
python3 -I tools/pick_tests.py --stats mutmut-stats.json   # adds what the last mutation job saw
```

It prints one test file per line. A changed `src/tvgw` module chooses the tests that import it and the tests that import a module that imports it at module level (one step, no more); a changed test file chooses itself; a changed helper in this folder chooses the tests that import it; any other changed file, a deployed file, a tool, a page, a profile, chooses the tests whose text holds its path or its name. `--explain` says under each test file which changed file chose it and why, and ends with the changed files that chose no test. `--stats` takes `mutants/mutmut-stats.json` from the `mutation` job's artifact `mutmut-stats` (30 days): it maps each mutated function to the tests that called it, and every test that called a function of a changed module is added. A file that cannot be read is ignored, with one line on stderr.

The word `ALL`, alone, means the change is to `conftest.py`, which every test uses: it needs the whole suite, which CI runs. A list from the tool is a floor, not a proof: a test that reads a file by a path it builds, or a module through a name it computes, is not found.

## Shared fixtures

`conftest.py` holds the fixtures and helpers every file shares.

| Name | Kind | What it gives |
|---|---|---|
| `fixed_time_zone` | autouse fixture | Sets a fixed `TZ` for every test and restores it after, so day boundaries do not depend on the CI machine. |
| `fake_live` | autouse fixture | `pcaps.live_files` answers that `tv-20261026-0900.pcap` is the file the capture holds open. The fake gateway runs no capture and has no `/proc`; a test that wants another answer passes `live=` to `ingest.run`. |
| `frozen_now` | autouse fixture | `time.time()` returns `NOW`, 2026-10-26 10:00 local time, after every fixture timestamp. Without it, rule history, `last_run` and the prune cutoff would move with the calendar, and the suite would start failing once the fixture day was a year old. |
| `gateway` | fixture | A fake gateway tree under `tmp_path` with one hour of data, and a `Settings` that points at it. |
| `quiet_adport` | autouse fixture | (acr) `ingest.journal_adport_lines` reports no adtech port wall samples; `JOURNAL_ADPORT_LINES` keeps the real reader for the test of its arguments. A test that wants samples passes `adport_lines=` to `ingest.run`. |
| `quiet_flowlog` | autouse fixture | `ingest.journal_flowlog_lines` reports that conntrack lost no events. The test box has no `tvgw-flowlog` journal, and may have no `journalctl`; a test that wants losses passes `flowlog_lines=` to `ingest.run`. |
| `quiet_firewall` | autouse fixture | (ports) `walls.read_live` finds no firewall to read; `READ_LIVE` keeps the real reader for its own test. A test of `tvgw refused` that wants a reading passes `firewall=`. |
| `since_log` | autouse fixture | (decision 130) `since.LOG` and `since.LOOKED` point into a directory of the test session's own, emptied before each test, so no test writes a real gateway's log of what changed. A test that reads the log asks for it by name. |
| `no_retry_pause` | autouse fixture | (depth) `verify.pause` returns at once, so a must-allow name that fails is asked again without the wait. |
| `uncapped` | autouse fixture | (decision 106) `lgwebos.cap_memory` does nothing, so `tvgw tvcheck` or `tvgw tvlive` run in-process never caps the test worker's address space; `CAP_MEMORY` keeps the real function for its own tests. |
| `status_file` | autouse fixture | (plain) `verify.STATUS` points at `status.txt` in a directory of the test session's own, removed before each test, so a unit test run as root on a gateway never replaces its status. A test that reads the file asks for it by name. |
| `lg` | fixture | `profile.load("lg-webos")`, the bundled profile. |
| `pin_paths(monkeypatch, **paths)` | helper | Points `state_dir`, `db_path` or `reports_dir` of every `config.load` of a test at a temporary tree, since no settings key moves them (design decision 145). |
| `within(seconds, fn)` | helper | `fn()`, or a `TimeoutError` once the seconds have passed, so that a test of a hang fails instead of hanging. |
| `load_tool(name)` | helper | A script of `tools/` as a module, loaded once: `load_tool("docgen")` is `tools/docgen.py`. |
| `capture_argv()` | helper | The arguments of one `Exec` line of a capture unit (`tvgw-pcap.service`'s dumpcap by default), with the drop-ins' `${TV_IF}`, `${TV_NET}`, `${GW_IP}` and (edges) the ring's `${PCAP_RING_FILES}` and `${PCAP_RING_KB}` filled in (`CAPTURE_ENV`, the shipped defaults; `RING`, `pcaps.ring()` of them), `%%` and `$$` unescaped, a `+` prefix dropped and words split as systemd splits them. |
| `exec_lines(unit)` | helper | Every `Exec*` line of a unit in `deploy/systemd/`, with continued lines joined the way systemd joins them. |
| `fake_extract(pcap)` | helper | The stand-in for tshark: TLS hellos, HTTP requests and SYNs, including rows from other sources, a LAN probe and its retransmission. It fails if asked for any pcap but the finished one, `tv-20261026-0800.pcap`. |
| `fake_oddport(since)` | helper | The stand-in for journalctl's kernel lines; it honors `--since` as the real one does. |
| `plan(conn, sql)` | helper | SQLite's `EXPLAIN QUERY PLAN` for a statement. |
| `statements(conn, fn)` | helper | The SQL a function ran, read back through SQLite's trace callback with its parameters bound, so the index tests explain the statements the code really runs. |
| `fake_lgtv(monkeypatch, client, keys, key_file)` | helper | (pairing) Replaces the optional `bscpylgtv`: `client` becomes its `WebOsClient`, and its key storage, which unpickles what it reads, cannot be imported. With `keys` (`{TV address: key}`) the key file holds them first, in the library's table (`write_lgtv_keys`: the pinned library's format byte for byte), so the gateway is paired with those TVs. |
| `fake_handshake(release, os_version, registered)` | helper | An `lgwebos.handshake` that reaches no TV: the CX's answer and a key the TV takes. `fake_lgtv` puts it in place. |
| `counting_lgtv(accept)` | helper | (pairing) A `WebOsClient` and its counters: every `connect()` sends `register`, a connection without a key is a prompt on the TV (`prompts`), which the TV's owner accepts unless `accept` is false, `keys` is the key tvgw handed each `create()`, and `born` is the mode of a key file a pairing created. Without a key it asks the storage it was given, as the library does. |
| `ROOT`, `UNITS` | constants | The checkout and its `deploy/systemd/` folder. `ROOT` is the nearest folder above `conftest.py` that holds `deploy/nftables/tvgw-apply` and `pyproject.toml` (`find_root`), so the copy of `tests/` that mutmut runs from `mutants/` still reads the checkout's files; every test file takes it from here. |
| `TV`, `NOW`, `EMPTY_PCAP` | constants | The TV's address `10.10.10.17`, the frozen time `1793026800.0`, and the 24-byte pcap header of a capture with no frames. |
| `FLOW_TCP`, `FLOW_UDP`, `FLOW_OTHER_SRC`, `DNS_BLOCKED`, `DNS_ALLOWED`, `DNS_OTHER_CLIENT`, `GFTS_TV_BLOCKED`, `GFTS_TV_ALLOWED`, `GFTS_PI_TEST`, `ODDPORT_LINE`, `ADGUARD_YAML`, `NGINX_CONF` | constants | Verbatim conntrack, query-log, nginx and kernel lines, lines from other clients that must be ignored, and minimal AdGuard and nginx files. Every timestamp falls on 2026-10-26 local time. |

The `gateway` tree holds:

| Path under `tmp_path` | Contents |
|---|---|
| `AdGuardHome.yaml` | `ADGUARD_YAML`: a must-allow exception, a block and a rewrite. |
| `block4.txt` | One manual block. |
| `log/flows.log` | A TCP and a UDP flow from the TV, and one from the gateway. |
| `log/gfts.log` | A blocked and an allowed request from the TV, and a test request from the gateway. |
| `pcap/` | `tv-20261026-0800.pcap`, finished, and `tv-20261026-0900.pcap`, the one being written; both `EMPTY_PCAP`. |
| `querylog.json` | A blocked and an allowed TV query, another client's query, and a partial last record. |
| `state/tvcheck-history.log`, `state/tvcheck.txt` | Two hourly readings and one settings reading. |
| `tvgw-gfts.conf` | `NGINX_CONF`: the URL filter's regex line. |

A typical test ingests it:

```python
ingest.run(
    gateway, lg, extract=fake_extract, oddport_lines=fake_oddport, gate_lines=no_kernel_lines, lock=False
)
```

`no_kernel_lines` is defined in each test file that needs it and returns no lines.

## Files

| File | What it covers |
|---|---|
| `conftest.py` | The shared fixtures above. |
| `acr_synth.py` | Synthetic flows for the ACR upload detector, generated from published summary statistics only. |
| `adbreak_synth.py` | A stand-in evening of streaming with ad breaks, as the refused lookups it leaves. |
| `appfront_store.py` | A synthetic store and live record for the session, picture and evaluation tests: readings, connections with their hellos, lookups, and events. |
| `corpus.py` | Not a test file: loads the corpus builder, `tests/corpora/build.py`, for `test_corpora.py`, `test_clienthello.py` and `test_tshark.py`. |
| `absence_baseline.txt` | Not a test file: the sentences of absence that `test_coverage.py` lets stand without a coverage gate. |
| `schema8.sql` | Not a test file: the store's layout at schema 8, from which `test_schema9.py` builds an old store. |
| `tvgw-apply-before-probe` | Not a test file: `tvgw-apply` as it was before the probe, which `test_apply_confirm.py` runs beside today's. |
| `tvgw-apply-v0.2.0` | Not a test file: the `tvgw-apply` of 0.2.0, which `test_wan_gw_mode.py` runs beside today's. |
| `tvdouble.py` | A stand-in that plays the TV's part for the screen test, on a clock of its own: no socket, no sleep, nothing that can run late. |
| `test_acr.py` | The ACR red line: the upload test, daily and hourly, on synthetic flows built from published statistics (acr_synth), and the adtech port wall's counter and samples. |
| `test_acr_profile.py` | The rule-set edits: the Nevo hub regex, rules of our own for `rdl.`, `wiseconfig.` and `ads.lgtvcommon.com`, `lgchhomeapp` as ads, the FAST category allowed and never blocked. |
| `test_act.py` | (web) `tvgw act`: each request the grammar takes and refuses, who may ask, which names are offered and which are refused whatever refused them before, the limits, a stop in the middle of an allow, the reply, `ask()`'s failures, and the two units and the installer's lines. |
| `test_adtech_wall.py` | The adtech port wall in `tvgw-apply`: its place in `tv_out` in every mode, `ADTECH_PORT_WALL=no` removing it, the near misses refused, and the settings record `verify` compares. |
| `ledger_store.py` | A synthetic store for the change ledger, the hour classifier and judge v2: hours of streaming, hours on an input, hours off, changes and gateway samples, each one call. |
| `mutated.py` | Not a test file: `read_source(path)`, a module's text for a test that reads it, and `importable()`, which holds off mutmut's forced failure while conftest.py imports the package. |
| `test_appeval.py` | `tvgw receipt --evaluate` over a store whose every number is known: five evenings the hourly readings saw, a sixth held by a `tvgw tvprobe` log, and the connections of each. |
| `test_appfront.py` | Sessions from the live record and the hourly readings, the connection each session holds, and the pictures learned from them. |
| `test_activity.py` | Passive TV activity from the TV port's byte counters. |
| `test_adbreaks.py` | Ad breaks read from the lookups an ad makes: the rule on cases worked by hand, on a stand-in evening (adbreak_synth.py) and on anything at all; the timers. |
| `test_adguard.py` | AdGuard query-log records: blocked and allowed, reason codes, oddly typed fields, times; `user_rules` read from the YAML. |
| `test_adguard_discipline.py` | AdGuard Home's upgrade and outage discipline: the keys the plan now owns, the schema ceiling, the restart guard, `upgrade()` with its rollback, and the --no-check-update drop-in. |
| `test_adguard_listen.py` | ADGUARD_LISTEN: which addresses AdGuard Home answers DNS on. |
| `test_adguardcfg.py` | AdGuard Home config-as-code: planning, diffing and applying against a realistic YAML. |
| `test_aghuser.py` | AdGuard Home runs as a user of its own, or as root again in the same run with the reason kept. |
| `test_aghinstall.py` | AdGuard Home without the wizard: the pinned release, its archive, the wizard's API, whose AdGuard a computer runs, and the install with its run-scoped rollback. |
| `test_analyst.py` | The daily analyst: what leaves the Pi, how the answer is vetted, and the files it writes. |
| `test_apparmor.py` | tvgw's read lines in the system's AppArmor profile for tshark: install.sh's block and postrm's removal on fixtures, the workflow's rendering of the same file, and the doctor's warning. |
| `test_apply.py` | `tvgw-apply` run for real against stub commands (`nft`, `sysctl`, `ip`, `modprobe`, `flock`) with its paths under `tmp_path`: the shell logic and the rules it hands nft. |
| `test_apply_fail_closed.py` | An apply that ends with no filter loaded leaves the TV dark, never unfiltered, against the stubs of test_apply.py. |
| `test_apply_inplace.py` | tvgw-apply changes a table that stands in place, so an apply removes no hook, and every table ends as a fresh load leaves it, object for object; (ledger) an apply says `load: unchanged` only when it changed nothing (decision 136). |
| `test_apply_check.py` | `tvgw-apply --check` against the stub commands of test_apply.py: it renders and checks, and nothing else. |
| `test_assemble_apply.py` | tools/assemble_apply.py: the firewall script's text lives in per-feature files and the installed script is their assembly. |
| `test_backup.py` | The checked store copy: VACUUM INTO, quick_check before the name, rotation, failure leaves nothing. |
| `test_brief_sections.py` | The brief's red lines and evidence sections on a seeded store: clock hosts (and none under `[clock] model = "none"`), unresolved flows, reverse-lookup sweeps, firmware, standby, the watchdog, Live Plus. |
| `test_calibration.py` | The ledger's calibration of 2026-11-03: "Wi-Fi degraded" only where the link fell short of what the TV pulled, "connections cut early" with their cause. |
| `test_capture.py` | Capture v2 (docs/how-it-works/capture.md): the two capture units, the switch between them, the firewall rule the headers mode reads from, `tvgw verify`'s view of both. |
| `test_capture_filter.py` | The deployed capture filter, compiled and run by tcpdump on a synthetic hour; skipped without tcpdump. |
| `test_cast.py` | The cast door's announcement: the TV's AirPlay record and its bounds, the avahi file, `tvgw cast`, verify's `cast` check. |
| `test_cast_apply.py` | The cast door in the firewall: with `CAST=off` every apply and the guard as before, byte for byte; with `airplay` its rules where they belong. |
| `test_check_commands.py` | docs/site/check_commands.py: the documentation site publishes `main` only while every command and option the user pages name is in the latest release (docs/site/README.md#when-it-publishes). Then the install page's commands against this checkout's own parser and files. |
| `test_check_deploy_window.py` | tools/check_deploy_window.py: which commits change how the live gateway treats the TV, and whether each says so with `Deploy-window: tv-off`. |
| `test_check_doc_words.py` | tools/check_doc_words.py: the install page, the front page and the pages under docs/install/ and docs/use/ stay within their word ceilings, and what counts as a word. |
| `test_check_platform.py` | The platform check, packaging/check-platform.sh (docs/project/packaging.md#the-platform-check), run for real under sh. |
| `test_checkout_root.py` | conftest's ROOT is the checkout wherever the suite runs from. |
| `test_clienthello.py` | The ClientHello byte parser and JA4: fixed cases from the spec, then properties over a few hundred random hellos (seeded, so a failure reproduces). |
| `test_coverage.py` | Design decision 100: each source's gaps over a window, from what the store already keeps, and no sentence that claims an absence across one. |
| `test_cli_golden.py` | Golden output of the read-only subcommands and of the whole brief, and the `sql` command's read-only rules. |
| `test_cli_rich.py` | Rendering branches the fake gateway never reaches, and the usage errors for malformed time arguments. |
| `test_clock_port.py` | The clock port in tvgw-apply, against the stub commands of test_apply.py. |
| `test_companies.py` | The shipped snapshot of AdGuard's companies database. |
| `test_confined_install.py` | (confined) install.sh's way to run the firewall's apply under its unit, and to take the sandbox out where it stops the apply, run for real against fakes of systemctl, journalctl and tvgw-apply. |
| `test_config.py` | Settings parsing: quotes, comments, types, exact switches, retention numbers, an unreadable file. |
| `test_connpoll.py` | The one-second poll: a listing's lines read, the payload taken from the counters, a tick's difference from the tick before, what a failed listing costs. |
| `test_conntrack.py` | conntrack `DESTROY` lines from `flows.log`, including the ones no store can hold. |
| `test_container_harness.py` | The container tier's own parts that need no Docker. |
| `test_corpora.py` | The extractor against its golden corpus (tests/corpora): every reader of a hello must reach the same hellos, names and JA4 strings the corpus expects. |
| `test_deploy_files.py` | The shell jobs as text: what tvgw-analyze promises, checked before it runs anywhere (shell syntax and the contracts between deploy files are in test_deploy_lint.py). |
| `test_deploy_lint.py` | The deploy tree as a system: contracts between files that only the live gateway used to check. |
| `test_deploy_units.py` | The units as text: UTC pcap names and why, the analyze unit's OOM score, no stray `%` or `$` in an `Exec` line. |
| `test_didit.py` | Failed app starts from the live record and the hourly readings, joined with what the gateway refused in the same minutes, and the probation hook `didit.since`. |
| `test_discover.py` | TV discovery: every source is parsed from captured text and the network is a fake. |
| `test_dispatcher_uplink.py` | The NetworkManager dispatcher's words on the uplink's address and router. |
| `test_drills.py` | The fail-closed drills' parts that need no root, and the written safe-state table held to them. |
| `test_dnsgate.py` | The DNS gate feeder: the pcap stream, Ethernet, IPv4 and UDP framing, DNS answers, `nft` batches with their refreshed expiry, the argv and the off switch. |
| `test_dnsq.py` | dnsq, the gateway's own DNS question: only the server's answer to the question it asked is taken. |
| `test_dnsmsg.py` | DNS message decoding from AdGuard's base64 answers, and the decoder's edges: reserved label types, overruns, escaped label bytes, the response code. |
| `test_docgen.py` | The documentation's generated tables through `tools/docgen.py`. |
| `test_docs_links.py` | tools/check_docs_links.py: first the repository itself, where every Markdown link and anchor and every docs path the other files name must resolve (the guard every page move needs). |
| `test_doctor.py` | `tvgw doctor` through a fake Env: each fix path, the per-unit commands, the lock, the questions. |
| `test_doh_update.py` | tvgw-doh-update, run for real with its absolute paths moved under tmp_path. |
| `test_durable.py` | durable.replace(): the order a power cut cannot tear (bytes, fsync, mode, rename, the directory's fsync), the failure paths that leave the old file, and the writers that go through it. |
| `test_encoding.py` | Every text file the package reads or writes names UTF-8, and the CLI's streams are UTF-8, run in a child interpreter pinned to an ASCII locale with UTF-8 mode off. |
| `test_events_apply.py` | What the events workstream changed in the deploy tree, run for real against stubs. |
| `test_evidencekit.py` | The arithmetic every judgement needs: the Wilson interval and the day-block bootstrap. |
| `test_experiments.py` | `tvgw experiment`, design decision 75: its five report-only experiments over a synthetic store (the sixth, design decision 89's ad breaks, is in test_adbreaks.py; the command's test here runs all six). |
| `test_extractor_store.py` | Schema 8: the migration of a schema 7 store, named and nameless hellos into `tls` and `tls_noname`, pruning, `queries.tls_noname`, flow names unchanged, the ECH canary's public names. |
| `test_figures.py` | The documentation figures stay consistent with their shared files, the code and their embeds. |
| `test_flowlog.py` | The flow logger's event socket, found through a fake /proc: the netlink table, the process tree and the descriptors, laid out as the kernel lays them out. |
| `test_flowlog_ingest.py` | The ingest's warning when the flow logger's event socket dropped events: from the counter `tvgw verify --record` stores (flowlog.DROPS_RULE), which a reboot cannot erase. |
| `test_forget.py` | `tvgw forget` on a seeded store and tree: every table and file tree classified, the dry run's counts and never a row, the refusal without `--yes`. |
| `test_fuzz_parsers.py` | Properties of the parsers that read hostile bytes: each one's contract over the inputs hypothesis makes, at the gate's 300 examples, derandomized so a failure reproduces. |
| `test_fuzz_ssap.py` | The probe's and the live reading's readers of a TV's messages never raise, over text and JSON of any shape hypothesis finds, `{"id": []}` among them. |
| `test_fw_lines.py` | `queries.FW_LINES` against the counted comments in `tvgw-apply`. |
| `test_fwcheck.py` | The firewall worked out for every class of packets: the reader and the walk on rules small enough to check by eye. |
| `test_gate_ingest.py` | The DNS gate's kernel lines into the store, and the brief section they feed. |
| `test_get_sh.py` | The one-line installer, get.sh (docs/project/packaging.md#the-installer-getsh), run for real under sh. |
| `test_gfts.py` | nginx URL-filter lines and `biz_code`; a sample substituted for every variable of the deployed `log_format`. |
| `test_guard.py` | The guard of design decision 42 as text and logic: the template's placeholders, transaction shape, rule order and unique comments; the unit's ordering and refused stop; `CO_TENANT_UNITS`. |
| `test_heal.py` | The gateway's own fixes of design decision 156: the rule over the table, when a recorded run asks, the tries and their waits, a fix that keeps being undone, the order, the locks and the pause, and what is told. |
| `test_guard_install.py` | install.sh's guard block run for real against fakes of systemctl, ss, nft and nginx, its paths moved under tmp_path. |
| `test_health.py` | The gateway's own health (src/tvgw/health.py, design decision 73). |
| `test_help_strings.py` | Every command's `--help` can be printed. |
| `test_homeauto.py` | The home-side wall on `auto` (design decision 162): its two renderings, the two checks before a load, what the count keeps, the decision, and the night, the start and `tvgw home off`. What the 10-minute check finds of a loaded wall, `tvgw home refresh`'s ends, and the programs it refused (design decision 163). |
| `test_homewall.py` | The home-side wall with `HOME_WALL=on` (design decision 140): the table `install.sh` renders for each setting, the two settings refused alike by the shell and Python, and `tvgw home`'s `try`, `confirm`, `off` and `boot` against fakes, with what the wall would refuse. |
| `test_imports.py` | Every module of the package imports first, in an interpreter that has read nothing of tvgw: a cycle between modules shows only for the module read first. |
| `test_ingest.py` | End-to-end ingest on the fake gateway: counts, idempotency, rotation, hosts, rules, pruning, broken sources. |
| `test_ingest_gaps.py` | Ingest behaviours the first suite never pinned: persisted keys, cursors, limits, boundaries, locking. |
| `test_install_passes.py` | install.sh's two setup passes, run whole against stub commands with every path it touches moved under tmp_path (the stub pattern of test_packaging.py). |
| `test_killed_writers.py` | Writers killed at a random instant. |
| `test_list_changes.py` | "List changes": the names a blocklist's own update began or stopped blocking that the TV had been using, from the dns table alone, on hand-seeded stores. |
| `test_listguard.py` | The pushed-content guard: the rule forms the model reads and the ones it refuses to guess; AdGuard's precedence, `$badfilter`, `$dnsrewrite`, `$dnstype`, `$client`, `$ctag` and `$denyallow`. |
| `test_later.py` | A module named at a head and read at its first use (later.py), and what each start reads. |
| `test_ledger.py` | The change ledger: the spool, the sampler, events from samples, the hour classifier, the brief's "Changes in effect" and the analyst's counts. |
| `test_ledger_deploy.py` | The change ledger's three shell writers, its settings and its schema: tvgw-apply, the NetworkManager dispatcher and install.sh each append one line to the spool and never fail for it. |
| `test_lgkeys.py` | The key store's key: the reference gateway's key file (the library's pickled key, tvgw's tables at schema 1) migrates once and its first reading hands the library the same key. |
| `test_lgwebos.py` | The LG LAN API reading: exit codes, one printable line per value, and a read that never hangs. |
| `test_listpause.py` | `tvgw pause`: the shared tracker lists off for a few minutes, back on their own two ways, and the names they were stopping at the end. |
| `test_localrules.py` | Site rules: the owner's own allow and block rules, their lint, the commands that write them, and where they sit in AdGuard's plan. |
| `test_logtail.py` | Incremental reading across copytruncate and rename rotation. |
| `test_machine.py` | The gateway's own blocks: the gate in code, the second asking, the add, the take-back, and the settle that makes the filter and the record follow one file; and its allows, with the line they never cross. |
| `test_watch.py` | The watch over those blocks: stays and quick exits from the live reading's lines, which block was behind one, the live look and the hourly question, the repair and each end of its trial, the port wall behind a failed start, and the units that start it. |
| `test_minimize.py` | Minimization at ingest: kernel lines without host name and MAC header, query values as their lengths, title-bearing names as keyed tags. |
| `test_msgtap.py` | The message tap: messages rebuilt from the headers of the TV's packets, the fixed test of a steady beat, the pcap reader, and `tvgw experiment-tap`. |
| `test_namebound.py` | Stage 1 of design decision 70 on hand-seeded stores: the answer record from the query log and its lifetime, the backfill newest first and its coverage, the prune, forget's keys. |
| `test_namecheck.py` | `tvgw check NAME`: AdGuard Home's own check_host answer, asked with tvgw's credentials, said in plain words with where the rule comes from and the fix. |
| `test_names.py` | Public names, LAN and public addresses as the firewall's `lan4` set sees them, reverse names, registrable domains, entropy. |
| `test_nametap.py` | The live name count, stage 2 of design decision 70, without a kernel. |
| `test_nfnl.py` | tvgw.nfnl against fixed bytes, written out here by hand from the kernel's headers (Linux 6.18: netlink.h, nfnetlink.h, nfnetlink_log.h): what the live name count reads. |
| `test_novelty.py` | The analyst's novelty without the rotating video nodes: a first-seen name under a known registrable domain, in an expected category, allowed and carrying content, buys no daily request. |
| `test_off_tripwire.py` | The notice for a TV that speaks while off. |
| `test_ntp_count.py` | The count of the TV's NTP the clock port let through or refused, in the brief. |
| `test_offbox_backup.py` | The copy that leaves the box and the drill that proves a copy restores. |
| `test_one_copy.py` | Helpers written once and named in each module that had a copy: verify's run_cmd is guard's, its read_file scrub's, its file_mtime updates'; listguard's address test is profile's. |
| `test_onscreen.py` | The on-screen record: the owner's dated answers about TV settings the TV does not report. |
| `test_onscreen_store.py` | The on-screen record in the store and the brief. |
| `test_parsers_gaps.py` | Boundaries and defaults across the parsers, the profile and the store. |
| `test_packaging.py` | The .deb (packaging, R&D §8.2): its layout, its maintainer scripts, the lock, the release job, and the build a pull request runs. |
| `test_pcaps.py` | The pcap directory as a store: which file the capture is writing (from a /proc tree), which are finished, and which retention may delete. |
| `test_pick_tests.py` | `tools/pick_tests.py`: the tests chosen for a changed module (one hop, no second), test file, helper, other file or deleted file, `ALL` for the fixtures, `--explain`, a git range with the working tree and new files, and mutmut's stats file, which is ignored with one line when unreadable. |
| `test_plain.py` | The plain brief: its golden lines, the tiers, every red line's row, the menu paths from the profile, the first-day line, and BRIEF_STYLE. |
| `test_policy.py` | The admission check: what AdGuard would answer before and after a change, judged against the names the TV must reach and against what the change says it does. |
| `test_ports.py` | `tvgw ports`: whether STRICT_PORTS and the clock port's narrowing have two clean weeks, and what is decided for a wall on auto. |
| `test_probe_ports.py` | The probe's port steps: the ports the TV uses pass, the clock port is refused when the last apply closed it, and an unusual port is refused exactly when that apply refuses them. |
| `test_profile.py` | The LG profile, loading and validation (the `[clock]`, `[support]` and Wi-Fi tables among it), the lint, the generated rules, the nginx files against the profile, the categorizer against its reference. |
| `test_profile_firewall.py` | A profile's `[firewall]` table: the clock port its TV gets. |
| `test_profile_property.py` | The five bundled profiles against every rule the lint lets in (L5-6, design decision 86). |
| `test_profile_records.py` | Profile format v2: the `[[lan_api]]` and `[[privacy_setting]]` records and their provenance, the citation check for `.rules` files, and what `tvgw profile` prints. |
| `test_queries_cli.py` | Queries, the brief and the CLI on a store built from the fake gateway. |
| `test_queries_gaps.py` | Read-side queries on hand-seeded data: columns, day windows, limits, ordering, ECH, periodic connections. |
| `test_quic_fallback.py` | The QUIC fallback watch: each refused QUIC attempt the capture stored. |
| `test_record_deploy.py` | The retention the deploy files set: logrotate's policy, the journald drop-in, and the install.sh block that writes it, run here on fixtures. |
| `test_refused.py` | `tvgw refused` against a query-log file written as AdGuard appends it and a loopback stand-in for its query-log API. |
| `test_release_notes.py` | A release's notes (packaging/release_notes.py, .github/release-notes.md.in) and the changelog convention they read: a version's section starts with `### Highlights` and `### Status` (docs/project/packaging.md#the-changelogs-highlights-and-status). |
| `test_release_publish.py` | A release's own files and its publication (docs/project/packaging.md#releases). |
| `test_report.py` | The report path `tvgw-analyze` runs: ISO week bounds, the weekly by-day table, `tvgw report` through the CLI, the TV line as power runs. |
| `test_privacy.py` | `tvgw privacy`, design decision 133: the list file's shape, the 30-day and one-hour rules, what is marked done, the 180-day mark and the weekly report's line. |
| `test_requests.py` | `tvgw requests`, design decision 75: the companies the TV reached against the ones it only tried to reach, and the drafts. |
| `test_research2_hooks.py` | The places research pass 2's workstreams meet, wired at integration. |
| `test_resolver.py` | Who answers the TV's lookups: the presets, `tvgw resolver list`, `show`, `set` and `test`, the change ledger's line, the brief's Coverage line and setup's one question. |
| `test_rewrite_doc_paths.py` | tools/rewrite_doc_paths.py: first the repository, which must already be as the page map says (each page at its new path, every pointer at it, the stubs and the placeholders written). |
| `test_review.py` | `tvgw review`, design decision 128: every section's numbers from a made-up store, the period's edges, an empty store, a store without a table, `--json` and `--names`, and a store that is not touched. |
| `test_rulestats.py` | Design decision 82: what each of the owner's rules and each list did for the TV, from the store. |
| `test_schema9.py` | Schema 9, research pass 2's one bump: a populated schema 8 store migrates once, keeps every row. |
| `test_screentest.py` | The screen test: the exact rank test against every choice of half counted one at a time, with ranks counted another way. |
| `test_scrub.py` | The scrubber: what the gateway prints where others read it holds no address outside TV_NET, no MAC, no USB adapter name, no host, TV, Wi-Fi or user name. |
| `test_seal.py` | VPN_DNS_SEAL: the gateway's own plain lookups held off the uplink while the VPN's tunnel is down, for a bounded time. |
| `test_setup.py` | `tvgw setup` and the settings-file writer behind it. |
| `test_site_prebuild.py` | The documentation site's build (docs/site/README.md): docs/site/prebuild.py on throwaway trees, the built-HTML check docs/site/check_site.py on throwaway sites, and mkdocs.yml against the landing page. |
| `test_status.py` | `tvgw status`: three lines about now from /run/tvgw/status.txt alone, and its exit tiers; (decision 130) what changed since the account last looked, from the 10-minute check's log: the newest 12 lines, the TV's lines by whole days, a look marked only on a terminal, `--since`, and a log that cannot be read. |
| `test_store_version.py` | The store's version is never lowered: a writer refuses a store a newer tvgw wrote, having written nothing to it, and says so in one line. Layout 19 drops the removed features' tables and the attention count's counters, and nothing else (decision 147). |
| `test_supply_chain.py` | The repository's automation as a system: what no job can be trusted to check about itself. |
| `test_sync_bench.py` | tools/sync_bench.py, the measure behind the store's synchronous=EXTRA. |
| `test_tizen.py` | The Samsung reader (src/tvgw/tizen.py): one GET to a fake TV on 127.0.0.1, never anything else; what a reading keeps and what it never keeps; the replies it refuses. |
| `test_tshark.py` | tshark rows into TLS hellos (named, nameless, partial, QUIC, with JA4 from the fields), HTTP requests and SYNs; the sandbox's properties; repeats dropped; and `extract` against a scripted tshark. |
| `test_tv_quiet.py` | `tvgw tv quiet` on a fake store, reading history and port counters. |
| `test_tv_side.py` | The TV side templated (packaging, R&D §8.4.1): TV_IF, TV_NET and GW_IP come from the settings file everywhere, with the shipped values as defaults. |
| `test_typecheck_list.py` | The list of modules mypy does not hold to their types yet, and `tools/check_types.py`, which judges mypy's output and keeps the list getting shorter. |
| `test_update_guard.py` | Design decision 120: the update guard. |
| `test_updates.py` | What the gateway installs on its own, what it asks GitHub and what it tells the owner. |
| `test_updates_blame.py` | Design decision 137: an update answers only for a check it broke, since the checks are read right before an install and after it. |
| `test_updates_owner.py` | What the owner reads about updates: the brief's New and Updates lines, verify's `updates` check and the doctor's words, `tvgw updates` and its refusals, and install.sh's timer block. |
| `test_updates_safe.py` | Design decision 109: a restart only on proof, a new tvgw judged or put back whatever ends its check, and a store that goes back with the package. |
| `test_upgrade_check.py` | The Python steps of the upgrade check (packaging/upgrade_check.py) and the script's loop over the releases it starts from, with the upgrade itself stubbed out. |
| `test_uplink.py` | Is the gateway why the TV buffered? |
| `test_uplink_router.py` | Does the home router answer the gateway? |
| `test_user_pages.py` | The user pages read as plain words: the front page, the landing page, what it stops, and the pages under docs/install/, docs/use/ and docs/tv/ (A13 of docs/project/writing-docs.md). |
| `test_lg_depth.py` | LG depth across webOS generations: the key store's manifest and refusal records, the handshake that reads the TV's release and checks the stored key. |
| `test_receipt.py` | `tvgw receipt`: the evening screen, the receipt, the picture, the replay and why, over the six evenings of test_appeval's store. |
| `test_tvlive.py` | The live reading's connection discipline, without a TV. |
| `test_tvprobe.py` | `tvgw tvprobe` against a fake SSAP server on localhost. |
| `test_vendor_profiles.py` | The DNS-only vendor profiles: samsung-tizen, roku and vizio-smartcast, and the general profile, generic-tv. |
| `test_wan_gw_mode.py` | WAN_GW_MODE: how tvgw-apply finds the home router for table 100's default route. |
| `test_verify.py` | `tvgw verify` against a scripted gateway: every check's pass and failure, the forwarding outage, recording, the counter series behind "Firewall held". |
| `test_probe.py` | `tvgw probe`: what it plans, how it judges, what it runs, and that it leaves no trace. |
| `test_apply_confirm.py` | tvgw-apply with TV_PROBE and APPLY_CONFIRM, against the stub commands of test_apply.py. |
| `test_make_deploy.py` | `make deploy` records what it deployed, `make deployed` reads it back and `make window` asks the deploy-window check about the commits since. |
| `test_verify_depth.py` | verify's checks of the gateway's blind spots, and the must-allow names asked twice. |
| `test_verify_plain.py` | verify's plain layer: every check in `PLAIN` and in exactly one group, in run order; plain words: short sentences, and no engineering term outside a command. |
| `test_verify_scrub.py` | `tvgw verify` prints no home identifier. |
| `test_vpn_boundary.py` | The VPN boundary in the brief: the Pi's own lookups that left by the uplink, counted by tvgw-apply's post_leaks chain, as a red line of their own. |
| `test_virtual_dnsprobe.py` | The virtual suite's DNS probe (tests/virtual/dnsprobe.py) without root: the question it sends and how it reads the three answers the strip test judges, from hand-built messages. |
| `test_virtual_harness.py` | The virtual gateway's own parts that need no root: the matrix file, the conf, the variants, the counter parser, and the probes and services of tests/virtual/agent.py over loopback. |
| `test_wallnight.py` | The night run of design decision 160: a ready wall goes up with one apply, and the file and the firewall are as before when that did not hold. And of 161: what it asks before, when it stops trying, and a wall opened again at once. |
| `test_walls.py` | What the firewall refused, in `tvgw refused`. |
| `test_web.py` | The page on the home network: its server, its pages against a store built from the fake gateway, its headers, its limits, and its refusals. |
| `test_web_front.py` | (web) The front page's cards, each there only while it is true; the page's two actions: who may ask, for which names, and the two lines the page can send the helper; the privacy and receipt pages; the manifest and the icon. |
| `test_web_on.py` | `tvgw web on` and `tvgw web off` (design decision 153), with stand-ins for the password prompt, openssl, qrencode and systemctl. |
| `test_webauth.py` | The page's sign-in, without a server: the password's hash, the sessions in memory, the limit on failed sign-ins and the sign-in form's token. |
| `test_web_verify.py` | `tvgw verify`'s `web` check at each finding and level, the parser of `/proc/net/tcp` and `tcp6`, `cotenants_denied` reading `tvgw-web`'s filter and `IPAddressAllow`, and the doctor's notes. |
| `test_writes.py` | `tvgw writes`: the `io.stat`, block-stat and journal parsers, the report on a made-up /sys tree, and the line every tvgw service carries, said only by a service's own process. |

The `*_gaps.py` files pin behaviors the first suite missed.

## Golden tests

`test_cli_golden.py` pins exactly what each command prints, so a change to a column is a visible diff. The expected outputs are inline: the `GOLDEN` list for subcommands and the `BRIEF` string for the whole brief. Lines are compared with trailing spaces removed.

To regenerate the brief after an intended change:

1. Write the rendered brief to a file. On your workstation:

   ```sh
   TVGW_GOLDEN_OUT=<file> python3 -m pytest tests/unit/test_cli_golden.py -k brief_text
   ```

2. Read the file line by line; the test still fails, because `BRIEF` is unchanged.
3. Paste the file into `BRIEF`, and run `make gate`.

For a subcommand, edit its entry in `GOLDEN` by hand.

## Adding a parser test

1. Copy the line exactly as the gateway wrote it, from `flows.log`, the query log, `gfts.log` or `journalctl -k`.
2. Replace every site identifier ([A12 in writing these pages](../../docs/project/writing-docs.md)): a home-LAN or uplink address becomes a documentation address such as `192.0.2.48`, a MAC becomes `b4:b2:91:aa:bb:cc`, and host names go. Keep the TV's `10.10.10.17` and the gateway's `10.10.10.1`.
3. Put it in the test file as a constant, or in `conftest.py` when ingest tests need it too. Long lines are allowed under `tests/`.
4. Assert on every field the parser returns, and add the malformed neighbor: truncated, another client, a missing field.

## Mutation testing

`make mutmut` runs `mutmut run` and then `mutmut results`, with the settings in `pyproject.toml`: mutate `src/tvgw/`, test with `tests/unit/`, leave out `src/tvgw/lgwebos.py`, and run the stats and clean runs before the mutants on every core and to their end, so that a test failing there is listed with every other one that does. It is slow; CI runs it twice a week and on a manual run ([how a change reaches the gateway](../../deploy/README.md#how-a-change-reaches-the-gateway)). For each surviving mutant, add a test that kills it or decide the mutation is equivalent. `make clean` removes `mutants/` and the mutmut cache.

mutmut runs the suite from `mutants/`, where it puts the mutated `src/` beside copies of `tests/` and `pyproject.toml`, and nothing else of the checkout. A test reads the repository's other files (`deploy/`, `docs/`, `.github/`, `packaging/`) through `conftest.py`'s `ROOT`, which walks up to the checkout; one that works it out from its own path, as the folder two above the file, finds `mutants/` there and fails at collection, as the weekly run of 2026-11-02 did. Two more things follow from the copy. `mutants/` sits inside the checkout, so a test that walks the whole tree leaves it out, as `.gitignore` and the link check do (`test_figures.py`'s list of pages). And the code under test runs from `mutants/src`, so a function that looks for a file beside itself, as `setup.find_installer()` looks for `deploy/install.sh`, finds none there; its tests make it run from `ROOT` (`run_from_the_checkout` in `test_setup.py`). mutmut also runs the suite more than once in one process, a stats run and then a clean run before the mutants, and a test module is imported once: anything a test spends, such as an iterator in a `parametrize` list, is made inside the test, or the second run finds it spent. A test that reads a module's own text, such as `test_the_module_can_send_no_other_request` in `test_tizen.py`, the guard against sentences of absence in `test_coverage.py` and the walk of the package in `test_receipt.py`'s `test_an_inferred_label_never_reaches_the_picture_learner`, reads it with `mutated.read_source()`: in `mutants/src` every module holds all of its mutants beside its code, and the test skips there, saying so, as the clean run of 2026-11-16 needed. A test that also checks behaviour keeps that half in a test of its own, which runs there and kills mutants. Before the mutants mutmut also checks that the suite can fail at all, with every function of the package raising, also those a module runs while it is imported: `conftest.py` imports the package inside `mutated.importable()`, which holds that off while it imports, and computes nothing of the package while it loads (`capture_env()` makes `RING` and `CAPTURE_ENV` at first use), so the check fails in the tests, as it must, and not in the conftest, which pytest reports as a usage error that stops the job ([design decision 113](../../docs/history/design-decisions-96-125.md#113-nothing-after-the-last-ingest-is-judged-a-reading-inside-a-session-the-live-reading-held-is-stored-as-it-had-it-every-refused-lookup-counts-on-the-tv-line-and-an-address-change-that-cut-nothing-is-news)).

## Gotchas

- Read the time through the injected `now` parameters the queries take. Code that reads the clock another way, such as `datetime.now()`, escapes `frozen_now`.
- `fake_extract` asserts on the pcap name. If you add a pcap to the tree, update it.
- The shared `lg` fixture is the bundled profile; a test of another profile loads its own.
- Never add a real MAC, a home-LAN address, a host name or a ZIP code to a fixture.
