# The tvgw package

The Python side of the gateway: parsers for every log and capture the gateway writes, the store, the hourly ingest, the queries behind the brief, `tvgw verify`, AdGuard Home as configuration, the analyst and the CLI. This page owns the module map, the rules the code follows and the ways to extend the code, for developers changing the Python code; every command, its arguments, privileges and exit codes are in [the commands](../../docs/reference/commands.md). The firewall, the capture and the units are shell and systemd, described in [deploy/README.md](../../deploy/README.md).

## Module map

Every module in `src/tvgw`, with the modules and commands that mainly use it. `grep` finds the rest.

| Module | What it is | Used by |
|---|---|---|
| `__init__.py` | The package docstring and `__version__`, which `tvgw --version` prints. | `cli` |
| `__main__.py` | `python3 -m tvgw`: the CLI from a checkout before it is installed, so `tvgw setup` can run on a gateway that has no `tvgw` command yet. | `python3 -m tvgw` |
| `appeval.py` | `tvgw receipt --evaluate`: how well the app in front explains the TV's traffic, in numbers. | `cli` (`tvgw receipt --evaluate`) |
| `appfront.py` | The app in front: viewing sessions from the TV's own account of itself, every connection held against the session it started in, and each app's picture learned over days. | `receipt`, `appeval`, `tvlive`, `ingest` (the events' parser), `analyst` (the app in front for a traffic shape) |
| `activity.py` | Passive TV activity: when the TV was on, from the TV port's own byte counters, for any TV. | `queries` (the standby line, once calibrated), `ledger` (the classifier, without readings), `cli` (the plain brief's estimate, `tvgw activity calibrate`) |
| `act.py` | `tvgw act`: the root helper behind the page's two actions, and the page's side of its socket. | `cli`, `machine` (what only a person may allow), `web`, `webpages` |
| `adbreaks.py` | Ad breaks read from the lookups an ad makes. | `experiments` |
| `adguard.py` | AdGuard Home: its on-disk query log and its user rules. | `ingest`, `gfts`, `refused` |
| `adguardcfg.py` | AdGuard Home as configuration: lists, rules and settings the gateway needs, applied to AdGuardHome.yaml. | `cli`, `analyst` |
| `analyst.py` | The daily analyst: one reading of one day's evidence by Claude, as proposals. | `cli` |
| `aghuser.py` | AdGuard Home without root: a user of its own, one capability, and the way back. | `cli`, `aghinstall`, `verify` |
| `aghinstall.py` | AdGuard Home without the wizard: AdGuard's own release, pinned and hash-checked, set up through its first-run API on loopback. | `cli`, `namecheck`, `refused` |
| `backup.py` | A daily, checked copy of the store beside it. | `cli` |
| `clienthello.py` | A TLS ClientHello read from raw bytes (never raises; a cut hello comes back incomplete), and `ja4()`/`ja4_r()`, the JA4 fingerprint of a hello however it was read ([the extractor](../../docs/how-it-works/extractor.md#ja4)). | `tshark` |
| `cast.py` | The cast door's announcement: the TV's AirPlay record read within bounds, written as avahi's static service (design decision 126). | `cli`, `verify` |
| `cli.py` | The `argparse` wiring (`build_parser()`), one `cmd_*` function per command, `table()`, `render_brief()`, (plain) `plain_lines()` for the plain brief, and `clean()` for text from the TV. | the `tvgw` entry point in pyproject.toml |
| `companies.py` | The company behind a name, from tvgw's snapshot of AdGuard's companies database. | `namecheck`, `refused`, `plain`, `rulestats`, `adbreaks` |
| `config.py` | Gateway settings: `/etc/tvgw/tvgw.conf` (KEY=VALUE, shell-style) plus the paths everything uses. | every command, through `cli.main()`; `setup` writes through it |
| `connpoll.py` | The one-second poll: what the TV sent, second by second and destination by destination, read from the connection table. | `cli` |
| `conntrack.py` | Parses `conntrack -E -e DESTROY -o timestamp,extended` lines into `Flow`; `directions()` and `counter()` read the two directions of any line conntrack prints. | `ingest`, `connpoll` |
| `coverage.py` | When was a source of the record not looking? | `queries`, `receipt`, `drafts`, `plain`, `cli` |
| `db.py` | The store: one SQLite file, rollback journal (readers need no extra files), versioned schema. | `ingest`, `verify`, `cli` |
| `didit.py` | Failed app starts, read from the TV's own account of itself and joined with what the gateway refused in the same minutes. | `receipt` (`failed_starts`), `queries` (the brief's `failed_starts`), `cli`, `plain` |
| `discover.py` | Find the TV on the gateway's TV-side network and learn its identity, so the operator never has to look up a MAC address. | `cli`, `setup` |
| `doctor.py` | `tvgw doctor`: what is wrong with the gateway, in plain words, and the fix for it. | `cli` |
| `dnsgate.py` | DNS-gated egress, the count-only phase: feed `inet tvgw_gate resolved4` with every IPv4 address the resolver hands the TV. | `cli` |
| `privacy.py` | `tvgw privacy`: the privacy switches in each service's own account, for the apps the TV used, and which the owner marked done. | `cli` |
| `drafts.py` | `tvgw requests`: the companies the TV reached, against the ones it only tried to reach. | `cli` |
| `evidencekit.py` | The arithmetic a judgement needs: how far a share can be trusted. | `activity` |
| `experiments.py` | `tvgw experiment`: the cheapest experiment of five of research pass 4's inventions and one of pass 6's, each a report over the store that changes nothing. | `cli` |
| `flowlog.py` | The flow logger's event socket, found and read through /proc: how many events the kernel could not queue to it. | `verify`, `ingest`, `queries` |
| `dnsmsg.py` | Decode the answer section of a raw DNS message (RFC 1035), as AdGuard stores it base64-encoded. | `adguard`, `adguardcfg`, `dnsgate`, `dnsq` |
| `dnsq.py` | A plain UDP DNS question to a given server, decoded with `dnsmsg`. | `verify`, `adguardcfg`, the hardware tests |
| `durable.py` | One file replaced whole, in an order a power cut cannot tear. | `adguardcfg` (AdGuard Home's YAML and binary, `sync_dir`), `aghinstall` (the admin file and the marker, `sync_dir`), `backup` (each copy's folder, `sync_dir`), `discover` (the settings file, `sync_dir`), `localrules` (its rules file, `sync_dir`, and its restore), `since` (the log of what changed, past 2,000 lines), `tvlive` (the give-up counts), `updates` (the update guard's rename, `sync_dir`), `homewall` (the try and the confirmation) |
| `forget.py` | `tvgw forget`: delete the gateway's viewing record, keep the gateway. | `cli`, `ingest` |
| `fwcheck.py` | The firewall, worked out for every packet the rules can tell apart. | `fwpolicy`, the unit tests |
| `fwpolicy.py` | What the firewall promises, one promise at a time. | the unit tests |
| `gfts.py` | Parses the nginx URL-filter log and extracts `biz_code`. | `ingest`, `queries` |
| `guard.py` | The guard's Python half: the co-tenant drop-ins (the filter against the TV, and the one that keeps a co-tenant out of tvgw's files), avahi's interface deny, the reads `tvgw verify` makes of the guard and of dnsmasq, and what listens on the home network. | `cli`, `verify`, `homewall` |
| `heal.py` | The fixes the gateway runs itself for a check that fails: which checks have one, when a recorded run asks, the three tries, and what is told of each. | `cli` (`tvgw heal`), which `tvgw-heal.service` runs; `verify` (the end of a recorded run); `tools/docgen.py` |
| `ingest.py` | Incremental ingest of every source into the store. | `cli` |
| `homewall.py` | The home-side wall, `inet tvgw_home`: tried with its way back armed first and the programs it would refuse named, confirmed only from a new ssh connection, loaded at boot only as confirmed, and taken down. | `cli` (`tvgw home`), which `tvgw-home.service` and the try's timer run; `homeauto`, `verify` (`home_wall`) |
| `homeauto.py` | The same wall with `HOME_WALL=auto`: it counts what the home network uses on this computer and refuses nothing, then closes the rest at night, with ssh and each program that was used kept open. Then it holds the loaded wall to what listens now (`misfit`, `refresh`), takes it down when it cannot let ssh in, and names the programs it refused. | `cli` (`tvgw home` and the brief), `wallnight`, `forget`, `verify` (`home_wall`, `tvgw status`'s notes) |
| `health.py` | The gateway's own health, sampled every 10 minutes beside the change ledger's counters, and the findings that need the owner. | `verify`, `queries` |
| `later.py` | A module named at the head of another and read at its first use: `later.module("tvgw.queries")` stands in for the module until an attribute of it is asked for. | `cli` (the eight modules its commands share), `watch` (what only some of its runs need), `lgwebos` (`asyncio`, `ssl`) |
| `ledger.py` | The change ledger and the hour classifier. | `ingest`, `verify`, `queries`, `cli`, `policy` |
| `localrules.py` | Site rules: the owner's own allow and block rules for AdGuard Home. | `cli`, `adguardcfg`, `analyst`, `namecheck`, `rulestats`, `listpause` and `resolver` (the rules lock) |
| `lgkeys.py` | tvgw's half of the LG key store: the client key itself, which manifest a pairing was made with, and whether the TV still takes the key. | `lgwebos`, `ingest`, `verify`, `cli` |
| `lgwebos.py` | LG webOS LAN API (SSAP, wss on tcp/3001): read the TV's privacy-relevant settings. | `cli`, `queries`, `verify`, `setup` |
| `listpause.py` | `tvgw pause`: the shared tracker lists off for a few minutes, back on their own, then the names they were stopping. | `adguardcfg`, `cli` (`tvgw pause`, `tvgw adguard diff`), `verify` |
| `listguard.py` | What a subscribed blocklist can do to the TV's own rules, and what each update of one changed. | `ingest`, `queries`, `cli`, `policy` |
| `logtail.py` | Reads new complete lines from a growing log and survives `copytruncate` and rename rotation. | `ingest` |
| `machine.py` | The gateway's own blocks and allows: which it may add, how one goes in and how one comes out. | `analyst`, `cli`, `localrules` (the record of an allow), `verify`, `watch` |
| `watch.py` | The watch over those blocks: the live reading's lines as stays, which is a quick exit, which block or port wall of the gateway's own was behind it, and the two looks that take it back or down, or allow the name a shared list refused. | `cli` (`tvgw watch`), which `tvgw-watch.service` runs |
| `minimize.py` | What ingest keeps of a row, and `IdMask`, which withholds identifier-shaped runs from what the analyst sends and puts them back in the answer. | `ingest` |
| `msgtap.py` | The message tap's kernel: what the TV sends inside one connection, rebuilt from packet headers alone. | `msgtaprun` |
| `msgtaprun.py` | `tvgw experiment-tap`: the message tap's shadow run. | `cli` |
| `namecheck.py` | `tvgw check NAME`: what AdGuard Home does with one name for the TV, and why, in plain words. | `cli`, `refused`, `rulestats` |
| `namebound.py` | Name-bound egress, stage 1: which names the filter answered with which address, and whether each TLS connection the TV made named one of them. | `ingest`, `queries`, `plain`, `cli` |
| `nametap.py` | Name-bound egress, stage 2: the live count, read beside the packet path. | `tvgw names-tap`, `verify`, `queries` |
| `names.py` | Which names are public internet names, which addresses are the home LAN (`LAN_NETS`, the firewall's `lan4` set), registrable domains, and Shannon entropy for random-looking labels. | `ingest`, `queries` |
| `nfnl.py` | nfnetlink, the few messages the live name count speaks. | `nametap.py` |
| `onscreen.py` | On-screen confirmations: the owner's dated word on a TV setting the TV does not report. | `cli` (`tvgw tv confirm`), `ingest` |
| `ownwrote.py` | The sentence every tvgw job says as it ends, how many bytes its process wrote, with the standard library only so that saying it loads nothing else; `writes` imports it. | `cli`, `writes` |
| `pcaps.py` | The pcap directory as a store: which files the capture has finished with, and which may go. | `ingest`, `cli` |
| `plain.py` | The plain brief: one day in plain words, for a reader who gives it five seconds. | `cli`, `refused` |
| `policy.py` | One check of effects at the one place every change of the TV's DNS policy passes. | `adguardcfg` (through its hook), `machine`, `cli`, `localrules`, `listpause`, `resolver` |
| `ports.py` | `tvgw ports`: is each port wall ready to refuse? And, for a wall on `auto`, what is in force and why (`walls.decided`). | `cli` (`tvgw ports`, the brief), `forget`, `homeauto`, `refused`, `wallnight`, `watch` |
| `probe.py` | `tvgw probe`: a test client beside the TV's port, for a few seconds, that asks whether the gateway's path for the TV is whole and whether the walls stand. | `cli` (`tvgw probe`), which `tvgw-apply` runs around a confirmed apply; `verify` (`tv_probe`); `fwpolicy`, `nametap` |
| `walls.py` | What the firewall itself refused the TV in the last minutes, from its counters and its log samples. | `refused`, `ports`, `review`, `watch` |
| `wallnight.py` | The night run that puts a port wall on `auto` up, through `tvgw-apply`, and puts the file back when that did not hold; and the apply that opens one again. Then the home-side wall's night (`homeauto`). | `cli` (`tvgw ports --decide` and `--open`), which `tvgw-walls.service` runs |
| `profile.py` | TV profiles: everything vendor-specific, loaded from a TOML file and its companion `.rules` file. | every command; `ingest`, `queries`, `adguardcfg`, `analyst`, `verify` |
| `protected.py` | The names the TV must always reach, each with the reason, which the admission check judges every change of the TV's DNS policy against. | `policy` |
| `queries.py` | Read-side queries over the store: the daily brief and the questions an operator asks most. | `cli`, `analyst`, `msgtaprun` |
| `quiet.py` | `tvgw tv quiet`: may a deploy that changes the network run now? | `cli` |
| `resolver.py` | Who answers the TV's lookups: a short list of checked operators, and a change that is all or nothing. | `cli`, `setup`, `ledger` |
| `refused.py` | `tvgw refused`: what the filter refused the TV in the last minutes, the likeliest cause first. | `cli` |
| `review.py` | `tvgw review`: the counts an evaluation of the gateway needs, section by section, read from the store where it lives. | `cli` (`tvgw review`) |
| `rulestats.py` | What the owner's own rules and each list did for the TV, from the store. | `cli` (`tvgw rules --local`, `tvgw lists`, `tvgw report --week`) |
| `screentest.py` | The screen test's kernel: does anything the TV sends follow what is on its screen? | `cli` |
| `scrub.py` | What the gateway may print where others read it: text with the home's identifiers replaced. | `verify`; by hand, before output is shared |
| `seal.py` | The gateway's own plain lookups held off the uplink while its VPN's tunnel is down, for a bounded time, behind `VPN_DNS_SEAL`. | `cli` (`tvgw seal`), which the dispatcher and `tvgw-vpnseal.service` run |
| `setup.py` | `tvgw setup`: the guided installer. | `cli` |
| `since.py` | What changed on the gateway between two looks, for `tvgw status` and the page. | `verify` (`--record` appends to the log), `status`, `cli` (`--since`), `web` |
| `status.py` | `tvgw status`: is it working now, and do I need to do anything? | `cli` |
| `receipt.py` | `tvgw receipt`: what the TV talked to, by the app that was in front. | `cli` (`tvgw receipt`), `queries` (the brief's section) |
| `tizen.py` | Samsung Tizen's REST interface (tcp/8001): read a Samsung TV every hour without pairing. | `cli` (`tvcheck` for `samsung-tizen` only), `discover` |
| `tvlive.py` | The live reading: one read-only session to an LG TV, held only while the TV is on. | `cli` (`tvgw tvlive`), `lgwebos` (the reading counts its attempts), `ingest` (the events file's name) |
| `tshark.py` | tshark field extraction from the gateway's pcaps. | `ingest` |
| `uplink.py` | Is the gateway why the TV buffered? | `queries` (the brief's `uplink`), `plain` (`uplink_items()`, (decision 114) `uplink_dead()`), `verify` (`uplink_quality`), `cli` (`tvgw uplink`), (decision 114) `status` (its plain words for a silent router) |
| `updates.py` | What the gateway keeps current on its own, and what it tells the owner. | `cli`, `verify`, `queries`, `plain` |
| `verify.py` | `tvgw verify`: does the gateway still hold? | `cli` |
| `web.py` | The page on the home network: its server, its two forms, and `tvgw web on`, `off`, `password`, `cert` and `dropin`. | `cli` (`tvgw web`), which `tvgw-web.service` runs; `setup`, `verify` (`web`) |
| `webauth.py` | The page's sign-in: the password's hash, the sessions in memory, the limit on failed sign-ins and the forms' tokens. | `web`, `verify` |
| `webpages.py` | The page's HTML, with every value from the record escaped. | `web` |
| `writes.py` | `tvgw writes`: who writes to the system disk, from each process's own write count, the sentence each tvgw job says as it ends and the health samples. | `cli` |
| `profiles/` | The bundled profiles, shipped as package data: [profiles/README.md](profiles/README.md). | `profile` |
| `data/` | Data shipped as package data, under its own licence: the companies snapshot and its advertising rows, data/README.md. | `companies` |

## How the modules fit

The figure groups the modules by layer, and each arrow points from a layer to the one that consumes what it produces; the [module map](#module-map) names each module's consumers. `config` supplies `Settings` to every command through `cli.main()`.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../../docs/diagrams/fig-14-modules.dark.png">
  <img alt="The package's main modules on one line that data moves along: Parse (logtail, conntrack, adguard, dnsmsg, gfts, clienthello, tshark, pcaps) gives records to Load (ingest, minimize, names, profile), which writes rows to the Store (db); Read (queries, ledger, receipt, appfront) turns them into reports and packs for Use (cli, analyst, plain, web). Below, the modules that act on the system, in six groups: check and repair, the filter, the gateway's own blocks, the walls, the TV, and its own upkeep. They serve the commands; verify, listguard, listpause, machine, updates, backup, forget and act, and the analyst above, also write the store. config gives every command its settings in cli.main()." src="../../docs/diagrams/fig-14-modules.light.png" width="960">
</picture>

*The package's main modules by layer: data moves one way, from the parsers through ingest into the store and out through queries to the commands; those in solid blue also write the store.*

- **The parsers** turn lines into dataclasses. `logtail` reads new lines from the growing logs; `conntrack`, `adguard` and `gfts` parse them; `dnsmsg` decodes the DNS answers inside AdGuard's records; `pcaps` says which captures are finished and `tshark` reads them, with `clienthello` for the hellos tshark leaves undissected and for JA4. `names` and `profile` judge the names those records carry.
- **The store.** `ingest` writes all of it into the SQLite file `db` defines. `verify` writes its verdicts and the firewall counters there too.
- **The read side.** `queries` reads the store through a connection the CLI opens and returns plain data. `cli` renders it, and `analyst` builds on the same `window_report()`.
- **AdGuard and the resolver.** `adguardcfg` builds AdGuard Home's configuration from the profile and the machine's rules file, which it reads through `localrules`, and waits for the resolver with `dnsq`. `verify` asks the resolver through `dnsq` as well. (adguard) `namecheck` asks AdGuard's API about one name through `aghinstall` and names the source of the rule from `adguardcfg`'s plan. (refused) `refused` reads the query log through `adguard` and `aghinstall`, and names each refused name's source and fix through `namecheck`; `companies` gives `namecheck`, `refused` and `plain` the company behind a name. `dnsq` and `dnsgate` decode answers with `dnsmsg`.
- **The standalone modules.** `dnsgate`, `discover`, `lgwebos`, (samsung) `tizen` and `backup` are called from `cli`, and `discover` asks `tizen` whether a device another signal names Samsung is a Samsung TV. `setup` strings `discover`, `lgwebos`, `config`'s writer, the installer and `verify` together for `tvgw setup`. `lgwebos` also gives `queries` the Live Plus key (`ACR_KEY`).

Data comes back in one place. `analyst` writes the `judgments` rows and reads them back for its next pass; `machine` writes the `auto_rules` rows, which follow the gateway's own rules file ([design decision 157](../../docs/history/design-decisions-149-166.md#157-the-gateway-blocks-on-its-own-again-one-name-checked-by-the-gateway-and-by-a-second-model-and-made-to-match-one-file)).

## Rules of the code

- **Parsers are pure.** A parser takes a line or bytes and returns a dataclass, a list or `None`, and reads no file and no clock: `conntrack.parse_flow()`, `adguard.parse_querylog_line()`, `gfts.parse_line()`, `tshark.parse_row()`, `clienthello.parse_record()`, `dnsmsg.decode_answers()`, `dnsgate.addresses()`, `discover.parse_leases()`. The tests feed them lines captured on the gateway.
- **`ingest.py` is the only writer of the base tables.** The tables loaded from the gateway's logs and captures, and the ingest bookkeeping, are written by `ingest` alone. Other writers own their own rows: `verify.record()` writes `verify`, `fw_counters` and the `*_version` keys of `meta`; `analyst` writes `judgments`; `machine` writes `auto_rules`; `db.connect()` writes the schema version; (ledger) `verify` stores `gw_samples` through `ledger.record_sample()`, and `ingest` writes `changes` through `ledger.ingest()`. Each ingest source is one transaction (`step()` in `ingest.run()`), so a failing source becomes a warning and never rolls back the others. (bounds) Each step also runs on a clock, `STEP_LIMIT`, past which it is stopped and rolled back as a failing one is ([design decision 107](../../docs/history/design-decisions-96-125.md#107-the-records-inputs-are-bounded-where-they-enter-every-ingest-step-runs-on-a-clock-and-lookups-from-another-address-on-the-tvs-side-are-counted)). The columns are in [the tables](../../docs/reference/data-model.md#tables).
- **Queries return plain data, and `cli` renders it.** A function in `queries.py` takes a connection and a window and returns tuples or dicts. `cli.py` prints them with `table()`, which passes every cell through `clean()`, and `--json` prints the same dicts. Text from the TV or from the servers it talks to reaches the terminal only through `clean()`, or `lgwebos.clean()` for the TV's own setting values.
- **Everything that touches the gateway is a parameter.** tshark is the `extract` argument of `ingest.run()`, `/proc` is `live`, the kernel log is `oddport_lines` and `gate_lines`, and `tvgw-flowlog`'s journal is `flowlog_lines`. `verify.check()` takes `run`, `read`, `mtime` and `resolve`; `adguardcfg.apply()` takes `control`, `ready` and `check`; `analyst.run()` takes `make_client` and `hooks`; `discover.discover()` takes the lease, neighbour and journal text and its probes; `setup.Setup` takes an `Env` of callables; `dnsgate.feed()` takes `read` and `nft`. The default is the live system, and the unit tests pass fakes: [how the code is tested without a gateway](../../tests/README.md#how-the-code-is-tested-without-a-gateway).
- **Settings are fields.** Every path and switch is a field of `config.Settings`, so a test points the tools at a temporary tree. Only the keys in `CONF_KEYS` come from the settings file, and `config.load()` refuses a near miss such as `BLOCK_QUIC=Yes` instead of falling back. The keys and their defaults are in [the settings file](../../docs/reference/settings.md).
- **Vendor knowledge is profile data.** Which names are the TV doing its job, which must never be blocked and which hosts the URL filter takes come from the profile, never from a list in the code.
- **Optional dependencies load late.** The one required dependency is `pyyaml>=6`. The `lgwebos` extra (`bscpylgtv>=0.5`) and the `analyst` extra (`anthropic>=2.0,<3`) are imported inside the functions that need them. `cli` imports `analyst`, `verify`, `adguardcfg` and the other command modules inside their `cmd_*` functions, so a read command loads none of them. The eight modules that many commands share (`queries`, `ingest`, `ledger`, `uplink`, `namebound`, `coverage`, `pcaps`, `review`) are named at `cli`'s head with `later.module()` and read at their first use, so a daemon and `tvgw --version` read none of them; `lgwebos` reads `asyncio` and `ssl` the same way, so the modules that take only its constants read neither. tests/unit/test_later.py holds each start to the modules it may read. The `dev` extra is `pytest>=8`, `pytest-xdist>=3.6`, `hypothesis>=6.100`, `ruff>=0.15,<0.18`, `mutmut>=3.10,<4`, `mypy>=2.4,<2.5` and `types-PyYAML>=6.0.12,<7`, and pyproject.toml sets `requires-python = ">=3.11"`.
- **Style.** ruff checks the rule sets `E`, `F`, `I`, `B`, `UP`, `SIM` and `RUF` with `line-length = 110` (pyproject.toml). mypy holds every module to no type errors but those on pyproject.toml's list ([the type check](../../tools/README.md#the-type-check)). `make gate` runs both, the repository's other checks and the unit tests, as CI does: [how a change reaches the gateway](../../deploy/README.md#how-a-change-reaches-the-gateway).

## How to change or extend it

### Add a query

1. Write a function in `queries.py` that takes `conn`, `since` and `until` and returns tuples or dicts. Pass `_until(until)` to SQL, so `None` means open-ended.
2. Name flows with `FLOW_NAME` when the query reports per TLS name, so it agrees with Top upload and the category table: [naming a connection](../../docs/how-it-works/architecture.md#naming-a-connection).
3. Test it on hand-seeded rows in tests/unit/test_queries_gaps.py.
4. Show it through a command or a brief section, below.

### Add a brief section

1. Compute it in `window_report()` into a new key of `o`. The JSON output carries the key as it is.
2. Render it in the part of `cli.BRIEF_PARTS` where it belongs in the reading order, or in a part of its own placed there: each part yields its lines, and `cli.render_brief()` prints them. Pass every string from the TV through `table()` or `clean()`, and print the section only when it has something to show, unless an empty value is itself news.
3. Put a line that must never be true in `red_lines()`, in the order to act on it, and give it an entry in [the red lines](../../docs/use/daily-brief.md#red-lines).
4. Regenerate the golden brief and review the file it writes. On your workstation:

   ```sh
   TVGW_GOLDEN_OUT=<file> python3 -m pytest -k brief_text
   ```

5. Paste the reviewed text into `BRIEF` in tests/unit/test_cli_golden.py. A section the fixture day does not reach goes into `EVERY_SECTION` in tests/unit/test_cli_rich.py.
6. Describe the section in [the brief's sections](../../docs/reference/brief-sections.md#sections).

### Add a verify check

1. Yield a `Check(name, ok, detail)` from the step of `verify._check()` where it belongs in the run order, or from a step of its own placed in its list, reading the system only through the injected `run`, `read`, `mtime` and `resolve`. Write the detail with the values as read: the `Check` scrubs it when it is made, and keeps what you wrote in `raw`. tests/unit/test_verify_scrub.py runs every check over a gateway with a router, an uplink, MACs and names to leak.
2. Put a rule the check finds by its text in `verify.KEY_RULES`. tests/unit/test_deploy_lint.py checks each entry against `tvgw-apply`.
3. Script the command output in tests/unit/test_verify.py, for a pass and for a fail.
4. Describe the check in [what tvgw verify checks](../../docs/reference/verify-checks.md).

### Add a CLI command

1. Write `cmd_x(a, s, prof) -> int` in `cli.py`: `a` is the parsed arguments, `s` the `Settings`, `prof` the loaded profile, and the return value the exit code.
2. Add a subparser in `build_parser()` with `set_defaults(fn=cmd_x)`.
3. Open the store with `_ro(s)` in a read-only command, print rows with `table()`, and import a heavy or optional module inside the function.
4. Return `_usage(message)` for a usage error found after parsing, which exits 2.
5. Add a case to `GOLDEN` in tests/unit/test_cli_golden.py for a read command, and a row to [Commands](../../docs/reference/commands.md).
6. Give a command that runs on a schedule its unit: [the units](../../deploy/systemd/README.md#units).

### Show a new firewall counter in the brief

1. Give the rule in deploy/nftables/tvgw-apply both a `counter` and a `comment`: [the firewall](../../deploy/nftables/README.md).
2. Add `(comment prefix, label)` to `queries.FW_LINES`, in the order the brief shows it. The first matching prefix wins.
3. Run `make gate`. tests/unit/test_fw_lines.py reads the script and fails until every counted drop or reject has a line and every line matches a counted rule. A counted accept that is not evidence goes in that test's `ACCEPT_COUNTERS`.
4. Add the label to [Firewall held](../../docs/reference/brief-sections.md#firewall-held).

### Add an ingest source

1. Write a pure parser for one line, and test it with lines captured on the gateway.
2. Write `ingest_x(conn, s, warn)` with an `insert(lines)` closure that turns a batch of lines into rows, and feed it with `_tail(conn, "x", path, insert, warn)`. `_tail` reads `BATCH = 10_000` lines at a time (src/tvgw/ingest.py), commits each batch together with its cursor, and raises `SourceMissing` when the input does not exist. A kernel-log source uses `_ingest_kernel_log()` with an injected `lines_since`.
3. Add `step("x", ...)` in `run()`, before the pcaps step, which runs within `PCAP_BUDGET`.
4. Add the name to `SOURCES`, so the run records when it read the source, and a row count to the `rows` map in `queries.coverage()`, so Coverage can call the source `NOT ASSESSED`.
5. Add the table to `db.SCHEMA`, to `db.TABLES` for `tvgw size`, and to the list in `ingest.prune()` when its rows should age out with `DB_DAYS`. A table of decisions rather than facts is never pruned, like `auto_rules`.
6. Document the table in [the tables](../../docs/reference/data-model.md#tables).

### Add a schema column

1. Add the column to its `CREATE TABLE` in `db.SCHEMA`, for new stores.
2. Add `(table, column, type)` to `db.ADDED_COLUMNS`. `_migrate()` adds the column to an existing store at the next writer's open.
3. Raise `SCHEMA_VERSION` and add the version to the comment above it. The hardware suite checks the version a store records.
4. Test the migration on an old store, as `test_pcaps_done_gains_its_newer_columns_on_an_old_store` in tests/unit/test_ingest.py does.
5. Document the column in [the tables](../../docs/reference/data-model.md#tables).

A superseded index goes in `db.DROPPED_INDEXES`, and a table of a removed feature in `db.DROPPED_TABLES`. A change to a column's type or meaning has no migration path.

## Gotchas

- **The schema only adds.** `CREATE ... IF NOT EXISTS` runs at every writer's open, so a new table or index is safe; a changed column has no migration path ([schema changes](../../docs/reference/data-model.md#schema-changes)).
- **The AdGuard cursor key is `adguard`.** The source is `dns` everywhere else. Renaming the key would re-read the whole query log.
- **tshark exits 2 for two things.** It means "cut short in the middle of a packet", which is normal for a capture, only when stderr says so (`CUT_SHORT_TEXT` in src/tvgw/tshark.py). A file tshark could not open also exits 2, and `extract()` raises. Ingest retries such a pcap on every run, counting its failures at most once per clock hour, up to `PCAP_MAX_ATTEMPTS = 24` (src/tvgw/ingest.py): a day, however often ingest runs. Then it records the file as unreadable in `pcaps_done.error`.
- **Rule comments are an interface.** `queries.FW_LINES` and `verify.KEY_RULES` match nftables comments and rule text, and a renamed comment drops its line from the brief ([design decision 13](../../docs/history/design-decisions-1-95.md#13-counters-not-logs-prove-the-firewall-held)). tests/unit/test_fw_lines.py and tests/unit/test_deploy_lint.py read `tvgw-apply` and fail when either stops matching.
- **Categories follow the profile.** `hosts.category` is recomputed for every name when the profile's rules change (`meta.hosts_profile` fingerprints them), and the brief categorizes at query time, so a profile change applies to old rows too.
- **Time.** Days are local calendar days. The unit tests pin `time.time` and the time zone in tests/unit/conftest.py; code that reads the clock through `datetime.now()` escapes the pin.
- **`hosts.notes`** survives a rebuild of `hosts`, and no command writes it.
- **Settings the two sides do not share.** `WAN_GW`, `URL_FILTER_RESOLVER` and `DOH_LIST_URL` are read only by the shell scripts. `Settings.state_dir`, `db_path` and `reports_dir` are fields and not conf keys: the units and scripts hold `/var/lib/tvgw` fixed, so a conf cannot move them (design decision 145), and a test points the tools elsewhere by replacing the field. `TV_IF`, `TV_NET` and `GW_IP` are read by both sides. `Settings` fields outside `CONF_KEYS`, such as the log, pcap and AdGuard paths, keep their defaults on the gateway. The keys are listed in [the settings file](../../docs/reference/settings.md).
- **`tvgw top-upload` counts the gateway.** It lists DNS and URL-filter traffic to `GW_IP`; the brief's Top upload leaves the gateway out.
- **Two kinds of megabyte.** `size`, `ingest` and `backup` divide by 1,000,000; `prune-pcaps` and `cli.hb()`, which prints every size in the brief, divide by powers of 1024.
- **The `hosts` counters are not the window's.** `new-hosts` and the brief's New hosts show `dns_n`, `tls_n` and `http_n`, which count every row the store holds for the name.
- **`tvgw analyst` checks less than `report`.** A malformed `--day` ends in a traceback and exit 1, not a usage error, and its usage errors begin `tvgw report: error:` because it shares `_usage()`.
- **`tvcheck` exits 0 without a Live Plus value.** Only a reading other than `off` gives 2.
- **`tvgw profile` prints the checklist only for a model,** given with `--model` or the one the TV reported.
- **Readers wait for the writer.** The store uses a rollback journal ([design decision 10](../../docs/history/design-decisions-1-95.md#10-a-rollback-journal-not-wal)), and `db.connect()` waits up to 60 seconds for a lock.
