# Design decisions

A log of the choices that shape tvgw, in the style of architecture decision records. Each entry gives the context, the decision, and its consequences, good and bad. Add an entry when you make a choice that someone would otherwise undo by accident. If a decision is reversed, keep the old entry and add a new one that says so.

The overview is in [architecture.md](how-it-works/architecture.md).

## Decisions 1 to 136

These decisions were made up to release 0.8.0 and moved, unchanged, to three pages: [decisions 1 to 95](history/design-decisions-1-95.md), made up to release 0.5.0, [decisions 96 to 125](history/design-decisions-96-125.md), released in 0.6.0 and moved at release 0.7.1, and [decisions 126 to 136](history/design-decisions-126-136.md), released in 0.8.0 and moved at that release; there is no decision 132, a proposal that was never decided. A state of `changed by` or `removed by` is what the decision's own notes, or a later decision that names it, say; read the later decision with it.

| Decision | Title | State |
| --- | --- | --- |
| 1 | [The TV uses the direct uplink, not the VPN](history/design-decisions-1-95.md#1-the-tv-uses-the-direct-uplink-not-the-vpn) | changed by 49 |
| 2 | [Isolate first, then filter](history/design-decisions-1-95.md#2-isolate-first-then-filter) | changed by 126 |
| 3 | [No TLS interception](history/design-decisions-1-95.md#3-no-tls-interception) | in force |
| 4 | [No rooting of the TV](history/design-decisions-1-95.md#4-no-rooting-of-the-tv) | in force |
| 5 | [Fail closed](history/design-decisions-1-95.md#5-fail-closed) | changed by 84 |
| 6 | [AdGuard Home is configured as code](history/design-decisions-1-95.md#6-adguard-home-is-configured-as-code) | changed by 46, 52, 59 |
| 7 | [Must-allow exceptions are generated from the TOML](history/design-decisions-1-95.md#7-must-allow-exceptions-are-generated-from-the-toml) | changed by 59 |
| 8 | [A URL filter for LG's file service instead of a DNS block](history/design-decisions-1-95.md#8-a-url-filter-for-lgs-file-service-instead-of-a-dns-block) | in force |
| 9 | [DoH upstreams by IP address](history/design-decisions-1-95.md#9-doh-upstreams-by-ip-address) | in force |
| 10 | [A rollback journal, not WAL](history/design-decisions-1-95.md#10-a-rollback-journal-not-wal) | in force |
| 11 | [Row-id watermarks for the hosts counters](history/design-decisions-1-95.md#11-row-id-watermarks-for-the-hosts-counters) | in force |
| 12 | [Each flow is named by its own TLS hello](history/design-decisions-1-95.md#12-each-flow-is-named-by-its-own-tls-hello) | in force |
| 13 | [Counters, not logs, prove the firewall held](history/design-decisions-1-95.md#13-counters-not-logs-prove-the-firewall-held) | in force |
| 14 | [Red lines are the alarm model](history/design-decisions-1-95.md#14-red-lines-are-the-alarm-model) | changed by 58 |
| 15 | [Blocklist entries come from evidence, with grades](history/design-decisions-1-95.md#15-blocklist-entries-come-from-evidence-with-grades) | changed by 59 |
| 16 | [QuickSet and Hue stay blocked, with the cost written down](history/design-decisions-1-95.md#16-quickset-and-hue-stay-blocked-with-the-cost-written-down) | in force |
| 17 | [STRICT_PORTS stays off until two clean weeks](history/design-decisions-1-95.md#17-strict_ports-stays-off-until-two-clean-weeks) | changed by 84 |
| 18 | [DNS-gated egress starts as a count, in its own table](history/design-decisions-1-95.md#18-dns-gated-egress-starts-as-a-count-in-its-own-table) | in force |
| 19 | [A daily analyst that only proposes](history/design-decisions-1-95.md#19-a-daily-analyst-that-only-proposes) | in force |
| 20 | [The gateway blocks on its own, under three watches](history/design-decisions-1-95.md#20-the-gateway-blocks-on-its-own-under-three-watches) | removed by 142 |
| 21 | [A continuation inherits its name](history/design-decisions-1-95.md#21-a-continuation-inherits-its-name) | in force |
| 22 | [A pass that proposes nothing is remembered](history/design-decisions-1-95.md#22-a-pass-that-proposes-nothing-is-remembered) | in force |
| 23 | [The .deb runs install.sh](history/design-decisions-1-95.md#23-the-deb-runs-installsh) | changed by 53 |
| 24 | [The TV side comes from the settings file](history/design-decisions-1-95.md#24-the-tv-side-comes-from-the-settings-file) | in force |
| 25 | [AdGuard Home is a checked dependency, never bundled](history/design-decisions-1-95.md#25-adguard-home-is-a-checked-dependency-never-bundled) | changed by 46, 52 |
| 26 | [The workflows are the most privileged code in the repository](history/design-decisions-1-95.md#26-the-workflows-are-the-most-privileged-code-in-the-repository) | changed by 53, 63, 83 |
| 27 | [A namespace copy of the gateway in CI](history/design-decisions-1-95.md#27-a-namespace-copy-of-the-gateway-in-ci) | changed by 49, 63 |
| 28 | [tvgw setup drives the existing steps; it does not replace them](history/design-decisions-1-95.md#28-tvgw-setup-drives-the-existing-steps-it-does-not-replace-them) | changed by 54 |
| 29 | [The settings file is edited in place and refused whole](history/design-decisions-1-95.md#29-the-settings-file-is-edited-in-place-and-refused-whole) | in force |
| 30 | [An unattended setup takes the answers file in the settings format and never guesses](history/design-decisions-1-95.md#30-an-unattended-setup-takes-the-answers-file-in-the-settings-format-and-never-guesses) | in force |
| 31 | [Reference records name their evidence or their source](history/design-decisions-1-95.md#31-reference-records-name-their-evidence-or-their-source) | in force |
| 32 | [A vendor profile without hardware is DNS-only, cited and subscribed](history/design-decisions-1-95.md#32-a-vendor-profile-without-hardware-is-dns-only-cited-and-subscribed) | changed by 57, 62 |
| 33 | [Parse the held-back first segment of a split hello](history/design-decisions-1-95.md#33-parse-the-held-back-first-segment-of-a-split-hello) | in force |
| 34 | [A hello without a name gets its own table](history/design-decisions-1-95.md#34-a-hello-without-a-name-gets-its-own-table) | in force |
| 35 | [JA4 is computed from the fields, not taken from tshark](history/design-decisions-1-95.md#35-ja4-is-computed-from-the-fields-not-taken-from-tshark) | in force |
| 36 | [A known ECH public name is real ECH](history/design-decisions-1-95.md#36-a-known-ech-public-name-is-real-ech) | in force |
| 37 | [The tshark sandbox has no weaker fallback](history/design-decisions-1-95.md#37-the-tshark-sandbox-has-no-weaker-fallback) | in force |
| 38 | [dumpcap writes the hourly ring](history/design-decisions-1-95.md#38-dumpcap-writes-the-hourly-ring) | in force |
| 39 | [The first packets of each connection, behind a switch](history/design-decisions-1-95.md#39-the-first-packets-of-each-connection-behind-a-switch) | in force |
| 40 | [The TV's radios are checked, not assumed](history/design-decisions-1-95.md#40-the-tvs-radios-are-checked-not-assumed) | changed by 57 |
| 41 | [The autonomy refuses what it cannot see and keeps what it decided](history/design-decisions-1-95.md#41-the-autonomy-refuses-what-it-cannot-see-and-keeps-what-it-decided) | removed by 142 |
| 42 | [The Pi is closed to the TV whatever nftables holds](history/design-decisions-1-95.md#42-the-pi-is-closed-to-the-tv-whatever-nftables-holds) | changed by 126, extended by 129 |
| 43 | [The flow log hears the TV alone, and the gate's day starts at each answer](history/design-decisions-1-95.md#43-the-flow-log-hears-the-tv-alone-and-the-gates-day-starts-at-each-answer) | in force |
| 44 | [The tunnel is a setting, and the Pi's own leaks are counted](history/design-decisions-1-95.md#44-the-tunnel-is-a-setting-and-the-pis-own-leaks-are-counted) | in force |
| 45 | [The ACR red line is an upload test and a port wall](history/design-decisions-1-95.md#45-the-acr-red-line-is-an-upload-test-and-a-port-wall) | in force |
| 46 | [The blocklists are watched, and AdGuard changes only on purpose](history/design-decisions-1-95.md#46-the-blocklists-are-watched-and-adguard-changes-only-on-purpose) | in force |
| 47 | [The gateway keeps the least of its own record that the detectors need](history/design-decisions-1-95.md#47-the-gateway-keeps-the-least-of-its-own-record-that-the-detectors-need) | in force |
| 48 | [One ledger of changes, one hour classifier, and a second judge that only watches](history/design-decisions-1-95.md#48-one-ledger-of-changes-one-hour-classifier-and-a-second-judge-that-only-watches) | changed by 142 |
| 49 | [The gateway answers the TV through the TV port: table 100 carries the TV subnet](history/design-decisions-1-95.md#49-the-gateway-answers-the-tv-through-the-tv-port-table-100-carries-the-tv-subnet) | in force |
| 52 | [Setup fetches AdGuard Home's own release, pinned and hash-checked, and seeds it without the wizard](history/design-decisions-1-95.md#52-setup-fetches-adguard-homes-own-release-pinned-and-hash-checked-and-seeds-it-without-the-wizard) | changed by 77 |
| 53 | [Releases carry a hash-checked bootstrap for two architectures, with provenance, under immutable releases; updates are checked weekly, installed only by the user, judged by verify and rolled back; a new settings key never changes the meaning of an old key's value](history/design-decisions-1-95.md#53-releases-carry-a-hash-checked-bootstrap-for-two-architectures-with-provenance-under-immutable-releases-updates-are-checked-weekly-installed-only-by-the-user-judged-by-verify-and-rolled-back-a-new-settings-key-never-changes-the-meaning-of-an-old-keys-value) | changed by 77 |
| 54 | [A TV's LAN API is a module the profile names; a reading never pairs; a profile declares what it can check](history/design-decisions-1-95.md#54-a-tvs-lan-api-is-a-module-the-profile-names-a-reading-never-pairs-a-profile-declares-what-it-can-check) | changed by 62 |
| 57 | [Consent the TV will not report is the owner's dated word, including "unknown", asked again after a software download; Samsung is read without pairing](history/design-decisions-1-95.md#57-consent-the-tv-will-not-report-is-the-owners-dated-word-including-unknown-asked-again-after-a-software-download-samsung-is-read-without-pairing) | in force |
| 58 | [The brief has a plain form with three tiers, the login message shows its status and action, and `tvgw doctor` explains every check](history/design-decisions-1-95.md#58-the-brief-has-a-plain-form-with-three-tiers-the-login-message-shows-its-status-and-action-and-tvgw-doctor-explains-every-check) | in force |
| 59 | [Site rules: `/etc/tvgw/local.rules`, written by `tvgw allow` and `tvgw block`, applied after the profile and before machine rules, under the same lint](history/design-decisions-1-95.md#59-site-rules-etctvgwlocalrules-written-by-tvgw-allow-and-tvgw-block-applied-after-the-profile-and-before-machine-rules-under-the-same-lint) | in force |
| 60 | [The documentation is organized by what the reader wants to do; user pages are written for a non-engineer; the site is a view of docs/ built by a pinned generator, never showing a command the latest release lacks, and GitHub stays complete](history/design-decisions-1-95.md#60-the-documentation-is-organized-by-what-the-reader-wants-to-do-user-pages-are-written-for-a-non-engineer-the-site-is-a-view-of-docs-built-by-a-pinned-generator-never-showing-a-command-the-latest-release-lacks-and-github-stays-complete) | in force |
| 62 | [A TV gets a vendor profile only on evidence or its owner's answer; otherwise the general profile, which isolates, records, briefs and blocks only shared lists](history/design-decisions-1-95.md#62-a-tv-gets-a-vendor-profile-only-on-evidence-or-its-owners-answer-otherwise-the-general-profile-which-isolates-records-briefs-and-blocks-only-shared-lists) | in force |
| 63 | [Behavior-changing deploys to the reference wait for a quiet window decided on the gateway; nothing the gateway prints where others can read it carries a home identifier; acceptance that needs systemd runs in a container tier](history/design-decisions-1-95.md#63-behavior-changing-deploys-to-the-reference-wait-for-a-quiet-window-decided-on-the-gateway-nothing-the-gateway-prints-where-others-can-read-it-carries-a-home-identifier-acceptance-that-needs-systemd-runs-in-a-container-tier) | changed by 83, 127 |
| 64 | [The gate's second set is filled in the path of the answer, beside the passive feeder, and still only counts](history/design-decisions-1-95.md#64-the-gates-second-set-is-filled-in-the-path-of-the-answer-beside-the-passive-feeder-and-still-only-counts) | removed by 148 |
| 65 | [A test client stands where the TV stands; an apply is probed before and after, and only reports what it would undo](history/design-decisions-1-95.md#65-a-test-client-stands-where-the-tv-stands-an-apply-is-probed-before-and-after-and-only-reports-what-it-would-undo) | changed by 105, 111 |
| 66 | [An upload budget with a ceiling set once, count-only, and the names of a TV that goes online while off](history/design-decisions-1-95.md#66-an-upload-budget-with-a-ceiling-set-once-count-only-and-the-names-of-a-tv-that-goes-online-while-off) | in force |
| 67 | [The TV's own account of itself is the ground: sessions, a receipt and a replay keyed to the app in front; a live reading that never knocks blind; no rule yet](history/design-decisions-1-95.md#67-the-tvs-own-account-of-itself-is-the-ground-sessions-a-receipt-and-a-replay-keyed-to-the-app-in-front-a-live-reading-that-never-knocks-blind-no-rule-yet) | in force |
| 68 | [A list's plain exception no longer lifts the profile's red-line blocks; the lists are scanned for lines that act on the TV's rules, each update is previewed against the TV's lookups, and a DoH list refresh that drops more than a set share is held back](history/design-decisions-1-95.md#68-a-lists-plain-exception-no-longer-lifts-the-profiles-red-line-blocks-the-lists-are-scanned-for-lines-that-act-on-the-tvs-rules-each-update-is-previewed-against-the-tvs-lookups-and-a-doh-list-refresh-that-drops-more-than-a-set-share-is-held-back) | in force |
| 69 | [The TV's own state, held by entries that expire, and a count of what a wall keyed to it would refuse](history/design-decisions-1-95.md#69-the-tvs-own-state-held-by-entries-that-expire-and-a-count-of-what-a-wall-keyed-to-it-would-refuse) | in force |
| 70 | [Each TLS connection is checked against the names the filter answered with its address: a report from the store, a live count from copies, and nothing refused](history/design-decisions-1-95.md#70-each-tls-connection-is-checked-against-the-names-the-filter-answered-with-its-address-a-report-from-the-store-a-live-count-from-copies-and-nothing-refused) | changed by 116 |
| 71 | [The port walls are ready to switch, the probe checks them, and tvgw refused reads the firewall](history/design-decisions-1-95.md#71-the-port-walls-are-ready-to-switch-the-probe-checks-them-and-tvgw-refused-reads-the-firewall) | changed by 105, 148 |
| 72 | [Did it work: a failed app start is read from the TV's own account and joined with what was refused in its minutes; a wall on probation asks one question; what is counting, since when, and when its two weeks end](history/design-decisions-1-95.md#72-did-it-work-a-failed-app-start-is-read-from-the-tvs-own-account-and-joined-with-what-was-refused-in-its-minutes-a-wall-on-probation-asks-one-question-what-is-counting-since-when-and-when-its-two-weeks-end) | changed by 97, 112 |
| 73 | [The store refuses a newer version and commits durably; the gateway samples its own health; the QUIC refusal is watched; an encrypted copy leaves the box](history/design-decisions-1-95.md#73-the-store-refuses-a-newer-version-and-commits-durably-the-gateway-samples-its-own-health-the-quic-refusal-is-watched-an-encrypted-copy-leaves-the-box) | in force |
| 75 | [The inventions not built are measured first: five report-only experiments, an evidence file chained by hash and kept local, request drafts tvgw never sends, and fail-closed drills in CI](history/design-decisions-1-95.md#75-the-inventions-not-built-are-measured-first-five-report-only-experiments-an-evidence-file-chained-by-hash-and-kept-local-request-drafts-tvgw-never-sends-and-fail-closed-drills-in-ci) | removed by 123 |
| 76 | [The brief on your phone: a read-only page of its own on the home network, behind HTTPS and a password, closed to the TV and off by default](history/design-decisions-1-95.md#76-the-brief-on-your-phone-a-read-only-page-of-its-own-on-the-home-network-behind-https-and-a-password-closed-to-the-tv-and-off-by-default) | changed by 108 |
| 77 | [The gateway installs its own security updates in the quiet window, checks each install and rolls back what it can](history/design-decisions-1-95.md#77-the-gateway-installs-its-own-security-updates-in-the-quiet-window-checks-each-install-and-rolls-back-what-it-can) | changed by 109, 127 |
| 78 | [The uplink is judged passively from the gateway's own samples: no speed test, a warning at most, a plain line only when a person can act](history/design-decisions-1-95.md#78-the-uplink-is-judged-passively-from-the-gateways-own-samples-no-speed-test-a-warning-at-most-a-plain-line-only-when-a-person-can-act) | in force |
| 79 | [A pause lifts only the shared tracker lists, for at most an hour, through the plan, ends on its own two ways, and then names what the lists were stopping](history/design-decisions-1-95.md#79-a-pause-lifts-only-the-shared-tracker-lists-for-at-most-an-hour-through-the-plan-ends-on-its-own-two-ways-and-then-names-what-the-lists-were-stopping) | in force |
| 80 | [Threat and newly-registered-domain lists are downloaded and matched on the gateway, counted only; a red line when the filter answered a known-bad name](history/design-decisions-1-95.md#80-threat-and-newly-registered-domain-lists-are-downloaded-and-matched-on-the-gateway-counted-only-a-red-line-when-the-filter-answered-a-known-bad-name) | removed by 141 |
| 81 | [Who answers the TV's lookups is the owner's choice among checked operators that do not filter, changed all or nothing](history/design-decisions-1-95.md#81-who-answers-the-tvs-lookups-is-the-owners-choice-among-checked-operators-that-do-not-filter-changed-all-or-nothing) | in force |
| 82 | [Each rule and list is counted from the store; an allow unused for 30 days is named with the command that removes it, never removed](history/design-decisions-1-95.md#82-each-rule-and-list-is-counted-from-the-store-an-allow-unused-for-30-days-is-named-with-the-command-that-removes-it-never-removed) | in force |
| 83 | [No job of any workflow runs on a gateway: a change reaches one only when its owner deploys it](history/design-decisions-1-95.md#83-no-job-of-any-workflow-runs-on-a-gateway-a-change-reaches-one-only-when-its-owner-deploys-it) | in force |
| 84 | [An apply that ends with no filter loaded switches the TV's port off; what counts as an odd port is judged per protocol](history/design-decisions-1-95.md#84-an-apply-that-ends-with-no-filter-loaded-switches-the-tvs-port-off-what-counts-as-an-odd-port-is-judged-per-protocol) | in force |
| 85 | [One address per name: the minting table, first as a replay over the record that changes nothing](history/design-decisions-1-95.md#85-one-address-per-name-the-minting-table-first-as-a-replay-over-the-record-that-changes-nothing) | removed by 123 |
| 86 | [The firewall is worked out for every class of packets and held to written promises](history/design-decisions-1-95.md#86-the-firewall-is-worked-out-for-every-class-of-packets-and-held-to-written-promises) | changed by 87 |
| 87 | [The owner's blocks are read first, the TV's packets stay out of the probe's chains, and the firmware fallback is LG's](history/design-decisions-1-95.md#87-the-owners-blocks-are-read-first-the-tvs-packets-stay-out-of-the-probes-chains-and-the-firmware-fallback-is-lgs) | in force |
| 88 | [The screen test: a random half of fixed slots, an exact rank test of each destination's uploads, and a first stage that plays nothing](history/design-decisions-1-95.md#88-the-screen-test-a-random-half-of-fixed-slots-an-exact-rank-test-of-each-destinations-uploads-and-a-first-stage-that-plays-nothing) | in force |
| 89 | [Ad breaks are read from the lookups an ad makes: a report first, nothing stored, nothing refused](history/design-decisions-1-95.md#89-ad-breaks-are-read-from-the-lookups-an-ad-makes-a-report-first-nothing-stored-nothing-refused) | changed by 119 |
| 90 | [`tvgw forget` keeps one total of each firewall counter and no timeline, one count for the clock port's guard, and nothing that a cursor or an open capture file held](history/design-decisions-1-95.md#90-tvgw-forget-keeps-one-total-of-each-firewall-counter-and-no-timeline-one-count-for-the-clock-ports-guard-and-nothing-that-a-cursor-or-an-open-capture-file-held) | in force |
| 91 | [What the machine applies on its own is one rule for one name; a revert AdGuard did not take is owed; no rule stays without a record; and the pack holds no time of day](history/design-decisions-1-95.md#91-what-the-machine-applies-on-its-own-is-one-rule-for-one-name-a-revert-adguard-did-not-take-is-owed-no-rule-stays-without-a-record-and-the-pack-holds-no-time-of-day) | in force |
| 92 | [A finding held back as a warning still reaches `tvgw status`, and a check asks how the timers' jobs ended](history/design-decisions-1-95.md#92-a-finding-held-back-as-a-warning-still-reaches-tvgw-status-and-a-check-asks-how-the-timers-jobs-ended) | changed by 142 |
| 93 | [An identifier a name carries goes to the models as a token, and comes back as itself](history/design-decisions-1-95.md#93-an-identifier-a-name-carries-goes-to-the-models-as-a-token-and-comes-back-as-itself) | in force |
| 94 | [`tvgw pause` starts, and an end that is cut short is finished by the next way back](history/design-decisions-1-95.md#94-tvgw-pause-starts-and-an-end-that-is-cut-short-is-finished-by-the-next-way-back) | in force |
| 95 | [A DoH list refresh leaves out a network that holds an address the TV fetches payload from, and says how many](history/design-decisions-1-95.md#95-a-doh-list-refresh-leaves-out-a-network-that-holds-an-address-the-tv-fetches-payload-from-and-says-how-many) | in force |
| 96 | [One address per name, as a shadow: the in-path filler keeps the minting table from the answers it holds, and counts what a strict stage would refuse as connections happen](history/design-decisions-96-125.md#96-one-address-per-name-as-a-shadow-the-in-path-filler-keeps-the-minting-table-from-the-answers-it-holds-and-counts-what-a-strict-stage-would-refuse-as-connections-happen) | removed by 123 |
| 97 | [Every judgement states its exposure and the rate it rules out, and each run's two weeks are judged once](history/design-decisions-96-125.md#97-every-judgement-states-its-exposure-and-the-rate-it-rules-out-and-each-runs-two-weeks-are-judged-once) | changed by 112 |
| 98 | [The trial record: a keyed coin for each viewing day, drawn before it begins, and what each app start showed, with nothing refused](history/design-decisions-96-125.md#98-the-trial-record-a-keyed-coin-for-each-viewing-day-drawn-before-it-begins-and-what-each-app-start-showed-with-nothing-refused) | in force |
| 100 | [A sentence that claims an absence is printed only where the record was looking, and each source's gaps are computed per window](history/design-decisions-96-125.md#100-a-sentence-that-claims-an-absence-is-printed-only-where-the-record-was-looking-and-each-sources-gaps-are-computed-per-window) | in force |
| 101 | [The message tap rebuilds what the TV sends inside a connection from packet headers, in a run the owner starts, held in memory and kept by nobody](history/design-decisions-96-125.md#101-the-message-tap-rebuilds-what-the-tv-sends-inside-a-connection-from-packet-headers-in-a-run-the-owner-starts-held-in-memory-and-kept-by-nobody) | in force |
| 102 | [The machine's and the proposals' lint is the one `tvgw block` runs, autonomy needs a TV that is watched, and the DoH list is never pausable](history/design-decisions-96-125.md#102-the-machines-and-the-proposals-lint-is-the-one-tvgw-block-runs-autonomy-needs-a-tv-that-is-watched-and-the-doh-list-is-never-pausable) | in force |
| 103 | [A gap is labelled with the app whose picture alone holds its names, for reports only, and a traffic shape reads the live record while it was up](history/design-decisions-96-125.md#103-a-gap-is-labelled-with-the-app-whose-picture-alone-holds-its-names-for-reports-only-and-a-traffic-shape-reads-the-live-record-while-it-was-up) | in force |
| 104 | [Every apply asks what AdGuard would answer before and after it, for the names the TV needs and against what the change declared, and only reports; a list's line cannot stall the models](history/design-decisions-96-125.md#104-every-apply-asks-what-adguard-would-answer-before-and-after-it-for-the-names-the-tv-needs-and-against-what-the-change-declared-and-only-reports-a-lists-line-cannot-stall-the-models) | in force |
| 105 | [The probe's walls pass on the gateway's own refusal alone, its lock is root's, and its verdict after an apply is out within the apply's wait](history/design-decisions-96-125.md#105-the-probes-walls-pass-on-the-gateways-own-refusal-alone-its-lock-is-roots-and-its-verdict-after-an-apply-is-out-within-the-applys-wait) | in force |
| 106 | [tvgw reads the TV's key itself, and the TV cannot make a reading hold memory, wait on a terminal or spin the Pi](history/design-decisions-96-125.md#106-tvgw-reads-the-tvs-key-itself-and-the-tv-cannot-make-a-reading-hold-memory-wait-on-a-terminal-or-spin-the-pi) | in force |
| 107 | [The record's inputs are bounded where they enter, every ingest step runs on a clock, and lookups from another address on the TV's side are counted](history/design-decisions-96-125.md#107-the-records-inputs-are-bounded-where-they-enter-every-ingest-step-runs-on-a-clock-and-lookups-from-another-address-on-the-tvs-side-are-counted) | in force |
| 108 | [The capture is a ring sized from both retention settings, and what answers the gateway is checked before it is believed](history/design-decisions-96-125.md#108-the-capture-is-a-ring-sized-from-both-retention-settings-and-what-answers-the-gateway-is-checked-before-it-is-believed) | in force |
| 109 | [A restart after an automatic update comes only on proof, a new tvgw is put back whatever ends its check, and the store goes back with it](history/design-decisions-96-125.md#109-a-restart-after-an-automatic-update-comes-only-on-proof-a-new-tvgw-is-put-back-whatever-ends-its-check-and-the-store-goes-back-with-it) | in force |
| 110 | [A table that stands is changed in place, and an apply removes a hook only where what it defines changed](history/design-decisions-96-125.md#110-a-table-that-stands-is-changed-in-place-and-an-apply-removes-a-hook-only-where-what-it-defines-changed) | in force |
| 111 | [A renewal that moved nothing runs no apply, probe runs keep seven seconds apart, and a recorded failure is looked at once more](history/design-decisions-96-125.md#111-a-renewal-that-moved-nothing-runs-no-apply-probe-runs-keep-seven-seconds-apart-and-a-recorded-failure-is-looked-at-once-more) | in force |
| 112 | [What is counting says which counts no setting can make refuse and what each counted, and lists every count that runs](history/design-decisions-96-125.md#112-what-is-counting-says-which-counts-no-setting-can-make-refuse-and-what-each-counted-and-lists-every-count-that-runs) | in force |
| 113 | [Nothing after the last ingest is judged, a reading inside a session the live reading held is stored as it had it, every refused lookup counts on the TV line, and an address change that cut nothing is news](history/design-decisions-96-125.md#113-nothing-after-the-last-ingest-is-judged-a-reading-inside-a-session-the-live-reading-held-is-stored-as-it-had-it-every-refused-lookup-counts-on-the-tv-line-and-an-address-change-that-cut-nothing-is-news) | changed by 135 |
| 114 | [Every 10 minutes the gateway asks whether the home router answers, a silence has a start and an end, and every change of a check's level is kept](history/design-decisions-96-125.md#114-every-10-minutes-the-gateway-asks-whether-the-home-router-answers-a-silence-has-a-start-and-an-end-and-every-change-of-a-checks-level-is-kept) | in force |
| 115 | [The TV line counts tries and says the names once, and the brief names the lookups aimed at another resolver, the connections that sent most and an app that updated itself](history/design-decisions-96-125.md#115-the-tv-line-counts-tries-and-says-the-names-once-and-the-brief-names-the-lookups-aimed-at-another-resolver-the-connections-that-sent-most-and-an-app-that-updated-itself) | in force |
| 116 | [A connection to an address the TV never looked up is held to the name its hello asked for, counted and never refused](history/design-decisions-96-125.md#116-a-connection-to-an-address-the-tv-never-looked-up-is-held-to-the-name-its-hello-asked-for-counted-and-never-refused) | in force |
| 117 | [Connections to one app's own sites are counted by where that app was when each started, and nothing is refused](history/design-decisions-96-125.md#117-connections-to-one-apps-own-sites-are-counted-by-where-that-app-was-when-each-started-and-nothing-is-refused) | in force |
| 118 | [The analyst's suggestion is one line in the brief, and nothing is applied by it](history/design-decisions-96-125.md#118-the-analysts-suggestion-is-one-line-in-the-brief-and-nothing-is-applied-by-it) | in force |
| 119 | [Ad breaks a service marks with one-time names of its own are read as a second kind, reported apart](history/design-decisions-96-125.md#119-ad-breaks-a-service-marks-with-one-time-names-of-its-own-are-read-as-a-second-kind-reported-apart) | in force |
| 120 | [A restart for an update after which the router cannot be reached is undone once](history/design-decisions-96-125.md#120-a-restart-for-an-update-after-which-the-router-cannot-be-reached-is-undone-once) | in force |
| 121 | [AdGuard Home's pin moves to v1.0.1, and a gateway on v0.107.80 moves when its owner runs the upgrade](history/design-decisions-96-125.md#121-adguard-homes-pin-moves-to-v101-and-a-gateway-on-v010780-moves-when-its-owner-runs-the-upgrade) | in force |
| 122 | [The units that ran as root with no sandbox hold every line their work is shown to allow, and the rest is left out and named](history/design-decisions-96-125.md#122-the-units-that-ran-as-root-with-no-sandbox-hold-every-line-their-work-is-shown-to-allow-and-the-rest-is-left-out-and-named) | in force |
| 123 | [What is off and has answered its question is removed: the made-up-address count and the evidence file](history/design-decisions-96-125.md#123-what-is-off-and-has-answered-its-question-is-removed-the-made-up-address-count-and-the-evidence-file) | in force |
| 124 | [The firewall script's text is kept in one file per feature, and the installed script does not change](history/design-decisions-96-125.md#124-the-firewall-scripts-text-is-kept-in-one-file-per-feature-and-the-installed-script-does-not-change) | in force |
| 125 | [The decision log keeps the decisions in force since the last release, and three READMEs are indexes](history/design-decisions-96-125.md#125-the-decision-log-keeps-the-decisions-in-force-since-the-last-release-and-three-readmes-are-indexes) | in force |
| 126 | [A phone on the home network may cast to the TV through the gateway's own address, with CAST=airplay](history/design-decisions-126-136.md#126-a-phone-on-the-home-network-may-cast-to-the-tv-through-the-gateways-own-address-with-castairplay) | in force |
| 127 | [A security update waits three days at most for a quiet TV, then the system's updates install in the window with the TV in use](history/design-decisions-126-136.md#127-a-security-update-waits-three-days-at-most-for-a-quiet-tv-then-the-systems-updates-install-in-the-window-with-the-tv-in-use) | in force |
| 128 | [`tvgw review` runs the evaluation's queries on the gateway and prints counts, so the record does not leave it](history/design-decisions-126-136.md#128-tvgw-review-runs-the-evaluations-queries-on-the-gateway-and-prints-counts-so-the-record-does-not-leave-it) | in force |
| 129 | [The Pi's other programs cannot reach what tvgw keeps](history/design-decisions-126-136.md#129-the-pis-other-programs-cannot-reach-what-tvgw-keeps) | in force |
| 130 | [`tvgw status` says what changed since you last looked, from a log the 10-minute check keeps](history/design-decisions-126-136.md#130-tvgw-status-says-what-changed-since-you-last-looked-from-a-log-the-10-minute-check-keeps) | in force |
| 131 | [`tvgw writes` says who writes to the system disk, and every tvgw service is counted for it](history/design-decisions-126-136.md#131-tvgw-writes-says-who-writes-to-the-system-disk-and-every-tvgw-service-is-counted-for-it) | changed by 134, 138 |
| 133 | [The switches in each service's own account are a list the owner acts on, read from the services' own pages and marked done by hand](history/design-decisions-126-136.md#133-the-switches-in-each-services-own-account-are-a-list-the-owner-acts-on-read-from-the-services-own-pages-and-marked-done-by-hand) | in force |
| 134 | [`tvgw writes` reads each process's own count, and every tvgw job says what it wrote as it ends](history/design-decisions-126-136.md#134-tvgw-writes-reads-each-processs-own-count-and-every-tvgw-job-says-what-it-wrote-as-it-ends) | changed by 138 |
| 135 | [The mutation job carries its results from one run to the next](history/design-decisions-126-136.md#135-the-mutation-job-carries-its-results-from-one-run-to-the-next) | in force |
| 136 | [An apply says when it changed nothing](history/design-decisions-126-136.md#136-an-apply-says-when-it-changed-nothing) | in force |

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

*2026-12-18. Package LO. It changes [decision 131](history/design-decisions-126-136.md#131-tvgw-writes-says-who-writes-to-the-system-disk-and-every-tvgw-service-is-counted-for-it) and the last point of [decision 134](history/design-decisions-126-136.md#134-tvgw-writes-reads-each-processs-own-count-and-every-tvgw-job-says-what-it-wrote-as-it-ends).*

**Context.** Decision 131 gave every tvgw service unit the line `IOAccounting=yes` so that `tvgw writes` could read each service's count from its cgroup's `io.stat`. Decision 134 found that count is 0 on a kernel started without the memory controller, read each process's own count instead, and left the lines, which nothing reads now.

**Decision.**

- **The line is removed** from the 24 service units under `deploy/systemd/`, and the page of the units no longer speaks of it. `deploy/install.sh` writes it into no drop-in. The test that held every unit to the line now holds that none has it.
- **Nothing else changes.** `tvgw writes` counts as decision 134 says; no unit's other lines move.

**Consequences.**

- With no unit asking for it, systemd no longer switches the `io` controller on for `system.slice` at the next start of a tvgw service. The controller was on only for numbers no one reads; a gateway that has it on keeps it until the next boot.
- Not built: anything that switches the controller off on a running gateway.

## 139. The 10-minute check writes less: one index goes, and the timed run prints only what did not pass

*2026-12-18. Package JW. It follows [decision 134](history/design-decisions-126-136.md#134-tvgw-writes-reads-each-processs-own-count-and-every-tvgw-job-says-what-it-wrote-as-it-ends), whose `tvgw writes` named this check as the one tvgw job that wrote most every day.*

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

**Context.** Everything tvgw loads faces the TV. From the home network the gateway accepts anything: `inet tvgw`'s input chain and the guard's both begin `iifname != "$TV_IF" accept`. [Decision 129](history/design-decisions-126-136.md#129-the-pis-other-programs-cannot-reach-what-tvgw-keeps) ends "Nothing here firewalls the home side of the gateway", and its `listeners` check can only name a service that listens there. The attacks on a box like this come from the home network: a device there that someone else controls reaches every service of the computer the gateway runs on. This is the first wall that can lock the owner out of the gateway, so it is off until switched on, and when switched on it comes down by itself unless the owner proves, from a new connection, that they still get in.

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
- The owner's page is [close the gateway to your home network](use/home-side-wall.md).
- The list `try` prints names system services only: a program a login started by hand has no unit to name, and is refused without being named.
- Not built: a wall on by default, and a list of who may connect.

## 141. The threat lists are removed

*2026-12-18. Package RB. The owner agreed to the removal on 2026-12-17. It changes [decision 80](history/design-decisions-1-95.md#80-threat-and-newly-registered-domain-lists-are-downloaded-and-matched-on-the-gateway-counted-only-a-red-line-when-the-filter-answered-a-known-bad-name).*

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

*2026-12-18. Package RC. It removes [decision 20](history/design-decisions-1-95.md#20-the-gateway-blocks-on-its-own-under-three-watches) and [decision 41](history/design-decisions-1-95.md#41-the-autonomy-refuses-what-it-cannot-see-and-keeps-what-it-decided), the second judge of [decision 48](history/design-decisions-1-95.md#48-one-ledger-of-changes-one-hour-classifier-and-a-second-judge-that-only-watches), and the jobs check's FAIL for the hourly judge in [decision 92](history/design-decisions-1-95.md#92-a-finding-held-back-as-a-warning-still-reaches-tvgw-status-and-a-check-asks-how-the-timers-jobs-ended); [decision 19](history/design-decisions-1-95.md#19-a-daily-analyst-that-only-proposes) is again the whole of what the analyst does.*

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
- The `jobs` check, whose one FAIL was the hourly judge failing over a rule it watched, can no longer fail: `FAIL_AFTER["jobs"]` is `WARN` and `jobs` leaves `PROMOTED`, which holds the twelve others of [decision 137](design-decisions.md#137-an-update-answers-only-for-a-check-it-broke-and-thirteen-checks-are-promoted).
- Not built: a move of the machine's rules into `/etc/tvgw/local.rules`, and a removal of the tables.

## 143. The upload budget and the trial record are removed: two counts that refuse nothing and have run their time

*2026-12-18. Package RE. It removes what [decision 66](history/design-decisions-1-95.md#66-an-upload-budget-with-a-ceiling-set-once-count-only-and-the-names-of-a-tv-that-goes-online-while-off) and [decision 98](history/design-decisions-96-125.md#98-the-trial-record-a-keyed-coin-for-each-viewing-day-drawn-before-it-begins-and-what-each-app-start-showed-with-nothing-refused) built.*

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

*2026-12-18. Package RF. The owner agreed to the removal on 2026-12-17. It changes [decision 69](history/design-decisions-1-95.md#69-the-tvs-own-state-held-by-entries-that-expire-and-a-count-of-what-a-wall-keyed-to-it-would-refuse).*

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

*2026-12-21. Package CV1. It removes the count of clock servers that [decision 17](history/design-decisions-1-95.md#17-strict_ports-stays-off-until-two-clean-weeks)'s note of 2026-11-05 added, and gives an end to every count that [decision 112](history/design-decisions-96-125.md#112-what-is-counting-says-which-counts-no-setting-can-make-refuse-and-what-each-counted-and-lists-every-count-that-runs) lists.*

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

*Note of 2026-12-23.* The framework that tracked a count's two weeks is removed (`counting.py`): no mechanism counts toward a wall that it judges, so there is no run left to keep. An owner no longer sees `tvgw status`'s list of counts or the brief's `Counting` lines and section. The name count and admission by name keep their numbers in the brief as readings, and the reading of the app in front stays. A writer's open deletes the store's `counting` row, and the next recorded check removes `counting.txt`. `tv_probe` is promoted (`verify.PROMOTED`). On the reference gateway it had run 4,445 times since 22 November 2026. 6 runs failed, all on 25 November, two hours apart, each 6 to 10 seconds after the uplink renewed its lease and the firewall was applied again, so the apply's own test and the timed one ran back to back. The test has kept a spacing between runs since ([decision 111](history/design-decisions-96-125.md#111-a-renewal-that-moved-nothing-runs-no-apply-probe-runs-keep-seven-seconds-apart-and-a-recorded-failure-is-looked-at-once-more)), and no run failed in the 27 days after. The 11 runs that could not judge were 9 in the outage of 6 December and 2 single ones. A failed test now fails the recorded 10-minute run, which `tvgw status` names, where it was a warning held back. The update guard reads the checks without `--record`, which sends no test, so this check puts no package back and holds no restart ([decision 137](#137-an-update-answers-only-for-a-check-it-broke-and-thirteen-checks-are-promoted)). `APPLY_CONFIRM` and what it does are unchanged.

## 147. The store drops the tables of the removed features

*2026-12-22. Package ST9. It ends the rule that decisions [141](#141-the-threat-lists-are-removed) to [144](#144-the-attention-count-is-removed) followed: a removal leaves its tables in the store, so that one change of layout drops them all.*

**Context.** The releases' 0.9.0 removals left five tables that nothing writes: `threat_hits`, `auto_queue`, `decisions`, `judge_shadow` and `attention`. They held names the TV looked up and times it was idle, and the retention code and `tvgw forget` still had to treat them. The change ledger still read `judge_shadow`.

**Decision.** Schema 19 drops the five tables, with their indexes and the trigger, and deletes the attention count's `attention:` rows of `fw_counters`. The "On trial" line of the brief counts its clean hours itself and prints no second judge's verdict. The upgrade check expects exactly these drops from a release before schema 19.

**Consequences.** The first start of 0.9.0 deletes the rows of the removed features, and they cannot be brought back except from a backup made before it; the copies `tvgw backup` made before the upgrade still hold them. `auto_rules` stays: the machine's rules file is still applied, and this table says when and why each rule was added, which is policy. `judgments`, which the analyst writes, stays, as do `gate` and `gate_inpath`, whose verdict is not yet in. The retired clock count's rows stay for decision 146's 14 days. No `VACUUM` runs at the step.

## 148. The hold of DNS answers is removed, and the addresses the TV never looked up stay a line in the brief

*2026-12-23. Package CV3. It gives the last two counts of [decision 146](#146-every-count-ends-it-becomes-a-wall-a-line-in-the-brief-or-it-goes) their verdicts, and ends [decision 64](history/design-decisions-1-95.md#64-the-gates-second-set-is-filled-in-the-path-of-the-answer-beside-the-passive-feeder-and-still-only-counts) and the `resolved` value of [decision 71](history/design-decisions-1-95.md#71-the-port-walls-are-ready-to-switch-the-probe-checks-them-and-tvgw-refused-reads-the-firewall).*

**Context.** All numbers are counts measured on the reference gateway.

- Decision 146 left two counts to decide on or after 26 December 2026, after a live event with many viewers: the addresses the TV never looked up (the address check, and admission by name), and the hold of DNS answers that serves it (the in-path filler, decision 64).
- On 23 December 2026 the owner said that nobody will watch that event on this TV. A wall may be made only from a count that has seen each kind of use (decision 146, rule 1). So no wall can be made from these two, and the verdicts left are a line in the brief or removal. Waiting decides nothing more.
- The record holds 30 days to 21 December. Admission by name, in the two weeks that ended on 20 December, saw 16 connections to addresses the TV never looked up. All 16 had a server name whose lookup gives that address, and a wall admitting by name would refuse none. The filler received 212,713 packets, held 21,092 answers, released 5 late, and counted 135 connections to addresses it never added, on 6 days. The passive count beside it counted 1,252 packets and was above zero on 30 of 30 days. Nearly all of them are the race the filler was built to remove (decision 64).
- The filler is 1,007 lines, a unit, a queue in the path of every DNS answer to the TV, a second set and a second count. It existed to make a wall possible. With no wall, it serves a number.

**Decision.**

1. **Addresses the TV never looked up are a line in the brief, with no wall.** The reading that stays is the one the record already gives without the hold. The name count (`NAME_BINDING=count`, [decision 70](history/design-decisions-1-95.md#70-each-tls-connection-is-checked-against-the-names-the-filter-answered-with-its-address-a-report-from-the-store-a-live-count-from-copies-and-nothing-refused)) counts connections to an address no answer gave, and says whether the hello's name gives that address (admission by name, [decision 116](history/design-decisions-96-125.md#116-a-connection-to-an-address-the-tv-never-looked-up-is-held-to-the-name-its-hello-asked-for-counted-and-never-refused)). The passive address check (`DNSGATE=count`) stays as it was before decision 64, with its samples marked where they follow an answer by moments. No decision is pending on either. Their wording in the brief loses only the comparison with the hold's count.
2. **The hold of DNS answers is removed whole.** `DNSGATE_FILL` is retired. The queue rules, the sets `resolved4_inpath`, `seen4_inpath` and `inpath_live`, the second count and its log samples, the unit `tvgw-dnsgate-inpath.service`, the command `tvgw dnsgate-inpath`, the check `dnsgate_inpath`, `src/tvgw/inpath.py` and the store's table `gate_inpath` go. Schema 20 drops the table and deletes the hold's `in-path:` rows of `fw_counters`. `install.sh` stops and removes the unit, and the next apply takes the hold's chains and sets out of the gate's table, which stays as it is with its addresses.
3. **`CLOCK_PORT=resolved` goes with it.** It needed the hold and was held back on every live gateway, so it has never refused anything. A settings file that still says `resolved` is read as `profile`, the default. It never stops an apply, and `tvgw doctor` names it. `config.RETIRED_VALUES` holds the removed value, and `tvgw-apply` reads it the same way. A profile that still says `resolved` is read as `any`. No protection changes.
4. Decision 146's table says that both rows are decided here. Nothing else in it changes.

**Consequences.**

- An owner loses the comparison of the two counts, and `CLOCK_PORT=resolved`. The first start of this version deletes the hold's rows, which only a backup made before it still holds.
- The passive address check, the name count, admission by name and every wall stay as they were. Every DNS answer to the TV leaves without waiting for a program of tvgw's.
- Not built: a wall of any kind from these counts, and folding the passive check and the name count into one reading from the store. The second is a candidate for a later pass, with its own evidence.

## 149. The page on the home network may ask for two things, and a root helper behind a socket decides

*2026-12-22.*

**Context.** The page on the home network ([decision 76](history/design-decisions-1-95.md#76-the-brief-on-your-phone-a-read-only-page-of-its-own-on-the-home-network-behind-https-and-a-password-closed-to-the-tv-and-off-by-default)) only reads. When an app breaks, its owner has a phone in hand and no terminal, and the two commands that help, `tvgw pause` ([decision 79](history/design-decisions-1-95.md#79-a-pause-lifts-only-the-shared-tracker-lists-for-at-most-an-hour-through-the-plan-ends-on-its-own-two-ways-and-then-names-what-the-lists-were-stopping)) and `tvgw allow` ([decision 59](history/design-decisions-1-95.md#59-site-rules-etctvgwlocalrules-written-by-tvgw-allow-and-tvgw-block-applied-after-the-profile-and-before-machine-rules-under-the-same-lint)), need root. A web process that can run commands as root is the riskiest thing this project has added. Two faults of others shaped the design: a filter whose web session that could only read shared a code path with an action that writes (CVE-2026-35491), and root scripts that read files the web user could write. So the page's process gets no privilege, and the program that has it takes nothing on the page's word.

**Decision.**

1. **One setting, off.** `WEB_ACTIONS=on` with `WEB=on` turns the two actions on. With either off, `install.sh` stops and disables the socket unit and the socket file is gone. `WEB=on` alone goes on meaning a page that only reads, so no gateway gains the actions by an upgrade. `tvgw doctor` says when `WEB_ACTIONS=on` stands without `WEB=on`; the settings file is not refused for it, since turning the page off must not stop every other command.
2. **A socket and a program of its own.** `tvgw-act.socket` listens on `/run/tvgw-act/sock`, which only root and the group `tvgw-web` can reach, and takes one connection at a time. systemd starts `tvgw-act@.service` for each: root, in a sandbox, with the connection as its input and output. More than 12 connections in a minute fail the socket unit (`TriggerLimitBurst`), and the page has no helper until `systemctl restart tvgw-act.socket` or the next install, once that minute is over (a restart does not reset the count): a page that floods the helper loses it.
3. **The helper decides.** `tvgw act` (src/tvgw/act.py) answers the user `tvgw-web` alone, by the kernel's word for the peer (`SO_PEERCRED`), root included in the refusal. It reads one line, and the whole grammar is `pause` or `allow <name>`. A pause is 15 minutes, whatever the caller wants, and runs through `listpause.start`; an allow runs through `localrules.allow` without `--force`, with the reason `from the page`. A name must be one the store offers: the last pause's report named it, or one of the profile's tracker lists refused it to the TV in the last 7 days. Which list a refusal came from is read from the hourly scan's record of AdGuard Home's lists; a refusal by a list that record does not hold offers nothing, and a name that any other list refused, the list of encrypted-DNS servers first of all, is never offered, nor is a name above one. Neither is a name the profile or the owner blocks now, at it, above it or under it, whatever refused it before. A whole registered domain is refused, known for tracking or not. At most 3 pauses and 3 allows are taken in 24 hours, counted in the store before the action is done, so one that fails has used its turn, and at most 10 names allowed from the page stand in the owner's rules file at one time (`ALLOWS_IN_FORCE`). The unit's stop signal waits until the action is over, its ledger line included. The answer is one word and the lines to show; the journal has one line for each request.
4. **One reading shared, and it writes nothing.** `act.offers` (the store and the owner's rules file) and `act.left` (the store) are read by both sides: the helper to decide, the page to show what can be asked. `act.ask` is the page's side of the socket; it needs no privilege, and a helper that is not there, does not answer or dies is an answer that says so.
5. **The page's unit gains nothing.** It already may open UNIX sockets, and it still has no path to write.

The report made when a pause ends was kept nowhere, so its first 20 names now stay in the pause's row until the next pause; `tvgw forget` takes them out and leaves the row, by which a pause in force ends.

*After review (2026-12-22):* an independent review of the helper found seven points, all changed above before a release held them.

1. A pause ends at its end whatever the store does. The store uses the rollback journal, so an account that may only read it can hold every write off, and an end wrote its row before it brought the lists back: a page taken over could start a pause and never let it end. An end now brings the lists back when the row cannot be written, says so, and the timer's next try or the hourly check writes the row. A row left stale after an early `sudo tvgw pause --end` can let another apply switch the lists off again until the planned end, never past it.
2. The page allows no name the profile's or the owner's own rules block now. An allow outranks both, and only the rule that had refused the name in the past was looked at.
3. Only the tracker lists' refusals are offered. Any list's were, the list of encrypted-DNS servers included.
4. A whole domain is refused from the page. Only one the profile knew for tracking was.
5. A stop of the unit during an allow no longer leaves a rule in force without its line in the change ledger.
6. Ten names allowed from the page are the most at one time. Three a day had no total.
7. A page that floods the helper loses it, by the socket's trigger limit.

**Consequences.**

- The page can pause the lists and allow a name; its buttons come in the same release, as a change of their own.
- Whoever holds the page's password, or takes over its process, can at most switch the shared tracker lists off for 45 minutes in 24 hours and allow three names the tracker lists refused the TV, ten in all until the owner takes one out. Each is a line in the change ledger, and an allow is a dated line in the owner's rules file, undone by `sudo tvgw unallow`.
- A scan of the lists that falls in a pause leaves the paused lists out of its record, so until the next hourly scan the page offers only what the pause's report named.
- A socket unit failed by its trigger limit is seen in `systemctl status tvgw-act.socket` and the journal, and the page says that the helper could not be reached. `tvgw verify` does not look at it.
- The profile's own blocks, the owner's rules, every firewall wall and the TV's isolation are out of its reach.
- Not built: an early end of a pause from the page, a forced allow, and any third action.

## 150. Every unit's exposure is held, and the six root jobs that read what the TV sent are confined

*2026-12-22. Package UC1. It replaces what [decision 122](history/design-decisions-96-125.md#122-the-units-that-ran-as-root-with-no-sandbox-hold-every-line-their-work-is-shown-to-allow-and-the-rest-is-left-out-and-named) left out of `tvgw-doh-update`.*

**Context.**

- The timed jobs run as root and read what the TV sent: its packets through tshark, its DNS names, AdGuard Home's log, its answers on the LAN API. A fault in a parser there is a fault as root.
- `systemd-analyze security --offline=yes` gives each unit file one number for what its sandbox leaves in reach, from 0.0 (nothing) to 10.0. On 22 December 2026, with systemd 257:

  | Class | Units, and the exposure of each |
  |---|---|
  | Confined already | `tvgw-cast` 1.7, `tvgw-flowlog` 1.8, `tvgw-guard` 3.1, `tvgw-home` 3.5, `tvgw-prune` 2.2, `tvgw-tvlive` 4.8, `tvgw-web` 1.3 |
  | Root jobs over the record | `tvgw-analyze` 7.9, `tvgw-analyst` 7.5, `tvgw-analyst-weekly` 7.5, `tvgw-backup` 8.0, `tvgw-doh-update` 7.8, `tvgw-pause-fallback` 7.5 |
  | Root daemons on the packet path | `tvgw-dnsgate` 5.5, `tvgw-dnsgate-inpath` 5.0, `tvgw-names` 5.1, `tvgw-pcap` 5.2, `tvgw-pcap-headers` 5.2, `tvgw-vpnseal` 5.7 |
  | The firewall's apply and the check | `tvgw` 8.2, `tvgw-verify` 8.4 |
  | The updater | `tvgw-update` 9.4, `tvgw-update-boot` 9.4 |

- The record's readers come first: they take the most from the TV, they had the most left in reach after the apply, the check and the updater, and none of them carries a packet, so a mistake in one costs a report and not the TV's internet.
- A job that breaks under a sandbox breaks silently, when its timer next fires. Nothing held the number either: a line lost from a unit showed nowhere.

**Decision.**

- **The number is held.** `tests/container/test_container_unit_exposure.py` gives every unit its class and a ceiling, and fails when a unit's exposure is above it, when a unit has no row, or when a row has no unit. It is in the container tier because that tier has systemd and fails in CI, rather than skipping, when Docker is missing. A ceiling is the number the unit has now.
- **The six hold every line their own code path permits,** and each unit says in a comment why a line is absent. [The table of what each may write, hold and open](../deploy/systemd/README.md#hardening) is in the units' page.

  | Unit | Before | Now | Left out, and why |
  |---|---|---|---|
  | `tvgw-analyze` | 7.9 | 2.8 | `RestrictSUIDSGID=`: the script makes the reports' directories with the setgid bit, and the filter would end the run there |
  | `tvgw-analyst`, `tvgw-analyst-weekly` | 7.5 | 2.2 | nothing |
  | `tvgw-backup` | 8.0 | 1.3 | nothing; it has no capability and no network |
  | `tvgw-doh-update` | 7.8 | 4.2 | `ProtectKernelTunables=`: the apply sets switches under `/proc/sys`. `ProtectKernelModules=`: it hides the modules, and the apply ends at `modprobe`. `UMask=`: the apply's records under `/run/tvgw` would lose their readers |
  | `tvgw-pause-fallback` | 7.5 | 2.4 | `SystemCallArchitectures=`: AdGuard Home's own binary checks the config, whatever architecture it was installed for |

- **Three capabilities stand for faults that would be silent.** Without `CAP_FSETID` the kernel clears the setgid bit and says nothing, and new reports lose the group `adm`. Without `CAP_SYS_PTRACE` the ingest takes the capture still being written for a finished one, marks it read, and loses what comes after. Without `CAP_DAC_READ_SEARCH` the analyst counts an owner's rules file it cannot read as no rules.
- **Each job is run both ways.** `tests/container/test_container_confined_jobs.py` installs a gateway, gives each job real work, and runs it without its sandbox and then under it from the same state. The result, the exit status, the journal less its times, the files with their modes and owners, the rows in the store and the firewall must be equal, and the confined run may name no refusal. The DoH refresh runs with the probe on, over a whole firewall and with none, which is the run decision 122 said no tier made.

**Consequences.**

- A new unit needs a row and a ceiling, and a change that loosens one fails the container tier. The numbers are systemd 257's; another version may add up differently, and the test reads only the image's.
- A job that comes to need another path, socket or capability fails the comparison, and gains the line in its unit in the same change.
- The container has no TV that answers the LAN API, no route to Anthropic's API (a stand-in on loopback answers), and no VPN. What the jobs do there was checked by reading the code.
- `ProtectProc=`, `MemoryMax=` and `RestrictFileSystems=` are not among the lines: the last two do nothing on the reference gateway's kernel.
- Not built: tighter sandboxes for the root daemons on the packet path, for the apply and for the check; AdGuard Home without root. The updater stays open by design: apt runs other packages' scripts as root, and a sandbox there breaks updates.

## 151. The page answers three questions at a glance, and has the two buttons

*2026-12-22.*

**Context.** The owner's words for the page: "Something to monitor or just check. The app should be useful, not overly verbose with features no one wants." The page of [decision 76](history/design-decisions-1-95.md#76-the-brief-on-your-phone-a-read-only-page-of-its-own-on-the-home-network-behind-https-and-a-password-closed-to-the-tv-and-off-by-default) opened on the last check and yesterday's brief. A person opens it on a phone to learn one of three things: is it working, what happened since I last looked, and does anything need me. The second and the third were in no page. And for the moment a filter annoys a household, an app that stopped working, [decision 149](#149-the-page-on-the-home-network-may-ask-for-two-things-and-a-root-helper-behind-a-socket-decides) built the helper and no button.

**Decision.**

1. **The front page answers the three without a tap.** First the status card, as before. Then what changed since this device last looked, by `since.changed`, in `tvgw status`'s words ([decision 130](history/design-decisions-126-136.md#130-tvgw-status-says-what-changed-since-you-last-looked-from-a-log-the-10-minute-check-keeps)). Then "Needs you", with a line only for what is true: a pause that is not over, what `tvgw status` says of the updates (`status.update_lines`), and the count of account privacy switches not marked done. Then the pause, yesterday's brief and the links. A card with nothing to say is not there.
2. **The last look is a cookie, not a file.** `__Host-tvgw-looked` holds the time, set at each signed-in GET of the front page, for 400 days. The web process still writes no file, and each device has a last look of its own. A cookie that is missing, malformed or ahead of the clock is a first look, which shows the last 24 hours.
3. **Two buttons, with `WEB_ACTIONS=on` alone.** `/pause` says what a pause lifts and keeps, in the words `tvgw pause` prints before its question (`listpause.describe`), above its one button. `/allow` takes a name, asks once more, and then asks the helper. Both take a POST from the page's own origin, by someone signed in, with the session's own token: the one check the sign-out already had. The page sends `pause` or `allow <name>` and nothing else, and a test reads the module for a third call. The name must be a host name and one the store offers (`act.offers`); the helper decides again by itself. A name the owner's rules already allow says so and has no button, and a whole domain names the command, with `--force` where `tvgw allow` needs it. With the setting off there is no button, and both paths are 404. What the helper answers is shown in its own lines, a refusal or a failure included.
4. **After a pause, what it found.** Until the end of the next day the front page shows the three likeliest names of the pause's report, each with its button, and names `tvgw pause --report` for the rest. How many pauses or allows are left is said only at one or none.
5. **One more page that only shows.** `/privacy` is what `tvgw privacy` prints.
6. **On the home screen, never from a cache.** A manifest and one icon, drawn at import with `zlib` and `struct`, let a phone keep the page as an app. There is no service worker, so a page that is shown came from the gateway now.
7. **Four more headers**, from OWASP's list as read in November 2026: `Permissions-Policy` with every feature off, `Cross-Origin-Embedder-Policy: require-corp`, `X-DNS-Prefetch-Control: off` and `X-Permitted-Cross-Domain-Policies: none`. No HSTS, since the question of the certificate is open. The content policy gains `manifest-src 'self'`.

**Consequences.**

- A page that asks the helper may take 180 seconds (`ACTION_DEADLINE`), since the helper restarts the resolver and tests it; any other page keeps its 90.
- Opening the front page twice moves the time of the last look twice: what the first look showed is in `tvgw status --since`.
- Not built: the receipt on the page. The page's password is the household's, and which app was on screen when is not shown to it; the page keeps the promise of [decision 76](history/design-decisions-1-95.md#76-the-brief-on-your-phone-a-read-only-page-of-its-own-on-the-home-network-behind-https-and-a-password-closed-to-the-tv-and-off-by-default), and `tvgw receipt` is as before.
- Not built: marking a privacy switch done, ending a pause early, any setting changed from the page, a native app, and notifications.

## 152. Where AppArmor confines tshark, the installer adds the two lines that let it read the captures

**Context.** Ubuntu ships an AppArmor profile for `/usr/bin/tshark` and enforces it. It lets tshark read `/usr/share/wireshark`, the journal and temporary files, and nothing under `/var/lib`. The hourly job runs tshark on each finished capture in `/var/lib/tvgw/pcap`, and the kernel refuses the open. CI's Ubuntu runner showed it on 2026-12-22, its container sharing the runner's kernel: `apparmor="DENIED" operation="open" profile="tshark" name="/var/lib/tvgw/pcap/tv_....pcap"`. On a gateway whose system loads that profile, no capture is read. The profile ends with `include if exists <local/tshark>`, the system's place for a site's additions.

**Decision.**

- **The installer adds two rules there,** read on the capture directory and on the files in it, only where `/etc/apparmor.d/tshark` exists. Their text is [`deploy/apparmor/tshark.local`](../deploy/apparmor/tshark.local).
- **It owns one marked block,** `# tvgw begin` to `# tvgw end`, in a file that may hold the owner's lines. Every install replaces the block alone and leaves the other lines and the file's mode. Removing the package takes the block out, and the file too when tvgw made it and nothing else is in it.
- **The profile is loaded again only after a change,** where AppArmor is on and the profile is not in `/etc/apparmor.d/disable/`, since loading it would undo the owner's disabling. A load that fails is a warning with the command, and stops nothing.
- **`tvgw doctor` warns** where `tshark (enforce)` is loaded and the file has no block for the capture directory.

**Consequences.**

- An Ubuntu owner on an earlier tvgw had no TLS names and no HTTP requests in the record, and one warning an hour. Installing this version reads the captures that are still there.
- Debian and Raspberry Pi OS load no such profile today, so nothing is written there.
- The container workflow gives its runner the same block, so the tier's hourly run reads its capture under the runner's profile. Where a runner loads none, and on a computer without AppArmor, that run shows nothing about the rules.
- Not built: a profile of tvgw's own for tshark, and a `tvgw verify` check. The doctor does not ask the kernel which rules it holds, so a load that failed shows only in the installer's warning and in the hourly job's.

## 153. The page is switched on in one step, and its address is shown as a QR code

*2026-12-22.*

**Context.** Switching the page on took four steps in a fixed order: the password, the certificate, `WEB=on` by hand in the settings file and the installer. Then the owner typed an address with a port into a phone. 0.10.0 makes the page the place an owner checks, so switching it on is one command that ends with the address on screen.

**Decision.**

1. **`sudo tvgw web on`** does the steps in order and keeps what is already there: a password if none is set (the function behind `tvgw web password`), a certificate if none can be read or it has under `CERT_WARN_DAYS` left (the one behind `tvgw web cert`), one question about the two actions of [decision 149](#149-the-page-on-the-home-network-may-ask-for-two-things-and-a-root-helper-behind-a-socket-decides) (its default is what is set, so no the first time, and a second run takes no buttons away; `--actions` and `--no-actions` answer it), `WEB` and `WEB_ACTIONS` written as `tvgw setup` writes a key, and the units.
2. **The units alone, not an install.** The command writes the page's drop-in, reloads systemd and enables the two units as `install.sh` does, under the installer's lock. A unit that is up is restarted only when the settings or the drop-in changed.
3. **The QR code is the system's `qrencode`** (`-t ANSIUTF8 -m 4`: dark on light with a four-module margin), run with a timeout. The package recommends it. Without it the command names the one line that installs it.
4. **`sudo tvgw web off`** writes `WEB=off` and stops and disables both units. The password and the certificate stay.
5. **A certificate lasts 397 days**, not 730: the longest a phone's browser accepts for a certificate it is asked to trust. An upgrade replaces none; the warning 30 days before the end already exists.

**Consequences.**

- The home-side wall of [decision 140](#140-a-firewall-for-the-home-side-off-until-the-owner-tries-it-and-confirms-it-from-a-new-ssh-connection) opens the page's port only once the installer has rendered it with `WEB=on`. The command says so when that wall is on, and does not render it.
- Not built: a QR code made in Python, a certificate authority of the gateway's own, and renewal by itself.

## Owner decisions pending (2026-11-01)

*Gathered at the integration of research pass 2, from the owner decisions of decisions 41 to 48. Each item is listed once, with the setting that controls it in `/etc/tvgw/tvgw.conf` ([the settings file](reference/settings.md)) and the value it has until the owner chooses. "No setting" means the choice is a change of code, of the profile or of the Pi, not of the settings file. Nothing here changes on its own.*

| # | Decision for the owner | Setting | Default until then | From |
|---|---|---|---|---|
| 1 | Whether the machine applies its own blocks. The live value on the Pi is unverified: read it first ([post-deploy validation](project/validation-2026-11-01.md), step 1). With `auto` the gates, the queue, the armed canary and the judge go live at the deploy; with `off` only the brief's TV hours, the stored packs, the held verdicts and the prompt's wording change | `ANALYST_APPLY` | `off` in the code | 41 |
| 2 | How long the `decisions` rows (names and reasons, like `auto_rules` and `judgments`) are kept | `DECISIONS_DAYS` | `keep` | 41 |
| 3 | When a queued block is applied: at the analyst's run or a quiet run of its timer, never at the moment the TV is next watched (not built; it would need a new setting) | `ANALYST_SCHEDULE` | `03:50` | 41 |
| 4 | Each `untested` machine rule: keep it, adopt it into the profile, or undo it; nothing passes on its own | no setting | stays in place, listed every day | 41 |
| 5 | Retention of the `<stem>.pack.json` files now kept beside every request; nothing prunes reports or proposals | no setting | kept | 41, 47 |
| 6 | The `held` verdict for instruction-shaped names: re-opened only by changed evidence or the weekly review; a daily re-look would need a new setting | no setting (the weekly review runs on `ANALYST_WEEKLY_MODEL`) | always on | 41 |
| 7 | Which of the Pi's other services get the cgroup wall against the TV subnet, and (decision 129) are kept out of tvgw's files; `none` turns the drop-ins off, all but the torrent clients' (decision 42's note); dropping `jupyterhub` lets notebooks in that unit reach the TV subnet | `CO_TENANT_UNITS` | `smbd nmbd xrdp shairport-sync nqptp avahi-daemon ssh jupyterhub` (installed torrent clients, `guard.ALWAYS`, always) | 42, 129 |
| 8 | Lowering `net.ipv4.conf.all.rp_filter` so the TV port's strict value takes effect; it touches every interface, the VPN's included | no setting (a sysctl on the Pi) | the system's value, 2 | 42 |
| 9 | Installing `bpftool`, so the hardware test that proves the co-tenants' filters attached without a restart runs instead of skipping | no setting (`apt install bpftool`) | not installed | 42 |
| 10 | After a change of `TV_NET`, power-cycle the TV; accepting DHCP renewals from outside `TV_NET` would open dnsmasq's address filter to every source, so it is left out | no setting (documented) | power-cycle by hand | 42 |
| 11 | Not built, each a later choice: dnsmasq's `static` range once the TV is pinned, the L2 pin of `netdev tvgw_l2` to `TV_MAC`, nginx's `preread_timeout` and `limit_conn` with a lint of the GFTS regexes, and a version and posture check of the co-tenants in `tvgw verify` | no setting | not built | 42 |
| 12 | Which tunnel is the VPN's: `auto`, `none` (no VPN client; also turns the leak red line off) or a name | `VPN_IF` | `auto` (resolves to `tun0` on this gateway) | 44 |
| 13 | How long a gateway counts as having a VPN after the last run that saw one | no setting (`VPN_SEEN` in `src/tvgw/queries.py`) | 30 days | 44 |
| 14 | PIA's `killswitch=on`, only once a forwarded fallback resolver exists | no setting (PIA's own) | off | 44 |
| 15 | The lossless conntrack listener of deep dive 06 F1c, a new root service with `CAP_NET_ADMIN`; sending the one-line conntrack-tools fix upstream; the `tvgw-egress` namespace | no setting | not built, not sent | 43, 44 |
| 16 | The wall on LG's ad-tech ports (4001, 4431, 4445, 4447, 8180, 8883); `no` returns them to the odd-port rules | `ADTECH_PORT_WALL` | `yes` | 45 |
| 17 | Whether FAST (LG Channels' delivery names) is an expected category, kept off the allowed-and-unexpected list and the upload test, with `amagi.tv` never blocked at its apex | no setting (`expected_categories` and `never_block_apex` in `src/tvgw/profiles/lg-webos.toml`) | expected | 45 |
| 18 | A second operator's resolver for the TV's new lookups while the upstreams fail (a provider outage, never a tunnel outage) | `DNS_FALLBACK` | empty | 46 |
| 19 | Days of AdGuard's own query log; the retention report proposes 3 (72 h). The log can hold up to twice this | `QUERYLOG_DAYS` | `90` | 46, 47 |
| 20 | Days of AdGuard's statistics; the retention report proposes 7 (168 h) | `STATS_DAYS` | `90` | 46, 47 |
| 21 | The list review's Stage A (snapshots of each list and an effective diff, two new tables, about 50 MB) and Stage B (local promotion with a fixed-time timer, pinned tags and two-of-three mirror agreement, which changes where AdGuard reads its lists and needs two weeks in report-only mode first); the update interval becomes 1 only with Stage B | no setting | not built; `filters_update_interval` 24 | 46 |
| 22 | Days of rows the store keeps (90 keeps weekly reports reproducible for a quarter; 35 needs rollups not built) | `DB_DAYS` | `365` | 47 |
| 23 | Plain-HTTP query values stored as their lengths | `URI_VALUES` | `keep` | 47 |
| 24 | Title-bearing names stored as keyed HMAC tags; with acr's FAST category the shipped profile now has four zones to tag | `NAME_HMAC` | `off` | 47 |
| 25 | The weekly review's model, and with it how long Anthropic keeps what it is sent (Fable 5.1 is a Covered Model with 30-day retention and is not ZDR-eligible without Anthropic's authorization; `claude-opus-5-5` is on standard retention and ZDR-eligible by agreement); the verifier also runs on Fable | `ANALYST_WEEKLY_MODEL`, `ANALYST_VERIFIER_MODEL` | `claude-fable-5-1`, `claude-fable-5-1` | 47 |
| 26 | Days the systemd journal keeps, for every service; it overrides a longer `50-*.conf` of the owner's own (92 keeps a 3-month span; `off` ships no drop-in) | `JOURNAL_DAYS` | `14` | 47 |
| 27 | Pruning `tvstate`, `hosts` (by `last_seen`) and `judgments` (by `t`) under `DB_DAYS`; today they are never pruned, and the household notice says so | no setting | not pruned | 47 |
| 28 | Whether the change ledger, the gateway sampler and the shadow judge run | `LEDGER` | `on` (read-only) | 48 |
| 29 | How many clean demand hours judge v2 needs before it would pass a rule; recalibrate with `tvgw autoblock calibrate --by-class` | `JUDGE2_CLEAN_HOURS` | `6` | 48 |
| 30 | Whether judge v2 replaces the shipped judge, and whether it counts bytes at a flow's end or prorated over its hours (the shipped judge's end-time accounting is the known confounder of decision 41); decided after two weeks of `judge_shadow` and a calibration | no setting | v2 in shadow, end-time bytes | 41, 48 |
| 31 | How long `changes`, `gw_samples` and `judge_shadow` are kept | `DB_DAYS` | `365` | 48 |
| 32 | The probe's viewing record (`/var/lib/tvgw/probe/tvprobe.jsonl`): deleted by hand once read | no setting | no automatic retention | 48 |
| 33 | A read-only re-pair with a minimal manifest, then shredding the full-permission key; needs the owner at the TV | no setting | the current key stays | 48 |
| 34 | Whether `tvgw forget` also empties the change ledger and the gateway samples. The integration forgets them, with `judge_shadow` and the spool, because TV link edges, consent flips and the TV port's byte counters say when the TV was used; keeping them would keep the ledger's history across a forget | no setting (`forget.TABLES`) | forgotten | 47, 48 |
