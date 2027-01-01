# Design decisions

A log of the choices that shape tvgw, in the style of architecture decision records. Each entry gives the context, the decision, and its consequences, good and bad. Add an entry when you make a choice that someone would otherwise undo by accident. If a decision is reversed, keep the old entry and add a new one that says so.

The overview is in [architecture.md](how-it-works/architecture.md).

## Decisions 1 to 148

These decisions were made up to release 0.9.0 and moved, unchanged, to four pages: [decisions 1 to 95](history/design-decisions-1-95.md), made up to release 0.5.0, [decisions 96 to 125](history/design-decisions-96-125.md), released in 0.6.0 and moved at release 0.7.1, [decisions 126 to 136](history/design-decisions-126-136.md), released in 0.8.0 and moved at that release, and [decisions 137 to 148](history/design-decisions-137-148.md), released in 0.9.0 and moved at that release; there is no decision 132, a proposal that was never decided. A state of `changed by` or `removed by` is what the decision's own notes, or a later decision that names it, say; read the later decision with it.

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
| 17 | [STRICT_PORTS stays off until two clean weeks](history/design-decisions-1-95.md#17-strict_ports-stays-off-until-two-clean-weeks) | changed by 84, 160 |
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
| 65 | [A test client stands where the TV stands; an apply is probed before and after, and only reports what it would undo](history/design-decisions-1-95.md#65-a-test-client-stands-where-the-tv-stands-an-apply-is-probed-before-and-after-and-only-reports-what-it-would-undo) | changed by 105, 111, 155 |
| 66 | [An upload budget with a ceiling set once, count-only, and the names of a TV that goes online while off](history/design-decisions-1-95.md#66-an-upload-budget-with-a-ceiling-set-once-count-only-and-the-names-of-a-tv-that-goes-online-while-off) | in force |
| 67 | [The TV's own account of itself is the ground: sessions, a receipt and a replay keyed to the app in front; a live reading that never knocks blind; no rule yet](history/design-decisions-1-95.md#67-the-tvs-own-account-of-itself-is-the-ground-sessions-a-receipt-and-a-replay-keyed-to-the-app-in-front-a-live-reading-that-never-knocks-blind-no-rule-yet) | in force |
| 68 | [A list's plain exception no longer lifts the profile's red-line blocks; the lists are scanned for lines that act on the TV's rules, each update is previewed against the TV's lookups, and a DoH list refresh that drops more than a set share is held back](history/design-decisions-1-95.md#68-a-lists-plain-exception-no-longer-lifts-the-profiles-red-line-blocks-the-lists-are-scanned-for-lines-that-act-on-the-tvs-rules-each-update-is-previewed-against-the-tvs-lookups-and-a-doh-list-refresh-that-drops-more-than-a-set-share-is-held-back) | in force |
| 69 | [The TV's own state, held by entries that expire, and a count of what a wall keyed to it would refuse](history/design-decisions-1-95.md#69-the-tvs-own-state-held-by-entries-that-expire-and-a-count-of-what-a-wall-keyed-to-it-would-refuse) | in force |
| 70 | [Each TLS connection is checked against the names the filter answered with its address: a report from the store, a live count from copies, and nothing refused](history/design-decisions-1-95.md#70-each-tls-connection-is-checked-against-the-names-the-filter-answered-with-its-address-a-report-from-the-store-a-live-count-from-copies-and-nothing-refused) | changed by 116 |
| 71 | [The port walls are ready to switch, the probe checks them, and tvgw refused reads the firewall](history/design-decisions-1-95.md#71-the-port-walls-are-ready-to-switch-the-probe-checks-them-and-tvgw-refused-reads-the-firewall) | changed by 105, 148, 160 |
| 72 | [Did it work: a failed app start is read from the TV's own account and joined with what was refused in its minutes; a wall on probation asks one question; what is counting, since when, and when its two weeks end](history/design-decisions-1-95.md#72-did-it-work-a-failed-app-start-is-read-from-the-tvs-own-account-and-joined-with-what-was-refused-in-its-minutes-a-wall-on-probation-asks-one-question-what-is-counting-since-when-and-when-its-two-weeks-end) | changed by 97, 112 |
| 73 | [The store refuses a newer version and commits durably; the gateway samples its own health; the QUIC refusal is watched; an encrypted copy leaves the box](history/design-decisions-1-95.md#73-the-store-refuses-a-newer-version-and-commits-durably-the-gateway-samples-its-own-health-the-quic-refusal-is-watched-an-encrypted-copy-leaves-the-box) | in force |
| 75 | [The inventions not built are measured first: five report-only experiments, an evidence file chained by hash and kept local, request drafts tvgw never sends, and fail-closed drills in CI](history/design-decisions-1-95.md#75-the-inventions-not-built-are-measured-first-five-report-only-experiments-an-evidence-file-chained-by-hash-and-kept-local-request-drafts-tvgw-never-sends-and-fail-closed-drills-in-ci) | removed by 123 |
| 76 | [The brief on your phone: a read-only page of its own on the home network, behind HTTPS and a password, closed to the TV and off by default](history/design-decisions-1-95.md#76-the-brief-on-your-phone-a-read-only-page-of-its-own-on-the-home-network-behind-https-and-a-password-closed-to-the-tv-and-off-by-default) | changed by 108 |
| 77 | [The gateway installs its own security updates in the quiet window, checks each install and rolls back what it can](history/design-decisions-1-95.md#77-the-gateway-installs-its-own-security-updates-in-the-quiet-window-checks-each-install-and-rolls-back-what-it-can) | changed by 109, 127, 155 |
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
| 137 | [An update answers only for a check it broke, and thirteen checks are promoted](history/design-decisions-137-148.md#137-an-update-answers-only-for-a-check-it-broke-and-thirteen-checks-are-promoted) | changed by 142 |
| 138 | [The units' `IOAccounting=yes` lines go](history/design-decisions-137-148.md#138-the-units-ioaccountingyes-lines-go) | in force |
| 139 | [The 10-minute check writes less: one index goes, and the timed run prints only what did not pass](history/design-decisions-137-148.md#139-the-10-minute-check-writes-less-one-index-goes-and-the-timed-run-prints-only-what-did-not-pass) | in force |
| 140 | [A firewall for the home side, off until the owner tries it and confirms it from a new ssh connection](history/design-decisions-137-148.md#140-a-firewall-for-the-home-side-off-until-the-owner-tries-it-and-confirms-it-from-a-new-ssh-connection) | in force |
| 141 | [The threat lists are removed](history/design-decisions-137-148.md#141-the-threat-lists-are-removed) | changed by 147 |
| 142 | [The analyst only proposes: the gateway no longer blocks on its own](history/design-decisions-137-148.md#142-the-analyst-only-proposes-the-gateway-no-longer-blocks-on-its-own) | changed by 147, 157 |
| 143 | [The upload budget and the trial record are removed: two counts that refuse nothing and have run their time](history/design-decisions-137-148.md#143-the-upload-budget-and-the-trial-record-are-removed-two-counts-that-refuse-nothing-and-have-run-their-time) | changed by 147 |
| 144 | [The attention count is removed](history/design-decisions-137-148.md#144-the-attention-count-is-removed) | changed by 147 |
| 145 | [Five settings nothing reads are removed, and three paths stop being settings](history/design-decisions-137-148.md#145-five-settings-nothing-reads-are-removed-and-three-paths-stop-being-settings) | in force |
| 146 | [Every count ends: it becomes a wall, a line in the brief, or it goes](history/design-decisions-137-148.md#146-every-count-ends-it-becomes-a-wall-a-line-in-the-brief-or-it-goes) | in force |
| 147 | [The store drops the tables of the removed features](history/design-decisions-137-148.md#147-the-store-drops-the-tables-of-the-removed-features) | in force |
| 148 | [The hold of DNS answers is removed, and the addresses the TV never looked up stay a line in the brief](history/design-decisions-137-148.md#148-the-hold-of-dns-answers-is-removed-and-the-addresses-the-tv-never-looked-up-stay-a-line-in-the-brief) | in force |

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

*After review (2026-12-23):* the `/privacy` page of point 5 is taken out, with its link, before a release held it. It named the apps in front in the last 30 days to everyone with the household's password, which ends the promise of decision 76 as the receipt would have. "Needs you" still counts the switches not marked done and names the command, `sudo tvgw privacy`, and no app; the command is as before. The owner can have the page back by saying so.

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

- The home-side wall of [decision 140](history/design-decisions-137-148.md#140-a-firewall-for-the-home-side-off-until-the-owner-tries-it-and-confirms-it-from-a-new-ssh-connection) opens the page's port only once the installer has rendered it with `WEB=on`. The command says so when that wall is on, and does not render it.
- Not built: a QR code made in Python, a certificate authority of the gateway's own, and renewal by itself.

## 154. The five root daemons on the packet path hold only what their work needs, and each is shown at work

*2026-12-31. Package UC2. It builds the first item [decision 150](#150-every-units-exposure-is-held-and-the-six-root-jobs-that-read-what-the-tv-sent-are-confined) left out.*

**Context.**

- Decision 150 confined the six timed jobs that read the record, and gave every unit a ceiling. It left five daemons that read what the TV sends as it is sent: the copies of its DNS answers, the first packets of its TLS connections, its traffic through dumpcap. Two of them run all day on every gateway. Each held part of the sandbox already.
- A daemon that cannot start fails the `services` check, and an install is then put back. One that starts and does less than before says nothing.

**Decision.**

- **Each holds every line its own code path permits.** All five share `NoNewPrivileges=`, a read-only system, no devices, no homes, no kernel settings, modules, logs or control groups, no clock or host name to set, no namespaces, realtime, set-id files or memory both writable and executable, native system calls of the `@system-service` group, a `/proc` that shows no other account's processes, and `IPAddressDeny=any`. What each keeps beyond that:

  | Unit | Before | Now | May write | Capabilities | Sockets |
  |---|---|---|---|---|---|
  | `tvgw-dnsgate` | 5.5 | 2.0 | nothing | `CAP_NET_RAW` for tcpdump, `CAP_NET_ADMIN` for nft | packet, netlink, unix |
  | `tvgw-names` | 5.1 | 2.0 | `/run/tvgw-names` | `CAP_NET_ADMIN` for the NFLOG group | netlink, unix, IPv4 to loopback alone |
  | `tvgw-pcap` | 5.2 | 1.7 | `/var/lib/tvgw/pcap` | `CAP_NET_RAW` | packet, netlink, IPv4 |
  | `tvgw-pcap-headers` | 5.2 | 1.6 | `/var/lib/tvgw/pcap` | `CAP_NET_ADMIN` for the NFLOG group | netlink, IPv4 |
  | `tvgw-vpnseal` | 5.7 | 1.6 | `/run/tvgw` | `CAP_NET_ADMIN` for nft | netlink, unix |

- **The full capture loses `CAP_NET_ADMIN`,** the capability that rewrites the firewall. dumpcap makes the same system calls, with the same answers, without it. The headers capture loses `CAP_NET_RAW` in the same way.
- **`tvgw-vpnseal` goes without `ProcSubset=pid`.** It reads whether the tunnel is up from `/proc/sys/net/ipv4/conf`, which that line hides. The unit would start, say nothing, and leave a hold behind a working tunnel.
- **`/run` is named read-only.** On systemd 257, `ProtectSystem=strict` leaves `/run` writable in a unit that gets a `/proc` of its own (`ProtectProc=`, `ProcSubset=`). `ReadOnlyPaths=/run` closes it, and the exposure score shows neither.
- **Each daemon is shown at work.** `tests/container/test_container_confined_daemons.py` runs each without its sandbox and then under it. The captures hold the hello the TV sent, the gate's set holds the address the TV was given, the count judges two connections and asks the resolver about one, and the seal holds port 53 when the tunnel goes and releases it when the tunnel is back. What each leaves, its result and its journal less its times and counts must be equal, and the confined journal may name no refusal. A second test reads the mounts each unit gets, and fails when any path but its own is writable.
- **The ceilings follow,** and the class "root daemons on the packet path" is gone: the five are confined.

**Consequences.**

- An install that brings this restarts the capture, the feeder and, with `NAME_BINDING=count`, the live name count, as any change of their units does. None of them holds a packet back, so the TV notices nothing.
- A daemon that comes to need another path, socket or capability gains the line in its unit, in its row of `SANDBOXES` (tests/unit/test_deploy_lint.py) and in its comment.
- The guest's tunnel is a stand-in, an interface with no VPN client behind it.
- The units confined earlier that hold both `ProtectSystem=strict` and `ProtectProc=` do not name `/run`. That is a change of its own.
- Not built: tighter sandboxes for the firewall's apply and the 10-minute check, and AdGuard Home without root. The updater stays open by design.

## 155. A new gateway does by itself what the reference gateway proved, and one command hands an older one over

*2026-12-31. Package AU0. It changes [decision 77](history/design-decisions-1-95.md#77-the-gateway-installs-its-own-security-updates-in-the-quiet-window-checks-each-install-and-rolls-back-what-it-can)'s note of 2026-11-13, which kept the installs off on a new gateway, [decision 65](history/design-decisions-1-95.md#65-a-test-client-stands-where-the-tv-stands-an-apply-is-probed-before-and-after-and-only-reports-what-it-would-undo)'s note of 2026-11-08, which kept undoing off until two weeks of reports named no false fail, and the question of [decision 153](#153-the-page-is-switched-on-in-one-step-and-its-address-is-shown-as-a-qr-code), item 1.*

**Context.**

- The owner, 2026-12-31: "This needs to be automated. It needs to be as easy to use as possible. If there are a million esoteric settings, no one will use it. ... Install it, set it up once, done." And: "Changes should be tested, verified ... Anything in doubt needs a watchdog, and it needs to be corrected immediately if it fails. But automatically. It should just fix itself."
- The reference gateway has these switched on, each by hand and one at a time. A new install had every one of them off, and its owner was told to switch each on after weeks of reading reports:

  | Key | Template before | Reference gateway | What the reference's record shows |
  |---|---|---|---|
  | `UPDATE_INSTALL` | `off` | `security` since 5 December | 7 installs, 2 put back (both in the drill of 6 December), 1 restart for an update, checked after |
  | `UPLINK_REJOIN` | `off` | `on` since 6 December | no harm seen |
  | `TV_PROBE` | `off` | `on` since 7 November | 4,445 timed runs to 23 December; 6 failed, all on 25 November and explained ([decision 111](history/design-decisions-96-125.md#111-a-renewal-that-moved-nothing-runs-no-apply-probe-runs-keep-seven-seconds-apart-and-a-recorded-failure-is-looked-at-once-more)); none since |
  | `APPLY_CONFIRM` | absent: `off` | `report` since 8 November | 475 applies confirmed to 31 December: 465 passed, 10 could not tell (the home internet was down), none that an undo would have taken back |
  | `REVERT_SUPPORTED` | absent: `no` | absent | two weeks of reports with no false fail were asked for; there have been seven |
  | `ADMIT` | `off` | `report` since 17 November | it only reports |
  | `LIVE_READING` | `off` | `on` since November | it says, to the second, that an app start failed |
  | `WEB_ACTIONS` | `off` | absent | it needs `WEB=on`, and does nothing without it |

- A setting a person must find, understand and switch on is one nobody switches on.

**Decision.**

1. **The template takes the eight values:** `UPDATE_INSTALL=all`, `UPLINK_REJOIN=on`, `TV_PROBE=on`, `APPLY_CONFIRM=revert`, `REVERT_SUPPORTED=yes`, `ADMIT=report`, `LIVE_READING=on`, `WEB_ACTIONS=on`. No default of `config.Settings` changes: [decision 53](history/design-decisions-1-95.md#53-releases-carry-a-hash-checked-bootstrap-for-two-architectures-with-provenance-under-immutable-releases-updates-are-checked-weekly-installed-only-by-the-user-judged-by-verify-and-rolled-back-a-new-settings-key-never-changes-the-meaning-of-an-old-keys-value), item 6, stands, and a file without a key means what it meant before.
2. **The template is in three parts:** what setup fills in, what the gateway does by itself, and everything else, which needs no change. Its first line says that nobody should need to open it. Each of the eight says what the gateway does and what takes a mistake back.
3. **`sudo tvgw setup --automatic`** writes the same eight into an older gateway's file, lists what changes, asks once, then runs the installer and the checks. A key its owner had set to a value in between is raised, and named as raised. `tvgw doctor` counts what a file still leaves to its owner and names the command.
4. **The page at the end of setup.** Once the gateway holds, an attended setup offers the page on the phone and does what `tvgw web on` does. `tvgw web on` no longer asks about the buttons: they are as the settings say. An unattended setup names the command and switches nothing on, since the page's password is the owner's to choose.
5. **What a first install met.** The test client's address fits the template's network alone, and the writer refuses a file whose test has no address; so setup writes `TV_PROBE_IP` with another `TV_NET`. The package recommends `unattended-upgrades`, and the install guide installs it. The doctor no longer warns of `WEB_ACTIONS=on` with the page off, which is now how every gateway starts. The live reading already ended well on a TV it cannot read, and the first firewall apply already went through: it has no test that passed before it, so nothing is kept to go back to, and nothing can undo or hold it.

**Consequences.**

- A new gateway may restart its services, and itself, at night, inside `DEPLOY_WINDOW`. It waits for a quiet TV, but for the system's security updates that have waited three days ([decision 127](history/design-decisions-126-136.md#127-a-security-update-waits-three-days-at-most-for-a-quiet-tv-then-the-systems-updates-install-in-the-window-with-the-tv-in-use)). `all` is more than the reference gateway ran: it had `security`.
- An apply can now be undone, on gateways where that has only ever been reported. When it happens the rules from before hold, the same settings are not applied again, and `tvgw verify` fails `apply_held`, which names what is not in force, until the settings change or `sudo tvgw-apply --retry`. The namespace tier tests the undo; no live gateway has done one.
- An edit of `TV_NET` by hand needs one of `TV_PROBE_IP` too. Without it the firewall loads with no test client and says so, and every command that writes the settings file refuses, naming the key.
- The finer record of the app in front (`TV_EVENTS_DAYS`, 14 days) is now made on every gateway with a paired LG TV.
- An upgrade alone changes nothing on a gateway that is set up, but for one line of the doctor's.
- Not built: the port walls (`STRICT_PORTS`, `CLOCK_PORT`), the home-side wall and the analyst still wait for a person. They are packages AU2 to AU5.
## 156. A failed check whose fix is a command the gateway may run is fixed by the gateway, and the owner hears when that did not help

*2026-12-31. Package AU1.*

**Context.**

- The gateway checks itself every 10 minutes. When a check failed, `tvgw status` named it, and the third sentence of its plain words (`verify.PLAIN`) was, for about twenty of the 52 checks, one command to type: `sudo tvgw-apply`, `sudo tvgw adguard apply`, `sudo systemctl restart tvgw-pcap`.
- The owner's words (2026-12-31): "It needs to work. It needs to work well without very much user interaction at all. ... Anything in doubt needs a watchdog, and it needs to be corrected immediately if it fails. But automatically. It should just fix itself."
- Most owners never open a terminal on the gateway. A firewall that was not in force, or a capture that had stopped, stayed so until someone read `tvgw status`, while the gateway knew the fix.

**Decision.**

- **The rule.** The gateway runs a check's fix itself when the fix is a command of tvgw's own, or a start or restart of a unit of its own, that a person was told to run; when it is safe with nothing wrong, and twice does what once does; when it can only put protection back (it allows no name, stops no wall, ends no check, changes no setting and no rule of the owner's); and when it needs nothing only a person has, installs no package, restarts no computer and is not an update. `REMEDIES` in src/tvgw/heal.py holds the checks that pass, and `PERSON` every other check with its reason. A new check must go in one of them. The commands are listed in [what the gateway fixes itself](reference/verify-checks.md#what-the-gateway-fixes-itself).
- **When it runs.** A recorded run that ends with such a check at `FAIL` writes the check's name to `/run/tvgw/heal.request`. `tvgw-heal.path` starts `tvgw-heal.service`, which runs `tvgw heal`. While every check holds, nothing is written and nothing wakes. A warning starts nothing. A check that may only be starting waits 5 minutes after the boot or the last apply.
- **What it does.** It takes the install lock, and leaves the request for the next run when an install holds it. It asks the checks again, and acts only on one that still fails: the firewall first, then the filter, then the rest, with the checks asked again between them. One `tvgw-apply` serves every check that asks for it. The filter's fixes run under the rules lock, and not while the shared lists are paused. Then it asks once more.
- **Three tries.** The second try comes an hour after the first, and the third 6 hours after the second. Then the check waits for a person until it has held once. A try is kept before it starts, so one that is killed counts.
- **What is told.** Each try is a `heal` line in the change ledger (the check, the command, its exit code, whether the check held) and a line in `tvgw status`, which says "it needs you" only after the third try failed.

**Consequences.**

- The gateway may set its firewall again or restart one of its services at any hour, with the TV in use: a fix that puts protection back does not wait for a quiet TV. An apply changes the rules in place and the TV notices nothing, unless the rules were gone, when its internet comes back. `tvgw adguard apply` restarts the filter only when its settings had changed, and lookups wait a few seconds. The capture, the flow log, the page, the copy and the ingest are not in the TV's path.
- An apply also puts in force a settings file the owner edited and did not apply (`applied_current`), as the next boot would have.
- A check that fails for a reason its fix does not touch costs three runs of the fix and then stands as before. One that the fix mends and something else breaks again is mended every 10 minutes, a line in `tvgw status` each time.
- Stopping `tvgw.service` by hand, or deleting one of its tables, no longer lasts: the gateway puts it back within about 10 minutes. To switch the fixes off, run `sudo systemctl disable --now tvgw-heal.path`; the installer leaves it so. Masking it is not possible, since tvgw's units are files in `/etc/systemd/system`.
- No setting was added.
- Not built: a fix that needs a person; any fix for the uplink, whose rejoin is [decision 114](history/design-decisions-96-125.md#114-every-10-minutes-the-gateway-asks-whether-the-home-router-answers-a-silence-has-a-start-and-an-end-and-every-change-of-a-checks-level-is-kept)'s own; an update or a restart of the computer. Three fixes that looked right fail the rule. A new certificate for the page has a new fingerprint, which a person compares on the phone, and its finding is only a warning. `vpn_dnat_idle` reads a count that no command of tvgw's resets, so the check would fail after its own fix. `list_sentinels` names no command for a list that did not load, and AdGuard Home fetches its lists again itself.

*Note (2026-12-31): a fix that keeps being undone ends, and the three services the TV's path runs through are started.* Two things were left open above. A fix that held was forgotten at once, so a check that something else broke again each time was mended every 10 minutes for ever, and nobody was told that it needed a person. And `services` started only tvgw's own units: with AdGuard Home, dnsmasq or nginx stopped, which is the failure the TV feels most, the gateway waited for a person.

- **Six fixes in a day.** The gateway keeps, for each check, when its last six fixes that held were made. When six fell within 24 hours and the check fails again, no fix is run for it until 24 hours have passed since the last one (`HELD_A_DAY` in src/tvgw/heal.py). `tvgw status` says that the check keeps coming back and sends the reader to the doctor, and the log of what changed says once that it needs a person. A person's `sudo tvgw heal` still fixes it, and is not counted. The times are in `heal.json`; an older file reads as no fixes.
- **The three services.** The rule gains a sentence: AdGuard Home, dnsmasq and nginx count as the gateway's own in `services`, because the installer sets them up and the TV's path runs through them. They are started when that check names them as down, never restarted. Any other program's unit is left alone.
- **One exception.** AdGuard Home is not started while its settings file is missing. `tvgw adguard install` leaves it stopped after an install that failed, because without the file it serves its first-run page, which asks for no password, on AdGuard's default address. Starting it would lower protection, which the rule forbids.
- **What follows.** The count is the check's, not the unit's: six starts of six different services in a day end the fixes of `services` too. Stopping one of the three by hand lasts about 10 minutes, as stopping `tvgw.service` does; the same command switches the fixes off.

## 157. The gateway blocks on its own again: one name, checked by the gateway and by a second model, and made to match one file

*2026-12-31. Package AU2a. It changes [decision 142](history/design-decisions-137-148.md#142-the-analyst-only-proposes-the-gateway-no-longer-blocks-on-its-own), and takes up [decision 20](history/design-decisions-1-95.md#20-the-gateway-blocks-on-its-own-under-three-watches) and [decision 41](history/design-decisions-1-95.md#41-the-autonomy-refuses-what-it-cannot-see-and-keeps-what-it-decided) in a smaller form.*

**Context.** The owner, on 2026-10-28, refused a loop of proposals: "Either I never read proposals and nothing happens, or I am constantly bombarded." Decision 20 let the gateway block on its own, and decision 142 took that out. The owner, on 2026-12-31: "one thing we did was turn off auto updates by the claude api, meaning everything has to go through a person. NO! ... Changes should be tested, verified, and researched by claude. Anything in doubt needs a watchdog, and it needs to be corrected immediately if it fails. But automatically. It should just fix itself."

What was removed was about 2,450 lines: trials of a day to fourteen, a queue, a second judge and a live canary on download rates. The review of November 2026 found it unsafe in five ways. Each is designed out here, not patched:

| What was wrong | Here |
|---|---|
| A rule could reach far beyond the name the gates judged (`\|\|net^`, a regex) | The rule is exactly `\|\|NAME^`, and everything seen under the name is judged with it |
| The trial judged streaming volume, not what the rule did: it passed rules that never fired and rules that broke one app | No trial and no verdict: a block the gateway added is never declared good |
| On a TV the gateway cannot read, every watch was blind | Such a TV gets no block of the gateway's own |
| A take-back whose push to the filter failed once was never pushed again | The machine's file is the one truth, and the filter is made to match it at every run until it does |
| A rule could be in force with no record and no way to undo it | A rule in the file with no record is adopted |

On the reference gateway the analyst looked at 586 names in two months and proposed one block, because the shared lists and the profile already refuse what is known. So this is rare by design: it has to be right when it happens, and cost nothing when it does not.

**Decision.**

- **The setting.** `ANALYST_APPLY` is read again: `off` or `auto`, and a settings file without it means `off`. No other setting comes back.
- **The gate.** `machine.gate` is code alone, and a block that passed the vetting takes effect only when all eleven of its checks hold, asked in order: the rule is exactly `||NAME^`; the name is a site and no public suffix; the proposer rated the risk low; the name does not read like an instruction; the gateway never took this block back; the TV's state was read in the last 14 days (`RECENT_DAYS`); fewer than one block was added in 24 hours (`PER_DAY`) and fewer than 50 stand (`STANDING`); the name was looked up on two distinct days of the last 14 (`MIN_DAYS`); no name seen at or under it in 30 days (`REACH_DAYS`) is in an expected category; the connections of all those names carried no content, under 16 KB down at the median and 2 MB in the window (`analyst.MAX_MEDIAN_DOWN`, `MAX_TOTAL_DOWN`), the median being the largest of the names' own; and the model of the filter ([decision 104](history/design-decisions-96-125.md#104-every-apply-asks-what-adguard-would-answer-before-and-after-it-for-the-names-the-tv-needs-and-against-what-the-change-declared-and-only-reports-a-lists-line-cannot-stall-the-models)) finds that no other answer changes. The first that fails is the refusal, in the proposal's own record with the numbers behind it.
- **The second asking.** Only for a block the gate passed, a second model, never the proposer, is asked to refute it. It sees the block, the gate's numbers and the apps in front, and nothing the proposer wrote. Anything but a clear yes leaves the block out.
- **The add, in this order:** the file, the filter, the filter's own answer that the name is refused by this rule, the record. A filter that does not take the rule gets it taken out again.
- **The take-back, in this order:** the file, the filter, the record. The file keeps the line `! <day> taken back: NAME` for good, and the gateway never adds that block again. The memory is in the file, so a store lost or restored cannot bring the block back. The owner's `sudo tvgw allow NAME` leaves the same line.
- **The settle.** At the start of every analyst run, whatever the setting says, and by `sudo tvgw machine settle`, the filter and the record are made to match the file.
- **The check.** `machine_rules_live` in `tvgw verify` warns while the filter and the file differ, and never fails.
- **What the owner reads.** `tvgw machine` lists what stands and what was taken back. Both briefs say it on the day it happened. The "On trial" line and its red line are gone.

**Consequences.**

- It is off unless the settings file says `auto`, the template does not say it, and no release carries it before the watch of the next package: a block the gateway added is to stay watched for as long as it stands, and to be taken back when an app fails to start behind it. Until then the prompt's sentence that the gateway watches such a block is ahead of the code, and is sent only with `auto`.
- A settings file kept from 0.8.0 that still says `ANALYST_APPLY=auto` switches it on again, and `tvgw doctor` no longer says that the key is not read.
- On the rare day a block passes the gate, one more request is made, and its cost is in the day's record.
- A TV the gateway cannot read gets no block of the gateway's own. Nor does a gateway whose AdGuard Home was set up through its own page and keeps no password for tvgw: the filter cannot be asked, so the rule is taken out again.
- The two analyst units may write AdGuard Home's directory and restart it, as the pause's hourly check may, with `CAP_DAC_OVERRIDE` in place of `CAP_DAC_READ_SEARCH`: their exposure goes from 2.2 to 2.4.
- Not built, and not to be: a trial that ends, a queue, a canary on download rates, a second judge, and a setting for any limit.

## 158. A block of the gateway's own is watched for as long as it stands, and taken back the moment an app fails to start behind it

*2026-12-31. Package AU2b. It is the watch [decision 157](#157-the-gateway-blocks-on-its-own-again-one-name-checked-by-the-gateway-and-by-a-second-model-and-made-to-match-one-file) waited for, and it uses the failed starts of [decision 72](history/design-decisions-1-95.md#72-did-it-work-a-failed-app-start-is-read-from-the-tvs-own-account-and-joined-with-what-was-refused-in-its-minutes-a-wall-on-probation-asks-one-question-what-is-counting-since-when-and-when-its-two-weeks-end).*

**Context.** The owner, on 2026-12-31: "Anything in doubt needs a watchdog, and it needs to be corrected immediately if it fails. But automatically." Decision 157 lets a block take effect with nobody asked, and nothing watched it.

The watch that decision 142 removed judged how much the TV streamed in the hours after a block. The review of November 2026 (finding L2-1) showed what that does: it kept a rule that broke one app, since one app changes the total little, it took back rules that had never refused anything, and after a day it stopped looking.

The record alone cannot answer at once. `didit.py` reads a failed start from it, but a connection's bytes reach the record only when conntrack lets the connection go, up to 3 h 14 min later (`receipt.SETTLE`). The live reading hears the app in front change to the second, and the TV port's own counters say what came down meanwhile.

**Decision.**

- **One question, for as long as the block stands:** did an app fail to start while the block was refusing something? How much was streamed is never judged.
- **The counters.** Each `power` and `app` line of the live reading gains `tx` and `rx`, the bytes the gateway had sent to and received from the TV's port. The store leaves them out, so nothing keeps them longer than the events file is kept.
- **A quick exit** (`watch.quick_exit`) is an app the TV itself brought to the front, back at the home screen within 60 seconds (`didit.SHORT`), with under 1 MB down meanwhile (`didit.LITTLE_DOWN`). It counts only for an app with a picture (`didit.eligible`). Bytes that are not known, and an app that was already in front when the session to the TV came up or the TV woke, say nothing.
- **The tie to a block** is the filter's own query log: a lookup refused within 5 seconds (`didit.SLACK`) of the app's minutes by exactly that rule, from the filter's custom rules and not from a list that holds the same text.
- **Two looks.** `look` runs on the live reading's lines and answers at once. `settled` asks the record once an hour (`didit.since`), for a start that stalled, a TV with hourly readings alone and an exit whose bytes were not known. Any failed start counts there, also one that alone is never shown to the owner.
- **When.** `tvgw-watch.path` starts `tvgw watch` when the live reading writes a line and when the hourly job leaves `/run/tvgw/watch.request`. The hourly job cannot do it itself: its unit may not write the filter.
- **The settle.** Each look that acts, and every hourly one, first makes the filter match the gateway's file, so a take-back the filter did not take is made good within the hour.
- **The page** offers every name the gateway blocks by itself, with the day, and its allow takes the block out for good.
- **On for a new gateway.** The template says `ANALYST_APPLY=auto`, and `sudo tvgw setup --automatic` hands it over on an older one. Without an API key nothing is asked.
- **Three corrections of decision 157.** A filter that could not be written now is no verdict on a name, so the name is asked about again. Where tvgw holds no password for AdGuard Home's page, the proof that a block took effect is the filter's blocked answer to one lookup; before, every block there was taken out again. And the gate's check of effects has 30 seconds (`machine.EFFECTS_BUDGET`), not an apply's 2.

**Measured.** On systemd 257 in a container without a network, on 2026-12-31: a line appended by a writer that keeps the file open started the service, and 40 lines in 12 seconds were all read with neither unit given up. With `PathExists=` a request left behind by a settings file that could not be read started the service 36 times in 4 seconds; with `PathChanged=`, which is what ships, once. `tvgw-watch` has an exposure of 2.4, as the analyst's units.

**Consequences.**

- A block is taken back when an app fails for another reason in the same minutes as the block refused something. It is then never added again, and the proposal stays for the owner.
- A TV without a live reading is watched to the hour, not to the second, and a start there waits until its bytes have settled.
- AdGuard Home keeps its last 10 lookups in memory. Where tvgw has no password for its page, the watch reads the log's file again for 2 minutes, and then at the next change of app or the next hour.
- A failure that is no failed start, such as one feature inside an app, is not seen. The page's Allow is the way back.
- The journal says what the watch did and what went wrong, and no more: systemd's own lines for each start would have been a list of the minutes the app in front changed.
- Not built, and not to be: any judgment by volume.

*Note, 2026-12-31 (package AU3b).* The container tier now has a test of the watch's two jobs, done by `tvgw-watch.service` under its sandbox, with a real AdGuard Home and the live reading's lines written as it writes them (`tests/container/test_container_watch.py`). One puts a block of the gateway's own in force and has an app fail to start behind it: the block must leave the file and the filter, and the line that stops it from being added again must stay. The other has an app fail twice behind a shared list's refusal and then start: the name must be allowed on trial, and then kept. In both, the unit's journal may name nothing its sandbox refused. Until then only the unit's start and its writing of the filter had been tested there. The unit's description names both jobs.

## 159. An app that fails to start behind a shared list's refusal gets that one name allowed by the gateway, and the allow stays only if the app then starts

*2026-12-31. Package AU3. It uses the watch of [decision 158](#158-a-block-of-the-gateways-own-is-watched-for-as-long-as-it-stands-and-taken-back-the-moment-an-app-fails-to-start-behind-it), the failed starts of [decision 72](history/design-decisions-1-95.md#72-did-it-work-a-failed-app-start-is-read-from-the-tvs-own-account-and-joined-with-what-was-refused-in-its-minutes-a-wall-on-probation-asks-one-question-what-is-counting-since-when-and-when-its-two-weeks-end) and the line the page's helper holds ([decision 149](#149-the-page-on-the-home-network-may-ask-for-two-things-and-a-root-helper-behind-a-socket-decides)).*

**Context.** The owner, on 2026-12-31: "I can't expect everyone to throw claude at it when it acts up. It needs to work. ... It should just fix itself."

The shared tracker lists change every day, and now and then one refuses a name an app needs to start. The gateway saw it, and a person had to fix it: the page's pause button and then its Allow button, or `sudo tvgw allow`. The typical owner sees only an app that will not open. The watch of decision 158 knows to the second that an app failed to start, and reads what was refused in those minutes. It took back a block of the gateway's own, and left a shared list's alone.

One line may never be crossed, and it is the one the page holds for a person: only a name a shared tracker list refuses. Never one the TV's profile or the owner blocks, never a whole domain, never a name on the list of encrypted-lookup services.

**Decision.**

- **The setting.** `AUTO_ALLOW`, `on` or `off`. The template says `on`, a settings file without it means `off`, and `sudo tvgw setup --automatic` hands it over.
- **When.** At a failed start of an app the gateway has seen working, in either of the watch's two looks, and only when no block of the gateway's own is behind it: that block goes, and nothing is allowed. What was refused in the start's minutes is ranked as `tvgw receipt` ranks it. A strong cause (`didit.Cause.strong`: a name the TV needs, or one of a site the app used on earlier days) is allowed at once. A name that is only refused for the first time waits until the app has failed twice (`didit.REPEAT`) with at most 10 minutes between (`didit.CLUSTER`). A tracker the profile knows is never a cause.
- **Which name.** One for each failed start: the first in rank that passes `machine.may_allow`. That asks the page's own test (`act.only_a_person`, one implementation for both), that the gateway has no rule of its own for the name, that it was not tried for this app before, and the model of the filter, with 30 seconds (`machine.EFFECTS_BUDGET`): the allow must change the answer for the name, and for no name but those under it that the shared lists alone refuse. At most 3 allows are made in 24 hours (`ALLOWS_A_DAY`) and 10 stand at once (`ALLOWS_STANDING`).
- **How.** The line `@@||NAME^` in the gateway's own file (`AUTO_RULES`), never the owner's: the file, the filter, the filter's own word that it answers for the name, the record. It carries no `$important`, so it can lift no block of the profile's that does, and the file's lint leaves it out of the filter when the profile or the owner blocks the name later.
- **On trial.** The app's next start decides. It stays in front for 60 seconds (`didit.SHORT`) or the record shows it working: the allow is kept. It fails with the allow in force: the allow goes, the name is not tried for that app again for 30 days (`localrules.DROPPED_DAYS`), and the next name in rank may be tried at that same failure. It is not started within 14 days (`machine.UNPROVEN_DAYS`): the allow goes. A kept allow goes when no shared list refuses the name any more, which the watch asks once an hour.
- **The trial's state is in the file**, in a line of its own under the rule's note: when the allow was made, and the app it is for. A store that is busy or lost changes nothing, as for the blocks. A kept allow names no app.
- **What is told.** The brief, on the day, names the name and not the app. `tvgw status` and the page count, and name nothing. `tvgw machine` lists each allow with its state, and `sudo tvgw block NAME` takes one out.
- **The watch reads less.** It now has work at every change of app, so the filter's installer, the model of the filter, the analyst and the failed starts' module are read only once a start has failed.

**Measured.** One run of `tvgw watch` after an app that worked, on the Mac the project is built on, median of 14, on 2026-12-31: 0.19 s before, 0.10 s now. Not measured on the reference gateway.

**Consequences.**

- The gateway lowers its own protection by one name to keep an app working. The project puts protection first, and accepts this only because a shared list chose the name, the profile's own blocks are untouched, and the allow is proven or removed.
- An app that refuses to start without a tracker gets that tracker allowed, when a shared list was all that refused it and the profile does not know it as a tracker.
- A start counts as working once the app stays in front for a minute, so an app that shows only an error for that long keeps an allow that did not help. Back at the home screen with almost nothing downloaded, it is left to the record.
- An app that failed for another reason may get a name allowed that it did not need. That allow goes at the next failure, and stays when the app then starts.
- A name refused for the first time is tried only while that is new. When the first name tried did not help and the app is opened again only the next day, a second such name has been refused before, and is left to the owner.
- A TV the gateway cannot read gets no repair, and one without a live reading gets it hours later, and only for a strong cause.
- The file names the app an allow is on trial for, and one it did not help for 30 days at least, with the time. `tvgw forget` keeps that file.
- Not built: an allow of anything the profile blocks, and the repair of any failure that is not a failed start.

*Note, 2026-12-31 (package AU3b).* The gateway's own file held the app an allow was made for and the second it was made, and the same for an allow that did not help. That is which app was opened, and when, and `tvgw forget` kept the file whole. A forget now takes every app out of the file and cuts every time to its day (`localrules.forget_viewing`), under the lock every rule change takes, and leaves the rules and the filter as they are. Every rule stays, and every line that keeps one from being made again. An allow that was on trial is then on trial for no app: no start is counted for it, and it goes once `UNPROVEN_DAYS` have passed since its day. An allow that did not help is then held off for every app until its 30 days are over. Left as it was: the store's `auto_rules` rows, which name no app and still hold the second each rule was added and decided.

*Note, 2026-12-31 (package AU4b).* Two things a forget had left are gone. The store's `auto_rules` rows are cut as the file is: `added_t` and `decided_t` to their day, since for an allow that second is a moment the TV was in use. And the reasons go, in the store and in the file: a block's reason is the analyst's free text and can name an app. A rule, its date and `blocked by the gateway` stay. `judgments` was emptied whole already.

## 160. The port walls put themselves up after two clean weeks

*2026-12-31. Package AU4a. It changes [decision 17](history/design-decisions-1-95.md#17-strict_ports-stays-off-until-two-clean-weeks), which kept `STRICT_PORTS` off until its owner had read two clean weeks of briefs, and [decision 71](history/design-decisions-1-95.md#71-the-port-walls-are-ready-to-switch-the-probe-checks-them-and-tvgw-refused-reads-the-firewall)'s "the owner decides when".*

**Context.**

- The owner, on 2026-12-31: "If there are a million esoteric settings, no one will use it. ... Install it, set it up once, done. ... Consider the firewall."
- Two walls are built and shipped switched off. `STRICT_PORTS=yes` refuses every port but the web's, the clock's and DNS. `CLOCK_PORT=none` closes the clock port. `tvgw ports` reads from the gateway's own counters whether each is ready: 14 days counted, nothing in them, the TV online on at least 7. Then it tells a person to edit the settings file and apply.
- The reference gateway's owner did that for both in November. Its unusual ports are counted since 26 October and its clock port since 7 November, and in the 14 days to 31 December each wall refused nothing. A new owner never does it, and a count that waits for a person never ends, which [decision 146](history/design-decisions-137-148.md#146-every-count-ends-it-becomes-a-wall-a-line-in-the-brief-or-it-goes) says every count must.

**Decision.**

- **Two settings take `auto`.** `STRICT_PORTS` is `no`, `yes` or `auto`; `CLOCK_PORT` is `profile`, `any`, `none` or `auto`. With `auto` the gateway counts, and decides by itself. A file without the key means what it meant: `no`, and `profile`.
- **What is decided is in one file.** `walls.decided` in the state directory has one line for each wall on `auto`: what is in force, since when, and why, in one of three fixed phrases (`counted clean`, `the TV uses it`, `taken down`). It holds no address and no name, and `tvgw forget` keeps it.
- **The firewall reads the file.** With no file, one it cannot read, or nothing in it for a wall, unusual ports pass and the clock port is the profile's to say: a gateway that has decided nothing refuses nothing by `auto`. `settings.applied` records what was asked and what was built (`STRICT_PORTS_USED` beside `CLOCK_PORT_USED`), and the probe, the policy check and `tvgw ports` read what was built. The apply's own hold of the clock port stays the last word: a port the TV sent NTP through in the last 14 days stays open, whatever the file says.
- **A wall goes up** when `tvgw ports` would call it ready (`ports.decide`). For the clock port a count that a `tvgw forget` kept holds it off as well, as it holds the apply.
- **A wall the TV uses stays open, and the count ends.** Once 14 days are counted with the TV online on 7 of them and the count is not clean, the file says `the TV uses it`. The brief says so that day, and `tvgw ports` from then on. The gateway looks again each night, and the wall goes up after 14 later days that are clean.
- **A wall that was taken down stays down for 30 days** (`ports.HELD_OFF_DAYS`). Nothing writes that yet.
- **The night run.** `tvgw-walls.timer` starts `tvgw ports --decide` once a night inside `DEPLOY_WINDOW`. It takes the install lock. A wall goes up only while the TV is quiet, as an update asks; another night waits for the next. One wall goes up at a time: the file is written, the apply runs, and the apply's own record must show the wall in force. An apply that was undone, failed or left the wall open puts the file back as it was, and one more apply follows, so that no undone settings stay held back.
- **What is told.** A wall that went up is a line in `tvgw status` and a `wall_up` change in the ledger.
- **`tvgw setup --automatic` never lowers a wall.** A duty can name values that are at the new one or past it (`setup.Duty.beyond`), and a file that holds one is left as it is.
- **It lands dark.** The template still says `no` and `profile`, and no duty names the two keys, until the package that watches a wall and takes it down lands.

**Consequences.**

- A gateway with both on `auto` refuses nothing on an unusual port for its first two weeks, as one does today, and then refuses it by itself.
- A wall can go up on a TV whose owner used no app that needs an unusual port in those weeks. Nothing in this package takes it down again: `STRICT_PORTS=no` and `sudo tvgw-apply` do.
- The test that undoes an apply asks for `APPLY_CONFIRM=revert`. With `off` or `report` a wall goes up all the same, and a test that fails after it undoes nothing.
- A wall whose apply is undone is tried again the next quiet night.
- A wall set by hand is not touched, and the reference gateway's two are. There the timer runs, and does nothing.
- Not built: a list of ports learned as allowed, and a wall that goes up while the TV is in use.

*Note, 2026-12-31 (package AU4b).* Four of these are put right, and what was dark is switched on by [design decision 161](#161-a-port-wall-the-gateway-put-up-is-taken-down-the-moment-an-app-fails-to-start-behind-it-and-a-new-gateways-walls-are-on-auto).

- **A wall goes up only where the gateway can test it.** It went up with `APPLY_CONFIRM` off as well, and with no test before the apply. Now it needs `TV_PROBE=on`, `APPLY_CONFIRM=revert` and `REVERT_SUPPORTED=yes`, a test that passed in the last 15 minutes, and, after the apply, the state `tvgw-apply` keeps only once its own test before it passed. A wall whose apply went ahead without that is taken down again the same night. `tvgw ports` says which of the two it waits for.
- **A wall whose apply is undone is not tried every night.** The file counts the nights. After the third (`ports.UNDONE_NIGHTS`) it says `its test failed`, `tvgw status` says so once, and the wall is held off for 30 days as one taken down is.
- **An old decision does not come back.** With no wall on `auto` the night run removes the file, and a purge of the package does too.
- **`tvgw refused` names no setting for such a wall.** It says that the gateway opens it when it sees the app fail. `sudo tvgw ports --open` opens it at once, and it stays open for 30 days.

## 161. A port wall the gateway put up is taken down the moment an app fails to start behind it, and a new gateway's walls are on auto

*2026-12-31. Package AU4b. It switches on what [design decision 160](#160-the-port-walls-put-themselves-up-after-two-clean-weeks) left dark.*

**Context.**

- The owner, on 2026-12-31: "Anything in doubt needs a watchdog, and it needs to be corrected immediately if it fails. But automatically."
- Decision 160 lets a port wall put itself up after two clean weeks. It landed switched off, because nothing took a wall down again. Two clean weeks cannot cover an app the owner opens once a month.
- The watch of [design decision 158](#158-a-block-of-the-gateways-own-is-watched-for-as-long-as-it-stands-and-taken-back-the-moment-an-app-fails-to-start-behind-it) already knows, to the second, that an app failed to start.

**Decision.**

- **The watch answers for the walls too.** For a failed start of an app the gateway has seen working, in both of its looks, the order is: a block of the gateway's own behind it, then a wall the gateway put up, then an allow ([design decision 159](#159-an-app-that-fails-to-start-behind-a-shared-lists-refusal-gets-that-one-name-allowed-by-the-gateway-and-the-allow-stays-only-if-the-app-then-starts)). A start that one of the first two answers for gets nothing from the later ones, also when the record shows it again in the hours after.
- **What ties a wall to a start** is its own sample in the kernel's log, `tvgw-oddport` or `tvgw-ntp`, inside the start's minutes (`didit.SLACK` either side) and since the wall went up. The same line is logged while a wall only counts, so an older one is no refusal. One sample is enough.
- **Only a wall `walls.decided` says the gateway put up.** One the owner wrote as `yes` or `none` is never touched.
- **Taking it down.** The watch writes the wall down in `walls.decided` as `taken down`, with the day and no time, since the second would say when the TV was in use and a forget keeps the file. Its unit cannot load firewall rules and is not given that: it leaves `/run/tvgw/walls.request`, which the new `tvgw-walls.path` watches. `tvgw-walls.service` then applies at once, whatever the TV is doing and without the install lock. The rule about a quiet TV is for putting a wall up. An apply that fails fails the job, and the next night tries again.
- **The wall stays down for 30 days** (`ports.HELD_OFF_DAYS`), and then the count decides again.
- **No wall goes up that nothing could take down.** `ports.decide` read only the counters, so on a TV the gateway cannot read it would have put a wall up with no watch behind it. It now asks for a reading of the TV's state in the last 14 days, as [design decision 157](#157-the-gateway-blocks-on-its-own-again-one-name-checked-by-the-gateway-and-by-a-second-model-and-made-to-match-one-file) does for a block. Without one, `tvgw ports` says: "This TV cannot be watched, so the gateway closes nothing by itself."
- **What is told.** The brief says it on the day. `tvgw status` says it with no name, counted as the watch's other lines are. The ledger has the kind `wall_down`.
- **A new gateway's walls are on `auto`.** The template says `STRICT_PORTS=auto` and `CLOCK_PORT=auto`, in the part on what the gateway does by itself. `tvgw setup --automatic` hands both to an older gateway, and leaves a file that says `yes` or `none` as it is.

**Consequences.**

- A new gateway closes the ports its TV never uses after two weeks, and nobody edits a setting.
- A wall comes down when an app fails for another reason in the minutes the wall refused something, and then stays down for 30 days. That is the cheaper mistake.
- The log takes at most six samples a minute for each wall. A refusal past that is not seen.
- A failure that is not a failed start is not seen: one feature inside an app that opens, or a cast that does not begin. `sudo tvgw ports --open` is the way back.
- A TV with hourly readings alone is watched to the hour, not the second. A TV the gateway cannot read keeps counting, and its walls stay open.
- For the rest of a day on which a wall came down, a start that used the same port is taken for that wall's by the hourly question, and gets no allow from it. The look at once is not affected.
- The reference gateway's walls are written `yes` and `none`, so nothing changes there but a new path unit.
- Not built: opening one port and not the others, and any judgment of a failure that is not a failed start.

## 162. The home-side wall counts what the home network uses on this computer, and then goes up by itself with that kept open

*2026-12-31. Package AU5a. It adds to [design decision 140](history/design-decisions-137-148.md#140-a-firewall-for-the-home-side-off-until-the-owner-tries-it-and-confirms-it-from-a-new-ssh-connection) and leaves `HOME_WALL=on` as it is. It lands dark: the template still says `off`.*

**Context.**

- The owner, on 2026-12-31: "Install it, set it up once, done. ... Consider the firewall."
- Decision 140's wall asks for a try and for a confirmation from a new ssh connection. That is right for a wall that can lock its owner out, and no typical owner will do it. So every program on a new gateway, the filter's own port among them, stays open to the whole home network.
- The gateway cannot know which of the owner's other programs people at home use, such as a file share or a remote desktop.
- Some programs, such as music receivers, listen on ports that change with each session or each start. A list of ports learned once goes stale.

**Decision.**

- **`HOME_WALL` takes `auto`.** The installer then has `tvgw-home.service` load the table, at once and at every start.
- **Count first.** In the counting form, the wall's last rule accepts where it would drop. A rule before it remembers the protocol and the port of each connection attempt that no earlier rule accepted, in the kernel's set `asked`, for 14 days after the last one (`COUNT_DAYS`, src/tvgw/homeauto.py). Nothing is refused, so nothing can be locked out. No address of a home device is kept, in the set, in a line or in a file.
- **What was used is kept across restarts** in `/var/lib/tvgw/home.used`: the protocol, the port, the program that listens there, and the day it was last asked for. `tvgw-walls.service` writes it each night. A port that nothing listens on is not kept. `tvgw forget` takes the days and leaves the ports and programs, which the wall is built from, and empties the set.
- **The wall goes up** when the count has run 14 days and the gateway was on for 7 of the last 14 (`UP_DAYS`), which its own checks in the record show. It stays open for ssh, for what `on` opens, and for each program that was listening on a port a home device asked for. `walls.decided` keeps the decision as `home up <since> counted`. A wall that was taken down is not put up again for 30 days, as the port walls are not.
- **The program, not the port.** Each kept program gets a rule for the ports it has now, and a rule that matches its control group (`socket cgroupv2`), so a port it opens later is reached too. A program that a login started is its user's slice. A port that the kernel itself or systemd holds is kept as a port. When `nft -c` refuses the control group, the ports stand alone, and `tvgw home` says so.
- **Two checks before it loads**: `nft -c`, and a reading of the rules themselves, in which every port sshd listens on, and every port `sshd -T` names, must be accepted before the last rule. When no sshd is seen listening, nothing is loaded. A failure leaves the count running, and `tvgw home` says why.
- **Only at night**, inside the deploy window, under the lock the port walls take. It does not wait for a quiet TV, since nothing of the TV's goes through this table. Each later night renders the wall again with the programs' ports of that night. The ledger has `wall_up` with the subject `home`.
- **`tvgw home off` on `auto`** opens the wall at once and leaves it open for 30 days, while the count goes on. `try` and `confirm` have nothing to do there, and say so.

**Measured.**

- The virtual tier ran on a Linux 6.12 kernel built without `CONFIG_NFT_SOCKET`. There `nft -c` refuses the control group's rule, for a listening TCP socket and for a bound UDP socket alike. So only the ports were seen to work there, and the new port opened after the next night. The same test holds on a kernel that can match, and its artifacts say which way each went.
- A control group that is removed and made again has another number, and nft looks the number up when the rule is loaded. So the rule of a program that was restarted no longer names it.

**Consequences.**

- For its first two weeks a new gateway is as open to the home network as it was.
- A program that nobody used in those weeks is closed afterwards. Until the next package, nothing tells the owner, and `HOME_PORTS` is the way to open it.
- A device that tries every port while the gateway counts keeps every listening program open. That is the price of not asking a person. The wall is against what is exposed without anyone's knowing, not against an attacker who is in the home already.
- A program that is restarted and takes another port is not reached on it until the next night. After a restart of the gateway that holds for every program, since the wall loads before they start.
- ssh's port changed by day is the same case: the new port is closed until the next night or the next start. Nothing takes the wall down again by itself yet, so no gateway is given `auto` before something does.
- Not built: a proof that ssh gets in from outside, which takes a person or a second computer; taking the wall down when ssh is locked out; a line that tells of a refused attempt; the template's own `auto`.

## 163. The home-side wall is held to what listens now every 10 minutes, and comes down when it cannot let ssh in

*2026-12-31. Package AU5b. It completes [design decision 162](#162-the-home-side-wall-counts-what-the-home-network-uses-on-this-computer-and-then-goes-up-by-itself-with-that-kept-open), uses the fixes of [design decision 156](#156-a-failed-check-whose-fix-is-a-command-the-gateway-may-run-is-fixed-by-the-gateway-and-the-owner-hears-when-that-did-not-help), and puts a new gateway's `HOME_WALL` on `auto`.*

**Context.**

- Decision 162 landed dark for one reason. A wall that goes up with nobody watching must not lock its owner out of ssh, or cut off a program the home uses, for longer than the gateway takes to notice.
- Both can happen after the wall is up. sshd may be moved to another port by day. And a kept program that restarts gets a new control group, so the rule that named the old one matches nothing. At a start of the gateway the wall loads before the programs do, so it names none of them.
- Both are one fault: the loaded wall no longer fits what listens now. The 10-minute check notices such a thing, and the gateway's own fixes mend it.

**Decision.**

- **The check.** With `auto` and the wall up, `home_wall` reads the loaded table and what listens now (`misfit`, src/tvgw/homeauto.py). It fails when a port sshd listens on is not let in, and then when a program of `home.used` listens on a port that is not. A port is let in by a rule for it, or by a rule for the control group its program has now. nft lists such a rule by the group's path while that path still has the number the kernel holds, and by the number alone after that. These two findings are a `FAIL` at once, and every other finding of the check stays a warning. No update is put back for them, since an update restarts programs.
- **The fix, `tvgw home refresh`.** It renders the wall again from `home.used` and what listens now, runs decision 162's two checks, loads it, and reads the loaded table once more for ssh. ssh's ports are those sshd listens on and those its settings name, whether it is running at that moment or not. A program that is not running at that moment keeps the ports it had. It holds the install lock, which `tvgw heal` takes for it.
- **The way down.** When the rendering cannot let ssh in, or cannot be loaded, the wall comes down: the counting form is loaded first, then `walls.decided` says `home open <day> taken down`, which holds the wall off for 30 days. The ledger has `wall_down` with the subject `home`. Where the counting form does not load either, the table is deleted.
- **When the fix does not help.** After three tries, or after six fixes in a day, `tvgw heal` takes the wall down the same way (`Remedy.last`, src/tvgw/heal.py). Every other check then waits for a person. Here that person may be the one locked out.
- **After a start.** `tvgw-home-refresh.timer` runs the refresh 180 seconds (`AFTER_START`) after each start of the gateway, and after each install.
- **A refused program is told.** While it is up, the wall remembers what it refuses by protocol and port in the kernel's set `refused`, and never an address. The night run names each program that listens on such a port. It is one line in `tvgw status` for 7 days (`TELL_DAYS`) and in that day's brief, with the command that opens it: `sudo tvgw home open PROGRAM`, or `tcp:PORT` or `udp:PORT`. It is said again only when the program is refused after those 7 days. tvgw's own programs, AdGuard Home, dnsmasq and nginx are never named, since closing them is what the wall is for.
- **A new gateway's template says `HOME_WALL=auto`**, and `tvgw setup --automatic` offers it to an older one. A file without the key still means `off`, and a wall the owner confirmed with `on` stays as it is.
- **The watch reads the port walls only.** An app that fails to start says nothing of the home side.
- **The gateway's own test client is let in.** The wall's template accepted the loopback and the TV's port, and not `tvgw-probe`, the interface the probe's client stands behind, so a wall that was up dropped the client's lookups and `tv_probe` failed (found by running the probe in a container guest with the wall up: 10 packets on the wall's last rule). The template accepts that interface now, for `on` as for `auto`. A wall confirmed with `on` has another rendering after this and asks to be tried and confirmed once more.
- **A set's count is no drift.** nft 1.1.2 and later print beside a set's size how many entries it holds (`# count 3`, from Linux 6.15), in the stateless listing too. The check's comparison with the listing kept at the load leaves that out; without this, a wall on such a system read as changed by hand as soon as it had counted or refused anything.

**Measured.**

- The kernel's match by control group works for a listening TCP socket and for a bound UDP socket on CI's three virtual runners (Linux 7.0 on AWS and on Azure, one of them arm64), where a program that opened a second port was reached there at once.
- On a Linux 6.12 kernel without `CONFIG_NFT_SOCKET` the same program is refused on its new port, the check fails, and the refresh lets it in. A program started again on another port is refused there until the refresh, and so is sshd.

**Consequences.**

- After sshd moves, or a kept program restarts on another port, up to 10 minutes pass before the wall fits again. For those minutes the home network is refused ssh on the new port, or that program. The port walls and the TV are not touched.
- A computer whose ssh server is not sshd never gets this wall. One whose sshd is stopped at a refresh keeps the wall, with the ports sshd's settings name let in, as at a start; it loses the wall, for 30 days, only when those settings name no port either.
- A program nobody used during the count is closed, and its owner reads one line.
- On a kernel that cannot match by program, a kept program is followed by its ports alone. One that takes a new port more than six times in a day brings the wall down for 30 days.
- An owner who switched off `tvgw-heal.path` has the check's word and no fix. The refresh after a start and the night's rendering still run.
- Not built: a proof of ssh from outside, which takes a person or a second computer; opening a refused program without the owner.

## 164. The firewall's apply, the check and the gateway's own fixes hold only what their work needs, and each is shown at work

*2026-12-31, completed 2027-01-01. Packages UC3 and UC3b. It builds what [decision 154](#154-the-five-root-daemons-on-the-packet-path-hold-only-what-their-work-needs-and-each-is-shown-at-work) left out, and it replaces what [decision 122](history/design-decisions-96-125.md#122-the-units-that-ran-as-root-with-no-sandbox-hold-every-line-their-work-is-shown-to-allow-and-the-rest-is-left-out-and-named) left out of `tvgw` and `tvgw-verify`.*

**Context.**

- Decisions 150 and 154 confined the jobs that read the record and the daemons on the packet path. They left the two units that load the firewall and look at everything: `tvgw` at 8.2 and `tvgw-verify` at 8.4.
- More units came since, each with the lines of the unit it was like and nothing measured. `tvgw-heal` ([156](#156-a-failed-check-whose-fix-is-a-command-the-gateway-may-run-is-fixed-by-the-gateway-and-the-owner-hears-when-that-did-not-help)) stood at 8.4 and `tvgw-walls` ([160](#160-the-port-walls-put-themselves-up-after-two-clean-weeks)) at 8.2. `tvgw-watch` ([158](#158-a-block-of-the-gateways-own-is-watched-for-as-long-as-it-stands-and-taken-back-the-moment-an-app-fails-to-start-behind-it)) and the analyst's pair ([157](#157-the-gateway-blocks-on-its-own-again-one-name-checked-by-the-gateway-and-by-a-second-model-and-made-to-match-one-file)) stood at 2.4. `tvgw-home-refresh` ([163](#163-the-home-side-wall-is-held-to-what-listens-now-every-10-minutes-and-comes-down-when-it-cannot-let-ssh-in)) took `tvgw-walls`' lines, at 8.2.
- A mistake costs more here than in any unit before. A line that stops the apply at a start leaves the TV with no internet until somebody looks. One that makes a check fail falsely sets the gateway's own fixes running.

**Decision.**

- **The four hold every line their own code path permits.** All share `NoNewPrivileges=`, a `/tmp` of their own, no homes, a read-only system, no kernel log, no control groups, clock or host name to change, no realtime or set-id files, the service system calls and `@mount`, network and mount namespaces alone (`ip netns`, for the probe), and unix, IPv4, IPv6 and netlink sockets. All hold `CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE` and `CAP_DAC_OVERRIDE`. What else each holds:

  | Unit | Before | Now | May write | Also holds | Also refused |
  |---|---|---|---|---|---|
  | `tvgw` | 8.2 | 4.1 | `/var/lib/tvgw`, `/run` | `CAP_SYS_MODULE` and `@module`, for `modprobe` | every device, memory both writable and executable, system calls of another architecture |
  | `tvgw-walls` | 8.2 | 4.1 | the same | the same | the same |
  | `tvgw-verify` | 8.4 | 3.9 | the same | `/dev/vcio` | every other real device, the kernel's modules |
  | `tvgw-heal` | 8.4 | 4.6 | the same, and `/opt/AdGuardHome`, `/etc/systemd/system`, `/etc/avahi/services` | `/dev/vcio`; `CAP_SYS_MODULE` and `@module`; `CAP_CHOWN`, to give the filter's settings to the user AdGuard Home runs as | every other real device |

- **The refresh of the home-side wall runs no apply**, so `tvgw-home-refresh` holds far less and goes from 8.2 to 2.2. It may write `/var/lib/tvgw` and `/run/tvgw`. It has three capabilities (`CAP_NET_ADMIN` to load one table, `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` to name the program behind each listening socket), and no namespace, no kernel switch, no module, no device, no socket but to the kernel and to programs on this computer, and no address.
- **The check keeps one device.** On a Raspberry Pi, `vcgencmd` asks the firmware about the power supply and the heat through `/dev/vcio`. With `PrivateDevices=yes` the record would have lost both readings, and no check would have said so.
- **Each is shown at work.** `tests/container/test_container_confined_apply.py` runs each of the first three without its sandbox and then under it, from the same state. The firewall's unit starts with nothing in force, over a firewall in force, and with rules that cut the TV off, which it must undo, and it is reloaded over a firewall in force. The check must find the same levels, take the same readings and give the store the same rows. The fixes must put back a deleted firewall, an emptied filter and the filter's drop-in. What each leaves in the kernel and on the disk, and its journal less its times, must be equal, and the confined journal may name no refusal. `tests/container/test_container_watch.py` shows `tvgw-walls` putting a wall up and opening one under its sandbox. `tests/container/test_container_heal.py` runs the refresh both ways, and has the gateway's own fixes run it.
- **Every install runs the apply under the unit.** `tvgw.service` has `ExecReload=/usr/local/sbin/tvgw-apply`, and `install.sh` reloads the unit where it ran `tvgw-apply` itself. It is the same apply over the firewall in force: changed in place, with the probe before and after, and the same undoing. systemd takes the exit status 3 of an undone apply as a success, so the installer asks for the status itself and ends the install as before.
- **The installer takes out a sandbox that stops the apply.** Where the apply fails under the unit, the installer runs it directly. If that works, it writes `deploy/systemd/unconfined.conf` as a drop-in of `tvgw.service`, which takes every line of the sandbox back to systemd's default, and it says so in one line. `/var/lib/tvgw/apply-unconfined` keeps the day, the version of tvgw and the unit's last lines in the journal. The check `apply_confined` warns while the drop-in is there. The next version's install takes it out and tries the sandbox again, once for each version. An apply that ran into the unit's 2 minutes, or that fails both ways, says nothing of the sandbox: what the unit held before the install stays, in or out.
- **An apply that was stopped midway is applied, not held.** With `APPLY_CONFIRM=revert`, the apply after a stopped one puts the rules from before back and holds the new ones. So the installer's direct run is `tvgw-apply --retry`, unless a hold stands already.
- **The state directory may be missing.** Each of the four names it with a `-`, so the firewall still loads then.
- **The watch and the analyst's pair lose `/run`.** A reading of what they do finds a use for each thing their units name: the store, the filter's directory, one capability, the three socket families, and for `tvgw-watch` `/run/tvgw`. It finds none for the rest of `/run`, which they could write all the same. On systemd 257, `ProtectSystem=strict` leaves `/run` writable in a unit that also holds `ProtectControlGroups=` or `ProtectKernelTunables=`, not only in one with a `/proc` of its own as decision 154 found. `ReadOnlyPaths=/run` closes it, and the exposure score shows neither.

**Consequences.**

- What these units may still do is much: they hold `CAP_SYS_ADMIN` and may write all of `/run`, where systemd reads units from. The lines stop a program that goes wrong, and make a break-in harder. They are no wall against one that already runs as root here.
- Left out, and why: `ProtectKernelTunables=`, since the apply and the probe set switches under `/proc/sys`; `ProtectProc=`, since a process with `CAP_SYS_PTRACE` sees past it; `IPAddressDeny=`, since the probe connects to the outside; `UMask=`, since other accounts read the records under `/run/tvgw`. `tvgw-verify` and `tvgw-heal` go without `SystemCallArchitectures=native` and `MemoryDenyWriteExecute=`, because of AdGuard Home's own binary and the VPN client's `piactl`.
- The tests have no VPN client, so nothing shows `piactl` under these lines. If it were refused, no check would fail: the gateway's samples would have no state of the VPN client.
- The unit's first run under these lines is the install itself, and no longer the next start of the computer, where nobody would be watching. What can still differ at a start is what only a start finds, such as no `/run/netns`; the tests cover that one.
- While the drop-in stands, the apply at a start may touch everything, as it could before this decision. The firewall is the same.
- An apply that fails once under the unit for another reason, and then works, also costs the sandbox until the next version. The record names what the unit said.
- `tvgw-verify`, `tvgw-heal`, `tvgw-walls` and `tvgw-home-refresh` have no such way out. What tells that the sandbox is at fault is the same command run again without it, and none of the four has a run in the install to compare. A failure there costs a check, a fix, a wall or a refresh, not the TV's internet.
- A unit that comes to need another path, socket or capability gains the line in its unit, in its row of `SANDBOXES` (tests/unit/test_deploy_lint.py) and in its comment.
- The other units confined with `ProtectSystem=strict` that do not name `/run` can still write it. That is a change of its own.
- Not built: AdGuard Home without root. The updater stays open by design.
## 165. AdGuard Home runs as a user of its own, and root comes back in the same run where it cannot

*2027-01-01. Package AG1. It builds the item decisions [150](#150-every-units-exposure-is-held-and-the-six-root-jobs-that-read-what-the-tv-sent-are-confined) and [154](#154-the-five-root-daemons-on-the-packet-path-hold-only-what-their-work-needs-and-each-is-shown-at-work) left out.*

**Context.**

- AdGuard's own installer writes a unit that runs AdGuard Home as root, with every capability and no system-call filter: an exposure of 9.6 out of 10. It parses every lookup the TV makes and every answer and list the internet sends it. A fault in it was a fault as root on the computer that holds the record of the TV.
- It needs little of that: port 53, a page on loopback, the internet for its upstreams and lists, and one directory.
- It is also the TV's only resolver. A change that leaves it unable to start, at once or at a restart weeks later, is a TV with no internet on a gateway whose owner was told they need not look.
- Root writes in its directory from many places: every apply, the analyst, the watch, the pause, the page's helper, the upgrade and its way back. One file left as `root:root 600` is AdGuard Home that does not start again.

**Decision.**

- **A system user, `tvgw-agh`, and one capability.** A third drop-in, `30-tvgw-user.conf`, gives AdGuard's unit the user, `CAP_NET_BIND_SERVICE` and nothing else, and a sandbox: no new privileges; a read-only system with `/opt/AdGuardHome` alone writable, and its own binary not; no devices, homes, kernel settings, modules, logs, control groups, clock or host name; no namespaces, realtime, set-id files or memory both writable and executable; only internet, netlink and unix sockets; and the system calls of `@system-service`. No setting asks for this.
- **Lines left out, each with its reason in the drop-in.** `ProcSubset=pid`, since AdGuard Home reads `/proc/net/arp` and logged an error without it. `SystemCallArchitectures=native`, since an AdGuard Home installed by hand may be of another architecture. `IPAddressDeny=`, since its upstreams and lists are on the internet. Unix sockets stay allowed though no run needed them: a later release that wants one must not cost the TV its resolver.
- **Who owns what** is one table, put right by one function, `own` in src/tvgw/aghuser.py:

  | Path | Owner | Mode |
  |---|---|---|
  | `/opt/AdGuardHome` | `root:tvgw-agh` | 1770, and what every other account could do there before |
  | `AdGuardHome`, the binary | `root:root` | 755 |
  | `AdGuardHome.yaml` | `tvgw-agh:tvgw-agh` | 600 |
  | `data/`, and everything in it | `tvgw-agh:tvgw-agh` | 700, the files' modes as they are |
  | everything else there | as it is | as it is |

  AdGuard Home saves its settings by making a file and renaming it, so it must be able to write the directory. The sticky bit keeps it off the files that are root's. Without it, AdGuard Home could swap the binary that root runs to check a configuration.
- **Root's writers keep the owner.** A settings file tvgw stages takes the owner of the one it replaces, before AdGuard Home is stopped, so a writer that may not do that changes nothing. The analyst's two units, the watch and the pause's hourly check gain `CAP_CHOWN` for it, and hold no other new right.
- **The drop-in gives the settings file back at every start,** with one `chown` as root before AdGuard Home runs. This covers what no writer of this version can: a copy put back by hand, and an older tvgw that an update's way back has put in again.
- **`install.sh` makes the move, after the apply,** with `tvgw adguard user`. AdGuard Home must first answer and refuse as it is. Then the user is made, the files are given, the drop-in is written, and AdGuard Home is restarted, in that order, so that a power cut between two steps leaves one that starts. Within 30 seconds it must run as `tvgw-agh` with its one capability, resolve a must-allow name and refuse a name the profile blocks.
- **Where it does not, root comes back in the same run.** The drop-in goes, each file gets back the owner it had, and AdGuard Home is restarted and must answer and refuse again. When a drop-in of an earlier version was there, that one is tried first, and root after it. The reason and the day are kept in `adguard-user.json` in the state directory.
- **A move that a power cut ends is not left unproven.** The record says that a move is under way before anything changes, and the move's end takes that out. A move found under way is made again, with the same proof and the same way back, by the next install or by the gateway's own fix. It is made whatever failed before, and AdGuard Home need not answer first. While the upstreams are down it waits. A record that cannot be written starts no move.
- **When it is tried again.** Once for each version of tvgw and once for each version of AdGuard Home the record does not hold, at an install. Not at every install: each try costs the TV two restarts of its resolver. A try put off because the upstreams are down, or because AdGuard Home did not answer before it, is no failure and is not recorded.
- **No move where the settings need root.** With DHCP on, a user in `os.user`, firewall sets, or a log, certificate or data outside the directory, the move is not made and the reason is recorded. A query log that stops writing says nothing, and the proof would not see it.
- **The check and the fix.** `tvgw verify`'s `adguard_user` passes where AdGuard Home runs as its user, and where tvgw manages none. It warns while it runs as root, with the day and the reason of a failed move. It fails where a file AdGuard Home needs is not its user's, and where a move was cut short: one that is under way although the computer has started since, or after three minutes. Both failures are the gateway's own to fix, with `tvgw adguard user`: `own` and no restart for the first, the move again for the second. Its tries do not end after the third, as other fixes' do, because nobody else would make them. Afterwards the check says which it was: AdGuard Home runs as its user, or as root since a day and for a reason.
- **Removing the package** leaves the drop-in and the user. Each needs the other, and AdGuard Home goes on answering.

**Measured** in the container tier, with AdGuard Home v1.0.1 on systemd 257:

- The unit's exposure went from 9.6 to 1.9. The four units with `CAP_CHOWN` went from 2.4 to 2.5.
- `tvgw-names` went from 2.0 to 2.2: it reads the query log once at its start, and that log is AdGuard Home's user's now, so the unit holds `CAP_DAC_READ_SEARCH` as `tvgw-analyze` does. Found when this package met the daemons' own test: under its sandbox the daemon started with nothing remembered, and said nothing.
- AdGuard Home did the same work from the same state as root and as its user: answers, refusals and rewrites, the query log and its reading by the hourly job, the statistics, the lists fetched again, a changed setting, a pause from the page, an owner's allow, a block of the gateway's own, another binary and back, and the log emptied. Its journal named no refusal.
- Five failed moves, each of which fell on the user alone, ended in the same run with root answering and the reason on record.
- A move killed between the restart and its proof was found by the next check, and the gateway's own fix ended it: as its user where the proof passed, as root where it did not.
- The TV was without lookups for 0.4 to 0.5 seconds during the move, on a fast computer. The reference gateway is slower; its restart at an apply is the same one.
- With AdGuard Home v1.0.3, fetched as the update run fetches it, the move and the same work passed once, with no refusal in the journal. The TV was without lookups for 1.05 seconds.

**Consequences.**

- The first install with this restarts AdGuard Home once. Its cache is empty after it, as after any apply that changes something.
- A move that starts and does not answer costs the TV up to 30 seconds, and the restart back.
- AdGuard Home's journal has one more line at each start, a `permcheck` warning that its directory is not its own.
- On a system with `fs.protected_regular=2`, Debian's default, an editor that opens `AdGuardHome.yaml` the usual way is refused, even as root. tvgw owns those settings.
- The units of decisions [157](#157-the-gateway-blocks-on-its-own-again-one-name-checked-by-the-gateway-and-by-a-second-model-and-made-to-match-one-file) to 159 and the pause can now change the owner of a file in the two directories they write.
- Not built: a limit on the addresses AdGuard Home may reach; a check of its configuration by a binary that does not run as root; the same for an AdGuard Home that tvgw does not manage.

## 166. The one-line installer brings the pinned AdGuard Home and sets it up

*2027-01-01. Package SF2. It amends [design decision 53](history/design-decisions-1-95.md#53-releases-carry-a-hash-checked-bootstrap-for-two-architectures-with-provenance-under-immutable-releases-updates-are-checked-weekly-installed-only-by-the-user-judged-by-verify-and-rolled-back-a-new-settings-key-never-changes-the-meaning-of-an-old-keys-value), whose installer stopped on a computer without AdGuard Home, and keeps [design decision 25](history/design-decisions-1-95.md#25-adguard-home-is-a-checked-dependency-never-bundled), under which the package carries none of it.*

**Context.**

- The package's preinst refuses a computer without AdGuard Home, so `get.sh` stopped there before any download and printed the commands to run. On a new computer that was every first run: one pasted line became six.
- Nothing of decision 25's reason asks a person to type them. It wants the filter patched by its own project and never carried in tvgw's package. [Design decision 52](history/design-decisions-1-95.md#52-setup-fetches-adguard-homes-own-release-pinned-and-hash-checked-and-seeds-it-without-the-wizard) already lets tvgw fetch AdGuard Home's own release, pinned by version and SHA-256, and set it up with no browser.
- tvgw is not on the computer when its package asks for AdGuard Home, so `tvgw adguard install` cannot be what puts it there.

**Decision.**

- **Where `/opt/AdGuardHome/AdGuardHome` is missing, `get.sh` fetches the release tvgw pins**, from AdGuard's own release page. Its version and the SHA-256 for each processor were in the script already, in the message it printed, and a test holds them to `aghinstall.PIN`.
- **The rules of decision 53 hold for it as for the package.** HTTPS only, redirects to HTTPS only, and nothing unpacked whose SHA-256 is not the one in the script. Every download is checked before anything on the computer changes. AdGuard's own install script is never run.
- **It is unpacked and never started.** It is unpacked beside its place and moved there in one rename. Its own service would serve its first-run page, with no password, to the whole home network.
- **After the package, `tvgw adguard install` sets it up**, where `AdGuardHome.yaml` is missing. An AdGuard Home that has settings is not touched: whether tvgw may take it over stays setup's question.
- **The preinst is unchanged.** It asks for the program at the version floor, not for its settings, so an AdGuard Home that is unpacked and not set up passes it. The container tier holds that.
- **Each step is skipped, or changes nothing, once it is done**, and a step that fails says what is in place. So the way on after any failure is the same line again.

**Consequences.**

- A new computer takes one pasted line from its first login to setup's first question. `TVGW_NO_SETUP=1` now stops after the filter's setup, one step later than before.
- The installer needs AdGuard's release page as well as tvgw's. When either does not answer, nothing is installed.
- A `/opt/AdGuardHome` folder without its program stops the installer, which names it. `tvgw adguard install` fills such a folder; the installer does not touch what it cannot tell is tvgw's.
- Not built: the same in the package's preinst, which would be a maintainer script that fetches from the network. A package installed by hand still needs AdGuard Home put in place by hand.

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
