# The apply confirmation (design decision 65): last-good kept and put back, the probe's port, the verdicts.
# Edit here, then run `make apply` (tools/assemble_apply.py) and commit both.

#@section last-good
# ---- (probe) begin: last-good, kept and put back (APPLY_CONFIRM; design decision 65) ----
# save_state keeps the live state this script manages, before it changes any of it: the four tables that
# can refuse or steer the TV's traffic, as nft lists them without counters; the kernel switches it sets;
# rule 60 and table 100; and the two files `tvgw verify` compares the gateway with. restore_state puts
# all of it back: the filter first, in one transaction, then the switches, then the routes, as an apply
# orders them, and each switch and route only where it differs (the 2026-10-30 incident: a route
# rewritten unchanged cut live connections). Two things are not kept on purpose, by one rule: a restore
# touches nothing that counts only and can take nothing from the TV. The NTP count table (`inet
# tvgw_ntp`, policy accept) is left out: no state of it can take the TV's internet away, and putting a
# listing of it back would end the counts a re-apply is written to keep. The in-path filler's half
# (design decision 64: the sets and the two queue chains inside `inet tvgw_gate`) is not kept or put back
# on its own either: it comes and goes with the gate table it lives in, as that table was listed, its
# queue rules carry `bypass` so an in-path half put back before or without its filler refuses nothing,
# and its sets are the filler's to fill again. What a restore cannot avoid: deleting a table removes
# hooks, and the kernel drops whatever waits in the filler's queue at that moment (an answer or two,
# which the TV's resolver asks for again), as decision 64's table says; an apply quiets the queue before
# its loads, a restore reads no settings and does not.
# (revert) The gate's table is put back with the rest: where it stood before and stands now, its chains
# go back as last-good listed them and its sets keep what they hold (restore_gate), so a rule of the gate
# that an apply changed is undone like any other while the feeder's addresses stay.
# It never goes through the stop path, which leaves the TV dark. `tvgw-apply --restore DIR TOKEN MODE` is
# what the restore timer runs when an apply did not live to cancel it; it reads no settings.
# REVERT_SUPPORTED=no is the shipped default: APPLY_CONFIRM=revert then says so and acts as report. The
# settings file may set it to yes (design decision 65, its note of 2026-11-08, says what evidence should
# come first: two weeks of report with no false fail). The namespace tier runs copies of this script with
# the line set to yes, so what is built stays tested.
REVERT_SUPPORTED=no
PROBE_IF=tvgw-probe # the gateway end of the probe's veth pair (probe.GW_IF)
MANAGED_TABLES=("inet tvgw" "netdev tvgw_l2" "inet tvgw_gate" "inet tvgw_capture")
# (revert) last-good lives on the disk, beside the store: an apply that a reboot or a power cut stops
# half done leaves it, with its `armed` mark, for the boot's apply to find (design decision 65, its note
# of 2026-11-08). Root's alone: it holds the TV's address and settings.applied
LAST_GOOD=/var/lib/tvgw/last-good
# (revert) the hold: an apply that was undone (reverted), or that did not finish and was put back
# (interrupted), with the fingerprint of what it was made of. An apply made of the same is not applied
# again: it puts last-good back instead, until the inputs change, `tvgw-apply --retry`, or (interrupted
# only) a probe has passed on the state put back. One line, no address: verify reads it
HELD=/var/lib/tvgw/apply-held
BOOT_ID=/proc/sys/kernel/random/boot_id # (revert) which boot armed a restore: another boot's mark is a reboot's
SAVED_FILES=(ruleset.applied settings.applied inputs.applied) # (revert) the /run/tvgw files a restore puts back
durable() { sync -- "$@" 2>/dev/null || true; } # (revert) to the disk now: a power cut must find them whole
routes100() { # stdin: `ip route show table 100`; the routes as `ip route replace` takes them back: no flags, and not the probe's own way back
	{ grep -v " dev $PROBE_IF " || true; } |
		sed -E -e 's/ (linkdown|dead|onlink|pervasive)( |$)/ /g' -e 's/[[:space:]]+$//' | { grep . || true; }
}
rule60() { { ip rule show priority 60 2>/dev/null || true; } | head -n 1 | sed 's/^60:[[:space:]]*//; s/[[:space:]]*$//'; }
save_state() { # $1: an empty directory; the other arguments: the /proc/sys files this apply may write
	# A listing that failed is no last-good: an empty file here would read, at a restore, as "there was no
	# rule 60" or "the table was not there", and the restore would take away what it could not list.
	local d=$1 t f key have
	shift
	have=$(nft list tables 2>/dev/null) || return 1
	for t in "${MANAGED_TABLES[@]}"; do
		f=$d/${t% *}-${t#* }.nft
		printf 'table %s\ndelete table %s\n' "$t" "$t" >"$f" # put back whole, or taken away when it was not there
		if grep -qxF "table $t" <<<"$have"; then
			# (revert) The gate's sets hold the addresses DNS returned to the TV and the TV's connection
			# tuples: its table is listed terse, without one element, so last-good, which is on the disk,
			# keeps no record of the TV's lookups or connections. restore_gate keeps the live sets anyway;
			# a gate table put back whole starts its sets empty, and the feeders fill them again
			if [ "$t" = "inet tvgw_gate" ]; then
				nft -s -t list table "${t% *}" "${t#* }" >>"$f" 2>/dev/null || return 1
			else # (cast) and inet tvgw without the devices casting now: the disk keeps no home device's address
				cast_listing "${t% *}" "${t#* }" >>"$f" 2>/dev/null || return 1
			fi
			: >"$f.was" # it was there
		fi
	done
	[ -e "$d/inet-tvgw.nft.was" ] || return 1
	nft -c -f "$d/inet-tvgw.nft" 2>/dev/null || return 1 # a listing nft itself would not load again is no way back
	for key in "$@"; do
		[ ! -e "$key" ] || printf '%s %s\n' "$key" "$(cat "$key")" || return 1
	done >"$d/sysctl"
	ip rule show priority 60 >"$d/rule60.raw" 2>/dev/null || return 1
	head -n 1 "$d/rule60.raw" | sed 's/^60:[[:space:]]*//; s/[[:space:]]*$//' >"$d/rule60"
	# table 100 may not exist at all (the tunnel as the uplink, and nothing ever written to it): ip says so
	if ! ip route show table 100 >"$d/table100.raw" 2>"$d/table100.err"; then
		grep -q 'does not exist' "$d/table100.err" || return 1
	fi
	routes100 <"$d/table100.raw" >"$d/table100"
	rm -f "$d/rule60.raw" "$d/table100.raw" "$d/table100.err"
	for f in "${SAVED_FILES[@]}"; do
		[ ! -e "/run/tvgw/$f" ] || cp -f "/run/tvgw/$f" "$d/$f" || return 1
	done
	: >"$d/complete" # (revert) the last file: a last-good without it (a power cut while it was written) is none
}
restore_listing() { # every counter, as `counters` below lists them: a reload zeroes them, and verify stores both sides
	local t
	for t in "${MANAGED_TABLES[@]}" "inet tvgw_guard"; do
		nft -j -t list table "${t% *}" "${t#* }" 2>/dev/null || true
	done
}
restore_gate() { # $1: the gate table as save_state kept it, which stands now as it stood then
	# Its chains go back as last-good listed them and its sets keep what they hold, in one transaction:
	# every chain there now is emptied and deleted (emptied first, so no jump is left pointing at one), and
	# the listing is loaded without the sets that stand now, which makes the chains again and adds only a
	# set the apply took away. A transaction nft refuses changes nothing, and the caller then loads the
	# whole listing, as a restore did before (losing only the addresses the feeder added since the save)
	local f=$1 now chains sets c
	now=$(nft -t list table inet tvgw_gate 2>/dev/null) || return 1
	chains=$(sed -n 's/^\tchain \([^ ]*\) {$/\1/p' <<<"$now")
	sets=$(sed -n 's/^\tset \([^ ]*\) {$/\1/p' <<<"$now")
	{
		for c in $chains; do echo "flush chain inet tvgw_gate $c"; done
		for c in $chains; do echo "delete chain inet tvgw_gate $c"; done
		# the listing after the two lines save_state put before it, without the blocks of the sets that stand
		tail -n +3 "$f" | awk -v have=" $(tr '\n' ' ' <<<"$sets") " '
			depth == 1 && !skip && $1 == "set" && $3 == "{" && index(have, " " $2 " ") { skip = 1 }
			{ line = $0; opens = gsub(/\{/, "{", line); closes = gsub(/\}/, "}", line) }
			!skip { print }
			{ depth += opens - closes }
			skip && depth == 1 { skip = 0 }'
	} >"$f.rules" || return 1
	nft -f "$f.rules"
}
restore_state() { # $1: what save_state kept; (revert) $2: the table 100 to put back, when not last-good's own
	local d=$1 t f key want have line now tables t100=${2:-$1/table100}
	[ -e "$d/complete" ] || return 1 # (revert) half written: no way back, and nothing is touched
	[ -s "$d/inet-tvgw.nft" ] && [ -e "$d/inet-tvgw.nft.was" ] && [ -e "$d/sysctl" ] && [ -e "$d/table100" ] || return 1
	install -d -m 755 /run/tvgw 2>/dev/null || true # (revert) at boot nothing has made it yet
	restore_listing >/run/tvgw/counters.before-apply.tmp 2>/dev/null || true
	nft -f "$d/inet-tvgw.nft" || return 1
	tables=$(nft list tables 2>/dev/null || true)
	for t in "${MANAGED_TABLES[@]:1}"; do # as in an apply, a side table that does not load only says so
		f=$d/${t% *}-${t#* }.nft
		# The gate's table holds the addresses its feeder collected: where it stood before and stands
		# now, its rules go back and its sets stay (restore_gate). It is put back whole where the apply
		# took it away, and taken away where the apply made it.
		if [ "$t" = "inet tvgw_gate" ] && [ -e "$f.was" ] && grep -qxF "table $t" <<<"$tables"; then
			restore_gate "$f" 2>/dev/null || nft -f "$f" 2>/dev/null || echo "tvgw: restore: table $t was not put back" >&2
			continue
		fi
		[ ! -s "$f" ] || nft -f "$f" 2>/dev/null || echo "tvgw: restore: table $t was not put back" >&2
	done
	if restore_listing >/run/tvgw/counters.after-apply.tmp 2>/dev/null; then
		mv -f /run/tvgw/counters.before-apply.tmp /run/tvgw/counters.before-apply 2>/dev/null || true
		mv -f /run/tvgw/counters.after-apply.tmp /run/tvgw/counters.after-apply 2>/dev/null || true
	fi
	while read -r key want; do
		[ -e "$key" ] || continue
		have=$(cat "$key" 2>/dev/null || true)
		[ "$have" = "$want" ] || printf '%s\n' "$want" >"$key" 2>/dev/null || echo "tvgw: restore: $key not set back" >&2
	done <"$d/sysctl"
	want=$(cat "$d/rule60" 2>/dev/null || true)
	if [ "$(rule60)" != "$want" ]; then
		ip rule del pref 60 2>/dev/null || true
		# shellcheck disable=SC2086 # the rule's own words, as ip printed them
		[ -z "$want" ] || ip rule add pref 60 $want || echo "tvgw: restore: rule 60 not put back" >&2
	fi
	# the routes: what is missing is written first, and only then what should not be there is removed, so
	# table 100 is never without its default route in between (the 2026-10-30 mechanism)
	now=$({ ip route show table 100 2>/dev/null || true; } | routes100)
	# shellcheck disable=SC2086 # a route's own words, as ip printed them
	while read -r line; do
		[ -z "$line" ] || grep -qxF -- "$line" <<<"$now" || ip route replace $line table 100 ||
			echo "tvgw: restore: a table 100 route was not put back" >&2
	done <"$t100"
	# shellcheck disable=SC2086
	while read -r line; do
		[ -z "$line" ] || grep -qxF -- "$line" "$t100" || ip route del $line table 100 2>/dev/null || true
	done <<<"$now"
	for f in "${SAVED_FILES[@]}"; do
		[ ! -e "$d/$f" ] || { cp -f "$d/$f" "/run/tvgw/$f.tmp" && mv -f "/run/tvgw/$f.tmp" "/run/tvgw/$f"; } || true
	done
}
confirm_note() { # $1: APPLY_CONFIRM, $2: the outcome, $3: the stage that decided it; one line in the change ledger's spool
	{ (umask 027; printf '%s\tconfirm\t%s\t%s\t%s\n' "$(date +%s)" "$1" "$2" "${3:--}" >>/var/lib/tvgw/changes.spool); } 2>/dev/null || true
}
boot_id() { head -n 1 "$BOOT_ID" 2>/dev/null || echo -; } # (revert)
hold() { # (revert) $1: reverted or interrupted, $2: the stage that decided it, $3: the attempt's file (its
	# fingerprint, then the inputs it changed). One line, written whole and to the disk: `<epoch> <kind>
	# <stage> <fingerprint> <changed>`, with key names and a hash in it and never a value
	local fp="" changed=""
	{ read -r fp && read -r changed; } 2>/dev/null <"$3" || true
	printf '%s %s %s %s %s\n' "$(date +%s)" "$1" "${2:--}" "${fp:--}" "${changed:--}" >"$HELD.tmp" &&
		durable "$HELD.tmp" && mv -f "$HELD.tmp" "$HELD" && durable "${HELD%/*}"
}
if [ "${1:-}" = --restore ]; then
	dir=${2:?} token=${3:-} mode=${4:-report}
	exec 9>/run/lock/tvgw-apply.lock
	# Never without the lock: an apply that holds it is alive, and a later apply than the one this timer
	# was armed for defuses the timer first and may be in the middle of its own changes. (revert) Nor while
	# the apply that armed it lives and waits for its verdict, which it waits for outside the lock: it
	# acts on that verdict itself, so the timer waits until the time it gave (`waiting`), three times at
	# most, and acts only if the apply is gone, or never acted, by then
	rounds=0
	while :; do
		flock -w 30 9 || {
			echo "tvgw: restore: an apply holds the lock; nothing was restored" >&2
			exit 0
		}
		read -r armed _ 2>/dev/null <"$dir/armed" || armed=""
		[ -n "$token" ] && [ "$armed" = "$token" ] || exit 0 # cancelled, or a later apply's
		wpid="" wuntil=""
		read -r wpid wuntil _ 2>/dev/null <"$dir/waiting" || true
		now=$(date +%s)
		if ((rounds < 3)) && [[ $wpid =~ ^[0-9]+$ && $wuntil =~ ^[0-9]+$ ]] && ((now < wuntil)) &&
			kill -0 "$wpid" 2>/dev/null; then
			flock -u 9 || true
			sleep $((wuntil - now + 1))
			rounds=$((rounds + 1))
			continue
		fi
		break
	done
	rm -f "$dir/armed" "$dir/waiting"
	if [ "$mode" != revert ]; then
		say="the apply did not finish; APPLY_CONFIRM=report: nothing was changed (revert would have put last-good back)"
		outcome=timer_would_restore
	elif restore_state "$dir"; then
		say="the apply did not finish; last-good was put back" outcome=timer_restored
		# (revert) and the same inputs are held: the next apply of them puts last-good back too, until a
		# probe has passed on it (the apply was never judged, so it is tried again then, confirmed)
		hold interrupted timer "$dir/attempt" || true
	else
		say="the apply did not finish, and last-good could not be put back" outcome=restore_failed
	fi
	echo "tvgw: restore: $say" | tee -a "$dir/restore.log" >&2 || true
	confirm_note "$mode" "$outcome" timer
	exit 0
fi
# (revert) `tvgw-apply --retry`: an apply the gateway holds back (HELD) is applied once more, confirmed
RETRY=no
[ "${1:-}" != --retry ] || RETRY=yes
# ---- (probe) end ----

#@section settings
# ---- (probe) begin: TV_PROBE, TV_PROBE_IP and APPLY_CONFIRM, defaulted as config.Settings does ----
: "${TV_PROBE:=off}" "${TV_PROBE_IP:=10.10.10.30}" "${APPLY_CONFIRM:=off}"
case "$TV_PROBE" in
	off | on) ;;
	*) echo "tvgw: TV_PROBE must be off or on" >&2; exit 1 ;;
esac
case "$APPLY_CONFIRM" in
	off | report | revert) ;;
	*) echo "tvgw: APPLY_CONFIRM must be off, report or revert" >&2; exit 1 ;;
esac
# (revert) the script's own line above is the shipped no; the settings file may say yes, the owner's
# word that revert may act on this gateway (design decision 65, its note of 2026-11-08). Unlike the other
# switches, a near miss (`Yes`) does not stop the apply, which at boot would leave the TV dark: it reads
# as no, which only keeps undoing off, and says so
: "${REVERT_SUPPORTED:=no}"
case "$REVERT_SUPPORTED" in
	no | yes) ;;
	*)
		echo "tvgw: REVERT_SUPPORTED=$REVERT_SUPPORTED is neither no nor yes: read as no, and nothing is undone" >&2
		REVERT_SUPPORTED=no
		;;
esac
# ---- (probe) end ----

#@section address
# ---- (probe) begin: the probe's address (config.probe_side holds the same rules) ----
# A host of TV_NET that is not the gateway, not the TV and not in the DHCP pool. An address that breaks a
# rule turns the probe off for this apply and says so: a mistake in the probe's settings must never be
# what keeps the TV's firewall from loading.
PROBE=$TV_PROBE
probe_ip_ok() {
	local n
	n=$(ip4_int "$TV_PROBE_IP") || return 1
	in_tv_net "$TV_PROBE_IP" || return 1
	((n != TV_NET_INT && n != (TV_NET_INT | (~TV_MASK_INT & 0xFFFFFFFF)))) || return 1
	[ "$TV_PROBE_IP" != "$GW_IP" ] && [ "$TV_PROBE_IP" != "$TV_IP" ] || return 1
	((n < $(ip4_int "$DHCP_FIRST") || n > $(ip4_int "$DHCP_LAST")))
}
if [ "$PROBE" = on ] && ! probe_ip_ok; then
	echo "tvgw: TV_PROBE_IP=$TV_PROBE_IP must be a host address in TV_NET $TV_NET outside the DHCP pool, not GW_IP or TV_IP; the probe is off for this apply" >&2
	PROBE=off
fi
if [ "$PROBE" = on ] && { [ "$TV_IF" = "$PROBE_IF" ] || [ "${WAN_IF:-}" = "$PROBE_IF" ]; }; then
	echo "tvgw: $PROBE_IF is the probe's own interface name; the probe is off for this apply" >&2
	PROBE=off
fi
# ---- (probe) end ----

#@section supersede
# ---- (probe) begin: an apply supersedes whatever an earlier one armed or left ----
# A restore armed for an apply that died must never go over this apply's work: under the lock, the
# earlier timer is defused before anything else. And a probe that was killed may have left its
# namespace and its pair: with the probe off nothing else would ever remove them.
# (revert) The mark says which apply armed it (`armed`: its token, its process, the boot and the mode). One
# that still runs waits outside the lock for its verdict, and this apply supersedes it: the mark goes, and
# that apply then changes nothing. One that is gone (killed, or stopped by a reboot or a power cut, which
# took its timer too) never finished: where revert stands armed, last-good goes back, as its timer would
# have done, and the inputs it was applying are held. That is done below, once this apply knows the router
# it would write (the hold); the mark stays until then, so an apply that stops before finds it again.
RESTORED=no GONE=""
if [ "$CHECK_ONLY" = no ]; then
	if [ -e /run/tvgw/last-good ]; then # where an earlier version kept it, which a reboot never finds
		rm -f /run/tvgw/last-good/armed
		systemctl stop tvgw-apply-restore.timer >/dev/null 2>&1 || true
		rm -rf /run/tvgw/last-good
	fi
	if [ -e "$LAST_GOOD/armed" ]; then
		a_pid="" a_boot="" a_mode=""
		read -r _ a_pid a_boot a_mode 2>/dev/null <"$LAST_GOOD/armed" || true
		systemctl stop tvgw-apply-restore.timer >/dev/null 2>&1 || true
		rm -f "$LAST_GOOD/waiting"
		if [ "$a_boot" != "$(boot_id)" ]; then
			GONE=reboot
		elif ! [[ $a_pid =~ ^[0-9]+$ ]] || ! kill -0 "$a_pid" 2>/dev/null; then
			GONE=killed
		else
			rm -f "$LAST_GOOD/armed" # alive: superseded
		fi
	fi
	if [ "$PROBE" != on ] && [ "$PROBE_IF" != "$TV_IF" ] && [ "$PROBE_IF" != "$WAN_IF" ] && [ "$PROBE_IF" != "${VPN_IF:-}" ]; then
		[ ! -e "/sys/class/net/$PROBE_IF" ] || ip link del "$PROBE_IF" 2>/dev/null || true # the probe's own leftover, never a port
		[ ! -e "/run/netns/$PROBE_IF" ] || ip netns del "$PROBE_IF" 2>/dev/null || true
	fi
fi
# ---- (probe) end ----

#@section verdict-before
# ---- (probe) begin: APPLY_CONFIRM, the verdict before ----
if [ "$CHECK_ONLY" = no ] && [ "$APPLY_CONFIRM" != off ]; then
	if [ "$PROBE" != on ]; then
		echo "tvgw: confirm: APPLY_CONFIRM=$APPLY_CONFIRM needs TV_PROBE=on; this apply is not confirmed" >&2
	elif [ ! -x "$TVGW" ]; then
		echo "tvgw: confirm: $TVGW is not there; this apply is not confirmed" >&2
	elif ! confirm_whole; then
		echo "tvgw: confirm: no probe passed in the last 15 minutes, or the TV's route is not whole: this apply starts at once and is not confirmed" >&2
	elif install -d -m 755 /run/tvgw && CONFIRM_DIR=$(mktemp -d /run/tvgw/confirm.XXXXXX); then
		CONFIRM=$APPLY_CONFIRM
		if [ "$CONFIRM" = revert ] && [ "$REVERT_SUPPORTED" != yes ]; then
			echo "tvgw: confirm: APPLY_CONFIRM=revert is not supported on a live gateway yet (REVERT_SUPPORTED=no; design decision 65 says what should come first); this apply is confirmed as with report, and nothing will be undone" >&2
			CONFIRM=report
		fi
		# (fail closed) on_exit, the script's one EXIT trap, leaves $CONFIRM_DIR/abort when this apply ends
		echo "$$" >"$CONFIRM_DIR/pid" || true # the probe stops waiting when this script is gone
		(
			exec 9>&- </dev/null >/dev/null 2>&1
			exec timeout -k 5 200 "$TVGW" probe --across "$CONFIRM_DIR"
		) &
		CONFIRM_PID=$!
		if confirm_wait "$CONFIRM_DIR/pre" 80; then
			read -r CONFIRM_PRE _ <"$CONFIRM_DIR/pre" || true
		else # eight seconds are all an apply waits before it changes anything
			kill "$CONFIRM_PID" 2>/dev/null || true
		fi
		: "${CONFIRM_PRE:=unknown}"
		if [ "$CONFIRM_PRE" = pass ]; then
			# (revert) kept on the disk, root's alone, each file synced before the rename and the rename
			# after: a power cut leaves the old last-good or the new one, and one without `complete` is
			# none. Beside it, what this apply is made of and what it changes (`attempt`), for the hold
			rm -rf "$LAST_GOOD.new"
			if mkdir -m 700 "$LAST_GOOD.new" && save_state "$LAST_GOOD.new" \
				/proc/sys/net/netfilter/nf_conntrack_acct /proc/sys/net/netfilter/nf_conntrack_timestamp \
				/proc/sys/net/netfilter/nf_conntrack_tcp_timeout_established /proc/sys/net/netfilter/nf_conntrack_events \
				"/proc/sys/net/ipv6/conf/$TV_IF/disable_ipv6" "/proc/sys/net/ipv4/conf/$TV_IF/rp_filter" \
				/proc/sys/net/ipv4/ip_forward "/proc/sys/net/ipv4/conf/$TV_IF/forwarding" \
				"/proc/sys/net/ipv4/conf/$OUT_IF/forwarding" \
				${applied_tv_if:+"/proc/sys/net/ipv4/conf/$applied_tv_if/forwarding"} &&
				printf '%s\n%s\n' "$FINGERPRINT" "$(changed_inputs "$LAST_GOOD.new/inputs.applied")" >"$LAST_GOOD.new/attempt" &&
				durable "$LAST_GOOD.new"/* && rm -rf "$LAST_GOOD" && mv "$LAST_GOOD.new" "$LAST_GOOD"; then
				durable "${LAST_GOOD%/*}"
				confirm_arm || echo "tvgw: confirm: the restore timer could not be armed" >&2
			else
				echo "tvgw: confirm: the live state could not be kept as last-good; nothing can be undone" >&2
			fi
		fi
	fi
fi
# ---- (probe) end ----

#@section twin
# ---- (probe) begin: the probe's port gets a twin of the TV's rules (design decision 65) ----
# The twin is made from the text of the TV's own chains as this apply renders them, so it cannot drift
# from them: the rules after the "not the TV's port" accept of input and forward, all of tv_out, and the
# TV-port rules of the mark, redirect and masquerade chains, each with the probe's interface in place of
# TV_IF and without its counter, its log and its comment. So the probe moves no counter the brief reads,
# writes no sample the ingest reads, and (no twin of ct_events, of the gate or of the capture) is in no
# record. Its own pin stands where the TV's does: only TV_PROBE_IP is taken from that port. Nothing else
# on that port gains anything: every chain ends in the drop the TV's ends in.
# A copy is made only of what can be copied faithfully. A rule this cannot derive (one that names the
# TV's port as the way out, one with a verdict it does not know, a jump to a chain that has no twin, a
# rule of the TV's standing before "not the TV's port") stops the derivation with a line naming it: no
# probe rules are loaded for this apply, and the probe says it has none. Never a twin that differs.
# The twin is made from `inet tvgw` alone: the in-path filler's queue rules (design decision 64) live in
# `inet tvgw_gate` and match the TV's port by name, so the probe's answers are never offered to the
# filler's queue and its connections never enter the second count; a `queue` verdict inside `inet tvgw`
# itself is one this derivation does not know, and would stop it.
probe_chain() { # $1: the rendered table, $2: a chain's name; prints the chain's lines
	awk -v c="$2" '$1 == "chain" && $2 == c && $3 == "{" { on = 1; next } on && $1 == "}" { exit } on' <<<"$1"
}
probe_cannot() { # $1: why, $2: the rule
	echo "tvgw: the probe's rules: $1: $2" >&2
	return 1
}
probe_twin() { # stdin: rule lines of a chain of the TV's; stdout: the same rules for the probe's port
	local line rule
	while IFS= read -r line; do
		line="${line#"${line%%[![:space:]]*}"}"
		line="${line%"${line##*[![:space:]]}"}"
		case $line in
		"" | "#"* | "type "*) continue ;;
		esac
		[ -z "$PIN_RULE" ] || [ "$line" != "$PIN_RULE" ] || continue # the TV's own pin; the probe has its own
		# (cast) the door's own rules are for what the uplink hands the TV: the probe's port has no door
		case $line in "iifname \"$WAN_IF\" oifname \"$TV_IF\" "*) continue ;; esac
		case $line in
		*"oifname \"$TV_IF\""* | *"oifname != \"$TV_IF\""* | *"oifname { "*"\"$TV_IF\""*)
			probe_cannot "a rule that names the TV's port as the way out has no copy" "$line" || return 1
			;;
		esac
		rule=${line//iifname \"$TV_IF\"/iifname \"$PROBE_IF\"}
		if [[ $rule == *"\"$TV_IF\""* ]]; then
			probe_cannot "a rule that names the TV's port in a way this cannot rename" "$line" || return 1
		fi
		[[ $rule =~ ^(.*)\ comment\ \"[^\"]*\"(.*)$ ]] && rule=${BASH_REMATCH[1]}${BASH_REMATCH[2]}
		[[ $rule =~ ^(.*)\ log\ prefix\ \"[^\"]*\"(.*)$ ]] && rule=${BASH_REMATCH[1]}${BASH_REMATCH[2]}
		rule=" $rule "
		rule=${rule// counter / }
		rule="${rule#"${rule%%[![:space:]]*}"}"
		rule="${rule%"${rule##*[![:space:]]}"}"
		if [[ " $rule " =~ \ (jump|goto)\ ([a-z_0-9]+)\  ]] && [ "${BASH_REMATCH[2]}" != tv_out ]; then
			probe_cannot "a jump to a chain that has no twin" "$line" || return 1
		elif [[ " $rule " =~ \ (return|queue|redirect|continue|snat|tproxy|notrack|dup|fwd|synproxy|add|update|delete|flow|meter|quota)\  ]]; then
			probe_cannot "a rule with a statement this does not copy (${BASH_REMATCH[1]})" "$line" || return 1
		elif [[ " $rule " =~ \ (accept|drop|reject|jump|dnat|masquerade|set)\  ]]; then
			printf '%s\n' "$rule"
		elif [[ $line != *" counter"* && $line != *" log "* ]]; then
			probe_cannot "a rule that neither decides, counts nor logs" "$line" || return 1
		fi # else: it only counted or logged, which the probe's port must not do
	done
}
probe_after() { # stdin: a chain's lines; $1: the "not the TV's port" accept; $2: the one rule that may stand before it
	local line seen=no
	while IFS= read -r line; do
		line="${line#"${line%%[![:space:]]*}"}"
		line="${line%"${line##*[![:space:]]}"}"
		if [ "$seen" = yes ]; then
			printf '%s\n' "$line"
		elif [ "$line" = "$1" ]; then
			seen=yes
		else
			case $line in
			"" | "#"* | "type "* | "$2") ;;
			*) probe_cannot "a rule stands before \"$1\", where no copy is made" "$line" || return 1 ;;
			esac
		fi
	done
	[ "$seen" = yes ] || probe_cannot "the chain has no rule" "$1"
}
probe_rules() { # $1: the rendered table; prints the commands, or fails when a twin is not whole
	local text=$1 input forward out chain line lines
	input=$(probe_chain "$text" input |
		probe_after "iifname != \"$TV_IF\" accept" \
			"iifname { $VPN_DROP } ct state new counter drop comment \"nothing unsolicited from the VPN side\"") || return 1
	input=$(probe_twin <<<"$input") || return 1
	forward=$(probe_chain "$text" forward |
		probe_after "iifname != \"$TV_IF\" oifname != \"$TV_IF\" accept" \
			"ip saddr $TV_NET iifname != \"$TV_IF\" counter drop comment \"TV subnet off the TV port\"") || return 1
	forward=$(probe_twin <<<"$forward") || return 1
	out=$(probe_chain "$text" tv_out | probe_twin) || return 1
	# a chain that did not end in a verdict would hand the probe's packets back to a chain that accepts them
	[ "$(tail -n 1 <<<"$input")" = drop ] || probe_cannot "the twin of input does not end in its drop" "$(tail -n 1 <<<"$input")" || return 1
	[ "$(tail -n 1 <<<"$forward")" = drop ] || probe_cannot "the twin of forward does not end in its drop" "$(tail -n 1 <<<"$forward")" || return 1
	[ -n "$out" ] || probe_cannot "tv_out has no rule to copy" "" || return 1
	grep -q '^iifname "'"$PROBE_IF"'" meta nfproto ipv4 jump tv_out$' <<<"$forward" ||
		probe_cannot "forward does not hand the TV's packets to tv_out as expected" "" || return 1
	printf 'add chain inet tvgw %s\n' probe_input probe_fwd probe_out
	for chain in probe_input probe_fwd; do
		echo "add rule inet tvgw $chain iifname \"$PROBE_IF\" ip saddr != $TV_PROBE_IP drop"
	done
	sed 's/^/add rule inet tvgw probe_input /' <<<"$input"
	sed -e 's/ jump tv_out$/ jump probe_out/' -e 's/^/add rule inet tvgw probe_fwd /' <<<"$forward"
	sed 's/^/add rule inet tvgw probe_out /' <<<"$out"
	echo "insert rule inet tvgw input iifname \"$PROBE_IF\" jump probe_input"
	# (fwcheck) not the TV's own packets: one of those routed to the probe's port stays in the TV's chains,
	# which count what they refuse (design decision 87)
	echo "insert rule inet tvgw forward iifname != \"$TV_IF\" oifname \"$PROBE_IF\" jump probe_fwd"
	echo "insert rule inet tvgw forward iifname \"$PROBE_IF\" jump probe_fwd"
	# (revert) nothing addressed to the probe ever leaves by the TV's port: an answer to one of its packets
	# that comes after its pair is gone (a far end's reset, an ICMP error from a router that took its time)
	# would otherwise take the TV subnet's route, and the gateway would look for the probe on the TV's cable
	echo "insert rule inet tvgw forward oifname \"$TV_IF\" ip daddr $TV_PROBE_IP drop"
	# (fwcheck) a packet of the TV's own for the probe's address goes to tv_out ahead of that drop, which
	# has no counter, and ahead of the accept of connections already open: it is in the TV's subnet, so
	# tv_out refuses it by the uplink's rule or the home network's, and counts it (design decision 87)
	echo "insert rule inet tvgw forward iifname \"$TV_IF\" ip daddr $TV_PROBE_IP jump tv_out"
	echo "insert rule inet tvgw output oifname \"$TV_IF\" ip daddr $TV_PROBE_IP drop"
	for chain in pre_mangle pre_nat post_nat; do
		lines=$(probe_chain "$text" "$chain" | { grep "\"$TV_IF\"" || true; } | probe_twin) || return 1
		# each goes to the head of its chain, so the last is written first and their order stays the TV's
		[ -z "$lines" ] || awk '{ a[NR] = $0 } END { for (i = NR; i > 0; i--) print a[i] }' <<<"$lines" |
			while IFS= read -r line; do echo "insert rule inet tvgw $chain $line"; done
	done
}
PROBE_RULES=""
if [ "$PROBE" = on ]; then
	PROBE_RULES=$(probe_rules "$INET_RULES") || {
		echo "tvgw: the probe's rules could not be made from the TV's; the probe is off for this apply" >&2
		PROBE_RULES="" PROBE=off
	}
fi
# The TV's table never waits on the probe's rules: when nft refuses the transaction that carries them,
# the table is loaded as it was before the probe existed (a refused transaction changes nothing).
# (inplace) load_table changes it in place where it can (design decision 110).
if [ -n "$PROBE_RULES" ]; then
	load_table inet tvgw < <(printf '%s%s\n' "$INET_RULES" "$PROBE_RULES") || {
		echo "tvgw: nft refused the probe's rules; the probe is off for this apply" >&2
		PROBE=off
		load_table inet tvgw < <(printf '%s' "$INET_RULES")
	}
else
	load_table inet tvgw < <(printf '%s' "$INET_RULES")
fi
# ---- (probe) end ----

#@section verdict-after
# ---- (probe) begin: APPLY_CONFIRM, after everything is applied (design decision 65) ----
# pass, or unknown (the uplink is down, the probe could not run): the timer is cancelled and the apply
# stands; an unknown never undoes anything. A failure counts only when the probe passed before this apply
# and failed after it, twice (the probe takes a failed verdict again itself): then report says what it
# would have done, and revert puts last-good back, once, holds these inputs, probes again and says what
# it found.
# (revert) The wait for the verdict after runs outside the lock: a repair the dispatcher starts meanwhile
# (the uplink back, a renewal) runs at once instead of a minute later, and supersedes this apply, whose
# verdict then changes nothing. `waiting` tells the restore timer that this apply lives and acts on its
# own verdict, and until when. The lock is taken again before anything is acted on, and only this
# apply's own mark is acted on.
if [ "$CONFIRM" != off ]; then
	post=unknown why=-
	if [ -e "$CONFIRM_DIR/pre" ] && kill -0 "$CONFIRM_PID" 2>/dev/null; then
		touch "$CONFIRM_DIR/go" 2>/dev/null || true
		deadline=$(($(date +%s) + WAIT_AFTER))
		if confirm_mine; then
			printf '%s %s\n' "$$" "$((deadline + 35))" >"$LAST_GOOD/waiting" || true
		fi
		flock -u 9 || true
		if confirm_until "$CONFIRM_DIR/post" "$deadline"; then
			read -r post why _ <"$CONFIRM_DIR/post" || true
		else
			kill "$CONFIRM_PID" 2>/dev/null || true
		fi
		if ! flock -w 30 9; then
			echo "tvgw: confirm: ${post:-unknown} (before the apply: $CONFIRM_PRE); another apply holds the lock and supersedes this one: nothing more is done" >&2
			confirm_note "$CONFIRM" superseded "${why:--}"
			rm -rf "$CONFIRM_DIR"
			CONFIRM_DIR=""
			end 0
		fi
	fi
	: "${post:=unknown}" "${why:=-}"
	rc=0
	if [ -n "$CONFIRM_ARMED" ] && ! confirm_mine; then
		echo "tvgw: confirm: $post (before the apply: $CONFIRM_PRE); a later apply superseded this one while it waited: nothing is undone" >&2
		confirm_note "$CONFIRM" superseded "$why"
	elif [ "$post" != fail ]; then
		confirm_cancel
		echo "tvgw: confirm: $post (before the apply: $CONFIRM_PRE)"
		confirm_note "$CONFIRM" "$post" "$why"
	elif [ "$CONFIRM_PRE" != pass ] || [ -z "$CONFIRM_ARMED" ]; then
		confirm_cancel
		echo "tvgw: confirm: the probe fails ($why) and did not pass before this apply either ($CONFIRM_PRE), or nothing was kept to go back to: nothing is undone" >&2
		confirm_note "$CONFIRM" failing_before "$why"
	elif [ "$CONFIRM" = report ]; then
		confirm_cancel
		echo "tvgw: confirm: the probe passed before this apply and fails after it ($why); APPLY_CONFIRM=report: nothing was changed (revert would have put last-good back)" >&2
		confirm_note report would_revert "$why"
	else
		# (revert) last-good first and the mark after: killed in between, the timer puts it back again
		if restore_state "$LAST_GOOD"; then
			hold reverted "$why" "$LAST_GOOD/attempt" ||
				echo "tvgw: confirm: the hold could not be written; the next apply of these settings is tried again" >&2
			confirm_cancel
			flock -u 9 || true # the look after changes nothing: a repair need not wait for it
			again=$(timeout -k 5 90 "$TVGW" probe 9>&- >/dev/null 2>&1 && echo pass || { [ $? -eq 3 ] && echo fail || echo unknown; })
			echo "tvgw: confirm: the probe passed before this apply and fails after it ($why); last-good was put back, and the probe now says: $again. This apply is undone, and its settings are held until they change (sudo tvgw-apply --retry applies them again)" >&2
			confirm_note revert "reverted_$again" "$why"
		else
			confirm_cancel
			echo "tvgw: confirm: the probe fails after this apply ($why), and last-good could not be put back" >&2
			confirm_note revert restore_failed "$why"
		fi
		rc=3
	fi
	rm -rf "$CONFIRM_DIR"
	CONFIRM_DIR=""
	end "$rc"
fi
# ---- (probe) end ----
