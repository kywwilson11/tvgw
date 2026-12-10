# What an apply is made of, and the hold (design decision 65, its note of 2026-11-08).
# Edit here, then run `make apply` (tools/assemble_apply.py) and commit both.

#@section hold
# ---- (revert) begin: what this apply is made of, and the hold (design decision 65, its note of 2026-11-08) ----
# The apply's inputs, as lines a person can compare: the settings it applies with (settings.applied's
# lines, but the router that WAN_GW_MODE=auto reads from the uplink's own route, which is the network's
# doing and not an input), the tunnel it leaves by, the TV's pin, a hash of each address list it loads,
# and a hash of this script itself. Their hash is the apply's fingerprint. A hold (HELD) names the
# fingerprint of an apply that was undone, or that did not finish: an apply of the same fingerprint puts
# last-good back instead of applying again (the next DHCP renewal, two hours on, would otherwise apply
# the same settings, fail and be undone again, an outage each time), and says so. The hold goes when the
# inputs change (an edit of the settings or a list, a new version of the script), with `--retry`, when
# undoing is switched off, and, for an apply that never finished (never judged), once a probe has passed
# on the state put back: that apply is then tried again, confirmed. A hold with no last-good to stand on
# goes too: nothing here may keep the TV's firewall from loading.
# "a.b.c.d[/n]" lines from a file, comments and junk dropped, comma-joined
ip_elements() {
	[ -s "$1" ] || return 0
	{ grep -oE '^[[:space:]]*[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?' "$1" || true; } |
		tr -d ' \t\r' | sort -u | paste -sd, -
}
DOH4=$(ip_elements "$STATE/doh4.txt")
BLOCK4=$(ip_elements /etc/tvgw/block4.txt)
# (profile) The adtech wall is LG's: it stands only in front of an LG TV, PROFILE=lg-webos or no PROFILE
# (the default), never for another profile, the general one included, whatever ADTECH_PORT_WALL says
# (design decision 62). settings.applied then records the wall as off.
[ "${PROFILE:=lg-webos}" = lg-webos ] || ADTECH_PORT_WALL=no
# (fwcheck) and so is the way past the port walls to LG's firmware fallback: a TV of another make has no
# business there, and with STRICT_PORTS=yes it was the one address such a TV still reached (decision 87)
LG_FALLBACK=""
[ "$PROFILE" != lg-webos ] ||
	LG_FALLBACK="ip daddr $LG_UPDATE_IP tcp dport 8080 counter log prefix \"tvgw-lg8080: \" accept comment \"LG firmware fallback path\""
applied_settings() { # settings.applied's lines: the settings this apply uses, as verify compares them
	printf '%s=%s\n' UPLINK "$UPLINK" WAN_IF "$WAN_IF" WAN_GW "${WAN_GW:-}" BLOCK_QUIC "$BLOCK_QUIC" \
		STRICT_PORTS "$STRICT_PORTS" DNSGATE "$DNSGATE" TV_IF "$TV_IF" TV_NET "$TV_NET" GW_IP "$GW_IP" \
		CAPTURE_MODE "$CAPTURE_MODE" TV_IP "$TV_IP" TV_MAC "$TV_MAC" VPN_IF "$VPN_IF" \
		ADTECH_PORT_WALL "$ADTECH_PORT_WALL" PROFILE "$PROFILE" WAN_GW_MODE "$WAN_GW_MODE" \
		WAN_GW_USED "${WAN_GW_USED:-}" TV_PROBE "$TV_PROBE" TV_PROBE_IP "$TV_PROBE_IP" # (capture), (guard) the pin, (events) VPN_IF, (acr), (profile), (uplink), (probe)
}
digest() { sha256sum | cut -d ' ' -f 1; }
INPUTS=$(
	applied_settings | grep -v '^WAN_GW_USED='
	[ -z "${FILL_INPUT:-}" ] || printf '%s\n' "$FILL_INPUT"
	[ -z "${CAST_INPUT:-}" ] || printf '%s\n' "$CAST_INPUT" # (cast) only where the door is open
	printf '%s=%s\n' OUT_IF "$OUT_IF" TV_PIN "$TV_PIN" doh4 "$(digest <<<"$DOH4")" block4 "$(digest <<<"$BLOCK4")" \
		script "$(digest <"$0")"
)
FINGERPRINT=$(digest <<<"$INPUTS")
changed_inputs() { # $1: the inputs file of the apply before; the names of the inputs this apply changes, or -
	local was=$1
	[ -s "$was" ] || { echo -; return 0; }
	{ { grep -vxF -f "$was" <<<"$INPUTS"; grep -vxF -f <(printf '%s\n' "$INPUTS") "$was"; } || true; } |
		sed 's/=.*//' | sort -u | paste -sd, - | sed 's/^$/-/'
}
# ---- (probe) begin: APPLY_CONFIRM, before anything is changed (design decision 65) ----
# The probe brackets the apply: `tvgw probe --across` judges the TV's path as it is now (DIR/pre), holds
# one connection open, and judges again once the apply is done (DIR/post). Only an apply the probe saw
# working before can be undone, so only then is last-good kept and the restore timer armed; the timer is
# what puts last-good back when this script does not live to its end (killed, or stopped by an error).
# In report mode every step runs and the restore itself only says what it would have done. Nothing here
# may stop an apply: every failure of the probe, the copy or the timer ends in "not confirmed", and the
# apply goes on as it would without the setting.
# An apply whose job is to repair must not wait for a probe of what is broken (the uplink came back and
# table 100 has no default route: every second of probing is a second more of outage). So the verdict
# before is asked for only when what costs nothing says the path is whole: the last probe, at most 15
# minutes old, passed; the TV's port forwards; and where rule 60 stands, table 100 has its default route,
# (revert) that route names the router this apply would write where WAN_GW_MODE=auto read it from the
# uplink's own route (after a dhcp4-change that moved the router the old route stands, and is stale), and
# table 100 has the TV subnet's route, without which the TV's lookups go unanswered. Then the probe needs
# about two seconds, and is given eight. Otherwise the verdict before is unknown, nothing is kept or
# armed, and the apply starts at once. TVGW is set above, with the clock port.
RESTORE_AFTER=75 # seconds an apply has to finish and confirm before the timer acts
# (revert) seconds an apply waits for the verdict after, outside the lock: the probe's worst case is two
# client runs (probe.CLIENT_TIMEOUT, 30 s each), its pause between them and the settle after the apply
# (4.2 s), under 65 s; so 70, which with the 8 s before and the apply itself stays inside tvgw.service's
# two-minute start in report mode (revert's look after the restore can take up to 90 s more)
WAIT_AFTER=70
CONFIRM=off CONFIRM_DIR="" CONFIRM_PRE="" CONFIRM_ARMED="" CONFIRM_UNIT="" CONFIRM_PID=""
confirm_wait() { # $1: the file, $2: tenths of a second to wait for it while the probe lives
	local n=0
	while [ ! -e "$1" ] && ((n++ < $2)) && kill -0 "$CONFIRM_PID" 2>/dev/null; do sleep 0.1; done
	[ -e "$1" ]
}
confirm_until() { # (revert) $1: the file, $2: the second (epoch) to wait for it until, while the probe lives
	while [ ! -e "$1" ] && (($(date +%s) < $2)) && kill -0 "$CONFIRM_PID" 2>/dev/null; do sleep 0.1; done
	[ -e "$1" ]
}
confirm_mine() { # (revert) is the mark still this apply's? A later apply removes it when it supersedes this one
	local token=""
	[ -n "$CONFIRM_ARMED" ] || return 1
	read -r token _ 2>/dev/null <"$LAST_GOOD/armed" || true
	[ "$token" = "$CONFIRM_ARMED" ]
}
confirm_cancel() { # only this apply's own mark and timer: a later apply's are not this one's to stop
	if confirm_mine; then
		rm -f "$LAST_GOOD/armed" "$LAST_GOOD/waiting"
		[ -z "$CONFIRM_UNIT" ] || systemctl stop "$CONFIRM_UNIT.timer" >/dev/null 2>&1 || true
	fi
	CONFIRM_ARMED=""
}
confirm_whole() { # at no cost: does the TV's path look whole enough to spend two seconds probing it?
	local at verdict have
	read -r at verdict _ 2>/dev/null </run/tvgw/probe.last || return 1
	[[ $at =~ ^[0-9]+$ ]] && [ "$verdict" = pass ] && (($(date +%s) - at <= 900)) || return 1
	[ "$(cat "/proc/sys/net/ipv4/conf/$TV_IF/forwarding" 2>/dev/null || true)" = 1 ] || return 1
	[ -n "$(rule60)" ] || return 0 # no rule 60: the TV leaves by the main table, which no apply repairs
	have=$({ ip route show table 100 default 2>/dev/null || true; } | head -n 1 | sed 's/[[:space:]]*$//')
	[ -n "$have" ] || return 1
	if [ "${WAN_GW_FROM:-}" = route ] && [ -n "${WAN_GW_USED:-}" ]; then
		case "$have" in
			"default via $WAN_GW_USED dev $WAN_IF" | "default via $WAN_GW_USED dev $WAN_IF "*) ;;
			*) return 1 ;;
		esac
	fi
	[ -n "$({ ip route show table 100 "$TV_NET" 2>/dev/null || true; } | head -n 1)" ]
}
confirm_arm() { # the restore, RESTORE_AFTER seconds from now unless confirm_cancel comes first
	local self token
	self=$(readlink -f "$0" 2>/dev/null || echo "$0")
	token="$(date +%s)-$$"
	# (revert) the token, this process, the boot and the mode: a later apply tells from them whether this
	# one still runs, or was stopped by a reboot or a kill (the supersede block above). On the disk at once
	printf '%s %s %s %s\n' "$token" "$$" "$(boot_id)" "$CONFIRM" >"$LAST_GOOD/armed" || return 1
	durable "$LAST_GOOD/armed"
	CONFIRM_ARMED=$token
	# a transient timer of systemd's own, which outlives this script and the unit that ran it; inside a
	# network namespace (a test's, a container's) systemd would run the restore outside it, so a detached
	# process waits there instead
	if [ -d /run/systemd/system ] && command -v systemd-run >/dev/null 2>&1 &&
		[ -z "$(ip netns identify $$ 2>/dev/null || true)" ]; then
		systemctl stop tvgw-apply-restore.timer tvgw-apply-restore.service >/dev/null 2>&1 || true
		systemctl reset-failed tvgw-apply-restore.timer tvgw-apply-restore.service >/dev/null 2>&1 || true
		if systemd-run --quiet --collect --unit=tvgw-apply-restore --on-active="$RESTORE_AFTER" \
			--timer-property=AccuracySec=1s /bin/bash "$self" --restore "$LAST_GOOD" "$token" "$CONFIRM" \
			>/dev/null 2>&1; then
			CONFIRM_UNIT=tvgw-apply-restore
			return 0
		fi
	fi
	(
		exec 9>&- </dev/null >/dev/null 2>&1
		exec setsid /bin/bash -c 'sleep "$1"; exec /bin/bash "$2" --restore "$3" "$4" "$5"' _ \
			"$RESTORE_AFTER" "$self" "$LAST_GOOD" "$token" "$CONFIRM"
	) &
}
# ---- (probe) end ----
# ---- (revert) the hold, read before anything is changed ----
# (ntp) the NTP count's table, as the (ntp) block below says; a function so that (revert) a held apply,
# whose restore leaves that table alone, loads it too
NTP_SIZE=1024 NTP_TIMEOUT=10d
# what nft may print after a set's size and is no property of the set: from 1.1.6 it lists how many
# elements the set holds (`size 1024	# count 3`). Read as another size, it would have every apply
# delete the table and start its counts again
NFT_COUNT='([[:space:]]+# count [0-9]+)?'
ntp_load() {
	local ntp_have
	ntp_have=$(nft -t list set inet tvgw_ntp ntp4 2>/dev/null || true)
	if [ -n "$ntp_have" ] && ! { grep -Eq '^[[:space:]]*type ipv4_addr$' <<<"$ntp_have" &&
		grep -Eq "^[[:space:]]*size $NTP_SIZE$NFT_COUNT\$" <<<"$ntp_have" &&
		grep -Eq "^[[:space:]]*timeout $NTP_TIMEOUT\$" <<<"$ntp_have" &&
		grep -Eq '^[[:space:]]*flags (dynamic,timeout|timeout,dynamic)$' <<<"$ntp_have"; }; then
		quiet_queue # (inplace) its chain's hook goes with it
		nft delete table inet tvgw_ntp 2>/dev/null || true
		echo "tvgw: inet tvgw_ntp held a set of other properties; it is made again, and its counts start at zero" >&2
	fi
	nft -f - <<EOF || echo "tvgw: NTP count table not loaded" >&2
add table inet tvgw_ntp
add set inet tvgw_ntp ntp4 { type ipv4_addr; flags dynamic, timeout; timeout $NTP_TIMEOUT; size $NTP_SIZE; }
add chain inet tvgw_ntp forward { type filter hook forward priority filter + 20; policy accept; }
flush chain inet tvgw_ntp forward
add rule inet tvgw_ntp forward iifname "$TV_IF" ip saddr $TV_NET udp dport 123 counter update @ntp4 { ip daddr counter } comment "NTP from the TV, by server"
EOF
}
held_table100() { # last-good's table 100, with its default route moved to the router WAN_GW_MODE=auto reads
	# from the uplink's own route now, where last-good was kept with auto on the same uplink: the router
	# moving is the network's doing, not the change held back. restore_state then writes the default route
	# only where it differs from that, once, and never puts the old router back over the new one
	local was
	was=$(cat "$LAST_GOOD/settings.applied" 2>/dev/null || true)
	if grep -qxF "UPLINK=direct" <<<"$was" && grep -qxF "WAN_GW_MODE=auto" <<<"$was" &&
		grep -qxF "WAN_IF=$WAN_IF" <<<"$was" && [ "${WAN_GW_FROM:-}" = route ] && [ -n "${WAN_GW_USED:-}" ]; then
		sed -E "s|^default via [^ ]+ dev $WAN_IF( .*)?$|default via $WAN_GW_USED dev $WAN_IF|" "$LAST_GOOD/table100"
	else
		cat "$LAST_GOOD/table100"
	fi
}
held_restore() { # last-good again, for a held apply or one that found an apply that did not finish: the
	# in-path queue quieted first (the restore deletes tables, which drops what waits in it), table 100 as
	# held_table100 says, and the NTP count's table, which the restore leaves alone, loaded as an apply does
	# ---- (inpath) begin: (revert) the filler's queue, quieted before the restore deletes a table ----
	inpath_drain || true
	# ---- (inpath) end ----
	held_table100 >"$LAST_GOOD/table100.now" 2>/dev/null || return 1
	restore_state "$LAST_GOOD" "$LAST_GOOD/table100.now" || return 1
	ntp_load
}
if [ -n "$GONE" ]; then # an earlier apply that did not finish, found above: what its timer would have done
	rm -f "$LAST_GOOD/armed"
	if [ "$a_mode" != revert ] || [ "$APPLY_CONFIRM" != revert ] || [ "$REVERT_SUPPORTED" != yes ]; then
		echo "tvgw: confirm: an earlier apply did not finish ($GONE); APPLY_CONFIRM=report: nothing was changed (revert would have put last-good back)" >&2
		confirm_note "${a_mode:-report}" timer_would_restore "$GONE"
	elif held_restore; then
		hold interrupted "$GONE" "$LAST_GOOD/attempt" || true
		RESTORED=yes
		echo "tvgw: confirm: an earlier apply did not finish ($GONE); last-good was put back" >&2
		confirm_note revert timer_restored "$GONE"
	else
		echo "tvgw: confirm: an earlier apply did not finish ($GONE), and last-good could not be put back" >&2
		confirm_note revert restore_failed "$GONE"
	fi
fi
HOLD=no h_at="" h_kind="" h_stage="" h_fp=""
if [ "$CHECK_ONLY" = no ] && [ -s "$HELD" ]; then
	read -r h_at h_kind h_stage h_fp _ 2>/dev/null <"$HELD" || true
	p_at="" p_verdict=""
	read -r p_at p_verdict _ 2>/dev/null </run/tvgw/probe.last || true
	if [ "$APPLY_CONFIRM" != revert ] || [ "$REVERT_SUPPORTED" != yes ]; then
		echo "tvgw: hold: undoing is off now (APPLY_CONFIRM=$APPLY_CONFIRM, REVERT_SUPPORTED=$REVERT_SUPPORTED): the settings held back are applied" >&2
		rm -f "$HELD"
	elif [ "$h_fp" != "$FINGERPRINT" ]; then
		echo "tvgw: hold: the settings, a list or this script changed since an apply was held back: they are applied" >&2
		rm -f "$HELD"
	elif [ "$RETRY" = yes ]; then
		echo "tvgw: hold: --retry: the settings held back are applied once more" >&2
		rm -f "$HELD"
	elif [ "$h_kind" = interrupted ] && [ "$p_verdict" = pass ] && [[ $p_at =~ ^[0-9]+$ && $h_at =~ ^[0-9]+$ ]] &&
		((p_at > h_at)) && confirm_whole; then
		echo "tvgw: hold: the test has passed since an apply that did not finish was put back: it is tried again, confirmed" >&2
		rm -f "$HELD"
	else
		HOLD=yes
	fi
fi
if [ "$HOLD" = yes ]; then
	if [ "$RESTORED" = yes ] || held_restore; then
		if [ "$h_kind" = reverted ]; then
			echo "tvgw: held: these settings were undone (the test failed at $h_stage after them); the gateway keeps the rules from before. Change them, or run sudo tvgw-apply --retry"
		else
			echo "tvgw: held: an apply of these settings did not finish ($h_stage); the gateway keeps the rules from before, and tries them again once its test passes"
		fi
		confirm_note revert held "$h_stage"
		end 0
	fi
	echo "tvgw: hold: last-good could not be put back; the hold is dropped and these settings are applied" >&2
	rm -f "$HELD"
fi
# ---- (revert) end ----
