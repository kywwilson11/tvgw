# An apply that ends with no filter loaded leaves the TV dark (design decision 5).
# Edit here, then run `make apply` (tools/assemble_apply.py) and commit both.

#@section dark
# ---- (fail closed) begin: an apply that ends with no filter loaded leaves the TV dark (design decision 5) ----
# Forwarding is switched on last, so an apply that stops early forwards nothing where forwarding was off
# before it. It is not always off: another program's sysctl.d file, or a router how-to, sets
# net.ipv4.ip_forward=1 for the whole machine, and then a first apply that stopped early left the TV
# forwarded with no `inet tvgw` at all. So an apply that ends before its own load looks: with no filter
# loaded, forwarding on the TV's port goes off, and the apply has failed whatever status the shell had.
# With an earlier apply's filter still loaded nothing changes: the old rules hold. The test is the table,
# never `$?` alone: after a fatal error (settings that do not parse, an unset variable under `set -u`)
# bash 3.2 hands an EXIT trap a `$?` of 0. For the same reason an apply that reaches none of its own ends
# (`end`, or the script's last line) has failed, whatever `$?` says. This is the script's one EXIT trap,
# since a second would replace it: (probe) the confirmation's abort mark is left here too.
ENDED=no LOCK_HELD=no FILTER_LOADED=no
end() { # a deliberate end, with its status: the only exits of an apply that has not failed
	ENDED=yes
	exit "$1"
}
filter_loaded() { # the listing is captured, then searched: `nft | grep -q` under pipefail can read as absent
	local tables
	tables=$(nft list tables 2>/dev/null) && grep -qxF 'table inet tvgw' <<<"$tables"
}
tv_if_line() { sed -n 's/^TV_IF=//p' "$1" 2>/dev/null | tail -n 1 | tr -d "\"'" || true; } # a file's TV_IF
tv_port_dark() { # forwarding off on each port the TV may be on; a line only for a port this switched
	local dev ports switch
	# the port as the settings were read, as their file's own line names it (the read may have stopped
	# before that line) and as the last apply used it; when none names one, the default this script and
	# tvgw.service's stop both fall back to
	ports="${TV_IF:-} $(tv_if_line /etc/tvgw/tvgw.conf) $(tv_if_line /run/tvgw/settings.applied)"
	[ -n "${ports// /}" ] || ports=${TV_IF:-eth0}
	for dev in $ports; do
		[[ $dev =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$ ]] || continue
		switch=/proc/sys/net/ipv4/conf/$dev/forwarding
		[ "$(cat "$switch" 2>/dev/null || echo 0)" != 0 ] || continue
		# written to the file itself: sysctl reads a dot in a port's name (eth0.10) as a step of the path
		{ echo 0 >"$switch"; } 2>/dev/null || continue
		echo "tvgw: no filter is loaded, so forwarding from the TV's port $dev is off" >&2
	done
}
on_exit() {
	local rc=$?
	[ -z "${CONFIRM_DIR:-}" ] || touch "$CONFIRM_DIR/abort" 2>/dev/null || true
	if [ "$CHECK_ONLY" = no ] && [ "$FILTER_LOADED" = no ] && ! filter_loaded; then
		# the second look is under the lock: another apply's first load may be on its way, and the TV
		# goes dark only when no filter is there once that apply is done
		[ "$LOCK_HELD" = yes ] || { exec 9>/run/lock/tvgw-apply.lock && flock -w 30 9; } 2>/dev/null || true
		if ! filter_loaded; then
			tv_port_dark
			[ "$rc" -ne 0 ] || rc=1
		fi
	fi
	[ "$ENDED" = yes ] || [ "$rc" -ne 0 ] || rc=1 # it reached no end of its own
	exit "$rc"
}
trap on_exit EXIT
# ---- (fail closed) end ----
