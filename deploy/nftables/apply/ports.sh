# The two port walls: the clock port, CLOCK_PORT (design decision 71), and what STRICT_PORTS=auto and
# CLOCK_PORT=auto stand for (design decision 160).
# Edit here, then run `make apply` (tools/assemble_apply.py) and commit both.

#@section settings
# ---- (ports) begin: CLOCK_PORT, checked before anything is loaded (design decision 71) ----
# Which clock servers the TV may send NTP (UDP 123) to. profile, the default and what a conf without the
# key means: what the profile's [firewall] ntp says, which is any for every bundled profile; any: every
# server, as before the key existed; none: no server; auto: what the gateway decided, and what the profile
# says until it has. none is held back below, on a live gateway, where it could cut the TV's clock off.
: "${CLOCK_PORT:=profile}"
# (decision 148) retired: resolved, only an address one of the TV's own lookups returned, went with the hold
# of DNS answers it needed. No live gateway ever built it, so a settings file that still asks for it gets
# the default, and this never stops an apply; config.RETIRED_VALUES reads it the same way
if [ "$CLOCK_PORT" = resolved ]; then
	echo "tvgw: CLOCK_PORT=resolved was removed (design decision 148); it is read as profile, the default" >&2
	CLOCK_PORT=profile
fi
case "$CLOCK_PORT" in
	profile | any | none | auto) ;;
	*) echo "tvgw: CLOCK_PORT must be profile, any, none or auto" >&2; exit 1 ;;
esac
# ---- (ports) end ----

#@section decide
# ---- (ports) begin: what the gateway decided for a wall on auto (design decision 160) ----
# `tvgw ports --decide` keeps one line a wall in walls.decided: the wall, what is in force, since when, why.
# A file that is missing, cannot be read or says nothing whole of a wall refuses nothing: STRICT_USED is then
# no, and the clock port is the profile's to say, as with CLOCK_PORT=profile
wall_decided() { # $1: strict or clock. Prints what is in force, or nothing
	awk -v wall="$1" '$1 == wall && $3 ~ /^[0-9]+$/ && NF > 3 { print $2; exit }' "$STATE/walls.decided" 2>/dev/null || true
}
STRICT_USED=$STRICT_PORTS
if [ "$STRICT_PORTS" = auto ]; then
	STRICT_USED=$(wall_decided strict)
	[ "$STRICT_USED" = yes ] || STRICT_USED=no
fi
CLOCK_ASKED=$CLOCK_PORT
if [ "$CLOCK_PORT" = auto ]; then
	CLOCK_ASKED=$(wall_decided clock)
	case "$CLOCK_ASKED" in any | none) ;; *) CLOCK_ASKED=profile ;; esac
fi
# ---- (ports) end ----
# ---- (ports) begin: the clock port, decided before anything is armed or changed (design decision 71) ----
# CLOCK_WANT is what the settings and the profile ask; CLOCK_USED is what this apply builds, and
# settings.applied records both (the probe and `tvgw ports` read them). Decided here, before the
# confirmation below arms its restore timer, so the Python it may start costs the timer none of its margin.
# The profile is read through `tvgw profile --firewall`, the one reader of its TOML, given 10 seconds (it
# needs well under one on a Pi); a profile that cannot be read in that time leaves NTP open, as before the
# key existed, and says so. Nothing here can stop an apply.
# (probe), (ports) the tvgw command: the probe's, and the reader of the profile and of the record
TVGW=/usr/local/bin/tvgw
tvgw_says() { # $1: the KEY of the `KEY=value` line wanted; the rest: tvgw's arguments. Prints its value,
	# and nothing when tvgw is missing, fails or does not finish: a tvgw that failed said nothing
	local key=$1 said
	shift
	[ -x "$TVGW" ] || return 0
	said=$({ if command -v timeout >/dev/null 2>&1; then timeout -k 2 10 "$TVGW" "$@"; else "$TVGW" "$@"; fi; } \
		</dev/null 2>/dev/null 9>&-) || return 0
	awk -v k="$key" 'index($0, k "=") == 1 { print substr($0, length(k) + 2); exit }' <<<"$said" || true
}
CLOCK_PROFILE=""
if [ "$CLOCK_ASKED" = profile ]; then
	CLOCK_PROFILE=unread
	clock_said=$(tvgw_says ntp profile --firewall)
	case $clock_said in any | none) CLOCK_PROFILE=$clock_said ;; esac
	[ "$CLOCK_PROFILE" != unread ] ||
		echo "tvgw: the profile's clock port rule could not be read ($TVGW profile --firewall); NTP stays open to any server" >&2
fi
CLOCK_WANT=$CLOCK_ASKED
[ "$CLOCK_ASKED" != profile ] || CLOCK_WANT=${CLOCK_PROFILE/unread/any}
CLOCK_USED=$CLOCK_WANT
# none is held back while the evidence says the TV uses NTP, or when nothing can say: closing the port
# would cut its clock off. Two readings, since neither is whole alone: the counter of the rule that lets
# NTP through (in tv_out, below: what the TV sent since the last apply, up to this minute, but zero after
# every reboot and every apply), and the gateway's record (`tvgw ports --ntp-seen`: the TV's NTP requests
# over the last 14 days, from that counter's samples, the samples of the count it replaced while
# retention keeps them, and what a forget kept; a reboot keeps them all). A record that cannot be read
# (no store yet, say) holds it back too, and says so. Once the port is closed nothing lets NTP through,
# and the closing rule's own counter and samples are the evidence from then on.
if [ "$CHECK_ONLY" = no ] && [ "$CLOCK_WANT" = none ]; then
	clock_live=$({ nft list chain inet tvgw tv_out 2>/dev/null || true; } |
		sed -n -E '/ comment "NTP from the TV, let through"$/{s/.* counter packets ([0-9]+) .*/\1/p;q;}')
	# (decision 146) retired with its table: until the apply below takes inet tvgw_ntp away, its set holds
	# the servers the TV asked in its last 10 days. This line may go with that drop_table line
	clock_old=$({ nft list set inet tvgw_ntp ntp4 2>/dev/null || true; } | { grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}' || true; } | sort -u | grep -c . || true)
	clock_stored=$(tvgw_says ntp_requests ports --ntp-seen)
	if [ "${clock_live:-0}" -gt 0 ]; then
		CLOCK_USED=any
		echo "tvgw: the clock port stays open: ntp=none was asked, but the TV sent $clock_live NTP request(s) since the last apply (sudo nft list chain inet tvgw tv_out), and closing the port would cut its clock off" >&2
	elif [ "${clock_old:-0}" -gt 0 ]; then
		CLOCK_USED=any
		echo "tvgw: the clock port stays open: ntp=none was asked, but the TV sent NTP to $clock_old server(s) in the last 10 days (sudo nft list set inet tvgw_ntp ntp4), and closing the port would cut its clock off" >&2
	elif ! [[ $clock_stored =~ ^[0-9]+$ ]]; then
		CLOCK_USED=any
		echo "tvgw: the clock port stays open: ntp=none was asked, but the gateway's record of the TV's NTP could not be read (tvgw ports --ntp-seen), so nothing says the TV can do without it" >&2
	elif [ "$clock_stored" -gt 0 ]; then
		CLOCK_USED=any
		echo "tvgw: the clock port stays open: ntp=none was asked, but the gateway's record holds $clock_stored NTP request(s) of the TV's in the last 14 days (tvgw ports), and closing the port would cut its clock off" >&2
	fi
fi
# ---- (ports) end ----

#@section rules
# ---- (ports) begin: the clock port's rules, as decided before the confirmation (design decision 71) ----
# none: in tv_out, ahead of the odd-port rules, so the probe's twin carries it; a sample in the log (prefix
# tvgw-ntp, `tvgw refused` reads it), every packet in the counter. any: in the same place, a rule that
# counts the TV's NTP and gives no verdict: what the TV sent is the evidence the hold above reads, and
# `tvgw verify --record` stores it with the other counters (design decision 146). Every packet goes on
# down the chain as it did before the rule existed, and the probe's twin, which copies no rule that only
# counts, has no copy of it. What it counts is let through: the walls stand above it, the odd-port rules
# below it leave UDP 123 alone with STRICT_PORTS either way, and the chain's last rule accepts. Both are
# rendered on the line of the odd-port log rule
CLOCK_RULES=""
if [ "$CLOCK_USED" = none ]; then
	CLOCK_RULES="udp dport 123 limit rate 6/minute log prefix \"tvgw-ntp: \""$'\n\t\t'
	CLOCK_RULES+="udp dport 123 counter reject comment \"clock port: closed, NTP to no server\""$'\n\t\t'
elif [ "$CLOCK_USED" = any ]; then
	CLOCK_RULES="udp dport 123 counter comment \"NTP from the TV, let through\""$'\n\t\t'
fi
# ---- (ports) end ----
