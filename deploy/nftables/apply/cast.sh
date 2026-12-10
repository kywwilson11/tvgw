# The cast door, CAST=airplay (design decision 126).
# Edit here, then run `make apply` (tools/assemble_apply.py) and commit both.

#@section settings
# ---- (cast) begin: CAST, checked before anything is loaded (design decision 126) ----
# off, the default and what a conf without the key means: no door, and every rule, record and listing is
# what it was before the key existed. airplay: a phone on the home network may cast to the TV through this
# computer's own address (the rules below). It needs the uplink to be the home network itself, since with
# the TV's traffic in the tunnel nothing the TV sends can reach a home device, and the TV's own address,
# which the door hands each connection to: a conf without TV_IP names none, and the script's default
# address would be a guess. Checked here, after tv_side and before TV_IP is defaulted.
: "${CAST:=off}"
case "$CAST" in
	off | airplay) ;;
	*) echo "tvgw: CAST must be off or airplay" >&2; exit 1 ;;
esac
CAST_INPUT="" # (revert) one of the apply's inputs, and a line of settings.applied, only where the door is open
if [ "$CAST" = airplay ]; then
	if [ "$UPLINK" != direct ]; then
		echo "tvgw: CAST=airplay needs UPLINK=direct: with the TV's traffic in the tunnel there is no way back to a home device" >&2
		exit 1
	fi
	[ -n "${TV_IP:-}" ] || { echo "tvgw: CAST=airplay needs TV_IP" >&2; exit 1; }
	tv_ip_ok || { echo "tvgw: $TV_SIDE_ERR" >&2; exit 1; } # the door must lead to the TV's subnet
	CAST_INPUT="CAST=$CAST"
fi
# the stateless listing of a table, as the apply keeps and compares it, without the elements of the door's
# set: the devices casting now, which come and go with the traffic. So a cast changes no record the apply
# compares (a table it changed in place stays in place), and none it keeps names a home device's address.
# Without the set (CAST=off) it is nft's listing, byte for byte. Fails as nft fails
cast_listing() {
	nft -s list table "$1" "$2" |
		awk '$1 == "set" && $2 == "cast_peers" && $3 == "{" { cast = 1 }
			cast && $1 == "elements" { skip = 1 }
			skip { if (index($0, "}")) skip = 0; next }
			cast && $1 == "}" { cast = 0 }
			{ print }'
}
# ---- (cast) end ----

#@section rules
# ---- (cast) begin: the cast door's rules, CAST=airplay (design decision 126) ----
# A phone on the home network casts to the TV as if the TV stood there: it connects to this computer's own
# address, the kernel hands the connection to the TV, and no process stands in the cast's path. The phone
# opens CAST_PORT first, then connections to ports the TV names in CAST_HIGH; while it holds the first,
# the TV may send it UDP (the session's timing and, for a photo or a video, its clock) and nothing else.
# Each variable is one place in the table below, empty with CAST=off and rendered on the line of the rule
# it stands beside, so that a table without the door is byte for byte what it was before the key existed.
CAST_PORT=7000        # the TV's AirPlay port, where a phone opens its first connection
CAST_HIGH=32768-65535 # the ports a TV's AirPlay service names for a session's other connections (its ephemeral range)
CAST_HOLD=60s         # how long a device stays a casting one after the last packet of its connection to CAST_PORT
CAST_SET="" CAST_EVENTS="" CAST_DNAT="" CAST_PEERS="" CAST_ACCEPT="" CAST_TIMING="" CAST_HOME=""
if [ "$CAST" = airplay ]; then
	# the devices that hold a connection to the TV's CAST_PORT: filled by the forward rule below and by nothing
	# else. An apply that remakes the table empties it; the next packet of that connection puts the device back
	CAST_SET=$'\n\t'"set cast_peers { type ipv4_addr; flags dynamic,timeout; timeout $CAST_HOLD; size 64; }"
	# ct_events: no connection to a casting device reaches the flow log, so the store never learns its address
	CAST_EVENTS="ip daddr != @cast_peers "
	# pre_nat, after the two DNS rules: from a private address on the uplink to this computer's own address
	CAST_DNAT=$'\n\t\t'"iifname \"$WAN_IF\" ip saddr @lan4 fib daddr type local tcp dport $CAST_PORT counter dnat ip to $TV_IP:$CAST_PORT comment \"cast: AirPlay from the home network to the TV\""
	CAST_DNAT+=$'\n\t\t'"iifname \"$WAN_IF\" ip saddr @cast_peers fib daddr type local meta l4proto { tcp, udp } th dport $CAST_HIGH counter dnat ip to $TV_IP comment \"cast: a casting device's other connections to the TV\""
	# forward, before the accept of what is established, so that every packet of the connection renews it
	CAST_PEERS="iifname \"$WAN_IF\" oifname \"$TV_IF\" ip daddr $TV_IP tcp dport $CAST_PORT ct status dnat update @cast_peers { ip saddr timeout $CAST_HOLD } comment \"cast: who holds an AirPlay connection\""$'\n\t\t'
	# and after it: the first packet of a connection the door handed to the TV, which nothing else accepts
	CAST_ACCEPT=$'\n\t\t'"iifname \"$WAN_IF\" oifname \"$TV_IF\" ip daddr $TV_IP ct status dnat counter accept comment \"cast: connections the gateway handed to the TV\""
	# tv_out, first: the TV's UDP to a device that is casting, ahead of the home network's drop
	CAST_TIMING="oifname \"$WAN_IF\" ip daddr @cast_peers meta l4proto udp counter accept comment \"cast: the TV's timing to a device that is casting\""$'\n\t\t'
	# the gate's two counts and the attention count's three: the TV's timing to a casting device is not a
	# connection to an address the TV never looked up
	CAST_HOME="ip daddr != { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } "
fi
# ---- (cast) end ----
