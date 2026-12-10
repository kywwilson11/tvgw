# The gate's set filled in the path of the answer, DNSGATE_FILL=inpath (design decision 64).
# Edit here, then run `make apply` (tools/assemble_apply.py) and commit both.

#@section settings
# ---- (inpath) begin: DNSGATE_FILL, checked before anything is loaded (design decision 64) ----
# How the DNS gate's set is filled. passive, the default and what a conf without the key means: by
# tvgw-dnsgate alone, from a capture, as before the key existed. inpath: also by tvgw-dnsgate-inpath,
# which holds each DNS answer to the TV until its addresses are in a second set (the block below the
# gate's table). Read only with DNSGATE=count; nothing is refused in either.
: "${DNSGATE_FILL:=passive}"
case "$DNSGATE_FILL" in
	passive | inpath) ;;
	*) echo "tvgw: DNSGATE_FILL must be passive or inpath" >&2; exit 1 ;;
esac
INPATH_QUEUE=53053 # the netfilter queue the filler binds; inpath.QUEUE in src/tvgw/inpath.py
FILL_INPUT="DNSGATE_FILL=$DNSGATE_FILL" # (revert) one of the apply's inputs, beside settings.applied's lines
# One transaction empties the queue rules' chain and deletes the set inpath_live: from then on no DNS
# answer is offered to the queue, and the filler cannot put its port back, since the set is gone. Then
# INPATH_DRAIN_S seconds, and up to one more since the shell counts whole seconds, for the filler to
# release what it held, and the chain, the first hook to go, goes; answers still held then are dropped
# with it, and the apply says how many. quiet_queue below runs it before the first hook an apply
# removes, and (revert) a held apply before its restore, which deletes and makes tables too. Status 1
# where there is no in-path half (or under --check).
INPATH_DRAIN_S=2 # the filler's own verdict deadline is far under it; an empty queue costs no wait at all
inpath_waiting() { # WAITING: the answers queue $INPATH_QUEUE still holds, the third field of its line
	local queue _
	WAITING=0
	[ -r /proc/net/netfilter/nfnetlink_queue ] || return 0
	while read -r queue _ WAITING _; do
		[ "$queue" != "$INPATH_QUEUE" ] || return 0
	done </proc/net/netfilter/nfnetlink_queue
	WAITING=0 # the filler has not bound the queue: nothing is held
}
inpath_drain() {
	local WAITING give_up
	[ "$CHECK_ONLY" = no ] || return 1
	nft list chain inet tvgw_gate forward_inpath >/dev/null 2>&1 || return 1 # no in-path half: nothing to quiet
	nft 'flush chain inet tvgw_gate answers; delete set inet tvgw_gate inpath_live' 2>/dev/null || true
	# bounded by the clock: a count of polls is no bound, since a poll takes as long as the machine is busy
	give_up=$((SECONDS + INPATH_DRAIN_S))
	while inpath_waiting && [ "${WAITING:-0}" -gt 0 ] 2>/dev/null && ((SECONDS <= give_up)); do
		sleep 0.01
	done
	[ "${WAITING:-0}" -gt 0 ] 2>/dev/null &&
		echo "tvgw: the in-path filler still held $WAITING answers after ${INPATH_DRAIN_S} s; they are dropped with its hook" >&2
	nft delete chain inet tvgw_gate answers 2>/dev/null || true
	return 0
}
# ---- (inpath) end ----

#@section quiet
# ---- (inpath) begin: what of the in-path filler's half a setting took away (design decisions 64 and 110) ----
# The kernel drops every packet waiting in any netfilter queue the moment any hook is removed
# (nf_queue_nf_hook_drop). (inplace) The loads below remove none where they load in place, so the
# filler's queue rules stay live through an apply. What a setting took away goes here, before them, each
# hook only after quiet_queue has quieted the queue: with DNSGATE_FILL=passive, or the gate off, the
# second count's sets and chain, the chain last, since it is what the next apply looks for; with the
# clock port no longer narrowed, its chain and the set of the servers it admitted. Plain commands, never
# a load, and none of it under --check: a passive conf renders what it always rendered, and a gateway
# that never had the in-path half pays one listing.
inpath_quiet() {
	[ "$CHECK_ONLY" = no ] && nft list chain inet tvgw_gate forward_inpath >/dev/null 2>&1 || return 0
	if [ "$CLOCK_USED" != resolved ]; then
		# (ports) the clock port's resolved chain and its set live beside the in-path sets; with CLOCK_USED=resolved
		# the clock load replaces its rules in place. Each goes where it stands: a refused delete holds the lock
		if nft list chain inet tvgw_gate clock >/dev/null 2>&1; then
			quiet_queue
			nft 'flush chain inet tvgw_gate clock; delete chain inet tvgw_gate clock' 2>/dev/null || true
		fi
		! nft -t list set inet tvgw_gate ntp_ok4 >/dev/null 2>&1 || nft delete set inet tvgw_gate ntp_ok4 2>/dev/null || true # its addresses go with it
	fi
	if [ "$DNSGATE" != count ] || [ "$DNSGATE_FILL" != inpath ]; then
		quiet_queue # the queue rules' chain and inpath_live go first
		nft delete set inet tvgw_gate inpath_live 2>/dev/null || true # where the drain found no chain
		nft flush chain inet tvgw_gate forward_inpath 2>/dev/null || true
		nft delete set inet tvgw_gate resolved4_inpath 2>/dev/null || true
		nft delete set inet tvgw_gate seen4_inpath 2>/dev/null || true
		nft delete chain inet tvgw_gate forward_inpath 2>/dev/null || true
	fi
}
inpath_quiet
# ---- (inpath) end ----

#@section load
# ---- (inpath) begin: the gate's set filled in the path of the answer, DNSGATE_FILL=inpath (design decision 64) ----
# A second set, resolved4_inpath, filled by tvgw-dnsgate-inpath before each DNS answer leaves for the TV,
# and a second count beside the gate's own, so the two fillers can be compared. In the gate's table, in
# a load of its own and in chains of its own: a failure here (a kernel without nft_queue) leaves the
# passive gate as it was and the TV online, and the gate's own load is what it always was. Nothing here
# drops, rejects or changes a packet.
# It is the last load of the script, after every one that deletes a table: from here on the filler
# may switch its queue rules on again (inpath_quiet above says why it may not before).
# The chain `answers` hooks output, where the resolver's answers to the TV pass with the gateway's
# own address still on them (the reverse of the DNS redirect is written in postrouting). Its two rules
# hand the answers to netfilter queue INPATH_QUEUE: every UDP datagram from the port, and the TCP
# segments from it that neither open nor reset the connection (an answer's last segment can carry
# FIN; a segment without data is read as nothing and released).
# `bypass`: with no process bound to the queue the kernel accepts the packet itself. `sport
# @inpath_live`: the filler puts port 53 into that set once its queue is bound and configured and
# takes it out before it lets go, so the rules match only while a configured filler is there; a
# bound queue that is not yet configured would drop what reaches it. The set is made empty here. The
# chain `forward_inpath` is the second count: the gate's rule again, one priority later, against
# resolved4_inpath, with its own tuple set, counter and log prefix; `add` keeps what the two sets hold.
if [ "$DNSGATE" = count ] && [ "$DNSGATE_FILL" = inpath ]; then
	modprobe -a nfnetlink_queue nft_queue 2>/dev/null || true # both load on demand too; this says so early
	nft -f - <<EOF || echo "tvgw: in-path gate rules not loaded; DNS answers pass unheld and the passive gate counts as before" >&2
add table inet tvgw_gate
add set inet tvgw_gate resolved4_inpath { type ipv4_addr; flags timeout; size 65536; }
add set inet tvgw_gate seen4_inpath { type ipv4_addr . ipv4_addr . inet_proto . inet_service . inet_service; flags dynamic, timeout; timeout 2m; size 65536; }
add set inet tvgw_gate inpath_live { type inet_service; }
add chain inet tvgw_gate answers { type filter hook output priority filter + 5; policy accept; }
flush chain inet tvgw_gate answers
add rule inet tvgw_gate answers oifname "$TV_IF" ip daddr $TV_NET udp sport @inpath_live counter queue flags bypass to $INPATH_QUEUE comment "in-path: UDP answers offered to the filler"
add rule inet tvgw_gate answers oifname "$TV_IF" ip daddr $TV_NET tcp sport @inpath_live tcp flags & (syn | rst) == 0 counter queue flags bypass to $INPATH_QUEUE comment "in-path: TCP answers offered to the filler"
add chain inet tvgw_gate forward_inpath { type filter hook forward priority filter - 4; policy accept; }
flush chain inet tvgw_gate forward_inpath
add rule inet tvgw_gate forward_inpath iifname "$TV_IF" ip saddr $TV_NET ct state new ip daddr != $TV_ADDR ${CAST_HOME}ip daddr != @resolved4_inpath ip saddr . ip daddr . meta l4proto . th sport . th dport != @seen4_inpath add @seen4_inpath { ip saddr . ip daddr . meta l4proto . th sport . th dport } counter limit rate 6/minute log prefix "tvgw-inpath: " comment "in-path: TV to an address the filler never added"
EOF
fi
# ---- (inpath) end ----

#@section resolved-clock
# ---- (inpath) begin: (ports) the clock port narrowed to the addresses lookups returned, CLOCK_USED=resolved ----
# In the gate's table, beside the two sets it reads, in a load of its own after the in-path block that makes
# resolved4_inpath, and a chain of its own one priority after the in-path count (design decision 71). An
# address is admitted when either set holds it (the passive feeder's set too, so a filler that died costs
# the first request to a new server, never the clock), and an address admitted once stays admitted while
# the TV keeps asking it, ten days after its last request (ntp_ok4, as the NTP count keeps its servers),
# though the gate forgets an address a day after its lookup. A full ntp_ok4 admits nothing new by itself,
# and the two sets still admit what they hold. Only CLOCK_USED=resolved gets here, which a live gateway
# never has while CLOCK_RESOLVED_SUPPORTED=no. The probe's port crosses none of the gate's table. The load
# names the table and the two sets again, as the loads that make them write them (an `add` of what is
# there changes nothing), so that it stands on its own, as `--check` hands each load to `nft -c` alone.
if [ "$CLOCK_USED" = resolved ]; then
	nft -f - <<EOF || echo "tvgw: the clock port's resolved rule not loaded; NTP stays open to any server" >&2
add table inet tvgw_gate
add set inet tvgw_gate resolved4 { type ipv4_addr; flags timeout; size 65536; }
add set inet tvgw_gate resolved4_inpath { type ipv4_addr; flags timeout; size 65536; }
add set inet tvgw_gate ntp_ok4 { type ipv4_addr; flags dynamic, timeout; timeout 10d; size 1024; }
add chain inet tvgw_gate clock { type filter hook forward priority filter - 3; policy accept; }
flush chain inet tvgw_gate clock
add rule inet tvgw_gate clock iifname "$TV_IF" ip saddr $TV_NET udp dport 123 ip daddr @resolved4 update @ntp_ok4 { ip daddr }
add rule inet tvgw_gate clock iifname "$TV_IF" ip saddr $TV_NET udp dport 123 ip daddr @resolved4_inpath update @ntp_ok4 { ip daddr }
add rule inet tvgw_gate clock iifname "$TV_IF" ip saddr $TV_NET udp dport 123 ip daddr @ntp_ok4 update @ntp_ok4 { ip daddr }
add rule inet tvgw_gate clock iifname "$TV_IF" ip saddr $TV_NET udp dport 123 ip daddr != @ntp_ok4 ip daddr != @resolved4 ip daddr != @resolved4_inpath limit rate 6/minute log prefix "tvgw-ntp: "
add rule inet tvgw_gate clock iifname "$TV_IF" ip saddr $TV_NET udp dport 123 ip daddr != @ntp_ok4 ip daddr != @resolved4 ip daddr != @resolved4_inpath counter reject comment "clock port: only to an address a lookup returned"
EOF
fi
# ---- (inpath) end ----
