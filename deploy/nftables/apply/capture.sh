# Position-based capture of the TV's headers, CAPTURE_MODE=headers.
# Edit here, then run `make apply` (tools/assemble_apply.py) and commit both.

#@section settings
# ---- (capture) begin: CAPTURE_MODE, checked before anything is loaded (docs/how-it-works/capture.md) ----
: "${CAPTURE_MODE:=full}"
case "$CAPTURE_MODE" in
	full | headers) ;;
	*) echo "tvgw: CAPTURE_MODE must be full or headers" >&2; exit 1 ;;
esac
# ---- (capture) end ----

#@section load
# ---- (capture) begin: position-based capture, CAPTURE_MODE=headers (docs/how-it-works/capture.md) ----
# The first CAPTURE_PACKETS packets the TV sends on each connection go to NFLOG group CAPTURE_GROUP,
# where tvgw-pcap-headers.service (dumpcap -i nflog:7) writes them to the hourly pcaps; so does every
# packet to TCP port 80 after them, which the full capture keeps whole too. A handshake is kept
# whole however it is segmented, and the bytes kept per connection are bounded by the rule, not by a
# byte pattern. Its own table, loaded after the filter, like the gate: it holds one base chain with
# policy accept and no verdict, so it can never drop, accept or redirect a packet for the filter,
# and a failure to load it (nfnetlink_log missing, say) leaves the TV online and only warns. The
# chain hooks prerouting after conntrack (-200) has counted the packet and before the DNAT
# (dstnat - 10) and the rejects, so it sees what the TV sent, to where it sent it, attempts the
# filter refuses included: what tcpdump on eth0 saw. `ct original packets != 0` keeps a connection
# conntrack had no counters for (one older than nf_conntrack_acct=1) from matching every packet,
# since a missing counter reads 0. SNAPLEN covers a ClientHello that the NIC's receive offload
# merged from two or three segments into one packet; CAPTURE_GROUP must equal the unit's nflog:7.
# queue-threshold 1: nfnetlink_log otherwise batches up to 100 packets or 1 s before it sends them,
# and a SYN or a hello the reader stamps on receipt could then carry a time up to a second late,
# which moves it against the flow the ingest joins it to. Sent one at a time, each arrives at once.
CAPTURE_GROUP=7
CAPTURE_PACKETS=8
CAPTURE_SNAPLEN=4096
if [ "$CAPTURE_MODE" = headers ]; then
	load_table inet tvgw_capture <<EOF || echo "tvgw: capture table not loaded; tvgw-pcap-headers records nothing" >&2
table inet tvgw_capture
delete table inet tvgw_capture
table inet tvgw_capture {
	chain pre {
		type filter hook prerouting priority mangle - 5; policy accept;
		iifname "$TV_IF" ip saddr $TV_NET ip saddr != $TV_ADDR ct original packets != 0 ct original packets <= $CAPTURE_PACKETS counter log group $CAPTURE_GROUP snaplen $CAPTURE_SNAPLEN queue-threshold 1 comment "capture: the first packets of each TV connection"
		iifname "$TV_IF" ip saddr $TV_NET ip saddr != $TV_ADDR tcp dport 80 ct original packets > $CAPTURE_PACKETS counter log group $CAPTURE_GROUP queue-threshold 1 comment "capture: plain HTTP after them"
	}
}
EOF
else
	drop_table inet tvgw_capture # (inplace) the queue quieted first, where the table stands
fi
# ---- (capture) end ----
