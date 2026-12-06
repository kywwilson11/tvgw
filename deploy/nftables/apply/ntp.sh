# The clock servers the TV sends NTP to, counted by address (design decision 17).
# Edit here, then run `make apply` (tools/assemble_apply.py) and commit both.

#@section load
# ---- (ntp) begin: the clock servers the TV sends NTP to, counted by address (design decision 17, its
# note of 2026-11-05). UDP 123 is open to any address by design; this table counts each address the TV
# sends a request to and refuses nothing. Its own table, after every forward chain that can refuse
# (inet tvgw at filter - 10, the guard at filter + 10), so it counts what left. Written with `add`
# statements, as the gate is, so a re-apply keeps the addresses and their counts; only the chain is
# flushed and its rule written again, which zeroes the rule's own total, and counters() lists the table
# either side of the reload so that costs nothing. The set is dynamic with a counter per element:
# `update` adds an address at its first request and starts its NTP_TIMEOUT again at each one, so an
# address leaves 10 days after its last request, longer than any poll period a TV is known to use (a
# day's timeout made a TV that syncs once a day a new element every day), and the set never holds more
# than NTP_SIZE. On a full set the update adds nothing and the rule ends there; the packet goes on, as
# it does when the table is missing. The kernel never changes an existing set's size or timeout, and an
# `add set` that differs from the set there fails the whole batch at every apply: so a set this script
# did not write as it writes it now (an older build's, or one made by hand) is found by its terse
# listing first, and the table is deleted and made again, its counts starting from zero. `tvgw verify
# --record` stores the rule's total and what the set holds (queries.NTP_RULE, NTP_SET_ROW, NTP_SERIES);
# a failure to load the table only warns.
ntp_load
# ---- (ntp) end ----
