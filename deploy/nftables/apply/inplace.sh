# A table that stands is changed in place, and no hook goes (design decision 110).
# Edit here, then run `make apply` (tools/assemble_apply.py) and commit both.

#@section quiet
# ---- (inplace) begin: only an apply that removes a hook quiets the queue, once (design decision 110) ----
# An apply that loads every table in place removes no hook, and the filler's queue rules stay live through
# it. quiet_queue is called before anything that removes one: a table remade or taken away, a chain of
# the in-path half deleted.
QUIET=no
quiet_queue() {
	[ "$QUIET" = no ] || return 0
	QUIET=yes
	# ---- (inpath) begin: the filler's queue, the one this script fills (design decision 64) ----
	inpath_drain || true
	# ---- (inpath) end ----
}
drop_table() { # $1 $2: a table this apply does not load. Where it stands it goes, the queue quieted first
	local tables
	if tables=$(nft list tables 2>/dev/null) && ! grep -qxF "table $1 $2" <<<"$tables"; then
		return 0 # not there: nothing to remove, and no reason to quiet the queue
	fi
	quiet_queue
	nft delete table "$1" "$2" 2>/dev/null || true
}
# ---- (inplace) end ----

#@section load
# ---- (inplace) begin: a table that stands is changed in place, and no hook goes (design decision 110) ----
# Four tables are each loaded by one text that begins `table T` and `delete table T`: the filter, its IPv6
# drop at the wire, and, where their settings ask for them, the tables of the headers capture and the
# name count. Deleting a table removes every hook it holds, and the kernel then drops
# what waits in every netfilter queue. So load_table changes a table that stands in place wherever that
# ends where a fresh load ends, object for object: one transaction empties each of its chains and
# declares them again with their rules, and no hook goes. That holds only when the table holds exactly
# what the load defines: the same chains, with their hooks, priorities and policies, and the same sets,
# with their properties and the addresses the apply puts in them. So each load leaves a record,
# LOADED.<family>-<table>: a hash of what the load defined (its text without its rules) and a hash of nft's listing of
# the table right after it, counters left out. A table is changed in place only when its record holds
# what this load defines and nft lists it as it listed it then: nothing was added to it, taken from it or
# changed in it since. Its sets then hold what the load would put in them, and the change in place does
# not touch them: it rests neither on how nft merges the intervals it adds with those it has read nor on
# how the kernel compares a set declared again. Otherwise the table is remade as before, the queue
# quieted first, and the apply says why. A table that is not there is made as rendered, which removes
# nothing. These four tables hold no set a daemon fills, only sets the apply fills: an address list that
# changed (the daily DoH list) changes what the load defines, and that apply remakes the table. The sets
# the daemons fill live in the gate's, the attention's and the NTP count's tables, which load with `add`
# statements and keep them, as before.
# (ledger) The record's third line is a hash of the load's whole text, which the change in place does not
# need: it says whether a load in place was the same as the last, so that an apply can say it changed
# nothing (design decision 136). The dispatcher reads the second line, so the lines keep their places.
# (cast) The one set a rule fills, the cast door's cast_peers in inet tvgw, is listed without its
# elements (cast_listing): its devices come and go with the traffic, and a change in place keeps them.
LOADED=/run/tvgw/loaded # files beside the apply's other records, root's alone
REMADE="" # (ledger) "; <table> (<why>)" for each table this apply remade
SAME=yes # (ledger) no once a table this apply loaded went in otherwise than in place with its record's text
load_text() { # $1: shape, body or flushes; $2 $3: the table; stdin: its load as rendered. Read by nesting:
	# the table's block holds chains and sets, a chain its `type` line and its rules, a set its properties
	# and its elements. shape: all but the rules, which is what the load defines; body: all but the sets
	# and the first two lines, which is the change in place; flushes: a flush of each chain
	awk -v want="$1" -v table="$2 $3" '
		{ line = $0; opens = gsub(/\{/, "{", line); closes = gsub(/\}/, "}", line); at = depth; depth += opens - closes }
		at == 1 && opens > closes { kind = $1 }
		{ command = $1 " " $2 }
		at == 0 { rule = ($1 == "insert" || command == "add rule"); ofset = (command == "add element" || command == "add set") }
		at == 1 { rule = 0; ofset = ($1 == "set") }
		at > 1 { rule = (kind == "chain" && $1 != "type"); ofset = (kind == "set") }
		want == "shape" && !rule && $0 !~ /^[ \t]*(#|$)/ { print }
		want == "body" && NR > 2 && !ofset { print }
		want == "flushes" && at == 1 && $1 == "chain" { print "flush chain " table " " $2 }
		want == "flushes" && at == 0 && command == "add chain" { print "flush chain " table " " $5 }'
}
loaded() { # $1 $2: the table just loaded; $3: the hash of what its load defined; $4: the hash of its whole
	# text. The record the next load reads. A load nft refused changed nothing, so the record before it
	# still says what the table holds
	local listed
	listed=$(cast_listing "$1" "$2" 2>/dev/null | digest) || return 0
	{ (umask 077; printf '%s\n%s\n%s\n' "$3" "$listed" "$4" >"$LOADED.$1-$2.tmp" && mv -f "$LOADED.$1-$2.tmp" "$LOADED.$1-$2"); } \
		2>/dev/null || true
}
load_table() { # $1 $2: the table; stdin: its load as rendered, `table T` and `delete table T` first. Status
	# 1 when nft refused it. Under --check the load as rendered is what nft -c judges, whatever stands
	local family=$1 table=$2 text shape whole tables listed was_shape="" was_listed="" was_whole="" why=""
	text=$(cat && echo .)
	text=${text%.}
	if [ "$CHECK_ONLY" = yes ]; then
		nft -f - < <(printf '%s' "$text")
		return
	fi
	shape=$(load_text shape "$family" "$table" <<<"$text" | digest)
	whole=$(printf '%s' "$text" | digest)
	# an older version's record has two lines: its third reads empty, and no load's hash is empty
	{ read -r was_shape && read -r was_listed && read -r was_whole; } 2>/dev/null <"$LOADED.$family-$table" || true
	if ! tables=$(nft list tables 2>/dev/null); then
		why="the tables could not be listed"
	elif ! grep -qxF "table $family $table" <<<"$tables"; then
		: # not there: made as rendered, which removes nothing
	elif [ -z "$was_shape" ]; then
		why="no record of its last load"
	elif [ "$was_shape" != "$shape" ]; then
		why="this load defines other chains, sets or addresses"
	elif ! listed=$(cast_listing "$family" "$table" 2>/dev/null | digest); then
		why="it could not be listed"
	elif [ "$listed" != "$was_listed" ]; then
		why="it was changed after its last load"
	elif nft -f - < <(load_text flushes "$family" "$table" <<<"$text"; load_text body "$family" "$table" <<<"$text"); then
		[ "$was_whole" = "$whole" ] || SAME=no
		loaded "$family" "$table" "$shape" "$whole"
		return 0
	else
		why="nft refused the change in place"
	fi
	if [ -n "$why" ]; then
		REMADE+="; $family $table ($why)"
		quiet_queue # the remake deletes the table, and every hook in it
	fi
	SAME=no # made, remade or refused: not the same as the last load
	nft -f - < <(printf '%s' "$text") || return 1
	loaded "$family" "$table" "$shape" "$whole"
}
# ---- (inplace) end ----
