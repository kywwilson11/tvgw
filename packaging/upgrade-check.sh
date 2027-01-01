#!/bin/sh
# Upgrade each published release to a built package in a clean container, over a store and a settings file
# that release itself made, and check that no upgrade lost anything (docs/project/packaging.md#the-upgrade-check).
# ci.yml runs it on the amd64 package a pull request builds, and release.yml before a release is published.
#   packaging/upgrade-check.sh <path to tvgw_<version>-1_<arch>.deb>
# Run as root in a throwaway Debian or Ubuntu container: it installs packages and writes /etc/tvgw and
# /var/lib/tvgw. It needs the network, for the old package and for AdGuard Home.
# Once for every release FROM lists for this architecture, oldest first, since an owner may go from any of
# them straight to the package; the first that fails stops the check and is named. Each run
#   1. purges the tvgw of the run before, then installs that release (its hash checked here) with apt, and
#      its tvgw into a virtualenv from its wheelhouse as install-check.sh does;
#   2. with that tvgw makes what an owner of it has: a settings file with every key it reads and the
#      switches of removed features set on, those it no longer reads too, as a file kept from before holds
#      them, and a store of its own layout, made by its own ingest from the logs in
#      packaging/upgrade-fixture/, one placeholder row in each table still empty and a row of each removed
#      count;
#   3. installs the package under test over it with apt (an upgrade), and its tvgw into a second virtualenv;
#   4. checks, in packaging/upgrade_check.py: the new tvgw loads the old settings file and `tvgw doctor`'s
#      retired notices name every setting an owner chose that it no longer reads, and no other; the store
#      opens at the new layout, intact; every table the new layout still has holds exactly the rows it held,
#      compared by content; from a layout below 20 exactly the six tables of the removed features are printed
#      as dropped, and fw_counters loses the removed counts' rows and no other (design decisions 147 and
#      148); any other table dropped, or one of the six kept, fails; a second open changes nothing; and two
#      read-only commands that need no kernel, `tvgw size` and `tvgw brief` for the fixture's day, run to the
#      end.
# A row is added to FROM at each release (docs/project/packaging.md#releases).
set -eu

# the published releases an upgrade starts from: version, architecture, and the SHA-256 of the package in that
# release's SHA256SUMS, oldest first. Every row of an architecture is a release this check upgrades from.
FROM='
0.8.0 arm64 8a686d84d142a221be2b011c57aca5b9691efd41bc554b82dcd02c5696de79e1
0.8.0 amd64 dda6e9df219a09fab846ed69669f31ce8f1372d8ccaefd0ab77aae3077b8ca8e
0.9.0 arm64 5d7bc5086a8751bc84bd08e0a8c3539eaf93417b084cefac41b1d82b237d94aa
0.9.0 amd64 7bc88b91dde8a1852f734420b02852bfbf003591a7f8089252507f63aad3f0c8
0.10.0 arm64 6ef87773459ba6445c985cbbc188fd941aec503d6cb395c0e7857439e29e4012
0.10.0 amd64 55d6604c098c4a63ea8bb4d375433f202ad60c47c039f129f3a7938807a1c1ec
'
RELEASES=https://github.com/kywwilson11/tvgw/releases/download
FIXTURE_DAY=2026-12-01 # the day of packaging/upgrade-fixture's logs

die() {
	printf 'upgrade-check: %s\n' "$*" >&2
	exit 1
}

[ $# -eq 1 ] || die "usage: upgrade-check.sh <path to tvgw_<version>-1_<arch>.deb>"
[ -f "$1" ] || die "no package at $1"
HERE=$(cd "$(dirname "$0")" && pwd)
DEB=$(cd "$(dirname "$1")" && pwd)/${1##*/}
V=${DEB##*/tvgw_} V=${V%%-1_*}
ARCH=$(dpkg --print-architecture)
case $DEB in
*/tvgw_"$V"-1_"$ARCH".deb) ;;
*) die "$DEB is not a tvgw package for this computer's architecture ($ARCH)" ;;
esac
PUBLISHED=$(echo "$FROM" | awk -v a="$ARCH" '$2 == a { print $1 ":" $3 }')
[ -n "$PUBLISHED" ] || die "no published release to upgrade from for $ARCH (FROM has none)"
# it writes /etc/tvgw and /var/lib/tvgw: only in a throwaway container, and never over a gateway's settings
# (the platform check, which release.yml runs first in the same container, leaves its own mark there)
[ "$(id -u)" = 0 ] || die "run it as root, in a throwaway container"
[ -e /.dockerenv ] || [ -e /run/.containerenv ] ||
	die "this is not a container: the check writes system files, so it runs only in a throwaway one"
[ ! -e /etc/tvgw ] || [ -e /etc/tvgw/.made-by-check-platform ] ||
	die "this computer has /etc/tvgw, a gateway's settings: the check would overwrite them, so it stops here"
REPO=/usr/lib/tvgw
export DEBIAN_FRONTEND=noninteractive
apt_get() { apt-get -o DPkg::Lock::Timeout=300 -q "$@" </dev/null; }

apt_get update
# dumpcap must stay usable by the capture user: answer No to capture by other users before apt asks
echo 'wireshark-common wireshark-common/install-setuid boolean false' | debconf-set-selections

# the AdGuard Home step is the one install-check.sh reads too (packaging/adguard-home-step.sh)
# shellcheck source=packaging/adguard-home-step.sh
. "$HERE/adguard-home-step.sh"

# the wheelhouse of the package installed now, as install.sh installs it, into the virtualenv $1
venv_from_package() {
	(cd "$REPO/wheels" && sha256sum --quiet --strict -c ../SHA256SUMS)
	python3 -m venv "$1"
	"$1"/bin/pip install -q --no-index --find-links "$REPO/wheels" --require-hashes -r "$REPO/requirements.lock"
	"$1"/bin/pip install -q --no-index --no-deps --force-reinstall "$REPO"/wheels/tvgw-*.whl
}

# ---- one upgrade, from the published release $1 (its package's SHA-256 is $2) to the package under test ----
upgrade_from() {
	OLD=$1 OLD_SHA256=$2
	# shellcheck source=/dev/null
	echo "upgrade-check: tvgw $OLD to $V on $(. /etc/os-release && echo "$PRETTY_NAME"), $ARCH"
	# the platform check leaves its package installed, and so does the run before: the old release goes
	# onto a system without tvgw, and purge keeps the store, which this run makes anew
	if dpkg-query -W tvgw >/dev/null 2>&1; then
		apt_get purge -y tvgw
		rm -f /var/lib/tvgw/tvgw.db /var/lib/tvgw/tvgw.db-journal
	fi
	WORK=$(mktemp -d)
	chmod 755 "$WORK" # apt reads the packages as its own user

	# ---- the old tvgw ----
	curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$WORK/old.deb" "$RELEASES/v$OLD/tvgw_$OLD-1_$ARCH.deb"
	echo "$OLD_SHA256  $WORK/old.deb" | sha256sum -c -
	apt_get install -y "$WORK/old.deb"
	venv_from_package "$WORK/old-venv"
	have=$("$WORK"/old-venv/bin/tvgw --version)
	[ "$have" = "tvgw $OLD" ] || die "the old package's tvgw says '$have', not 'tvgw $OLD'"

	# ---- what an owner of the old tvgw has: its settings file and its store ----
	"$WORK"/old-venv/bin/python "$HERE/upgrade_check.py" conf "$WORK"
	mkdir -p /etc/tvgw /var/lib/tvgw
	cp "$WORK/tvgw.conf" /etc/tvgw/tvgw.conf
	"$WORK"/old-venv/bin/python "$HERE/upgrade_check.py" store "$WORK" "$HERE/upgrade-fixture"
	"$WORK"/old-venv/bin/tvgw --conf /etc/tvgw/tvgw.conf size >"$WORK/old-size.txt" ||
		die "the old tvgw cannot read its own store and settings file"
	python3 "$HERE/upgrade_check.py" dump /var/lib/tvgw/tvgw.db "$WORK/before.json"

	# ---- the upgrade; --reinstall because a branch whose version is not yet raised builds the release's own
	# version, which apt would otherwise call already installed and leave as it is ----
	apt_get install -y --reinstall "$DEB"
	# shellcheck disable=SC2016 # ${db:Status-Status} and ${Version} are dpkg-query's fields, not the shell's
	[ "$(dpkg-query -W -f '${db:Status-Status} ${Version}' tvgw)" = "installed $V-1" ] ||
		die "dpkg does not have tvgw $V-1 installed over $OLD"
	venv_from_package "$WORK/new-venv"
	have=$("$WORK"/new-venv/bin/tvgw --version)
	[ "$have" = "tvgw $V" ] || die "the package's tvgw says '$have', not 'tvgw $V'"

	# ---- what the new tvgw makes of them; every check runs, and the run fails at the end if one did ----
	FAILED=0
	"$WORK"/new-venv/bin/python "$HERE/upgrade_check.py" check "$WORK" || FAILED=1
	# read-only and kernel-free: `size` counts the store's rows, `brief` reads the fixture's day from it
	for command in "size" "brief $FIXTURE_DAY"; do
		# shellcheck disable=SC2086 # the command's words are split on purpose
		"$WORK"/new-venv/bin/tvgw --conf /etc/tvgw/tvgw.conf $command >"$WORK/command.txt" 2>&1 || {
			sed 's/^/upgrade-check: /' "$WORK/command.txt" >&2
			echo "upgrade-check: FAIL: tvgw $command stops on the upgraded store with the old settings file" >&2
			FAILED=1
		}
	done
	[ "$FAILED" = 0 ] || die "the upgrade from $OLD lost or broke something (above)"
	read -r KEPT DROPPED <"$WORK/counts"
	echo "upgrade-check: tvgw $OLD to $V on $ARCH: $KEPT tables kept with every row, $DROPPED dropped, the old settings file loads"
}

# ---- every published release of this architecture, oldest first ----
# a command that fails under `set -e` stops the script inside a run: say which release it started from
trap '[ $? = 0 ] || echo "upgrade-check: FAIL: the upgrade from $OLD stopped the check (above)" >&2' EXIT
for release in $PUBLISHED; do
	upgrade_from "${release%:*}" "${release#*:}"
done
