#!/bin/sh
# Install a built package on a clean system the way a user would, then check that what it carries runs
# there. release.yml runs it as root in Debian 13 and Ubuntu 24.04 containers on arm64 and amd64 before a
# release is published (docs/project/packaging.md#releases).
#   packaging/install-check.sh <path to tvgw_<version>-1_<arch>.deb>
# A container runs no systemd, so the package's postinst leaves the install for the first boot. The check
# then installs the package's wheelhouse with install.sh's own commands (offline, hash-checked, on this
# system's python3) into a scratch virtualenv, and runs tvgw and its imports from there.
# packaging/check-platform.sh --package runs it first and names the virtualenv in TVGW_CHECK_VENV, so its
# own checks run the same tvgw; without it the virtualenv is a fresh temporary directory.
set -eu

die() {
	printf 'install-check: %s\n' "$*" >&2
	exit 1
}

[ $# -eq 1 ] || die "usage: install-check.sh <path to tvgw_<version>-1_<arch>.deb>"
[ -f "$1" ] || die "no package at $1"
DEB=$(cd "$(dirname "$1")" && pwd)/${1##*/}
V=${DEB##*/tvgw_} V=${V%%-1_*}
ARCH=$(dpkg --print-architecture)
case $DEB in
*/tvgw_"$V"-1_"$ARCH".deb) ;;
*) die "$DEB is not a tvgw package for this computer's architecture ($ARCH)" ;;
esac
REPO=/usr/lib/tvgw
export DEBIAN_FRONTEND=noninteractive
apt_get() { apt-get -o DPkg::Lock::Timeout=300 -q "$@" </dev/null; }

# shellcheck source=/dev/null
echo "install-check: tvgw $V on $(. /etc/os-release && echo "$PRETTY_NAME"), $ARCH"
apt_get update
# dumpcap must stay usable by the capture user: answer No to capture by other users before apt asks
echo 'wireshark-common wireshark-common/install-setuid boolean false' | debconf-set-selections

# the AdGuard Home step is the one upgrade-check.sh reads too (packaging/adguard-home-step.sh)
# shellcheck source=packaging/adguard-home-step.sh
. "$(dirname "$0")/adguard-home-step.sh"

apt_get install -y "$DEB"
# shellcheck disable=SC2016 # ${db:Status-Status} is dpkg-query's field, not the shell's
[ "$(dpkg-query -W -f '${db:Status-Status}' tvgw)" = installed ] || die "dpkg does not have tvgw installed"

# the wheelhouse, exactly as install.sh installs it from the package
(cd "$REPO/wheels" && sha256sum --quiet --strict -c ../SHA256SUMS)
VENV=${TVGW_CHECK_VENV:-$(mktemp -d)/venv}
python3 -m venv "$VENV"
"$VENV"/bin/pip install -q --no-index --find-links "$REPO/wheels" --require-hashes -r "$REPO/requirements.lock"
"$VENV"/bin/pip install -q --no-index --no-deps --force-reinstall "$REPO"/wheels/tvgw-*.whl
have=$("$VENV"/bin/tvgw --version)
[ "$have" = "tvgw $V" ] || die "the package's tvgw says '$have', not 'tvgw $V'"
"$VENV"/bin/python -c 'import bscpylgtv, anthropic, yaml'
# the one-line installer ends with `exec tvgw setup`, which must find the installer the package carries
# (setup.INSTALLERS); 0.3.0's looked only beside a checkout and in the documented clone, and stopped there
found=$("$VENV"/bin/python -c 'from tvgw import setup; print(setup.find_installer() or "")')
[ "$found" = "$REPO/deploy/install.sh" ] || die "the package's tvgw setup finds its installer at '$found', not $REPO/deploy/install.sh"
echo "install-check: tvgw $V installs on $ARCH with $("$VENV"/bin/python -V), and its imports load"
