#!/bin/sh
# AdGuard Home first, for the checks that install a tvgw package in a clean container: install-check.sh and
# upgrade-check.sh read this file with `.` and share the one block. It needs die, apt_get and ARCH from the
# script that reads it, and leaves AdGuard Home in /opt/AdGuardHome.
# ---- AdGuard Home first: the package's preinst refuses a system without it at the floor (design
# decision 25). The release tvgw pins, which the preinst's own hint tells a user to install, checked
# against the hash its checksums.txt published (aghinstall.PIN's two); tests/unit/test_release_publish.py
# keeps the version equal to the pin and at or above install.sh's AGH_MIN ----
AGH_VERSION=1.0.1
case $ARCH in
arm64) AGH_SHA256=65f64d207757b6335a79cae2c4de5576c61d42baefd09486dab4df8102ffd34e ;;
amd64) AGH_SHA256=5e5fefff5b3126b38d5669d8a3b60b3f65d5ad94ba7464f84dd9737d8c3cc2f4 ;;
*) die "no AdGuard Home hash for $ARCH" ;;
esac
apt_get install -y --no-install-recommends ca-certificates curl
AGH_TAR=$(mktemp)
curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$AGH_TAR" \
	"https://github.com/AdguardTeam/AdGuardHome/releases/download/v$AGH_VERSION/AdGuardHome_linux_$ARCH.tar.gz"
echo "$AGH_SHA256  $AGH_TAR" | sha256sum -c -
tar -xzf "$AGH_TAR" -C /opt
rm -f "$AGH_TAR"
/opt/AdGuardHome/AdGuardHome --version
# ---- end AdGuard Home ----
