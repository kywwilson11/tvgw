# The computer the install page starts from (docs/install/README.md): Debian 13 after its first boot, with a
# login user who may use sudo, and nothing of tvgw's or of what tvgw needs. test_container_setup.py types
# the page's commands into it. Built by tests/container/conftest.py from the same folder as Dockerfile.
#
# debian:13 by the digest Dockerfile names (tests/unit/test_container_harness.py keeps the two equal).
FROM debian:13@sha256:2dc419c6d7fe3dad0a2f9fd469c34cc90b0f9ba642d8fde837fe3d7d34a0e7f1

ENV container=docker LANG=C.UTF-8
# What Debian's own installer always puts on a computer (the packages of priority `important` and above),
# then what Raspberry Pi OS Lite adds that the page counts on: NetworkManager, sudo, curl, ssh and the
# `.local` name. Last, the tests' own tools: busybox (the TV's DHCP client), rsync (the copy of the checkout,
# in place of the source install's `git clone`) and python3 (guest/enter.py), without its venv and yaml
# modules, which an install brings itself.
RUN apt-get update \
	&& DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
		'?priority(important)' systemd-sysv udev dbus network-manager sudo ca-certificates curl \
		openssh-server avahi-daemon \
		busybox rsync python3 \
	&& rm -rf /var/lib/apt/lists/* /usr/sbin/policy-rc.d \
	&& useradd --create-home --shell /bin/bash --groups sudo,adm owner \
	&& echo 'owner ALL=(ALL) NOPASSWD: ALL' >/etc/sudoers.d/010_owner
# not image/etc/dnsmasq.d: each install deals with the system's own dnsmasq itself
COPY image/etc/sysctl.d/ /etc/sysctl.d/
COPY image/etc/NetworkManager/ /etc/NetworkManager/
COPY bare/ /
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
