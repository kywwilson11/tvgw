# The AppArmor lines

Ubuntu confines `/usr/bin/tshark` with a profile that reads nothing under `/var/lib`, so the hourly job could read no capture. The profile takes a site's additions from `/etc/apparmor.d/local/tshark`. Why is [design decision 152](../../docs/history/design-decisions-149-166.md#152-where-apparmor-confines-tshark-the-installer-adds-the-two-lines-that-let-it-read-the-captures).

## Files

| File | What it is | Installed as |
|---|---|---|
| `tshark.local` | A marked block with two read rules, with `@PCAP_DIR@` for the capture directory. | That block in `/etc/apparmor.d/local/tshark`, only where `/etc/apparmor.d/tshark` exists |

## How it is applied

`tshark_apparmor` in `install.sh` replaces the block and no other line, and loads the profile again only when the file changed, AppArmor is on and the profile is not disabled. The package's `postrm` takes the block out. `tests/unit/test_apparmor.py` runs both on fixtures. The container workflow gives its runner the same block.

## Checking it

On the gateway:

```sh
cat /etc/apparmor.d/local/tshark
sudo grep '^tshark ' /sys/kernel/security/apparmor/profiles
```
