# How tvgw works, in pictures

tvgw puts the TV on a network of its own behind the gateway, filters the names it looks up and records what it does, and [the architecture](architecture.md) explains each part.

## How it fits together

The TV is cabled to the gateway's `eth0` and gets a fixed address from dnsmasq (`TV_IP` and `GW_IP` in [the settings file](../reference/settings.md)). Every packet it sends meets the firewall, table `inet tvgw`, and after it the guard, `inet tvgw_guard`, which can only narrow what the firewall allows ([the firewall](../../deploy/nftables/README.md)).

DNS goes to AdGuard Home, which answers the names of LG's file service with the gateway's address (`GW_IP`), so the TV's requests to that service reach the nginx URL filter on the gateway, and the rest leaves through `WAN_IF` to the home router (`UPLINK=direct`, [design decision 1](../history/design-decisions-1-95.md#1-the-tv-uses-the-direct-uplink-not-the-vpn)). Nothing from the TV reaches the home LAN.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../diagrams/fig-1-gateway.dark.png">
  <img alt="Inside your home, the smart TV's only cable runs to a small computer with two network connections, the gateway. Known advertising, tracking and fingerprinting services are stopped at the gateway, and nothing from the TV reaches your phones or laptops. The rest goes out through your router to the internet. A card shows 65 measured days of the project's LG CX: every one of its 193,452 lookups of known tracking services was refused." src="../diagrams/fig-1-gateway.light.png" width="960">
</picture>

*The TV's only way out is the gateway, which stops what it should, keeps the TV away from your other devices, and writes a brief every day.*

AdGuard Home forwards the lookups it allows to its DoH upstreams as the gateway's own traffic, which takes the VPN tunnel when one runs: the `VPN_IF` setting names it, and its default, `auto`, finds `tun0`, else `wgpia0` (PIA's OpenVPN and WireGuard interfaces). nginx proxies the downloads it allows.

`tvgw-pcap` and `tvgw-flowlog` record the TV's traffic, and the hourly ingest loads their files and AdGuard's query log into the store, `tvgw.db`.

`tvgw analyst` builds its evidence pack from the store and sends it to the Anthropic API only when the key file exists. A block it proposes takes effect with `ANALYST_APPLY=auto`, a new gateway's value, once the gateway's own checks and a second model let it through; with `off` nothing it proposes is applied ([the gateway's own blocks](analyst-and-autonomy.md#the-gateways-own-blocks)).

`tvgw-verify` checks the gateway every 10 minutes, and `tvgw-heal` runs the gateway's own fix for a check that failed ([when a part fails](architecture.md#when-a-part-fails)). `tvgw-watch` takes back a block of the gateway's own when an app fails to start behind it ([the watch](analyst-and-autonomy.md#the-watch)).

`tvgw-doh-update` fetches the DoH resolver list from `DOH_LIST_URL` and reloads the `doh4` set. The owner's workstation deploys and pulls backups over ssh; no job of GitHub Actions runs on the gateway ([how a change reaches the gateway](../../deploy/README.md#how-a-change-reaches-the-gateway)).
