# Casting from your phone

Out of the box, nothing on your home network can reach the TV, so a phone cannot cast to it. One setting changes that for AirPlay, from a phone, a tablet or a computer that offers it. You can see here what to set, what you will see, what it costs, and how to switch it off again ([design decision 126](../design-decisions.md#126-a-phone-on-the-home-network-may-cast-to-the-tv-through-the-gateways-own-address-with-castairplay)).

## Switch it on

It needs the TV's address in the settings file (the setup writes it), the uplink to be your home network (`UPLINK=direct`, the default), and avahi-daemon, which announces the TV on your home network:

```sh
sudo apt install avahi-daemon
sudoedit /etc/tvgw/tvgw.conf        # set CAST=airplay
sudo /usr/lib/tvgw/deploy/install.sh
```

The installer refuses the setting, and says why, when one of the three is missing, or when another program on the gateway already uses port 7000.

## What you will see

- The TV appears in your phone's AirPlay list under its own name, within a minute. `sudo tvgw cast` says what your home network sees.
- The first time a phone casts, the TV shows a code, and you type it on the phone. That code is the lock: any device on your home network can ask to cast.
- Mirroring the phone's screen, and a photo or a video from its library, play as they would on a TV on your home network. A phone tries the gateway's IPv6 address first, so the first picture can take about a second longer.

If the TV is not in the list, switch the TV on and run `sudo tvgw cast --refresh`. It says whether the TV answered, and the TV's AirPlay must be on in its own settings.

## What it costs

- A device on your home network can reach the TV's AirPlay port at any time, and its other ports while it casts.
- While a device casts, the TV may send it UDP, and only UDP, for as long as it holds its connection and a minute after. The TV learns that device's address and whatever the device tells it.
- The gateway's record keeps no connection to a casting device, but the capture's files hold the TV's timing packets to it, with its address, until they age out.

Google Cast, Miracast and phone remote apps still do not work.

## Switch it off

Set `CAST=off`, or remove the line, and run the installer again. The rules and the announcement go at once; one empty set stays in the second firewall until the next restart, and holds nothing.
