# Casting from your phone

Out of the box, nothing on your home network can reach the TV. So a phone cannot cast to it. One setting changes that for AirPlay, from a phone, a tablet or a computer that offers it. This page says what to set, what you will see, what it costs, and how to switch it off.

## Switch it on

Casting needs three things. The settings file must name the TV's address, which the setup writes. The TV's traffic must go straight out, not through a VPN, which is the default. And the gateway needs avahi-daemon, which announces the TV on your home network.

```sh
sudo apt install avahi-daemon
sudoedit /etc/tvgw/tvgw.conf              # set CAST=airplay
sudo /opt/tvgw/src/deploy/install.sh      # from the package: sudo /usr/lib/tvgw/deploy/install.sh
```

The installer says why when it refuses. It refuses when one of the three is missing. It also refuses when another program on the gateway already uses port 7000.

## What you will see

- The TV appears in your phone's AirPlay list under its own name, within a minute.
- `sudo tvgw cast` says what your home network sees.
- The first time a phone casts, the TV shows a code, and you type it on the phone. That code is the lock: any device on your home network can ask to cast.
- Mirroring the phone's screen works. So does a photo or a video from its library.
- A phone tries the gateway's IPv6 address first, so the first picture can take a second longer.

If the TV is not in the list, switch the TV on and run `sudo tvgw cast --refresh`. It says whether the TV answered. The TV's own AirPlay setting must be on too.

## What it costs

- A device on your home network can reach the TV's AirPlay port at any time. While it casts, it can reach the TV's other ports too.
- While a device casts, the TV may send it UDP, and only UDP. That lasts while the device holds its connection, and a minute after.
- The TV learns that device's address and whatever the device tells it.
- The gateway's record keeps no connection to a casting device. The capture's files do hold the TV's timing packets to it, with its address, until they age out.

Google Cast, Miracast and phone remote apps still do not work.

## Switch it off

Remove the line, or set it to off, and run the installer again:

```sh
sudoedit /etc/tvgw/tvgw.conf              # set CAST=off
sudo /opt/tvgw/src/deploy/install.sh      # from the package: sudo /usr/lib/tvgw/deploy/install.sh
```

The rules and the announcement go at once. One empty list stays in the gateway's firewall until the next restart, and it holds nothing.
