# Close the gateway to your home network

This page shows how to close the gateway computer to the rest of your home network, all but ssh and what you choose. It is for an owner who runs other programs on that computer, or who wants fewer ways in. It also says how to get back in if something goes wrong.

## What it is for

Out of the box, every device on your home network can reach every program on the gateway computer. A device there that someone else controls, such as a cheap camera, could try each of them. The home-side wall lets your home network reach only ssh and what you list, and refuses the rest.

## What stays reachable

- ssh, on every port the ssh server listens on.
- The page on your phone, when you switched it on for your home network.
- Casting's announcements, when you switched casting on.
- The ports you list for your other programs, such as a file share or a remote desktop.
- Your home router still gives the gateway its address, and the gateway still answers a ping.
- The TV's side is not touched. The TV gets its address and its lookups as before.

Everything else from your home network is refused.

## Put it up

1. Open the settings file. List your other programs' ports, then switch the wall on:

    ```sh
    sudoedit /etc/tvgw/tvgw.conf   # HOME_PORTS="tcp:445" for a file share, for example; then HOME_WALL=on
    ```

2. Run the installer. It writes the wall and loads nothing yet:

    ```sh
    sudo /opt/tvgw/src/deploy/install.sh      # from the package: sudo /usr/lib/tvgw/deploy/install.sh
    ```

3. Run `sudo tvgw home try`. It first names each program on your home network that the wall will shut out, with its port. Then it puts the wall up for three minutes and says when it comes down.
4. Keep that connection open. From another device on your home network, open a new ssh connection to the gateway.
5. In the new connection, run `sudo tvgw home confirm`. The wall stays up, and comes back at every start.

The new connection must come from another device. A connection from the gateway itself arrives through the computer's own loopback, which the wall always lets in. So it proves nothing about your home network. The gateway cannot see where a connection came from once you use sudo, so that part is up to you.

If `try` names a program you need, add its port to the settings file. Then run the installer and `sudo tvgw home try` again. Run `sudo tvgw home` at any time to see where the wall stands and what it shuts out.

## If you cannot get in

Wait. The wall comes down by itself three minutes after the try, at the time `try` printed. Restarting the gateway also ends a try. Then sign in as before, fix what was missing, and try again.

Once confirmed, the wall comes back at every start only while its rules are the ones you confirmed. When a setting changes them, the installer says so, and nothing new is loaded until you try and confirm again. `sudo tvgw verify` warns when the wall is not as the settings file asks.

## Take it down

This takes it down at once:

```sh
sudo tvgw home off
```

To keep it off, switch it off in the settings file and run the installer again:

```sh
sudoedit /etc/tvgw/tvgw.conf              # set HOME_WALL=off
sudo /opt/tvgw/src/deploy/install.sh      # from the package: sudo /usr/lib/tvgw/deploy/install.sh
```

Removing tvgw also takes the wall down.

## What it does not do

- It does not filter what the gateway sends out, or what it passes on for the TV.
- It changes nothing on the TV's side.
- Any device on your home network can still reach ssh, and the page when it is on. Keep a strong password or a key.
- A program you started by hand, rather than as a service, is shut out without being named.
- It does not choose which devices may connect. Every device on your home network is treated alike.
- It is never on unless you switch it on. The [settings reference](../reference/settings.md) lists both settings.
