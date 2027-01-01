# Close the gateway to your home network

This page shows how to close the gateway computer to the rest of your home network, all but ssh and what you choose. It is for an owner who runs other programs on that computer, or who wants fewer ways in. It also says how to get back in if something goes wrong.

## What it is for

Out of the box, every device on your home network can reach every program on the gateway computer. A device there that someone else controls, such as a cheap camera, could try each of them. The home-side wall lets your home network reach only ssh and what you list, and refuses the rest.

There are two ways to put it up. You can let the gateway do it, or do it yourself.

## What stays reachable

- ssh, on every port the ssh server listens on.
- The page on your phone, when you switched it on for your home network.
- Casting's announcements, when you switched casting on.
- The ports you list for your other programs, such as a file share or a remote desktop.
- Your home router still gives the gateway its address, and the gateway still answers a ping.
- The TV's side is not touched. The TV gets its address and its lookups as before.

Everything else from your home network is refused.

## Let the gateway put it up

The gateway can find out by itself which of its programs your home uses. Set this in the settings file, and run the installer:

```sh
sudoedit /etc/tvgw/tvgw.conf              # set HOME_WALL=auto
sudo /opt/tvgw/src/deploy/install.sh      # from the package: sudo /usr/lib/tvgw/deploy/install.sh
```

For two weeks it refuses nothing, and notes which ports your home network asks for. Then it closes everything else, at night. These stay open:

- ssh, always.
- Each program that somebody at home used in those weeks, also when it changes its port. Some computers cannot tell programs apart. There, a program that changed its port is reachable again after the next night.
- Everything in the list above.

It notes the port and the program, and never which device asked. `sudo tvgw home` says where the wall stands and what it keeps open.

Know this before you choose it:

- In the first two weeks, this computer is as open as it was.
- A program nobody used in those weeks is closed afterwards, and nothing tells you yet. To open one, list its port in the settings file, as in step 1 below, and run the installer.
- A program that is restarted and takes another port is reachable again after the next night.
- If you change the port of ssh, the new one may stay closed until the next night. Restarting the gateway opens it too.

If the wall is in your way, `sudo tvgw home off` opens it for 30 days. With ssh closed to you, run that at the gateway's own keyboard.

## Put it up yourself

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

A wall the gateway put up then stays down for 30 days. To keep it off, switch it off in the settings file and run the installer again:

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
- It is never on unless you switch it on or leave it to the gateway. The [settings reference](../reference/settings.md) lists both settings.
