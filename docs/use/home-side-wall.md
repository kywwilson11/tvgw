# Close the gateway to your home network

This page shows how to close the gateway computer to the rest of your home network, all but ssh and what you choose. It is for an owner who runs other programs on that computer, or who wants fewer ways in. It also says how to get back in if something goes wrong.

## What it is for

Without this wall, every device on your home network can reach every program on the gateway computer. A device there that someone else controls, such as a cheap camera, could try each of them. The home-side wall lets your home network reach only ssh and what you list, and refuses the rest.

There are two ways to put it up. A new gateway does it after two weeks, as one part of [what the gateway does by itself](by-itself.md). You can also do it yourself.

## What stays reachable

- ssh, on every port the ssh server listens on.
- The page on your phone, when you switched it on for your home network.
- Casting's announcements, when you switched casting on.
- The ports you list for your other programs, such as a file share or a remote desktop.
- Your home router still gives the gateway its address, and the gateway still answers a ping.
- The TV's side is not touched. The TV gets its address and its lookups as before.

Everything else from your home network is refused.

## Let the gateway put it up

A new gateway does this by itself. On one set up before version 0.10.0, `sudo tvgw setup --automatic` switches it on, with the other things a new gateway does. For this one alone, set it in the settings file and run the installer:

```sh
sudoedit /etc/tvgw/tvgw.conf              # set HOME_WALL=auto
sudo /opt/tvgw/src/deploy/install.sh      # from the package: sudo /usr/lib/tvgw/deploy/install.sh
```

For two weeks it refuses nothing, and notes which ports your home network asks for. Then it closes everything else, at night. These stay open:

- ssh, always.
- Each program that somebody at home used in those weeks, also when it changes its port.
- Everything in the list above.

It notes the port and the program, and never which device asked. In the first two weeks, this computer is as open as it was.

### What you see

- `sudo tvgw home` says where the wall stands and what it keeps open.
- When a device at home tries to reach a program the wall keeps shut, `tvgw status` and the brief name that program, and the command that opens it. They say so once. They say it again only if it happens after a week in which you did nothing.
- The gateway's own programs, such as its filter, stay shut without a word.

### How it keeps you from being locked out

Every 10 minutes the gateway checks that the wall lets in ssh and the programs your home uses. If you move ssh to another port, or a program restarts on another one, the gateway builds the wall again. That may take 10 minutes, and until then the new port is shut.

If the wall cannot let ssh in, the gateway takes it down by itself and leaves it down for 30 days. It does the same when building it again does not help. The wall needs the usual ssh server, sshd. On a computer without it, the wall never goes up.

Some computers cannot tell programs apart. There, a program that changes its port is reachable about 10 minutes later. One that does so all day brings the wall down. `sudo tvgw home` says whether yours is such a computer.

### The three commands

On the gateway:

```sh
sudo tvgw home                   # where the wall stands, and what it keeps open
sudo tvgw home open <program>    # open one program for good: its name as the brief prints it, or tcp:<port>
sudo tvgw home off               # open everything for 30 days
```

With ssh closed to you, run them at the gateway's own keyboard.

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
- It is up only when you put it up, or when the gateway does after its two weeks. The [settings reference](../reference/settings.md) lists both settings.
