# What the gateway does by itself

You can see here what the gateway changes without asking you, how it undoes a mistake, and how to switch each part off. It is for anyone who set the gateway up once and wants to leave it alone.

## The rule

The gateway checks each change before it makes it, watches it afterwards, and takes it back by itself when it breaks something. It tells you afterwards. None of this waits for you.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../diagrams/fig-25-by-itself.dark.png">
  <img alt="A loop of four steps that every change the gateway makes by itself goes through: it is checked before, done, watched after, and taken back when it breaks something. Updates, the gateway's own fixes, blocking a tracker, repairing an app and closing unused ports all go round it." src="../diagrams/fig-25-by-itself.light.png" width="960">
</picture>

*Every change the gateway makes by itself is checked before, watched after, and taken back when it breaks something.*

Updates of the computer's own system are the exception. Once installed, they stay. Only new firmware can go back, when the gateway cannot reach your router after the restart.

## What it does

The last column says where you read about it. Status is the command `tvgw status`, and phone is the [page on your phone](daily-brief.md#read-it-on-your-phone).

| What it does | What it checks first | How it is taken back | Where it tells you |
|---|---|---|---|
| Installs its own updates at night | Nobody is watching the TV, and each download is the one its maker published | A new filter or tvgw that breaks a check makes way for the version before | Brief, status, phone |
| Fixes a check that failed | The check still fails when asked again | It puts back what tvgw had set up. A firewall change that breaks its own test is undone | Status, phone |
| Blocks a tracker the analyst found, once you add the analyst's key | The TV gets next to nothing from the name, nothing your apps need is under it, and a second model agrees | When an app fails to start behind it, and then for good | Brief, status, phone |
| Lets through one name that kept an app from starting | The app worked before, and only a shared blocklist refuses the name | When the app still fails, or nobody opens it for two weeks | Brief, status, phone |
| Closes the TV's unusual ports, and its clock port, after two weeks without use | The TV is quiet, and the gateway's own test passes | When that test then fails, or an app later fails to start behind a closed port | Status, phone. The brief too, when an app failed |
| Closes the gateway computer to your home network after two weeks, all but ssh and what was used | ssh stays open | When ssh cannot get in and building it again does not help | Status, phone. Status and the brief name a program it refused |
| Rejoins your Wi-Fi when your router stops answering | The router is silent or gives no address, and the last try is over an hour old | Nothing to take back: it is the same Wi-Fi | Status, phone |

A security update waits only a few days for a quiet night. After that the gateway installs it in the same hours, even while the TV is on.

## What it needs in order to act

Three of these need a TV that tells the gateway which app is in front: blocking a tracker, letting a name through, and closing the TV's ports. That is how the gateway sees an app fail, so without it the gateway could not take the change back. Today that means an LG TV you have paired.

On a Samsung, a Roku, a Vizio or a TV without a profile of its own, the gateway does none of the three. You can still do each by hand: [block or unblock something](blocking.md) has the steps.

The rest does not depend on the TV. The Wi-Fi row is for a gateway on Wi-Fi, not on a cable. The home network row needs the usual ssh server on the gateway. New versions of tvgw install themselves only where tvgw came from the package.

Even on a paired LG TV, the gateway cannot see a fault inside an app that did open, such as a missing picture. Then start with [if an app stopped working](troubleshooting.md#if-an-app-stopped-working).

## How you hear about it

- **The brief** tells you about yesterday, with the names blocked or let through and the updates installed ([your daily check](daily-brief.md#your-daily-check)).
- **`tvgw status`** lists what changed since you last looked ([between briefs](daily-brief.md#between-briefs)).
- **The page on your phone** shows the same list without a terminal, once you switch the page on ([read it on your phone](daily-brief.md#read-it-on-your-phone)).

The gateway sends no alert. When it could not fix something, `tvgw status` says that it needs you.

## Switching one off

You can switch one part off and keep the rest. Most are one line in the settings file, which the linked section names.

- **Updates:** [change what it installs](maintenance.md#change-what-it-installs).
- **Its own fixes:** run `sudo systemctl disable --now tvgw-heal.path` on the gateway. Every failed check then waits for you, also one that says ssh is shut out ([what it fixes](../reference/verify-checks.md#what-the-gateway-fixes-itself)).
- **Blocking trackers:** [have proposals only](analyst.md#have-proposals-only).
- **Letting names through:** [names the gateway allowed by itself](blocking.md#names-the-gateway-allowed-by-itself).
- **Closing unusual ports:** [decide it yourself](blocking.md#decide-it-yourself). To open closed ports for 30 days, run `sudo tvgw ports --open`.
- **Closing the clock port:** it has a line of its own ([close the clock port](blocking.md#clock-port)).
- **Closing the computer to your home network:** [take it down](home-side-wall.md#take-it-down). To open it for 30 days, run `sudo tvgw home off`.
- **Rejoining your Wi-Fi:** one line, in [the settings](../reference/settings.md#every-key).

## An older gateway

A gateway set up before 0.10.0 does less by itself, and an upgrade does not change that. To hand it the rest, run this once on the gateway, while nobody is watching the TV:

```sh
sudo tvgw setup --automatic
```

It lists what the gateway will do from now on, and asks once. When all is well, it ends with `Done. All <N> checks passed.` What it hands over is in [hand over an older gateway](maintenance.md#hand-over-an-older-gateway).
