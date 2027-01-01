# Block or unblock something

You can see here where the gateway's rules live, and how to find out why a name is blocked, block a name, unblock one, or get an app working again. A few commands on the gateway do it, with no copy of tvgw's code needed. The names your TV needs come first, because they must never be blocked.

## Names never to block

Every profile keeps a list of the names the TV needs to keep working. A block on one of them breaks the TV: its clock, its store or its updates. The profile check refuses any rule that covers one. A block the gateway added by itself is held to the same check.

On an LG TV, they include:

- LG's clock servers, `us.lgtvsdp.com`, and `us.nextlgsdp.com` on newer sets. Blocked, the TV's clock resets and every secure connection fails;
- the Content Store's feed `us.lgrecommends.lgappstv.com`, and its services `aic.service.lgtvcommon.com`;
- LG's file service, which a filter splits request by request instead of a block, so app downloads keep working.

Your TV's page lists every one, with the reason, under "What stays reachable on purpose" ([which TVs work](../tv/README.md)).

## Block a name

Use this when you want a name blocked that the blocklists let through.

On the gateway:

1. Find the name. `tvgw brief --full` lists what the TV asked for and what was blocked, and `tvgw host <name>` shows one name's history.
2. Run `sudo tvgw block <name>`. It blocks the name and every name under it. Add `--reason` with a few words to keep a note beside the rule.
3. Read the last lines it prints. They say that the filter took the rule, and how to undo it.

```sh
tvgw host ads.example                                   # what the TV did with this name
sudo tvgw block ads.example --reason "home-screen ads"  # block it and every name under it
```

The command refuses a block of anything the TV needs, and says which rule stopped it. That covers a name kept reachable on purpose and a name above one. It also covers the names the TV sets its clock from and the vendor file service the gateway filters. The whole of a site that mixes what the TV needs with what it reports is refused too: block single names under it instead.

The next brief's Rule changes section shows the new rule.

## Find out why a name is blocked

Use this when an app stops working and you want to know whether a name it needs is blocked, and by what. The gateway asks the filter itself, so the answer is the one the TV gets. That holds even for a name the TV has not asked for yet.

When you do not know the name, run `sudo tvgw refused` first, right after the app fails. It lists what the filter refused the TV just now, the likely cause first ([if an app stopped working](troubleshooting.md#if-an-app-stopped-working)).

On the gateway:

1. Run `sudo tvgw check <name>`.
2. Read the first line. It says whether the name is blocked or allowed for the TV.
3. If the name is blocked, run the command on the `Fix:` line.

```sh
sudo tvgw check ads.example      # blocked or allowed, by which rule, and the fix
```

A blocked name looks like this:

```text
ads.example is blocked for the TV.
  Rule: ||ads.example^, from the shared list HaGeZi Pro
  Kind: other services
  Kept reachable on purpose: no
  Through the URL filter: no
  Fix: sudo tvgw allow ads.example
```

### What each line says

The `Rule:` line says where the block comes from. It can be a shared blocklist by its name, your TV's profile, your own rules, or a rule the gateway added by itself. A `Company:` line follows `Kind:` when the gateway knows the company behind the name, as in `Company: LG Group`. `Kept reachable on purpose` says whether the TV needs the name to keep working. Such a name is never blocked. If one is, the `Fix:` line sends you to `sudo tvgw doctor` instead.

The gateway may not keep the filter's password. Then the command asks for it: the one you chose on the filter's first-run page. It uses the password for this one question and keeps it nowhere.

## Pause the blocklists for a few minutes

Use this when an app fails and `sudo tvgw refused` names nothing likely. `sudo tvgw pause` switches the shared blocklists off for 10 minutes, then brings them back on its own and names what they would have stopped. Your TV's own blocks, your rules and the firewall stay in force. The steps are in [pause the blocklists](troubleshooting.md#pause-the-blocklists-for-a-few-minutes).

## Unblock a name

Use this when an app stops working and a name it needs is blocked.

On the gateway:

1. Find the name, as above. A blocked name shows `state=BLOCKED` in `tvgw host <name>`, and `sudo tvgw check <name>` says what blocks it.
2. Run `sudo tvgw allow <name>`. It lets the name and every name under it through, whatever a blocklist says.
3. Wait a minute, then try the app again, as [after unblocking something](#after-unblocking-something) explains.

Success looks like this:

```text
tvgw allow: ads.example is allowed for the TV (in /etc/tvgw/local.rules); AdGuard Home re-applied
tvgw allow: to undo it: sudo tvgw unallow ads.example
```

Some names belong to a site the TV's profile files under tracking: viewing trackers, advertising, usage reporting or fingerprinting. An allow of one such name says what it unblocks and goes ahead. An allow of the whole site says what it would unblock and stops. Add `--force` only if you mean it.

An ordinary exception in a shared blocklist cannot unblock the viewing trackers or the maker's own advertising and reporting. Your allow still lets one through, and says so. Other trackers, such as other companies' audience measurement, a list can still let through; the full brief says when one does.

If the block was one the gateway added by itself, `sudo tvgw allow` takes that block out too. To take it out without letting the name through, see [taking a rule out](analyst.md#taking-a-rule-out).

## Your own rules

Your allows and blocks are kept on the gateway in one file, `/etc/tvgw/local.rules`. The file does not exist until your first allow or block. Upgrades leave it alone, and so does `tvgw forget`.

```sh
tvgw rules --local                 # your rules: when and why each was written, and what each did
sudo tvgw unallow ads.example      # take your own allow out again
sudo tvgw unblock ads.example      # take your own block out again
```

Your rules come after the profile's rules and before any rule the gateway added by itself. An allow beats every blocklist's block. An allow replaces your own block of the same name. A block replaces your own allow of it, and the gateway's.

When the filter's servers on the internet cannot be reached, the command prints `deferred: upstream down` and changes nothing. Run it again once lookups work.

### Read what each rule did

`tvgw rules --local` also counts what each of your rules did for the TV. The two count columns cover the last 7 days and the last 30 days. For a block, a count is the lookups the filter refused under it. For an allow, it is the lookups the filter let through under it.

`names` is how many different names those were in the 30 days. `last decided` is the last time the rule did anything, and `not seen` means never in the gateway's record. Add `--since 2d`, or another time, to count over one window of your own.

A block that refused nothing may still be worth keeping. A blocklist may refuse the same names first, and your block holds if the list drops them.

### When to remove an allow

An allow that let nothing through is a hole in the protection that no app uses. When an allow let nothing through for 30 days, the command names it, with the command that removes it:

```text
Your allow of api.example.net let nothing through in 30 days. If no app needs it any more, remove it: sudo tvgw unallow api.example.net
```

The weekly report names it too. The gateway never removes it for you, because only you know whether an app still needs it. Remove it when none of your apps does. If the TV sat unused for those weeks, use it for a while first. If an app stops working after you remove an allow, run `sudo tvgw allow <name>` again.

An allow younger than 30 days is never named. Neither is one on a gateway whose record does not reach back 30 days yet; the command says so instead.

## See what each blocklist did

`tvgw lists` first says whether a blocklist carries a line that acts on your TV's own rules. The daily brief tells you when one does. Then it shows what the filter refused the TV in the last 7 days, by what refused it. Each blocklist comes first, with its five most refused names. Then come the rules of your TV's profile, your own rules and the gateway's own rules. A list that refused nothing says so.

On the gateway:

```sh
sudo tvgw lists                  # the last 7 days; sudo shows each list's name
tvgw lists --since 1d            # the last day
```

## Change the profile itself

A rule every gateway with your kind of TV should have belongs in the TV's profile instead. That needs an engineer, working in a copy of tvgw's code (a checkout) on their own computer:

1. Add the block to your TV's rules file in the profile, with a dated comment saying why. If blocking it breaks a feature, write the cost down too. To keep a name reachable, add it to the profile's list of names to keep reachable, with the reason.
2. Run the project's checks, which include the profile check.
3. Deploy the change to the gateway, which applies it to the filter.

On your workstation:

```sh
$EDITOR src/tvgw/profiles/lg-webos.rules      # one block per line, such as ||tracker.example^
$EDITOR src/tvgw/profiles/lg-webos.toml       # the [must_allow] table: "<name>" = "<why the TV needs it>"
make gate                                     # the checks, the profile check among them
make deploy PI=<ssh-host>                     # copy it to the gateway and apply it
```

Then, on the gateway, confirm the filter holds what the profile says:

```sh
sudo tvgw adguard diff      # prints: AdGuard Home matches the profile and settings
```

The format of a profile and its rules is in [the profile format](../reference/profile-format.md).

Never make a change on the filter's own web page: tvgw writes its settings back at the next apply.

## After unblocking something

The TV may keep a blocked answer for up to 60 seconds after its rule is gone. After `sudo tvgw allow`, after an unblock reaches the gateway, or after you take out a block the gateway added, wait at least a minute and then retry the app. A test before then can meet the old answer.

## Block an address

Some services are reached by an address written into the TV's software, with no name to block. Those addresses go in a file on the gateway, which tvgw creates once and never overwrites. An address in that file is refused for everything the TV sends it, a ping included.

On the gateway:

1. Add one address, or one address range, per line to `/etc/tvgw/block4.txt`.
2. Apply the firewall again. It must end with `tvgw: applied (...)`. An error means it rejected a line, and the old list stays in force.
3. Check the gateway.

```sh
sudoedit /etc/tvgw/block4.txt      # one address or range per line
sudo tvgw-apply                     # ends with: tvgw: applied (...)
sudo tvgw verify                    # every line should start with OK
```

Connections that are already open keep going after a new block, as [cut an open connection](#cut-an-open-connection) explains.

<a id="blocks-an-older-version-added-on-its-own"></a>

## Blocks the gateway added by itself

With a Claude API key, the gateway may block a new tracker by itself, and it takes the block back when an app fails to start behind it. [The analyst's page](analyst.md#let-the-gateway-block-by-itself) says when, and how to have proposals only. It keeps those blocks in a file of its own. On the gateway:

```sh
sudo tvgw machine                       # the blocks it added, and the ones it took back
sudo tvgw allow <name>                  # let the name through, and take the block out
sudo tvgw machine take-back <name>      # take the block out, and nothing else
```

After either of the last two, the gateway does not add that block again. The name's own page on your phone has a button that does the same as `sudo tvgw allow`.

## Names the gateway allowed by itself

Sometimes a shared blocklist refuses a name an app needs to start. When an app you have used before fails to start that way, the gateway allows that one name by itself. Then it watches the app's next start. If the app works, the allow stays for as long as a shared list refuses the name. If the app still fails, the name is refused again. The same happens if nobody opens the app for two weeks.

It never allows a name your TV's profile or your own rules block, and never a whole site. The brief names each one on the day. On the gateway:

```sh
sudo tvgw machine            # the names it allowed, and whether each is still on trial
sudo tvgw block <name>       # refuse the name for good
```

A new gateway does this, as one part of [what the gateway does by itself](by-itself.md). One set up before 0.10.0 does it after `sudo tvgw setup --automatic`. To switch it off, write this line in the settings file, `/etc/tvgw/tvgw.conf`:

```text
AUTO_ALLOW=off
```

<a id="strict_ports"></a>

## Refuse unusual ports

A new gateway does this by itself. For its first two weeks it counts the TV's traffic to ports other than the web's (80 and 443) and the clock's (123), lets it through, and lists it in the brief under Unexpected ports. If there was none, it refuses such ports from then on. It makes the change at night while the TV is quiet, and undoes it if its own test then fails.

LG's advertising ports are refused from the first day, whatever this setting says.

If the TV does use an unusual port, the ports stay open and your brief says so once. `tvgw ports` says where it stands:

```sh
tvgw ports
```

If an app later fails to start while the gateway is refusing such a port, the gateway opens the ports again at once and leaves them open for 30 days. Your brief says so that day. Open the app once more after a minute. Some faults it cannot see, such as one inside an app that does open. To open the ports yourself, on the gateway:

```sh
sudo tvgw ports --open            # open the ports the gateway closed, for 30 days
```

The gateway closes nothing by itself when it cannot put it right again. It must be able to see which app is in front on your TV, and to test and undo a change to its firewall. `tvgw ports` says so when one of them is missing.

A gateway set up before 0.10.0 does all this after `sudo tvgw setup --automatic`. A setting that already says `yes` stays as it is.

On an LG TV, LG's own update address stays reachable on port 8080 so that updates keep working. A TV of another make gets no such exception.

### Decide it yourself

The setting below can also say `no`, and the gateway then only counts. With `yes` it refuses such ports until you change the setting. The project's rule is two clean weeks before the switch. Make it only when:

- two weeks of briefs in a row show `Unexpected ports: none`, or only entries you looked up and accepted;
- those weeks include a software update check, a start from cold, a Content Store install, and every app your household uses;
- the `odd ports` counter in Firewall held is zero, or explained.

The gateway can check the first and the last of these for you. `tvgw ports` reads the last 14 days and says in one line whether the setting is ready, or what stands in its way. It lists every unusual port the TV used in those days, with the name behind each address where the TV looked one up. It also says the same for the clock port (below).

To switch it on yourself, on the gateway:

```sh
sudoedit /etc/tvgw/tvgw.conf      # set STRICT_PORTS=yes, or auto to leave it to the gateway
sudo tvgw-apply
sudo tvgw verify
```

Then use the TV for a few hours across its apps. The `odd ports` counter now counts refused packets. If an app stops working, `sudo tvgw refused` names an unusual port the gateway refused, first if it is new. What the setting does is in [the settings](../reference/settings.md). To switch it off again, on the gateway:

```sh
sudoedit /etc/tvgw/tvgw.conf      # set STRICT_PORTS=no
sudo tvgw-apply
```

<a id="clock-port"></a>

## Close the clock port

The TV may ask a clock server for the time over NTP, on UDP port 123. An LG TV takes its time from LG's own servers instead. On such a TV this port may carry nothing at all, and closing it shuts one of the last paths open to any address. The gateway counts the TV's NTP on the rule that lets it through, and `tvgw ports` says when that count has had two clean weeks.

A new gateway closes it by itself after those two weeks, as it does the unusual ports above, and opens it again if an app then fails to start behind it. To close it yourself, wait until `tvgw ports` says it is ready. Then, on the gateway:

```sh
sudoedit /etc/tvgw/tvgw.conf      # set CLOCK_PORT=none, or auto to leave it to the gateway
sudo tvgw-apply
```

The apply keeps the port open, and says so, if the gateway's record shows NTP from the TV in the last 14 days. It does the same when it cannot read that record, after a restart too. Closing the port then would leave the TV's clock wrong, and a wrong clock breaks every secure connection.

If the TV's clock or an app goes wrong after the change, `sudo tvgw refused` names the refused clock server first. To open a port the gateway closed by itself, run `sudo tvgw ports --open`. To open one you closed, change the same line back to `profile`, then run `sudo tvgw-apply`. [The settings](../reference/settings.md) explain each value.

<a id="established-connections"></a>

## Cut an open connection

A new block stops only new connections. A connection the TV already has open keeps going until it ends, which for an idle one can take up to 2 hours 4 minutes. That holds for a new name block, a new address in the list above, and the stricter port setting.

To cut the open connections to one address now, on the gateway:

```sh
sudo conntrack -D -d <address>
```

The TV opens a new connection, and that one meets the new rule.
