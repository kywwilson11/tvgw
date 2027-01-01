# What it stops, and what it cannot

tvgw controls only the traffic that passes through the gateway. It may not stop everything: how much it stops depends on the TV. This page says what the gateway assumes, what it is known to stop, what it is known not to stop, and what you can do about each.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/fig-16-what-it-stops.dark.png">
  <img alt="The TV's one cable runs through the gateway, which filters all of it, and on to your router. Two ways stay outside: the TV's Wi-Fi and Wi-Fi Direct, which go around the gateway and must be off, checked every hour on an LG with webOS 5 once paired and on a Samsung; and Bluetooth, which reaches phones nearby. Nothing is installed on the TV." src="diagrams/fig-16-what-it-stops.light.png" width="960">
</picture>

*Only the cable is filtered: Wi-Fi must be off, and Bluetooth stays outside the gateway's reach.*

## What it assumes

One cable is the TV's only connection to anything:

- the TV's Wi-Fi is off, and every saved Wi-Fi network is forgotten, so the TV cannot rejoin one by itself;
- Wi-Fi Direct and screen sharing are off;
- nothing else is plugged into the TV's network port, and its cable runs to the gateway, not to your router.

<div class="tv-must" markdown>

> **What you must do.** Set the TV up this way before you run setup, as the install guide asks. Your TV's page says what is known about each switch on that brand.

</div>

## What it stops

Measured on the LG CX the project was built on, over the 66 days from 2026-10-25 to 2026-12-30 ([the measurements](tv/lg-cx-measured.md)):

- **Known tracking names are refused.** From the third day on, with the rules complete, the TV asked for known advertising, tracking and fingerprinting services 193,452 times. Every one was refused. A refused name gets no address, so none of them led to a connection.
- **The TV cannot reach your other devices.** The TV tried five private addresses about every 5 minutes while it was on, 71,219 times in all. The gateway dropped every attempt, so your phones, laptops and other devices stay out of its sight.
- **The known ways around the filter are closed.** A lookup the TV sends to another DNS server is answered by the filter instead. Encrypted lookups are refused: on their own port always, and over the web's port to the known public servers. Apps that try the newer UDP web transport are refused too, and fall back to an ordinary connection the gateway can name.
- **Ports the TV never uses are closed.** Where it can see which app is in front, a new gateway counts for two weeks. Then it closes the unusual ports the TV never used, and opens them again when it sees an app fail behind one ([refuse unusual ports](use/blocking.md#refuse-unusual-ports)).
- **The record stays at home.** What the TV did is written to a database on the gateway, and `sudo tvgw forget` deletes it. Only the optional analyst sends anything out: scrubbed summaries.

What got through: the streaming itself, 97% of what the TV downloaded, LG's own services, and names the profile does not classify.

## What it cannot stop

Every known limit is in one of three groups: what the one cable takes care of, what the gateway notices and tells you, and what stays outside its reach.

### What the one cable takes care of

tvgw handles these only while the cable is the TV's only connection.

<div class="tv-limits" markdown>

| Limit | What is known | What you can do |
|---|---|---|
| The TV's Wi-Fi left on, or a saved network it can rejoin | Checked every hour on LG webOS 5 once the TV is paired: the TV reports its wired, Wi-Fi and Wi-Fi Direct states. On newer LG sets only where the TV answers the same request, which is unverified past webOS 5. On a Samsung, checked every hour without pairing: the TV reports whether it is on its cable or joined to a Wi-Fi network. Not checked on Roku, Vizio or other TVs ([Wi-Fi disconnected is not Wi-Fi off](tv/lg-cx-measured.md#wi-fi-disconnected-is-not-wi-fi-off)) | Forget the networks and switch Wi-Fi off. Where the TV reports its Wi-Fi, the brief raises a red line if it comes back on |
| The TV joining an open Wi-Fi network nearby by itself | Not shown on webOS, and unverified ([Radios and side channels, section 2](research/deep-dive-2026-11/01-radios-and-side-channels.md#2-wi-fi-off-in-the-menu-does-not-show-the-radio-is-off)) | Keep Wi-Fi off |
| A privacy setting that does not do what the menu says: Samsung's viewing-data opt-out failed in most lab scenarios of a study in the proceedings of the 2027 Privacy Enhancing Technologies Symposium | With the cable as the TV's only way out, the blocks refuse the names the service is known to use, whatever the setting says ([Watching the Watchers, Privacy Enhancing Technologies Symposium 2027](https://watchingthewatchers.github.io/watchingthewatchers/paper.html)) | Keep the profile's blocks |
| Device identity sent from HDMI equipment by Universal Electronics' QuickSet service | With the cable as the TV's only way out, LG's profile blocks it by name ([A day in numbers](tv/lg-cx-measured.md#a-day-in-numbers)) | None needed on LG |

</div>

### What the gateway notices and tells you

The gateway notices some of each and lists it in the brief.

<div class="tv-limits" markdown>

| Limit | What is known | What you can do |
|---|---|---|
| A tracking name the profile does not know | Shared blocklists catch some, the brief lists every new name, and the optional analyst looks for more. Where it can see which app is in front, a new gateway blocks what the analyst finds by itself, one name a day at most, once its own checks and a second model agree ([The brief, section by section](reference/brief-sections.md#new-hosts)) | Read the brief's New hosts every day; you can block a name yourself ([block or unblock something](use/blocking.md)) |
| A shared blocklist that updates itself and lets through something the profile blocks | An ordinary exception in a list cannot unblock the viewing trackers or the TV maker's own advertising and reporting, though a line written to win over everything still can. Other trackers, such as other companies' audience measurement, a list can let through. The full brief names every list line that does either ([The list guard](how-it-works/adguard.md#the-list-guard)) | Read the full brief's List guard; an engineer reports the line to the project |
| A tracker an app will not start without | When an app fails to start because a shared blocklist refused a name, the gateway allows that one name if the app then starts, even if it is a tracker your TV's profile does not know. It never lifts a block of the profile's or your own ([The repair](how-it-works/analyst-and-autonomy.md#the-repair)) | Read the brief, which names it that day; `sudo tvgw block` with the name refuses it for good |
| A large upload to a service nobody has classified, such as screen fingerprints under a new name | Seen, not stopped: the brief's Top upload and Sent most tables list the connections that sent the most, whatever their name, and an upload to a name the filter does not block goes through. Nothing counts uploads against a limit: the upload budget that did was removed in 0.9.0: it refused nothing, and no published work separates tracking from ordinary use by upload size ([The brief, section by section](reference/brief-sections.md#top-upload)) | Read the brief's Top upload and Sent most tables; you can block a name you do not use ([block a name](use/blocking.md#block-a-name)) |
| The TV going online while it is switched off | The brief names what the TV reached between two hourly checks that found it off. The LG CX the project was built on has stayed silent then ([The brief, section by section](reference/brief-sections.md#while-off-or-asleep)) | If nobody used the TV, check that its standby options that keep it online are off |
| The TV connecting to an address it never looked up, such as a server written into its software | Each such connection is counted and listed in the brief, but not blocked until someone adds the address ([The brief, section by section](reference/brief-sections.md#dns-gated-egress)) | Read the brief's Unresolved flows; an engineer can block the address |
| A tracker reached on a cloud server shared with a site you allow: the TV asks for the allowed name, then connects to the same server under the tracker's name | The brief compares the name in each secure connection with the names the gateway's lookups gave that server, counts every mismatch, and lists them. Nothing is blocked yet. A tracker hidden inside the encrypted request itself, under an allowed name, cannot be seen ([The brief, section by section](reference/brief-sections.md#server-names-against-the-filters-answers)) | Read the brief's `Names:` line; `tvgw host` with the name it prints shows each connection; you can block a name you do not use |
| An infected TV or streaming box, such as the cheap Android TV boxes found running the BADBOX 2.0 botnet | The filter's shared blocklists block some names of known malware and botnet servers, and the brief shows each new name the TV used, but the gateway does not look for an infection itself (a count of the TV's lookups against public lists of malware servers was removed, since it only counted). A server the TV reaches without looking its name up, or one no list names yet, is not seen ([The brief, section by section](reference/brief-sections.md#new-hosts); [FBI warning, via BleepingComputer](https://www.bleepingcomputer.com/news/security/fbi-badbox-20-android-malware-infects-millions-of-consumer-devices/)) | Remove recent apps, update the TV, and unplug a cheap streaming box if the brief shows names you do not know |
| A TV software version the project has not tested | The blocks apply, but the TV's own reports may not be readable ([Which TVs work](tv/README.md)) | Help test it: your TV's page says how |

</div>

### What stays outside its reach

These are known and not addressed. The table says what you can do, if anything.

<div class="tv-limits" markdown>

| Limit | What is known | What you can do |
|---|---|---|
| The Wi-Fi radio scanning nearby networks while "disconnected": LG says its TVs survey nearby access points when the relevant agreements are accepted | The gateway cannot see a radio ([The November report, section 1](research/state-of-the-art-2026-11.md#1-radios-and-side-channels)) | Leave the TV's data agreements declined |
| Bluetooth advertising: the LG CX has no switch for it on webOS 5 | It announces the TV's presence to phones nearby, but carries no internet path by itself ([Bluetooth advertises with no switch](tv/lg-cx-measured.md#bluetooth-advertises-with-no-switch)) | None on webOS 5 |
| Ads stitched into the video stream | The gateway decrypts nothing ([What gets through](tv/lg-cx-measured.md#what-gets-through-by-design)) | Nothing |
| Tracking that never shows in what the TV sends: ads and their counts added by the streaming service's own servers, each app's own records, and matching by your home's internet address | None of it crosses the TV's cable as a name the gateway could refuse, so the daily brief never says that no tracking happened ([Watching the Watchers, Privacy Enhancing Technologies Symposium 2027](https://watchingthewatchers.github.io/watchingthewatchers/paper.html)) | Nothing |
| The name of the channel or show in the web addresses of free channels, such as LG Channels | Free channels play from addresses that carry the channel or show title, and blocking them stops the channel from playing ([Watching the Watchers, Privacy Enhancing Technologies Symposium 2027](https://watchingthewatchers.github.io/watchingthewatchers/paper.html)) | None, other than not using the free channels |
| Your internet provider telling what you watch from the rhythm of the video | The sizes and timing of a video stream can identify the title, even when it is encrypted, and no gateway setting changes that. The gateway's capture keeps only what the TV sends; its flow log keeps each connection's totals, not the sizes and timing of its segments, so it does not hold that rhythm. A test you can run by hand, `sudo tvgw experiment-tap`, holds the sizes and times of what the TV sends, never of what it receives, in memory for the minutes it runs, and deletes them when it ends ([Chalmers University of Technology](https://research.chalmers.se/en/publication/535186); [Computer Networks, 2025](https://www.sciencedirect.com/science/article/abs/pii/S1389128625005973)) | None. Through a VPN, the VPN provider sees the same rhythm |
| What your internet provider and the services see: your home's address, and which services the TV uses | Not addressed ([What leaves the gateway](how-it-works/privacy-and-retention.md#what-leaves-the-gateway)) | Run a VPN client on the gateway and send the TV's traffic through it ([the settings](reference/settings.md)); the VPN provider then sees what your internet provider saw |
| The TV noticing that it is behind a filter | A refused name gets no address, which the TV can tell ([AdGuard Home](how-it-works/adguard.md)) | None needed |
| The contents of encrypted traffic | The gateway sees names and volumes, never contents ([What gets through](tv/lg-cx-measured.md#what-gets-through-by-design)) | Nothing |

</div>

## What it does not need

<div class="tv-never" markdown>

> **What it never does.** Nothing is installed on the TV, and nothing on the TV is changed. There is no rooting and no modified software, so none of the warranty risk that rooting carries.

</div>

Everything happens at the network. That is why the same approach should apply to newer sets and other brands, though how much it stops still depends on the TV.

## Check your TV

- **LG webOS 5 (tested):** once paired, the gateway reads the TV's privacy settings and its Wi-Fi state every hour. You check nothing yourself after setup ([LG TVs](tv/lg-webos.md)).
- **LG webOS 6 and later:** the same readings, where the TV answers them. Until the brief shows it can read your TV, check on the TV's menus that Wi-Fi is off.
- **Samsung:** every hour the gateway reads whether the TV is on its cable or on Wi-Fi, without pairing. Check the privacy settings on the TV's own menus ([Samsung TVs](tv/samsung-tizen.md)).
- **Roku:** the gateway reads nothing on the TV. Check Wi-Fi and the privacy settings yourself ([Roku TVs](tv/roku.md)).
- **Vizio:** the gateway reads nothing on the TV. Check Wi-Fi and the privacy settings yourself ([Vizio TVs](tv/vizio-smartcast.md)).
- **Any other TV:** tvgw has no profile for it yet. It still keeps the TV away from your other devices and reports every day ([other TVs](tv/README.md#other-tvs)).
