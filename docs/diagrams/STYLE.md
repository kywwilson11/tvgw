# Figure style guide

Figures in this repository are HTML and CSS, rendered to PNG for GitHub. Why, and what else was
considered, is in [RESEARCH.md](RESEARCH.md). A figure exists for a cold reader to see a mechanism they
would otherwise assemble from prose. If a sentence says it faster, write the sentence.

## Files

| File | What it is |
|---|---|
| `diagram.css` | Tokens (colour, type, spacing, both themes) and components, listed below |
| `wires.js` | Draws connectors from `data-from` / `data-to` anchors (any element with a `data-id`, a table's column row included) and places their labels; options are documented at its top |
| `icons.svg` | Lucide icons (ISC licence, header kept) as `<symbol id="i-NAME">` |
| `fonts/` | Geist and Geist Mono 1.7.2 from Vercel's `geist` package, as variable WOFF2 files, with their licence, the SIL Open Font License 1.1, in `fonts/OFL.txt` |
| `art.svg` | The project's own illustrations, lit from above: `art-tv` (a TV of no brand), `art-laptop`, `art-gateway` (a small computer of no brand with two network ports), `art-gateway-open` (the same, larger, with the sorting seen through its front: the hero's), `art-router`, `art-globe`, `art-phone`, `art-usb-eth` (a USB network adapter), and `art-cx` and `art-pi5`, the owner's LG CX and Raspberry Pi 5 |
| `fig-*.html` | One figure each, self-contained but for `fonts/` beside it: the shared files are copied in between `<!-- inline:NAME -->` markers, and generated blocks between `<!-- data:NAME -->` markers |
| `fig-*.light.png`, `fig-*.dark.png` | The renders, 2x |
| `social-preview.png` | fig-1 at 1280 x 640, light, for the repository's social preview (set in GitHub's settings by hand) |
| `build.py` | Refreshes the inlined copies and the generated blocks, renders the PNGs and checks each figure for overlaps; `--inline` only refreshes, `--check` only checks, `--preview OUT.html` writes a page with every figure live |

Edit the shared files, the generators in `build.py` and the markup between `<!-- figure -->` markers, never
the inlined copies or the generated blocks, then run `python3 docs/diagrams/build.py`. It runs Chrome
headless from a fresh profile in a temporary directory; `TVGW_CHROME` names another Chrome or Chromium
binary. The fonts are vendored in `fonts/`, so a render needs no network and a page that shows a figure
asks no font service for anything. Open a figure with `#dark` or `#light` in the URL to force a theme.

## The look

Every figure is one lit panel, a scene with round corners that are transparent in the PNG.

- **Light falls from above.** A surface has a bright top edge, a face lit on its upper part and one long soft
  shadow (`--shadow`); a groove or a well is the same light inverted (`--sunk`). Never add a second shadow.
- **The path the figure is about is a light**, one thick line: `.wire.accent` draws a halo, a body and a hot core;
  one per figure, and `trunk` makes it the hero's cable. Where the path splits into several strands side by
  side, each is `.wire.accent.branch`, thinner and without a light. Side routes are thin and grey.
- **What is refused turns aside from that line and ends in a round cap** (`.wire.stop`). In a flow it is gathered
  in one `.band` at the foot, each `.sink` under the stage that refuses it. Brick is used for nothing
  else; a change the gateway takes back is a refusal too.
- **A stage is as wide as the paths it covers**: a `.card.wall` runs across every path that goes through it.
- **One thing is set very large**: a `.stat` number, or the `.headline`; a second number is `.stat.minor`. The
  pay-off of a figure is one solid block that holds the number and its sentence, `.card.pay`.
- **Every engineer figure carries an eyebrow and a headline inside it, and every chart one very large number**
  (a `.stat`, whose `.head` is then its title). A user figure has one of the two as well, except the hero and the
  four steps, because the page they sit on supplies it. The eyebrow names the subject, the headline says what
  the figure shows, in at most seven words.
- **Type**: number 112 (hero 106), second number 56, headline 34, title 20 (hero 24), label 16, sub 14, mono and
  legend 13, nothing smaller. A figure shown near half size, or with few words on it, takes `.stage.hero`,
  where nothing is under 20.
- **Lines**: the hero's cable 10 px, a loop 11, the path 5.5, a strand of it 3.5, refused 3, side routes 2.75, a
  join of tables 2.25.
- **Both themes are one token table**: each colour is `light-dark(studio, night)`, and a figure names a token,
  never a hex value:

  | Token | Light | Dark | For |
  |---|---|---|---|
  | `--scene-hi`, `--scene`, `--scene-lo` | `#ffffff` `#edf1f7` `#dbe3ee` | `#1d2b4b` `#0e1526` `#090d19` | The panel, from its lit top down |
  | `--surface`, `--surface-lo` | `#ffffff` `#f6f9fd` | `#1a243b` `#141c30` | A card, from its lit top down |
  | `--ink`, `--ink-2`, `--ink-3` | `#0e1a30` `#45526a` `#5b6881` | `#eef3fb` `#abb8ce` `#8796b0` | Titles; secondary lines; identifiers |
  | `--accent`, `--accent-ink`, `--accent-wash` | `#0b66e4` `#0850bd` `#e3eefd` | `#5aaeff` `#9fd0ff` `#152c4f` | The path; its words; a row or a tag on it |
  | `--bar-hi`, `--bar-lo` | `#1a70ea` `#0a53bf` | `#2f78d8` `#1d55a6` | A solid bar or row with white words on it |
  | `--stop`, `--stop-ink`, `--stop-wash` | `#c8412c` `#b43623` `#fbe6e1` | `#f4705a` `#ff9a86` `#3a1c1f` | What is refused; its words; a tag of it |
  | `--pay-hi`, `--pay-lo`, `--pay-ink` | `#fff3ef` `#f8d8cf` `#8c2716` | `#5b2a28` `#37191d` `#ffe9e3` | The pay-off block and the band of refusals |
  | `--thru-hi`, `--thru-lo`, `--thru-ink` | `#f0f6ff` `#cfe1fb` `#0a478f` | `#1f467d` `#14294b` `#eaf4ff` | What got through; the night sheet |

- **Weight: a PNG stays under about 450 KB** (`ls -l`); only the hero is over, and under 500. Chrome dithers every gradient, and a PNG cannot pack that
  noise: on fig-1 it was more than half of the file. A large area takes its fall-off from a blurred shape or an
  inset shadow, which are not dithered, and best in one direction only; a `gradient()` is for small things.

## Converting a figure to the look

What a builder does to bring an old figure over, without touching a shared file (`diagram.css`, `wires.js`,
`art.svg`, `icons.svg`, `build.py`). Ten figures are finished and are the pattern; take the nearest one's markup:

| The figure is | Start from | What it shows you |
|---|---|---|
| A flow through stages | `fig-3-packet-path` | Stations on one lit line, a wall across two paths, refusals in a band |
| Tables and joins | `fig-6-store-naming` | The one join that matters in a straight lit row, the others thin |
| States | `fig-10-fail-closed` | One lit state among dark ones, a region round them all |
| Durations | `fig-11-retention` | A sheet of bars, a `.stat` and a `.card.pay.through` over it |
| Counts | `fig-18-tv-record` | `.card.bars` with the numbers in columns and no axis |
| A clock | `fig-20-day` | Two sheets, the second a closer look, generated |
| Output, annotated | `fig-21-what-you-see` | `.term.read` with marked lines and numbered notes |
| Objects side by side | `fig-22-four-steps` | `.tile`s with a lit `.scene` |
| A few steps, and things | `fig-25-by-itself`, `fig-1-gateway` | `.stage.hero`, few words, one thick line |

1. **List the facts first**: every box, label, number and arrow, from the markup and from the PNG. Tick them off
   at the end. The picture may change; what it claims may not.
2. **Say what the figure is about in one headline.** That names the lit path. Everything else is grey or quiet.
   Two lit things of equal weight mean two figures, or that one of them is not the point.
3. **Lay it out again from the headline, do not restyle it in place.** Put the lit path on one straight line across
   the figure, and hang the rest over and under it. Moving old cards down by 100 px and adding a title gives the
   old figure with a title.
4. **The frame**: eyebrow at `left:32px;top:28px`, headline at `left:32px;top:54px`, content from y 112 to 124.
   Margins 32 px for free text, 24 for a full-width card. A `.stat` title stands at `left:40px;top:28px`, and the
   sheet under it starts at y 216.
5. **Write the markup** between the `<!-- figure -->` markers, run `python3 docs/diagrams/build.py NAME`, and open
   both PNGs. Render one figure at a time. Look for: a label on a line it does not belong to, a word alone on a
   last line, text within 20 px of the panel's edge, a card with half of it empty, two greys that should be one.
6. **Check the weight** with `ls -l docs/diagrams/NAME.*.png`: each under 450 KB. The dark one is the heavier.

**What changed in size.** Every old fixed size is too small now.

| | Was | Is | So |
|---|---|---|---|
| Card title | 16 on 22 | 20 on 26 | About 10.5 px a letter: "AdGuard Home" needs 130 px |
| Second line | 13 on 18 | 14 on 20 | About 6.8 px a letter |
| Wire label | 15 on 20 | 16 on 22 | A gap between cards must be the label's width and 16 px |
| Mono | 12 | 13 | 7.8 px a letter, and 8.4 in `.term.read` |
| Card, its padding in | 70 px | 76 px | With a title and one line; each further line 20 more, and an `.id` 20 |
| Table row | 24 | 24 | Unchanged: height 41 + 10 + 24 for each row. Row n's centre is 57 + 24n from the top |
| Arrowhead | 9 | 10 to 12, and 4 clear of the edge | A wire shorter than 32 px is all head |

**Which component for what**

- Several strands of one path (one source, six targets): `.wire.accent.branch`, all with the same `data-mid`, so
  they share a trunk. Only a single path takes the full `.wire.accent`: three halos side by side are a fog.
- A list of refused things: `.chip`s in a `.sink`, or the `.band`, not `.tag.stop`s in a row.
- A card only shown for where it stands: no box, a `.station` by a `.node`, or `.card.flat`.
- Names of files or modules: `.tag.mono` in a `.region`. Two sizes of box inside each other is one too many.
- A row of bars: `.card.bars` when each has a count, `.card.sheet` with `.tl-bar`s when each is a length of time.

**Mistakes made on the way, so that you need not**

- Two lit wires and a grey one that share an end: the last in the markup is on top, so write the lit ones last.
- `data-label-at="on"` sets a plate on the line. Use it where there is no room beside the line, not by habit.
- The overlap check does not see a label that runs over its own wire's other leg, or a wire over another wire.
  Look for both.
- An `.art-caption` or a `.legend` laid over a card is an overlap. Put it inside the card: `.card.sheet` places its
  children, and every other card lays them out.
- A wide `blur()` or a glow on a curve is what weighs most: the loop figure lost 90 KB when its halo went from
  24 px to 16 and its four stations lost theirs. A glow on five small marks cost 20 KB. Text costs more than any of it and cannot be helped, so
  a figure with many words has no room for a second light.
- Ends up to 4 px off one line are joined by a straight wire; past that there is a kink, so give cards that face
  each other fixed heights.
- Do not use `.stage.hero` to make an engineer figure larger: its labels no longer fit their gaps.

## Components

| Component | Markup | Use it for |
|---|---|---|
| Card | `.card` with `.glyph`, `.title`, `.sub`, `.id`; role classes `gate`, `obs`, `judge`, `world`; `focus` for the one the figure is about | A program, a file, a service |
| Stage card | `.card.stage-card` with a `.step` number, `.drop` (brick) and `.pass` lines | One step of a pipeline and what it drops |
| Region | `.region` (`gate`, `judge`, `world`) and `.region-title` | A boundary: the gateway, a layer, a group |
| State | `.card.state` with `.sdot` (`accent`, `obs`, `stop`), or `.screen` (`.tall`) with a small `art-tv`, `tv-off` where the TV is dark; and `.start-dot` | A state machine's states |
| Sheet | `.card.sheet` (`night` for the part looked at closely), its children placed in its own px; `.zoom` for what a second sheet spreads out | The one surface a timeline's or a clock's rows lie on |
| Timeline | On a `.card.sheet`: `.tl-bar` (`accent` for what a setting decides, `ink`, `judge`; `runs-on` followed by a `dashed` one; `key` in a legend), `.tl-grid`, `.tl-axis`, `.tl-tick` (`over` when the axis is above its rows), `.tl-note` | Durations on one time axis |
| Hour strip | `.hour` (`clean`, `confounded`, `no-demand`, `off`), `.marker` (`b` for a class-B change) with a `.marker-label`, `.count` | Clock hours as `ledger.classify_hour()` classes them, the changes pinned to them, and a running count |
| Table | `.tbl` with `.th` and `.col` rows (`k` key, `join` read by a join, `path` where the lit join lands); `.ref`, sunk, for a table shown only for its join | The store's tables and their joins; give each `.col` a `data-id` of `table.column` and land a `.wire.join` (or the one lit `.wire.accent`) on it with `data-start="dot" data-end="dot"`. The label's comparison is a `.join` span |
| Ordered list | `.genlist` rows with a `.step` | An order the code fixes |
| Brief | `.brief` with mono `.row`s and `.bar`s | A printout of `tvgw brief` |
| Tag, legend, caption | `.tag`, `.legend` / `.legend-row`, `.fig-caption` | Small markers, a key when an encoding repeats, the caption in the HTML |
| Headline, stat | `.eyebrow`, `.headline`, `.lede`; `.stat` with a `.head`, a `.num` (`stop`), an `.of` and a `.sub` | The figure's own title, and the number it is about |
| Sink | `.sink` (`one` for a single thing) with a `.sink-label` and `.chips` of `.chip` | What a stage drops: at the foot of its card, or on a `.band` |
| Band | `.band` with a height | The one place at a flow's foot where everything it refuses is gathered |
| Station | `.station` (`center`) with `.title` (`stop`), `.id` and `.sub`, beside a `.node` on the line (`big` with an icon in it, `stop`) | A stage named on the line, with no box of its own |
| Loop | One path drawn three times in an `<svg class="art">`: `.loop-halo`, `.cable.loop`, `.loop-core`; then `.loop-head` arrowheads | A line that closes on itself, with its stations on it |
| Thing | `.thing` with a `.glyph` and two or three words | One of a few like things in a row |
| Pay-off | `.card.pay` (`through` for what got out) holding a `.stat` | The number a figure is about, and its sentence |
| Exit | `.exits` with `.exit` (`accent`) rows, each with a `data-id` | A decision's ways out: the wire leaves from its own words |
| Wall, slot | `.card.wall`, and a `.slot` (`accent`) across it at each wire | What every path runs through |
| Scene | `.scene` (`dawn`) inside a `.tile`, its objects placed in it | The lit window of a step or an alternative |
| Bars | `.card.bars` with `--scale`, and per row a `.name`, a `.hbar.track`, a `b` and a `span` | A chart of counts: bars in grooves as long as the scale, both numbers in columns, and so no axis |
| Home | `.region.home` (`bleed` to run off the panel) with a `.region-title` | The household's side of the gateway, with the internet outside it |
| Tile | `.tile` behind its art, and a `.tile-text` with a `.head` (a `.step` for a journey), a `.sub` and an optional `.tag` | One of a row of alternatives, or one step of a numbered journey |
| Cable | a `path.cable` (`accent`, `ghost`) and a `rect.plug` in an `<svg class="art">` the size of the stage | A physical cable between objects: curved, plugged in, never labelled |
| Terminal | `.term` with a `.bar` of three `i`, a `.body` of `.ln` lines (`.p` prompt, `b` typed, `.ask`, `.ok`); `data-source="FILE"` | What the reader types and what tvgw prints; with `data-source`, its `.ask` lines must appear in that file. `.term.read` is larger, for output that is read line by line: a `span` in its `.bar` says when it is run, a `.step` in a `.ln.mark` line repeats beside the terminal, with what the line answers, and a `span.ok` is the good answer in a line |
| Badge | `.badge.ok` (`i-circle-check`) or `.badge.off` (`i-wifi-off`), `.on-tile` on a tile | A state pinned to an object: done, or a radio off |
| Bar of counts | `.hbar` with a `.refused` and a `.through` span, widths from the numbers | Counts on a linear scale from 0, the refused part in brick |
| Clock marks | `.tl-dot` (`muted`), `.tl-mark`, `.tl-comb` (`--every`), `.tl-span`, `.tl-line`, `.tl-time` (`before` its mark) on a `.tl-axis` | Jobs at their clock times: once, every hour, every few minutes, at a random time in a window, all the time |

## Figures and where they are used

| Figure | Shows | Audience | Used in |
|---|---|---|---|
| `fig-1-gateway` | What the gateway is | user | `README.md`, `docs/how-it-works/README.md` |
| `fig-2-data-path` | What enforces, on the TV side | engineer | `docs/how-it-works/architecture.md` |
| `fig-3-packet-path` | Where a TV packet can end: the gateway's services, out to the router, or a drop; the guard after both | engineer | `docs/how-it-works/architecture.md` |
| `fig-4-policy-files` | Policy files to running configuration, two of them written by the gateway itself | engineer | `docs/how-it-works/architecture.md` |
| `fig-5-capture-to-store` | Seven recorders and the change spool into the store, the verifier and its sampler beside | engineer | `docs/how-it-works/architecture.md` |
| `fig-6-store-naming`, `fig-7-store-context`, `fig-8-store-records` | The store's joins, as a series | engineer | `docs/reference/data-model.md` |
| `fig-9-install-paths` | Two ways in, one installer | engineer | `deploy/README.md`, `docs/project/packaging.md` |
| `fig-10-fail-closed` | The firewall's states, all inside the guard | engineer | `deploy/nftables/README.md` |
| `fig-11-retention` | How long each kind of data is kept | engineer | `docs/how-it-works/privacy-and-retention.md` |
| `fig-12-what-leaves` | What leaves the gateway | engineer | `docs/how-it-works/privacy-and-retention.md` |
| `fig-13-profile` | The anatomy of a profile | engineer | `docs/reference/profile-format.md` |
| `fig-14-modules` | The package's modules by layer | engineer | `src/tvgw/README.md` |
| `fig-15-two-walls` | What holds when `inet tvgw` is gone: the guard and the services' own walls | engineer | `docs/how-it-works/architecture.md`, `deploy/nftables/README.md` |
| `fig-16-what-it-stops` | What it stops, and what it cannot: the cable filtered, Wi-Fi that must be off, Bluetooth outside its reach | user | `docs/what-it-stops.md` |
| `fig-17-choosing-a-gateway` | Three computers that can be the gateway and where their cables go, each with its status | user | `docs/install/choosing-a-gateway.md` |
| `fig-18-tv-record` | What the LG CX tried in 66 measured days, by category, and what got through | user | `docs/tv/lg-cx-measured.md` |
| `fig-19-lookup` | What a lookup goes through: a real address, `0.0.0.0`, or the URL filter | engineer | `docs/how-it-works/adguard.md` |
| `fig-20-day` | A day in the gateway's life, its lanes generated from the timers | user | `docs/how-it-works/architecture.md` |
| `fig-21-what-you-see` | The daily brief and the status, line by line, for an invented day | user | `README.md` |
| `fig-22-four-steps` | The four steps from a small computer to the first brief | user | `README.md` |
| `fig-23-way-back` | Where the TV's cable goes every day, and where to move it when the TV has no internet | user | `docs/use/troubleshooting.md` |
| `fig-24-tv-weeks` | The LG CX's lookups in nine measured weeks, the refused part of each | user | `docs/tv/lg-cx-measured.md` |
| `fig-25-by-itself` | The loop every change the gateway makes by itself goes round: checked before, done, watched after, taken back | user | `docs/use/by-itself.md` |

A new figure takes the next number. Copy the wrapper of an existing `fig-*.html`, keep the
`<!-- figure -->` markers, set the stage's `data-size` and the `<figure>`'s `data-audience` (`user` for a
figure on the front page or a page for the typical user, `engineer` otherwise, as the table above says),
and run `build.py NAME` to inline, render and check it. Look at both PNGs before embedding: no clipped
text, wires landing on edges, art legible on its ground. `build.py` fails a figure where wires.js counts an
overlap in either theme: two labels, cards, terminals, tables, captions or tile texts that intersect, or a
wire or cable through one of them (a wire may run through its own label; nothing is checked against art).

`tests/unit/test_figures.py` fails when a figure carries a stale copy of a shared file or a stale
generated block, lacks a render, its audience or a row in the table above, is shown by no page, or loads
anything from another site; when an embed points at a render that does not exist; when a figure says
Tested by hand; and when a terminal with `data-source` shows a line its file does not hold. Where
`TVGW_CHROME` is set it also runs the overlap check on every figure, and on a planted overlap that the
check must report.

## Rules

1. **One idea per figure, eight to twelve elements.** The caption states the one fact a reader should
   leave with. A sequence of ideas is a numbered series of figures.
2. **Label every wire with what moves** (a 16 px main line, an optional 14 px second line). An
   unlabelled wire means "related somehow".
3. **Canvas 960 px wide**, the width GitHub shows it at, so labels stay 15 to 16 px on screen. Every
   coordinate on the 8 px grid, except the markers and counts of an hour strip, which sit at their
   clock time.
4. **Colour carries meaning, and only one colour is loud.** Azure (`--accent`) marks the path the
   figure is about; reads and records are grey; brick (`--stop`) is only for what is refused. Roles
   tint only a card's glyph tile.
5. **Real objects for the actors** (the TV, the gateway, the router, the internet) from `art.svg`;
   cards for software. `art-tv` and `art-gateway` by default; `art-cx` and `art-pi5` only where the
   figure is about that set or that board. An illustration that competes with a label gets simpler.
6. **No addresses or host names of real machines.** Use role names.
7. **A legend only when an encoding repeats.** Otherwise the wire's label says it.

## User-path figures

A figure whose audience is `user` sits on a page written for the typical user: the front page, the
documentation index, and the pages on installing, everyday use and TVs. It follows
[A9](../project/writing-docs.md) as widened for those pages:

- **Plain words.** No settings keys, file names, chain or table names; "the filter" and "the gateway", with
  the mechanism named at most once, after the plain words.
- **No owner hardware.** The TV is `art-tv` and the computer is `art-gateway`, and no visible text says
  "LG CX" or "Raspberry Pi", except inside an element marked `data-names-hardware`: the source label of a
  measured set, or a figure about the hardware itself. The test reads the visible text, not the caption.
- **At most ten elements.** A user figure is read at a glance, often on a phone at 40% of its size.
- **Every number is measured or generated.** A measured number names its set and date in the figure or
  the caption, and the page links the measurement; a generated number comes from a `data:` block.
  Command output is the one exception: its numbers may be invented, when its lines are what the command
  prints for them and the caption says so.
- **Status words only from the code.** Tested, Reported and Not yet tested for TVs; In daily use,
  Checked automatically, Not yet tested and Not supported for gateways. A figure writes Tested only inside a block a
  generator builds from what the code records.
- **A physical arrangement, annotated output or a journey.** Besides the figures A9 allows everywhere, a
  user figure may show where the cables go, output whose text the build takes from the code, or a
  numbered journey of at most four steps that is also the numbered list directly below it. A journey shows
  no command the reader must copy from the picture.

## Cables and wires

A wire is a data flow: orthogonal, drawn by wires.js and labelled with what moves (rule 2). A cable is an
object: a curved `path.cable` with a `rect.plug` at each end it plugs into, drawn in an `<svg class="art">`
that covers the stage, so its coordinates are stage px. Cables are never labelled; the objects they join,
and a short caption at a loose end ("to the TV"), say what they connect. Port centres are in each art's
header comment in `art.svg` (`art-gateway`'s two jacks are at x 122 and 160, y 60 of its viewBox). An
accent cable is the TV's; the rest are grey.

## Generated figures

A fact that ordinary commits change is generated, never typed into a figure. `build.py`'s `GENERATORS`
maps a name to a function of the repository root that returns markup; `inline()` writes its output
between `<!-- data:NAME -->` and `<!-- /data:NAME -->`, and the test fails when the committed block
differs from what the code gives now. A generator reads only the forms it knows and stops the build on
anything else, so a figure is never drawn from a value it misread.

| Generator | Reads | Draws |
|---|---|---|
| `timers` | `deploy/systemd/*.timer` (`OnCalendar`, `OnUnitActiveSec`, `RandomizedDelaySec`) and `SETTLE` in `deploy/bin/tvgw-analyze` | The day figure's two sheets: a lane per timer, its plain words in `TIMER_LANES`, what runs all day on the first and the daily and weekly jobs on the night's; and the day's report at the first hourly run after the day settles. The build stops when a sheet has no room for its lanes, or a job runs after the night's clock ends |
| `checks` | `deploy/systemd/tvgw-verify.timer` | How often the gateway checks itself in a day, the day figure's number |

Marks of a generated clock sit at their clock time, off the 8 px grid, as an hour strip's do.

## Embedding in Markdown

```html
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/fig-1-gateway.dark.png">
  <img alt="Inside your home, the smart TV's only cable runs to the gateway, which stops known tracking, lets the rest out through your router and keeps the TV away from your phones and laptops." src="diagrams/fig-1-gateway.light.png" width="960">
</picture>
```

Put the figure's caption in italics under it, one sentence ending with a period, as the other figures do ([A9 in writing these pages](../project/writing-docs.md)). The path is relative to the page: `diagrams/` from `docs/`, `docs/diagrams/` from the root, `../docs/diagrams/` from `deploy/`.
