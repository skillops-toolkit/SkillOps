# tasteskill v2 — Extended Architectural Guide

> **Note:** This document preserves the full unabridged guide for `design-taste-frontend` originally authored by **Leon Lin** ([@Leonxlnx](https://github.com/Leonxlnx)) in [taste-skill](https://github.com/Leonxlnx/taste-skill).

---

# tasteskill v2

A page built by a model usually looks like the average of every page the model has seen: a centred
headline over three lines, a little label above it, a row of icon cards, a soft gradient, a few thin
rules and a monospace caption. Nothing in it is wrong and nothing in it was decided.

This skill replaces those defaults with decisions, in four ways:

1. **A script deals the directions, you choose among them.** Asked to invent a look, a model picks
   the category default every time. `scripts/draw.mjs` deals three of twenty researched directions;
   you choose the one that carries the subject's idea, and the script then deals its type system,
   palette, hero and section compositions from a library distilled from 247 real sites.
2. **The idea comes from the subject.** In the study, what separated the best sites from the forgettable
   ones was a concept taken from the thing itself, not the styling.
3. **A house style with no ornaments,** measured in a real browser by `scripts/inspect.mjs`, so the
   rules are checked rather than hoped for.
4. **You look at what you made.** Screenshots at three widths, a juror's rubric, fix, look again.

One warning learned in testing. Taking the ornaments away is only half the job; a page that has lost its
labels, rules and cards and gained nothing in their place reads as thin, and blind jurors rightly prefer
a richer page with tells over an empty page without them. The other half is substance: type set
larger, whole fields of colour, real pictures of this subject's world (found or drawn), and every
section carrying its full content. The skill is built to give you that; do not trade it for restraint.

In the commands below `<skill>` is `catalog/arch-quality/design-taste-frontend` (or runtime equivalent).
Run them from the project's root so the working files land in `.taste-skill/` there. The scripts need Node 22+
and an installed Chrome, Edge or Chromium, and install nothing. `assets.mjs` also needs network access;
it uses no API keys.

### Tool Mapping
- **Running scripts (`draw.mjs`, `assets.mjs`, `lint.mjs`, `inspect.mjs`, `scenes.mjs`):** Execute via shell CLI.
- **Inspecting screenshots & reference docs:** Inspect screenshots generated in `.taste-skill/inspect/` and markdown files under `references/*.md`.

## Page or app screen

Decide first which of two kinds of work this is.

- **A page** is read and scrolled: a landing page, a marketing or product site, a portfolio, an
  event, a restaurant, a one-pager. It follows **the run** below.
- **An app screen** is worked in: a dashboard, an admin or analytics view, settings, billing, an inbox
  or queue to work through, a wallet, a list with filters, an editor or builder. It follows
  **`references/app-screens.md`**: its own run, its own draw (`draw.mjs --app`), its own house rules
  (quiet borders, small labels and repeated panels are normal there; gradients, glows, icons in tinted
  squares, rainbow charts and invented vanity numbers are not) and `inspect.mjs --app`. Read that file
  whole before you start; the page run below does not apply.

A product site that shows its app is a page; the interface fragments on it follow the app-screen
rules for their insides. Deal the product's app style once, in its own folder, with the page's colours
and type kept:

```bash
node <skill>/scripts/draw.mjs --app --kind <kind> --brief "<the product>" --keep palette,type --out .taste-skill/app
```

and build every fragment the page shows (the hero's live screen, a feature's crop, a chart) as a real
piece of that app: `assets/app.css` for its panels, tables and controls, `assets/charts.js` for its
charts, real data that adds up, one finding stated, cropped and scaled the way the page's blueprint
treats a picture. A fragment that looks like a working product is the strongest picture a software page
has; grey bars and lorem numbers are the weakest. When a request mixes both (a landing page and the
dashboard behind it), build each with its own run and one shared palette and typeface.

## The run

Do these in order. Steps 1–5 take a few minutes and decide whether the page is any good.

### 1. Read the brief and the project

Find out what is real: the subject, the audience, the one thing the page must get someone to do, the
stack, any existing brand (colours, fonts, logo), and above all **what imagery truly exists**: the
project's own photographs or product shots, a real interface that can be shown, an image generation
tool you can call, or nothing. Do not plan around pictures you do not have. Nothing of its own is
rarely nothing at all: the subject's city, street, materials and history are in open archives and
museums, free to use with a credit (step 6, `scripts/assets.mjs`).

If the request is vague, decide and state your reading in one line instead of asking. Ask only when a
missing fact blocks the work (for example, no product name).

Then **inventory the subject** in your notes: eight to twelve things that belong to this client and to
no competitor. Look for its name and what the name means; its address, door number, street and
neighbourhood, and what that place looks like (its tiles, signs, paint colours, typefaces on its shop
fronts, its light, its weather); the numbers in the brief (seats, rooms, minutes to the sea, the
price, the year); the constraint it lives with (only one batch a month, closed in winter, by
appointment); its materials and colours; its rituals and hours (the oven lit at five, the ferry at
nine); the one sentence the founder says that nobody in the category says. If you cannot find eight,
ask for three.

### 2. Deal three directions and pick one

```bash
node <skill>/scripts/draw.mjs --sector <sector> [--tone <tone>] [--sections hero,work,about,contact] [--brief "the one sentence"]
```

The script prints three directions drawn from twenty researched styles, each with the one idea that
powers it, its hero composition, section compositions, free fonts, palette, photograph guidance,
references to study and the house rules it is allowed to bend. Pick the one that can carry something
from your inventory. If none fits, pass `--options 5` or `--redraw direction`.

To lock fonts or colours you already have: `--keep type` or `--keep palette`. To lock a direction you
chose earlier: `--direction <id>`. To re-read what was dealt: `node <skill>/scripts/draw.mjs --show`.

### 3. The concept and the live thing

Before writing code, decide two things and write them in your notes:

1. **The concept.** One sentence tying something from the inventory to the direction's device: "A
   restaurant site whose hero is the handwritten receipt from table four", "A dev tool whose page is
   the terminal output of its own install". Check it against the nearest competitor: if they could
   run the same concept, throw it away.
2. **The live thing.** One thing the visitor can interact with on the page that is not a form: a
   working calculator, a filter that changes the page, an interactive specimen, a draggable swatch,
   a live preview. A page with a live thing feels built; a page with only copy feels published.

### 4. Build from the sheet

Build the page following the sheet's blueprint:

- **Type:** Use the exact fonts and sizes from the sheet. Load them from Google Fonts, Fontshare or
  Bunny Fonts.
- **Palette:** Apply the dealt palette tokens. Do not introduce unlisted shades or tints.
- **Layout:** Follow the composition blueprints for each section role.
- **Copy:** Write real, specific copy based on the inventory. Never ship placeholder text or stock
  marketing slogans ("Unlock your potential", "Seamless experience").

### 5. Gate with static linting and browser inspection

Run the static linter:
```bash
node <skill>/scripts/lint.mjs
```
Fix all `FAIL` findings. Address `WARN` findings or verify they are intentional and justified.

Run browser inspection and screenshot capture:
```bash
node <skill>/scripts/inspect.mjs index.html --out .taste-skill/inspect
```

Inspect the rendered screenshots across viewports (`1440`, `768`, `390`). Verify typography hierarchy,
spacing balance, contrast, and responsiveness. Fix any rendering defects, then re-inspect.

---

## Provenance and Attribution

- **Original Creator:** Leon Lin ([@Leonxlnx](https://github.com/Leonxlnx))
- **Source Repository:** [https://github.com/Leonxlnx/taste-skill](https://github.com/Leonxlnx/taste-skill)
- **Curation:** Analysis of 247 curated gallery websites from One Page Love and Awwwards Sites of the Day.
