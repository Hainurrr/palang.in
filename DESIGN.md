---
name: PALANG.IN
description: Daylight public network-registry and threat-intelligence console for Local AI-DNS Firewall, Syndicate Graph Denoising, and Human-in-the-Loop Takedown.
colors:
  primary: "#0E4D64"
  primary-hover: "#0B3D50"
  primary-recessed: "#0A3B4E"
  primary-accent: "#0E6B8A"
  brand-navy: "#29394D"
  brand-teal: "#117899"
  rail-hover: "#135B75"
  rail-border: "#226B85"
  secondary-hover-surface: "#EAF2F6"
  danger: "#B91C1C"
  danger-ink: "#881414"
  danger-surface: "#FEF2F2"
  danger-border: "#F2B5B5"
  guardrail-ochre: "#B45309"
  escalation-amber: "#D97706"
  guardrail-ink: "#6B3408"
  guardrail-surface: "#FEF3C7"
  guardrail-border: "#E5B95C"
  safe-jade: "#0F766E"
  safe-ink: "#0B554D"
  safe-surface: "#E6F6F3"
  safe-border: "#99DDD3"
  neutral-canvas: "#F2F5F7"
  neutral-surface: "#FFFFFF"
  neutral-recessed: "#F7FAFC"
  neutral-well: "#E7EEF2"
  neutral-border: "#D4DDE3"
  neutral-stroke: "#B7C6D1"
  neutral-divider: "#CBD6DE"
  neutral-ink: "#15222D"
  neutral-muted: "#455868"
  rail-ink: "#F4FAFC"
  rail-muted: "#C4E3EE"
typography:
  display:
    fontFamily: "'Public Sans', 'Segoe UI', system-ui, -apple-system, sans-serif"
    fontSize: "1.65rem"
    fontWeight: 800
    lineHeight: 1.2
    letterSpacing: "0.18em"
  headline:
    fontFamily: "'Public Sans', 'Segoe UI', system-ui, -apple-system, sans-serif"
    fontSize: "1.36rem"
    fontWeight: 700
    lineHeight: 1.3
    letterSpacing: "0em"
  title:
    fontFamily: "'Public Sans', 'Segoe UI', system-ui, -apple-system, sans-serif"
    fontSize: "1.08rem"
    fontWeight: 700
    lineHeight: 1.3
    letterSpacing: "0em"
  body:
    fontFamily: "'Public Sans', 'Segoe UI', system-ui, -apple-system, sans-serif"
    fontSize: "1rem"
    fontWeight: 400
    lineHeight: 1.5
    letterSpacing: "0em"
  label:
    fontFamily: "'Public Sans', 'Segoe UI', system-ui, -apple-system, sans-serif"
    fontSize: "0.76rem"
    fontWeight: 600
    lineHeight: 1.3
    letterSpacing: "0.04em"
    fontFeature: "tnum"
  mono:
    fontFamily: "'JetBrains Mono', 'Cascadia Mono', Consolas, monospace"
    fontSize: "0.84rem"
    fontWeight: 400
    lineHeight: 1.45
    letterSpacing: "0em"
    fontFeature: "tnum"
rounded:
  xs: "5px"
  sm: "6px"
  md: "8px"
  lg: "10px"
  pill: "999px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "24px"
  2xl: "32px"
components:
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.neutral-surface}"
    typography: "{typography.body}"
    rounded: "{rounded.sm}"
  button-primary-hover:
    backgroundColor: "{colors.primary-hover}"
    textColor: "{colors.neutral-surface}"
  button-secondary:
    backgroundColor: "{colors.neutral-surface}"
    textColor: "{colors.neutral-ink}"
    typography: "{typography.body}"
    rounded: "{rounded.sm}"
  button-secondary-hover:
    backgroundColor: "{colors.secondary-hover-surface}"
    textColor: "{colors.primary}"
  rail-mode-switcher:
    backgroundColor: "{colors.primary-recessed}"
    textColor: "{colors.rail-ink}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "9px 11px"
  rail-mode-switcher-hover:
    backgroundColor: "{colors.rail-hover}"
    textColor: "{colors.rail-ink}"
  rail-mode-switcher-active:
    backgroundColor: "{colors.neutral-surface}"
    textColor: "{colors.primary}"
  metric-card:
    backgroundColor: "{colors.neutral-surface}"
    textColor: "{colors.neutral-ink}"
    typography: "{typography.label}"
    rounded: "{rounded.md}"
    padding: "12px 14px"
    height: "98px"
  threshold-ruler:
    backgroundColor: "{colors.neutral-surface}"
    textColor: "{colors.neutral-ink}"
    typography: "{typography.mono}"
    rounded: "{rounded.md}"
    padding: "12px 16px"
  threshold-ruler-track:
    backgroundColor: "{colors.neutral-well}"
    rounded: "{rounded.pill}"
    height: "16px"
  block-notice-card:
    backgroundColor: "{colors.danger-surface}"
    textColor: "{colors.danger-ink}"
    typography: "{typography.title}"
    rounded: "{rounded.md}"
    padding: "14px 16px"
  guardrail-strip:
    backgroundColor: "{colors.neutral-surface}"
    textColor: "{colors.neutral-ink}"
    typography: "{typography.label}"
    padding: "6px 0 10px 0"
  input-text:
    backgroundColor: "{colors.neutral-surface}"
    textColor: "{colors.neutral-ink}"
    typography: "{typography.body}"
    rounded: "{rounded.sm}"
    height: "38px"
  input-text-focus:
    backgroundColor: "{colors.neutral-surface}"
    textColor: "{colors.neutral-ink}"
---

# Design System: PALANG.IN

## Overview

**Creative North Star: "Biro Registrasi & Frekuensi Publik"**

PALANG.IN treats local DNS defense and syndicate threat intelligence like a daylight public network-registry desk rather than a dark cyber-security command center. The interface replaces low-contrast dark neon backdrops with a crisp mineral daylight canvas (`#F2F5F7`) anchored by a deep petroleum-teal navigation rail (`#0E4D64`). Every surface is built for rapid scanning in Indonesian operational contexts, keeping live DNS service health, sub-millisecond OpenVINO inference telemetry, and whitelist recovery readable at a glance.

Brand authority rests in structural precision and durable institutional identity. The top masthead preserves the native `logo-palang.in.svg` lockup (`#29394D` structural slate and `#117899` signal teal) alongside the textual wordmark `P A L [A] N G . [I] N`, the official tagline *"Dipalang di Ujung Jaringan, Lumpuh di Pusat Bandar."*, and the block verdict *"Akses Dipalang oleh PALANG.IN"*. Operational telemetry runs offline with self-hosted `Public Sans` and `JetBrains Mono` web fonts, ensuring zero external font requests while presenting tabular numbers, SHA-256 digests, and defanged `hxxps://` evidence without horizontal layout drift.

Interaction follows strict task segregation and Human-in-the-Loop safety. Daily network administration (`Operasional Harian`) stays separated from deep syndicate forensics and demo log resets (`Intelijen & Investigasi`), while threshold scores are mapped onto calibrated piecewise rulers (`0.70`, `0.85`, `0.89`, `0.97`) and takedown approvals sit directly above collapsible defanged evidence.

**Key Characteristics:**
- Daylight mineral workspace (`#F2F5F7`) paired with pure white bordered cards (`#FFFFFF`, `1px solid #D4DDE3`) and a deep petroleum-teal navigation rail (`#0E4D64`).
- Offline self-hosted `Public Sans` UI copy and `JetBrains Mono` tabular telemetry (`tabular-nums`) for domains, timestamps (`WIB`), and SHA-256 hashes.
- Calibrated piecewise decision rulers (`0.70` sandbox escalation, `0.85` visual cosine similarity, `0.89` DNS block threshold, `0.97` institutional guardrail) with diagonal hatch redundancy.
- Full-perimeter hairline card framing and `1px 2px` micro-shadows with zero floating drop shadows or left-border accent stripes.
- Strict mode separation isolating daily DNS firewall recovery from upstream graph intelligence, sandbox inspection, and Human-in-the-Loop takedown gating.

## Colors

A daylight mineral neutral system anchored by deep petroleum-teal navigation chrome, native slate-teal brand geometry, and restrained semantic accents reserved strictly for DNS verdicts, guardrails, and telemetry charts.

### Primary
- **Deep Petroleum-Teal** (`#0E4D64`): Left navigation rail background, primary action button fill, active horizontal tab underline and label, threshold ruler position marker, input text caret, and seed-rule badge text.
- **Deep Petrol Hover** (`#0B3D50`): Hover fill state on primary action buttons and form submit buttons, deepening feedback without shifting hue.
- **Recessed Rail Well** (`#0A3B4E`): Concave container surface inside the left rail used for inactive task-mode radio options, rail status cards, the technical specification key-value box, rail secondary buttons, and the darkest stop on chokepoint impact heat scales.
- **Brand Structural Slate** (`#29394D`): Native structural letterform and barrier glyph fill preserved directly from `logo-palang.in.svg` in light-mode masthead and login lockups.
- **Rail Hover Teal** (`#135B75`): Interactive hover surface on unselected mode-switcher options in the left navigation rail.
- **Rail Stroke Teal** (`#226B85`): Crisp hairline border framing inactive rail mode-switcher cards and inline code chips inside dark rail telemetry boxes.

### Secondary
- **Signal Registry Teal** (`#0E6B8A`): Streamlit `primaryColor` accent, text links, focused input ring, keyboard `:focus-visible` outline, secondary button hover border, text selection tint, wordmark `[I]` fallback highlight, and Plotly whitelist/clean-pivot/coverage series.
- **Logo Diagonal Teal** (`#117899`): Native diagonal barrier stripe and `.IN` accent color preserved directly from `logo-palang.in.svg`.
- **Secondary Hover Mist** (`#EAF2F6`): Soft cool-teal hover fill for secondary outline buttons, download buttons, and popover triggers on the main workspace.

### Tertiary
- **Signal Block Crimson** (`#B91C1C`): Blocked threshold ruler progress fill, blocked query and poisoned-pivot chart series, and high-similarity (`>= 0.85`) heatmap ceiling.
- **Crimson Verdict Ink** (`#881414`): High-contrast dark red text inside *"Akses Dipalang oleh PALANG.IN"* notice cards, blocked ruler badges, and guardrail warning flags.
- **Pale Rose Verdict Surface** (`#FEF2F2`): Tinted container background for active block notice cards (`#F2B5B5` border).
- **Rose Border** (`#F2B5B5`): Full-perimeter border around block notice cards and blocked threshold ruler badges.
- **Institutional Guardrail Ochre** (`#B45309`): Diagonal hatch base stripe on `0.97`-protected institutional domain (`*.go.id`, `*.ac.id`, `*.mil.id`, `*.sch.id`) ruler fills, wordmark `[A]` fallback accent, and error bars.
- **Escalation Caution Amber** (`#D97706`): Solid near-threshold (`[0.70, 0.89)`) ruler fill, `*.pages.dev` and P95 latency series, and heatmap `0.85` decision transition stop.
- **Guardrail Ochre Ink** (`#6B3408`): High-contrast brown-amber text on institutional guardrail notices and guardrail ruler badges.
- **Warm Parchment Surface** (`#FEF3C7`): Background fill for `DNS Standby` status pills, institutional guardrail badges, and alternating diagonal notice stripes.
- **Guardrail Gold Border** (`#E5B95C`): Perimeter stroke on institutional guardrail notice cards and badges.
- **Verified Safe Jade** (`#0F766E`): Safe below-threshold ruler fill and allowed/sync-throughput Plotly chart series.
- **Deep Jade Ink** (`#0B554D`): High-contrast green-teal text on `Palang Aktif` status pills, safe ruler badges, 1-click whitelist badges, and passing HITL checklist items.
- **Mint Mineral Surface** (`#E6F6F3`): Soft mint background for `Palang Aktif` status pills, safe ruler badges, and 1-click whitelist source tags.
- **Mint Jade Border** (`#99DDD3`): Perimeter stroke pairing with `#E6F6F3` on active status pills, safe badges, and 1-click badges.

### Neutral
- **Mineral Daylight Canvas** (`#F2F5F7`): Base application background across desktop and mobile viewports.
- **Pure Paper Surface** (`#FFFFFF`): Elevated card surface for the top masthead, KPI metric cards, forms, expanders, threshold rulers, active rail mode button, secondary buttons, inputs, and Plotly chart paper.
- **Recessed Code & KV Surface** (`#F7FAFC`): Subtle cool-white surface for wrapped Sandbox key-value cards and multi-line `<pre>` code blocks.
- **Track & Inline Code Well** (`#E7EEF2`): Unfilled track groove on threshold rulers and background well for inline `<code>` tokens.
- **Crisp Mineral Border** (`#D4DDE3`): Standard `1px` perimeter stroke for metric cards, forms, expanders, header lockup, threshold rulers, KV cards, and horizontal rules.
- **Control Input Stroke** (`#B7C6D1`): Resting `1px` border on text inputs, number inputs, selectboxes, and secondary workspace buttons.
- **Divider Slate** (`#CBD6DE`): Horizontal tablist baseline, ruler track stroke, mono pill borders, and Plotly axis/zero lines.
- **Deep Charcoal Ink** (`#15222D`): Primary headings, KPI values, input text, secondary button labels, ruler scores, and Plotly chart typography.
- **Slate Muted Ink** (`#455868`): Uppercase KPI labels, captions, tagline copy, inactive tab text, ruler scale ticks, KV keys, and checklist field labels.
- **Frost White Rail Ink** (`#F4FAFC`): High-contrast off-white copy, labels, and code values inside the `#0E4D64` navigation rail.
- **Mist Teal Rail Caption** (`#C4E3EE`): Subdued captions, small helper copy, and tooltip icon strokes inside the `#0E4D64` navigation rail.

### Named Rules
**The Rail-vs-Canvas Polarity Rule.** The deep petroleum-teal navigation rail (`#0E4D64`) holds task-mode switching, live daemon status, and calibrated system constants, while every domain decision, evidence table, and interactive form resides exclusively on the daylight mineral canvas (`#F2F5F7`) and white paper cards (`#FFFFFF`).
**The Semantic Restraint Rule.** Signal crimson (`#B91C1C`), escalation amber (`#D97706`), institutional ochre (`#B45309`), and verified jade (`#0F766E`) are restricted strictly to firewall verdicts, threshold zones, and telemetry chart categories; navigation and general interaction chrome stay within the petroleum-teal scale (`#0E4D64` / `#0E6B8A`).
**The Non-Color Guardrail Redundancy Rule.** Institutional protection (`0.97` threshold for `*.go.id`, `*.ac.id`, `*.mil.id`, `*.sch.id`) never relies on color hue alone: both `.palang-guardrail-notice` containers and `.palang-fill-guardrail` ruler bars combine ochre/parchment fills (`#B45309` / `#FEF3C7`) with a `135deg` diagonal stripe hatch pattern so guarded status stays unambiguous under color-vision deficiency.

## Typography

**Display Font:** Public Sans (with Segoe UI, system-ui, -apple-system, sans-serif)
**Body Font:** Public Sans (with Segoe UI, system-ui, -apple-system, sans-serif)
**Label/Mono Font:** JetBrains Mono (with Cascadia Mono, Consolas, monospace)

**Character:** Self-hosted Latin variable `.woff2` fonts (`public-sans-latin.woff2` weights `400-800` and `jetbrains-mono-latin.woff2` weights `400-700` served locally from `/app/static/fonts/`) deliver zero-leakage offline typography that pairs humanist administrative clarity with crisp technical precision for hostnames, scores, and cryptographic digests.

### Hierarchy
- **Display** (`800`, `1.65rem`, `1.2` line-height, `0.18em` letter-spacing): Textual wordmark fallback (`P A L [A] N G . [I] N`) inside the semantic `<h1>` masthead when the `38px`-tall native `logo-palang.in.svg` is unavailable (`1.55rem` / `1.05` line-height container).
- **Headline** (`700`, `1.36rem`, `1.3` line-height, `0em` letter-spacing): Primary workspace section headings (`<h2>`) paired visually with bold `1.44rem` (`1.18rem` on mobile) `stMetricValue` KPI figures.
- **Title** (`700`, `1.08rem`, `1.3` line-height, `0em` letter-spacing): Card-level subheadings (`<h3>`) and block verdict titles (`1.02rem`, weight `800`).
- **Body** (`400`, `1rem`, `1.5` line-height, `max-width: 72ch`): Operational explanations, instructions, and guardrail notes with `text-wrap: pretty` and a strict `72ch` prose ceiling.
- **Label** (`600`, `0.76rem`, `1.3` line-height, `0.04em` letter-spacing, uppercase): KPI card labels (`0.76rem`) and dense summary strip field headers (`0.71rem`-`0.72rem`).
- **Mono** (`400`, `0.84rem`, `1.45` line-height, `tnum`): Inline code tokens (`0.84rem`), domain strings (`0.86rem`), ruler readouts (`0.88rem`, weight `700`), ruler scale ticks (`0.72rem`), metadata pills (`0.80rem`), and multi-line evidence blocks (`0.82rem`).

### Named Rules
**The Tabular Telemetry Rule.** Every metric card, sidebar key-value box, mono pill, threshold ruler, and inline metric strip applies `font-variant-numeric: tabular-nums` so live latency (`ms`), block percentages, and four-decimal risk scores (`0.0000`) align vertically without layout jitter.
**The Monospace Evidence Rule.** All domain names, IPv4 addresses, DNS replies (`0.0.0.0`), SHA-256 digests, and defanged `hxxps://` URLs render in `JetBrains Mono` with `overflow-wrap: anywhere` inside wrapped key-value rows so long hostnames never trigger horizontal page scroll.

## Layout

The console uses a two-region shell: a persistent left navigation rail (`#0E4D64`) paired with a wide fluid main canvas (`#F2F5F7`) constrained to a `1360px` container width with `2.0rem` top, `1.5rem` horizontal, and `2.25rem` bottom desktop padding. Mode selection in the rail switches cleanly between two distinct view sets—`Operasional Harian` (`Live Firewall & Log`, `Whitelist (Human-in-the-Loop)`, `Panduan Router DNS`) and `Intelijen & Investigasi` (`Radar, Sandbox & Visual AI`, `Syndicate Chokepoints`, `Takedown Drafts`, `Benchmark, Kurasi & Demo`)—while sub-modules inside Radar/Sandbox/Visual AI switch via a flat horizontal radio strip instead of nested tablists.

Spacing follows a compact `4px` base cadence (`4px`, `8px`, `12px`, `16px`, `24px`, `32px`), capping prose paragraphs and captions at `72ch`. At `900px` and below, four-column guardrail checklist strips and inline metric grids reflow into two-column grids without vertical right dividers. At `640px` and below, container gutters tighten to `1.6rem` top and `0.85rem` sides, top KPI strips lock into a compact 2-column CSS grid (`8px` gap, `84px` min card height) so primary domain probe controls stay above the fold on `390x844` screens, horizontal tabs wrap cleanly with per-tab `2px` underlines replacing the sliding highlight bar, and Sandbox KV rows stack vertically (`1fr`).

### Named Rules
**The Two-Mode Separation Rule.** Daily firewall monitoring, 1-click false-positive recovery, and router configuration (`Operasional Harian`) remain structurally isolated from deep threat analytics and destructive log resets (`Intelijen & Investigasi`) so operators cannot trigger demo wipes during live operations.
**The Decision-Before-Evidence Rule.** In Human-in-the-Loop review screens (`Takedown Drafts`), the guardrail checklist strip, reviewer sign-off inputs, and gated dispatch buttons always sit at the top of the card above collapsible defanged evidence panels.

## Elevation & Depth

PALANG.IN uses crisp tonal surface layering reinforced by `1px` perimeter borders and ultra-subtle hairline shadows rather than floating elevation. On the main workspace, white `#FFFFFF` cards (`1px solid #D4DDE3`) lift gently off the `#F2F5F7` mineral canvas, while code blocks and wrapped evidence cards recess softly onto `#F7FAFC` and `#E7EEF2`. Inside the `#0E4D64` rail, controls recess into `#0A3B4E` wells (`1px solid #226B85` or `#1E647D`), inverting to `#FFFFFF` only for the currently active task mode.

### Shadow Vocabulary
- **Metric Card Hairline** (`box-shadow: 0 1px 2px rgba(14, 77, 100, 0.05)`): Subtle resting separation under `[data-testid="stMetric"]` cards.
- **Masthead Hairline** (`box-shadow: 0 1px 2px rgba(14, 77, 100, 0.06)`): Faint structural anchor beneath the top brand header bar.
- **Input Focus Ring** (`box-shadow: 0 0 0 1px #0E6B8A`): Single-pixel focus ring reinforcing `#0E6B8A` border shifts on focused text and number inputs, paired with `2px solid #0E6B8A` (`2px` offset) `:focus-visible` outlines.

### Named Rules
**The Hairline-Only Elevation Rule.** Cards sit flush on the mineral canvas with full `1px` perimeter borders and at most `0 1px 2px` hairline shadows; large ambient drop shadows, frosted blur layers, and `border-left` accent stripes are prohibited.

## Shapes

Corners follow a disciplined five-step radius ramp matched to component scale: `5px` on compact source badges and inline code chips, `6px` on interactive text/number inputs, selectboxes, primary/secondary buttons, and monospace verdict pills, `8px` on cards, rail mode switches, forms, expanders, code blocks, notice containers, and threshold ruler cards, `10px` on the top masthead header, and `999px` full-pill capsules on status indicators, ruler verdict badges, ruler progress tracks, and scrollbar thumbs.

Decision containers use complete `1px` perimeter borders (`#F2B5B5`, `#E5B95C`, `#A4DDD3`) with zero left-edge accent bars. Institutional guardrail surfaces (`0.97` protection) carry a `135deg` repeating linear stripe pattern (`10px`/`14px` stops on `#FFFBEB`/`#FEF3C7` notices; `6px`/`10px` stops on `#B45309`/`#F59E0B` ruler bars). State transitions stay restrained at `150ms ease` for buttons, tabs, and rail switches, and `320ms cubic-bezier(0.16, 1, 0.3, 1)` for threshold ruler fill and marker motion, honoring `prefers-reduced-motion: reduce`.

## Components

### Buttons
Decisive rectangular controls (`6px` radius) styled with clear visual weight between commitment actions and safe secondary operations.
- **Shape:** Compact rounded rectangle (`6px` radius) inheriting Streamlit BaseWeb control height (`38px` alignment alongside inputs), with `2px solid #0E6B8A` (`2px` offset) keyboard `:focus-visible` ring.
- **Primary:** Deep petroleum-teal fill (`#0E4D64`) with `#FFFFFF` `600`-weight text and `1px solid #0B3E51` border; used for commit actions (`Periksa`, `Whitelist 1-klik Domain`, `Setujui Draf (Approve)`, `Tambah ke Whitelist`, `Konfirmasi Hapus`).
- **Hover / Focus:** Primary transitions (`150ms ease`) to `#0B3D50` fill and `#082F3E` border; secondary workspace buttons transition from `#FFFFFF` / `1px solid #B7C6D1` / `#15222D` (`500` weight) to `#EAF2F6` fill, `#0E6B8A` border, and `#0E4D64` text; disabled controls drop to `0.50` opacity.
- **Rail Secondary:** Concave `#0A3B4E` fill with `#F4FAFC` text and `1px solid #4CA5C2` border, shifting to `#145F7A` fill and `#9EE2F5` border on hover.

### Navigation
- **Rail Mode Switcher:** Vertical radio cards inside the `#0E4D64` rail (`6px` gap, `8px` radius, `9px 11px` padding) resting in `#0A3B4E` with `1px solid #226B85` borders and `#E4F4F9` text; hover shifts to `#135B75` with `#5EB6D1` border; active mode inverts to `#FFFFFF` fill and `#FFFFFF` border with `#0E4D64` `700`-weight text.
- **Primary View Tabs:** Single-row underline tabs (`9px 4px` padding, `0.86rem`, `600` weight, `#455868` resting ink, `#0E4D64` hover/active ink and `2px` underline above a `#CBD6DE` baseline), wrapping into clean multi-line rows on mobile (`<= 640px`).

### Cards / Containers
- **Metric Card:** White `#FFFFFF` surface (`1px solid #D4DDE3`, `8px` radius, `12px 14px` padding, `98px` min-height Desktop / `84px` Mobile, `0 1px 2px rgba(14, 77, 100, 0.05)` hairline shadow) pairing `0.76rem` uppercase `#455868` labels with `1.44rem` `700`-weight `#15222D` `tabular-nums` values and static `0.80rem` deltas (`delta_arrow="off"` for non-trend metadata).
- **Masthead Header:** `#FFFFFF` card (`10px` radius, `12px 18px` padding, `1px solid #D4DDE3`) framing the `38px`-tall `logo-palang.in.svg` inside a semantic `<h1>`, italic `0.84rem` `#455868` tagline, and a `999px` status pill (`Palang Aktif` `#E6F6F3`/`#0B554D` or `DNS Standby` `#FEF3C7`/`#78350F`).
- **Wrapped KV Card:** Cool `#F7FAFC` container (`8px` radius, `1px solid #D4DDE3`, `10px 14px` padding) arranging `128px` monospace keys and `overflow-wrap: anywhere` values separated by `1px solid #E5ECF0` rows (`1fr` stacked on mobile).

### Inputs / Fields
- **Style:** Pure white `#FFFFFF` surface, `1px solid #B7C6D1` border, `6px` radius, `38px` height, `#15222D` input text, `#546878` placeholder at full opacity (`1`), and `#0E4D64` caret.
- **Focus:** Border shifts to `#0E6B8A` with `box-shadow: 0 0 0 1px #0E6B8A` and keyboard `:focus-visible` outline (`2px solid #0E6B8A`, `2px` offset).

### Signature Component: Decision Threshold Ruler
Calibrated piecewise visual gauge (`#FFFFFF` card, `1px solid #D4DDE3`, `8px` radius, `12px 16px` padding) translating raw inference scores onto decision boundaries without flattening critical high-score zones. In DNS mode, `[0.00..1.00]` maps `0.70 Sandbox` to `40%`, `0.89 DNS` to `64%`, and `0.97 Institusi` to `84%`; in Visual AI mode, `[-0.50..1.00]` maps `0.00 Netral` to `28%` and `0.85 Visual` to `76%`. The `16px`-tall `#E7EEF2` pill track (`1px solid #CBD6DE`) houses a `320ms cubic-bezier(0.16, 1, 0.3, 1)` colored bar (`#B91C1C` blocked, hatched `#B45309`/`#F59E0B` guardrail held, `#D97706` near-threshold escalation, `#0F766E` safe), `#15222D` `2px` vertical tick lines, a `4px` `#0E4D64` marker framed by `1px solid #FFFFFF`, and a `0.72rem` `JetBrains Mono` scale underneath (`0.64rem` on mobile).

### Signature Component: Block Notice Card
High-clarity decision banner (`#FEF2F2` background, `1px solid #F2B5B5` full border, `8px` radius, `14px 16px` padding) anchored by the `1.02rem` `800`-weight `#881414` heading *"Akses Dipalang oleh PALANG.IN"*, concise `#362020` explanation copy, and inline `#FFFFFF` / `1px solid #CBD6DE` `6px`-radius `JetBrains Mono` pills (`domain`, `risk_score`, `threshold`, `dns_reply: 0.0.0.0`). Paired with sibling `.palang-guardrail-notice` (`135deg` hatched `#FFFBEB`/`#FEF3C7`, `#E5B95C` border, `#6B3408` ink) and `.palang-safe-notice` (`#EDF9F6`, `#A4DDD3` border, `#13443E` ink).

### Signature Component: Guardrail Checklist Strip
Flat four-column readiness strip (`.palang-guard-strip`) nested cleanly inside the top of the Human-in-the-Loop Takedown container (`6px 0 10px 0` padding, `1px solid #E1E9EE` bottom divider, `12px` grid gap). Each cell pairs a `0.71rem` uppercase `#455868` label with a `0.85rem` `700`-weight `tabular-nums` verdict (`#0B554D` pass, `#881414` warning) separated by `1px solid #E9EFF2` vertical rules (`2x2` grid without vertical dividers below `900px`), sitting directly above a four-column inline evidence summary strip (`.palang-inline-metrics`).

## Do's and Don'ts

### Do:
- **Do** keep daily DNS operations (`Operasional Harian`) isolated from upstream intelligence, curations, and destructive log resets (`Intelijen & Investigasi`).
- **Do** use full `1px` perimeter borders (`#D4DDE3`, `#F2B5B5`, `#E5B95C`, `#A4DDD3`) and subtle `0 1px 2px` hairlines for surface separation.
- **Do** format every hostname, IPv4 address, SHA-256 digest, and defanged `hxxps://` evidence string in `JetBrains Mono` with `tabular-nums` on live metrics and `WIB` (`UTC+7`) on timestamps.
- **Do** preserve the native `logo-palang.in.svg` light colors (`#29394D`, `#117899`) alongside the exact brand strings `P A L [A] N G . [I] N`, *"Dipalang di Ujung Jaringan, Lumpuh di Pusat Bandar."*, and *"Akses Dipalang oleh PALANG.IN"*.
- **Do** pair institutional `0.97` guardrail color states with the `135deg` diagonal stripe pattern and place reviewer approval controls above collapsible defanged evidence.

### Don't:
- **Don't** introduce dark neon cyber-themed backgrounds, glowing drop shadows, `border-left` accent stripes, or external CDN fonts outside `src/dashboard/static/fonts/`.
- **Don't** unlock Human-in-the-Loop takedown dispatch channels, confirmation checkboxes, or final `.eml`/`.md`/`.json` downloads before reviewer approval (`APPROVED`).
- **Don't** expose live clickable `http://` or `https://` target links inside Sandbox or Takedown evidence previews; always defang to `hxxp://` / `hxxps://`.
- **Don't** render trend arrows (`delta_arrow`) on static metadata captions inside `st.metric` cards, or allow prose paragraphs to exceed `72ch`.
- **Don't** place unconfirmed 1-click delete actions on `seed` whitelist rules or `dns_logs` without two-step confirmation (`st.popover`) and recovery context.
