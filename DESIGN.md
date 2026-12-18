---
version: alpha
name: Moss Chorus
description: "A bright, friendly field-guide iOS style: pure white canvas, one confident moss green used as solid panels and buttons, pale leaf-wash tints for anything selected, crisp 1pt outlined cards, white circular icon buttons sitting on green, and tiny waveform capsules that make sound visible. Flat illustrated birds stand in for photography; a coral pill is the single loud accent."
colors:
  primary: "#8DAA4B"
  accent: "#F2473F"
  light:
    canvas: "#FFFFFF"
    surface: "#FFFFFF"
    moss: "#8DAA4B"
    moss-deep: "#6E8B36"
    moss-light: "#A9C566"
    panel-glow: "#9CC243"
    wash: "#F0F5E6"
    wash-deep: "#E2ECCF"
    field: "#F2F3EF"
    hairline: "#DCE0D4"
    ink: "#15180F"
    secondary: "#6A7061"
    tertiary: "#A5A99C"
    gold: "#D6A21E"
    coral: "#F2473F"
    bark: "#7A5A3C"
  dark:
    canvas: "#11140C"
    surface: "#1A1E13"
    moss: "#9DBB58"
    moss-deep: "#B7D276"
    moss-light: "#7C9840"
    panel-glow: "#86A83A"
    wash: "#222A16"
    wash-deep: "#2D381C"
    field: "#22261B"
    hairline: "#343A29"
    ink: "#F3F5EC"
    secondary: "#A2A896"
    tertiary: "#6C7260"
    gold: "#E5B93C"
    coral: "#FF5A52"
    bark: "#A07A56"
typography:
  hero: { fontFamily: SF Pro, fontSize: 36px, fontWeight: 700, lineHeight: 1.05, letterSpacing: -0.8px }
  figure: { fontFamily: SF Pro, fontSize: 44px, fontWeight: 700, lineHeight: 1.0, letterSpacing: -1px }
  title: { fontFamily: SF Pro, fontSize: 28px, fontWeight: 700, lineHeight: 1.1, letterSpacing: -0.5px }
  nav: { fontFamily: SF Pro, fontSize: 19px, fontWeight: 700, lineHeight: 1.2 }
  section: { fontFamily: SF Pro, fontSize: 18px, fontWeight: 600, lineHeight: 1.2 }
  card-title: { fontFamily: SF Pro, fontSize: 16.5px, fontWeight: 600, lineHeight: 1.2 }
  button: { fontFamily: SF Pro, fontSize: 17px, fontWeight: 600, lineHeight: 1.0 }
  body: { fontFamily: SF Pro, fontSize: 15.5px, fontWeight: 400, lineHeight: 1.35 }
  meta: { fontFamily: SF Pro, fontSize: 14px, fontWeight: 400, lineHeight: 1.3 }
  latin: { fontFamily: SF Pro Italic, fontSize: 13px, fontWeight: 400, lineHeight: 1.3 }
  timecode: { fontFamily: SF Pro, fontSize: 13px, fontWeight: 500, lineHeight: 1.0 }
  tab: { fontFamily: SF Pro, fontSize: 11.5px, fontWeight: 500, lineHeight: 1.0 }
rounded:
  thumb: 10px
  field: 12px
  card: 14px
  button: 14px
  segment: 8px
  capsule: 9999px
  circle: 9999px
spacing:
  margin: 18px
  card-padding: 12px
  card-gap: 12px
  section-gap: 20px
  button-height: 54px
  icon-circle: 66px
  tab-action: 66px
  panel-height: 138px
---

# Design System: Moss Chorus (iOS)

All dimensions are iOS points (front matter writes `px`; 1px = 1pt). Reference device: iPhone 17 Pro, 402pt wide.

## 1. Visual Theme & Atmosphere

Moss Chorus feels like a laminated pocket field guide on a bright morning: clean, legible, a little cheerful. The canvas is **pure white** and stays white. Colour arrives in exactly one family — a soft, slightly yellow **moss green** (`#8DAA4B`) — and it is used boldly rather than sparingly: as a full-width action panel, as every primary button, as the raised tab action. Its pale sibling, **leaf wash** (`#F0F5E6`), tints whatever is selected, quiet or "listening".

The signature move is **white circles on green**: the big moss panel holds two 66pt white discs with thin black line icons, split by a 1pt white divider. Sound is always drawn: **waveform capsules** (play disc + 16 tiny bars + timecode) sit under every species name, and orange-in-white **scan brackets** frame the part of a song being recognised.

**Key Characteristics:**
- White canvas `#FFFFFF`; cards are white with a 1pt `#DCE0D4` outline, 14pt continuous radius, no shadow
- One brand colour: moss `#8DAA4B`, with a radial glow (`#9CC243` centre) on large panels
- White circular icon buttons (66pt / 58pt) with 22pt regular-weight black line glyphs
- Waveform capsule: 34pt tall, white, hairline, grey play disc, 16 bars, monospaced timecode
- Selected state = wash fill `#F0F5E6` + 2pt moss border; unselected = white + 1.5pt hairline
- Coral `#F2473F` capsule as the single loud badge per screen
- Raised 66pt moss tab action in an 82pt white halo, breaking the top edge of the tab bar

## 2. Color Palette & Roles

### Brand
- **Moss** `#8DAA4B`: primary buttons, action panel, played waveform bars, check badges, peak chart bar, progress fills.
- **Moss Deep** `#6E8B36`: text and icons that must read on white or wash (links, deltas, laurels, selected tab, bracket strokes).

### Surfaces
- **Canvas / Surface** `#FFFFFF`.
- **Wash** `#F0F5E6`: selected cards, illustration tiles, fact tiles, spectrogram well, hero backdrop.
- **Wash Deep** `#E2ECCF`: non-peak bars, leaf silhouettes, banner outline.
- **Field** `#F2F3EF`: search field, grey icon circles, segmented track, neutral pills.
- **Hairline** `#DCE0D4`: every card and capsule outline, row separators.

### Text
- **Ink** `#15180F` — headlines, names, glyphs. **Secondary** `#6A7061` — descriptions, Latin names, timecodes. **Tertiary** `#A5A99C` — placeholders, unplayed waveform bars, idle tabs.

### Accents
- **Coral** `#F2473F`: one capsule badge per screen ("Nearby", "Lifer #148"). White bold label. Never a border or text colour.
- **Gold** `#D6A21E` (gradient `#E9BC3A → #B8860B`): the hero numeral on the cover and the streak glyph. Nowhere else.

Contrast: Ink on Canvas 17.6:1; Secondary on Canvas 5.2:1; white on Moss is 2.7:1, so labels on moss are always ≥ 15pt semibold or paired with an icon.

## 3. Typography & Hierarchy

| Role | Font | Size | Weight | Tracking | Use |
|---|---|---|---|---|---|
| Hero | SF Pro | 36pt | 700 | −0.8 | Cover claim between laurels, 2 lines |
| Figure | SF Pro | 44pt | 700 | −1.0 | Life-list count on the moss panel |
| Title | SF Pro | 28pt | 700 | −0.5 | Screen title, species name |
| Section | SF Pro | 18pt | 600 | 0 | "Singing Near You", "Explore" |
| Card title | SF Pro | 16.5pt | 600 | 0 | Species in cards and rows |
| Button | SF Pro | 17pt | 600 | 0 | Primary button label |
| Body | SF Pro | 15.5pt | 400 | 0 | Checklist, descriptions |
| Latin | SF Pro Italic | 13–15pt | 400 | 0 | Scientific names |
| Timecode | SF Pro | 13pt | 500 | 0 | `00:08`, counts — monospaced digits |

Principles: Title Case for section heads and buttons, sentence case for descriptions. Numbers that change use `.monospacedDigit()`.

## 4. Component & Surface Craft

- **Action panel**: full width, 138pt tall, 14pt radius, radial moss gradient. Two columns, each a 66pt white disc (shadow `black 12% / r8 / y4`) over a 15pt semibold white label; 1×70pt white divider between.
- **Primary button**: 54pt tall, 14pt radius, flat moss, white 17pt semibold label, optional trailing `plus`. Secondary: 54pt white square with 1.5pt hairline.
- **Outlined card**: white, 14pt radius, 1pt hairline, 12–14pt padding. No shadow, ever.
- **Species card**: 62pt wash thumbnail (10pt radius) + name + waveform capsule; 252pt wide in horizontal rails so the next card peeks.
- **Waveform capsule**: 34pt capsule; 26pt Field disc with 10pt `play.fill`; bars 50% of step width, fully rounded, tertiary at 55%; timecode in Ink.
- **Choice card**: 66pt tall; 22pt radio (5pt moss ring when on); title 17 semibold + single-line detail 14 secondary (keep it short, e.g. "214 species · 86 MB"); optional coral capsule right.
- **Tab bar**: white, upward shadow `black 7% / r14 / y−4`; two tabs flank a 96pt gap; the 66pt moss gradient disc with waveform + brackets rises ~30pt above the bar. Tab icons sit in a fixed 26pt-high slot so both labels share one baseline.

## 5. Layout, Spacing & Rhythm

- Fact tiles: icon in a fixed 18pt-high slot so the three tiles stay equal height; hero overlay pills align to the 18pt screen margin.
- Screen margin 18pt; card gap 12pt; section title sits 20pt below the previous block and 12pt above its content.
- One green panel per screen, placed where the thumb lands (lower third on Home, top on Journal).
- Hero art bleeds edge to edge and fades into white over 150pt; text never sits on busy art.
- Scroll content keeps a 130pt bottom inset so the raised tab action never covers a control.

## 6. Data, Media & Interactive States

- **Ring**: 8pt white stroke on a 30% white track, round cap, on the moss panel; bold percentage centred.
- **Bars**: 7pt-radius columns; peak bar moss with Moss Deep value label, others Wash Deep with tertiary labels. No gridlines or axes.
- **Spectrogram**: 56×14 grid of 1.2pt-radius cells in Moss Deep at varying opacity on a wash well; scan brackets mark the matched phrase.
- **Pressed**: scale 0.97 and moss darkens to `#7E9B40`. **Disabled**: Field fill, tertiary label.
- **Bird art**: flat shapes, no outlines, one white wing bar, perched on a 4.5pt bark branch with two leaves.

## 7. Do's & Don'ts

**Do**
- Keep the canvas white and let one moss panel anchor each screen.
- Put icons in white circles whenever they sit on green or on a texture.
- Show sound as a waveform wherever a species is named.
- Limit coral to a single capsule per screen.

**Don't**
- Don't add drop shadows to cards — only discs and the tab action float.
- Don't introduce a second brand hue; blues and purples belong to no component.
- Don't set long text in white on moss or in moss on white below 13pt.
- Don't use photos, glassy blurs over content, or grouped `List` styling.
