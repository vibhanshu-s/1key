---
name: 1Key
description: Warm gray frames the work. One orange stroke stands for the secret nobody reads.
colors:
  dark: "#252422"
  gray: "#403d39"
  stone: "#ccc5b9"
  cream: "#fffcf2"
  orange: "#eb5e28"
  orange-lit: "#f17a4c"
  site-edge: "#8a857c"
  app-lift: "#524e49"
  app-muted: "#b9b2a6"
  app-line: "#635f58"
  app-edge: "#989186"
  app-danger: "#f9b496"
typography:
  site-display:
    fontFamily: "Source Sans 3, Source Sans Fallback, system-ui, sans-serif"
    fontSize: "clamp(2.7rem, 6.3vw, 5.5rem)"
    fontWeight: 640
    lineHeight: 1.06
    letterSpacing: "-0.022em"
  site-statement:
    fontFamily: "Source Sans 3, Source Sans Fallback, system-ui, sans-serif"
    fontSize: "clamp(2rem, 4.2vw, 3.5rem)"
    fontWeight: 640
    lineHeight: 1.12
    letterSpacing: "-0.016em"
  site-headline:
    fontFamily: "Source Sans 3, Source Sans Fallback, system-ui, sans-serif"
    fontSize: "clamp(1.9rem, 3.2vw, 2.75rem)"
    fontWeight: 640
    lineHeight: 1.14
    letterSpacing: "-0.016em"
  site-step:
    fontFamily: "Source Sans 3, Source Sans Fallback, system-ui, sans-serif"
    fontSize: "clamp(1.6rem, 2.3vw, 1.875rem)"
    fontWeight: 640
    lineHeight: 1.2
    letterSpacing: "-0.01em"
  site-title:
    fontFamily: "Source Sans 3, Source Sans Fallback, system-ui, sans-serif"
    fontSize: "1.5rem"
    fontWeight: 640
    lineHeight: 1.28
    letterSpacing: "-0.006em"
  site-lead:
    fontFamily: "Source Sans 3, Source Sans Fallback, system-ui, sans-serif"
    fontSize: "1.3125rem"
    fontWeight: 420
    lineHeight: 1.55
    letterSpacing: "0.004em"
  site-body:
    fontFamily: "Source Sans 3, Source Sans Fallback, system-ui, sans-serif"
    fontSize: "1.1875rem"
    fontWeight: 420
    lineHeight: 1.6
    letterSpacing: "0.004em"
  site-label:
    fontFamily: "Source Sans 3, Source Sans Fallback, system-ui, sans-serif"
    fontSize: "1.0625rem"
    fontWeight: 500
    lineHeight: 1.6
    letterSpacing: "0.004em"
  site-code:
    fontFamily: "Cascadia Mono, ui-monospace, Menlo, Consolas, monospace"
    fontSize: "1rem"
    lineHeight: 1.7
  app-screen:
    fontFamily: "Source Sans 3, Segoe UI, system-ui, sans-serif"
    fontSize: "28px"
    fontWeight: 650
    lineHeight: 1.15
    letterSpacing: "-0.015em"
  app-dialog:
    fontFamily: "Source Sans 3, Segoe UI, system-ui, sans-serif"
    fontSize: "22px"
    fontWeight: 650
    lineHeight: 1.25
    letterSpacing: "-0.01em"
  app-section:
    fontFamily: "Source Sans 3, Segoe UI, system-ui, sans-serif"
    fontSize: "18px"
    fontWeight: 650
    lineHeight: 1.3
    letterSpacing: "-0.005em"
  app-name:
    fontFamily: "Source Sans 3, Segoe UI, system-ui, sans-serif"
    fontSize: "16px"
    fontWeight: 600
    lineHeight: 1.35
  app-body:
    fontFamily: "Source Sans 3, Segoe UI, system-ui, sans-serif"
    fontSize: "16px"
    fontWeight: 400
    lineHeight: 1.5
  app-detail:
    fontFamily: "Source Sans 3, Segoe UI, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.5
  app-code:
    fontFamily: "Cascadia Mono, ui-monospace, Consolas, monospace"
    fontSize: "14px"
    lineHeight: 1.55
rounded:
  control: "6px"
  app-card: "8px"
  app-dialog: "10px"
  site-panel: "10px"
spacing:
  app-card-gap: "10px"
  app-gutter: "20px"
  app-gutter-narrow: "14px"
  app-dialog: "26px"
  site-tile-gap: "20px"
  site-column-gap: "32px"
  site-gutter: "32px"
components:
  app-button-primary:
    backgroundColor: "{colors.orange}"
    textColor: "{colors.dark}"
    rounded: "{rounded.control}"
    padding: "6px 16px"
    height: "40px"
  app-button-primary-hover:
    backgroundColor: "{colors.orange-lit}"
  app-button-secondary:
    backgroundColor: "{colors.gray}"
    textColor: "{colors.stone}"
    rounded: "{rounded.control}"
    padding: "6px 16px"
    height: "40px"
  app-button-row:
    backgroundColor: "{colors.gray}"
    textColor: "{colors.stone}"
    rounded: "{rounded.control}"
    padding: "4px 14px"
    height: "34px"
  app-input:
    backgroundColor: "{colors.gray}"
    textColor: "{colors.stone}"
    rounded: "{rounded.control}"
    padding: "8px 13px"
    height: "44px"
  app-list:
    backgroundColor: "{colors.gray}"
    textColor: "{colors.stone}"
    rounded: "{rounded.app-card}"
  app-tile:
    backgroundColor: "{colors.app-lift}"
    textColor: "{colors.stone}"
    rounded: "{rounded.control}"
    size: "40px"
  app-dialog:
    backgroundColor: "{colors.gray}"
    textColor: "{colors.stone}"
    rounded: "{rounded.app-dialog}"
    padding: "{spacing.app-dialog}"
    width: "416px"
  secret-bar:
    backgroundColor: "{colors.orange}"
    width: "46px"
    height: "10px"
  site-button-primary:
    backgroundColor: "{colors.orange}"
    textColor: "{colors.dark}"
    rounded: "{rounded.control}"
    padding: "0 26px"
    height: "52px"
  site-button-primary-hover:
    backgroundColor: "{colors.orange-lit}"
  site-redaction:
    backgroundColor: "{colors.orange}"
    textColor: "{colors.dark}"
    typography: "{typography.site-code}"
    padding: "3px 13px"
---

# Design System: 1Key

## Overview

**Creative North Star: "The Folded Orange Stroke"**

The logo is one line folded into a 1 and a K, with one orange stroke in it. That stroke stands for the secret. In the app it is the cut orange bar beside each saved item. On the website it is the bar where a login used to be. Everything else stays quiet: warm gray and one typeface.

There is one brand and there are two surfaces. The app window is for doing: a plain work area, and one question at a time. The website is for understanding: large headlines, and real app screens. They share one set of colours, one typeface and one flat way of building. Their type sizes are tuned for each surface.

The owner chose Source Sans 3 on 2026-12-22 from published systems shown on the real app and website, and later that day replaced navy and gold with five shades of their own.

The brand is not a padlock-and-shield security page, and the app is not a grey settings page with one accent button. A small lock icon in the app is only the Lock button.

**Key Characteristics:**

- Warm grays with one accent, orange.
- Flat colour and hairlines. No gradients, no glow, no floating cards.
- Orange bars with slanted ends, taken from the logo.
- Source Sans 3 for all interface text, at sizes that are easy to read.
- The website is #252422 and the app #403d39 for everyone, whatever theme the computer uses.
- Real app screens in every large spot. The logo is flat and small.
- Short motion that shows where something came from, or that something was hidden.

## Colors

The owner picked the palette on 2026-12-22 from a picture of five shades and named the job of each: "use orange shade instead of golden and dark gray(252422) to instead of blue, use all of these shades for the website, for the app it will be 403d39 with ccc5b9 and eb5e28". It replaces the navy and gold of the first logo picture. Every computer shows the same colours, day or night.

- **Dark** (#252422): the website and video background, and the text on orange everywhere.
- **Gray** (#403d39): every surface of the app. On the website, raised blocks such as code, and hairlines.
- **Stone** (#ccc5b9): all app text, and running text on the website.
- **Cream** (#fffcf2): website and video headings. Not used in the app.
- **Orange** (#eb5e28): the main action, the chosen app tab, the play button, website links and the hidden secret.
- **Lit Orange** (#f17a4c): hover on orange, and the app's focus ring.
- **Steps between them:** app lift (#524e49) for letter tiles and hover, quiet app text (#b9b2a6), app hairline (#635f58), control edges (#8a857c website, #989186 app). App errors use a pale orange (#f9b496), because orange itself is too faint to read on gray.

**The Five Shades Rule.** Never add a hue. A new shade is a step between two of the five. Separate it with a hairline and space. Logos of other software keep their own colours, and the example shop is a white page because it stands for somebody else's website.

**The Orange Has a Job Rule.** Orange means the main action, the chosen tab or the hidden secret. The other orange in the build is small and works for its place: the logo, the agent count, the strength meter, the header focus ring, the skip link and selected text. Do not add more.

**The Outline Row Rule.** A repeated button inside a list row, such as Connect, is an outline and not orange.

**The Orange Is Not Text Rule.** Only website links on #252422 may be orange (4.5 to 1). On #403d39 it is a fill or a line, never small text (3.2 to 1). Text on orange is #252422; cream on orange fails.

## Typography

**Display and Body Font:** Source Sans 3 (with Segoe UI and system fallbacks)
**Label/Mono Font:** Cascadia Mono, which Windows already has

Source Sans 3 is Adobe's open typeface for screens. Its letters stay apart at small sizes, which matters in a small window. Both surfaces ship the same font file. The logo's lettering is outlines, so never retype it.

### Hierarchy

Website:

- **Display** (640, clamp(2.7rem, 6.3vw, 5.5rem), 1.06): the opening line only. On phones clamp(1.9rem, 10vw, 3rem).
- **Statement** (640, clamp(2rem, 4.2vw, 3.5rem), 1.12): the sentence under the preview, and the download heading.
- **Headline** (640, clamp(1.9rem, 3.2vw, 2.75rem), 1.14): section headings.
- **Step** (640, clamp(1.6rem, 2.3vw, 1.875rem), 1.2): setup steps and "1Key itself contacts nobody", so they read as part of their section.
- **Title** (640, 1.5rem, 1.28): tile and column headings, and the early-release warning at normal weight.
- **Lead** (420, 1.3125rem, 1.55): introductions and questions, up to 60ch.
- **Body** (420, 1.1875rem, 1.6): text. No paragraph runs past about 75 characters a line.
- **Label** (1.0625rem): navigation, small buttons, tabs, footer.
- **Code** (1rem, 1.7): real agent answers and commands. Never under 14px.

Every size is one of these roles, set once at the top of the style sheet. Text is light on dark gray, so body text is slightly heavier, wider and further apart than it would be on white. Button labels are centred by their capital letters. The fallback font is scaled to the same height, so nothing jumps while the font loads.

App:

- **Screen** (650, 28px, 1.15): the opening screens.
- **Dialog** (650, 22px, 1.25): dialog questions and the empty page.
- **Section** (650, 18px, 1.3): headings inside a page.
- **Name** (600, 16px, 1.35): saved items and agents.
- **Body** (400, 16px, 1.5): normal text. Buttons use weight 600. Muted text stops at 62ch.
- **Detail** (400, 14px): times, addresses and hints. Explanations in cards are Body. Labels are 14px at weight 600.
- Text is 420 weight, 1.55 line height and .004em wider, because light letters on dark gray look thinner.
- **Code** (14px, 1.55): setup text. Backup codes use the same size with 1.8 line height.

### Named Rules

**The One Voice Rule.** Source Sans 3 carries all interface text on both surfaces. Monospace is only for text a machine wrote or will read: codes, commands and agent answers.

**The Fourteen Rule.** No sentence in the app is smaller than 14px. Only the agent count uses 13px.

**The Fixed App Type Rule.** App text uses fixed pixel sizes, because the window opens at 480 by 740. Only the website's large text grows with the screen.

## Layout

**App.** One column, at most 620px wide, with 20px side gutters (14px at 420px and below). The header with the logo, Lock button and four equal tabs stays at the top. Items sit in one bordered list with a rule between rows. Settings cards sit 10px apart. Dialogs are at most 416px wide with 26px padding. At 700px and below, cards with a menu or several buttons stack. At 420px and below, item buttons move to their own line.

**Website.** A centred column of at most 1240px, with 32px at each side. This becomes 24px at 900px and below, and 20px at 640px and below. Large sections use roughly 96px to 128px of vertical padding, and 64px to 88px on small screens.

- The website opens on one centred line and two buttons. A panel follows, its top edge already on the first screen, and plays a silent 17.6 second preview of the real app. Phones get their own 4:5 version, so its text stays readable. The panel is at most 960px wide. One round orange play button sits in its bottom right corner, and a click anywhere on it opens the video, also at most 960px wide. A small round pause button appears beside it on hover or keyboard focus. On touch screens it always shows, in the top right corner, which no scene uses. With reduced motion nothing plays by itself and there is no pause button.
- The proof section shows two panels side by side. The second starts 56px lower.
- Setup keeps an app window in place while the steps scroll past, at 901px wide and 620px high or more. Smaller screens get a sideways row of screens.
- The control tiles use twelve columns in a 7 and 5, then 5 and 7 split with a 20px gap. They become one column at 900px and below.
- At 640px and below, the text links in the navigation go away and Download stays.
- The footer has Contact and GitHub beside the logo. Their addresses come from `website/links.json`, and a link without an address is left out.

## Elevation & Depth

Depth comes from tone and hairlines. Lists, cards and tiles are flat. A shadow means one thing: this window sits in front of something else.

### Shadow Vocabulary

- **App overlay** (`0 16px 40px -12px rgba(6, 14, 32, .4)`): dialogs and the toast.
- **Website window** (`0 24px 48px -20px #020610cc`): the API key form.

### Named Rules

**The Question Comes Forward Rule.** Only dialogs and the toast cast a shadow in the app, and a dialog also gets a dark backdrop (`rgba(3, 8, 18, .72)`). Nothing in the page behind competes with a question.

## Shapes

Corners are small and shared. Only the two controls on the preview are round, as on any video player.

- **10px:** dialogs, website pictures, panels and website code blocks.
- **8px:** app lists, cards, notes, backup codes and the toast, and the website's example switch.
- **6px:** buttons, fields, tiles and app code.

The secret shape is an orange bar with slanted ends. In the app's list it is 46px by 10px, cut with `polygon(9px 0, 100% 0, calc(100% - 9px) 100%, 0 100%)`. That lean follows the orange stroke in the logo. The website uses the same 9px cut around the `[REDACTED-BY-1KEY]` text, and the permission question uses a 58px by 8px bar with a 7px cut.

### Named Rules

**The Logo Cut Rule.** An orange bar that stands for a secret has slanted ends that lean like the logo's stroke. Never give it round or square ends.

## Components

### Buttons

Buttons are firm and plain, and one action leads.

- **App main:** orange, 40px high, 6px corners. The opening screens use a 48px version. Hover uses the lit orange.
- **App secondary:** plain surface with a control edge. The edge turns to ink on hover.
- **App quiet:** no border, muted text, soft fill on hover. Danger buttons change only the text colour.
- **App row:** an outline, 34px high, for Connect and Repair.
- **App states:** press moves down 1px, disabled is 50% clear, and focus is a 2px ring with a 2px gap. While a form works, a slanted line runs along the bottom of its button and the words stay.
- **Website main:** orange, 52px high (42px in the navigation). Hover uses the lit orange and nothing moves.
- **Website second:** no fill, with a control edge, beside the main button in the hero.

### Cards / Containers

- **App lists:** one hairline border around all rows, 8px corners, a rule between rows.
- **App cards:** plain surface, hairline border, 8px corners, no shadow. "What leaves this computer" looks like the others.
- **Notes:** the app gray with an orange line. They say what the person could lose.
- **Website tiles:** 10px corners and up to 36px of padding. One shows the real API key form, one the passphrase field, one with the Activity page. "1Key itself contacts nobody" is plain text on the page, with no box.

### Saved items and tiles

Each saved item has a letter tile, a name with the secret bar, a line of detail, and quiet Change and Remove buttons. The tile is 40px with 6px corners, in the app lift (#524e49) for every item.

Software products show their real logo on a soft tile: Claude Code, Codex, Cursor, OpenCode, Gemini, Windsurf and VS Code. The logos are built into both surfaces and keep their own colours. Saved items always use the letter, because asking a website for its icon would contact it.

**The Letters for Saved Items Rule.** Saved items get a letter tile, never a site icon. Real logos are only for software products 1Key knows.

### Inputs / Fields

App fields are 44px high with a control edge and 6px corners. Focus adds a 2px lit orange ring. The label sits above the field at 14px and weight 600. Errors appear in words below, in the danger colour. The strength meter is a slanted bar that fills with orange.

### Navigation

- **App:** four equal text tabs on gray. A slanted orange marker slides under the chosen one. New pages enter from the side their tab is on.
- **Website:** a 68px bar with the horizontal logo, four links and Download. It has the page's own colour, and a hairline appears under it as the page moves.
- **Website example switch:** a gray block (#403d39) slides behind the chosen example. It is not orange.

### Permission question

The top band shows a neutral robot, an orange bar and the 1K symbol: 1Key stands between the program and the secret. Below are the question, the facts, the passphrase field and two buttons. The buttons stay visible when the text is long.

**The Neutral Robot Rule.** The question always shows the robot, never a product logo. A program chooses its own name and could call itself "Claude". The text names what is asking, and the facts show where the request came from. For the same reason, "Using 1Key now" shows a letter, not a logo. Real logos belong to the list where the user connects a product.

### Logo

Use the folded 1K symbol, the horizontal lockup or the vertical lockup from `website/brand/`. Each has a dark version (#252422) and a cream version (#fffcf2) for dark grounds. The stroke is orange in both. The owner asked for orange instead of gold, so this replaces the gold of their first logo picture. `make.mjs` writes them all from one set of outlines. The small icon has heavier lines so it stays clear at small sizes.

### Pictures

**The Product First Rule.** Large spots show the real app with made-up data,. The logo is flat only, never in 3D, and never larger than a normal header or sign-off mark. This holds for the app, the website, the videos and the ads.

### Motion

- **Shared ease:** `cubic-bezier(.16, 1, .3, 1)`: a fast start and a soft stop.
- **App:** colours change in 0.15s, pages enter in 0.3s, the tab marker takes 0.32s and unlocking takes 0.5s. Dialogs arrive in 0.32s and leave in 0.14s. A new item draws its orange bar in 0.7s.
- **Website:** the opening line types itself in about two seconds behind an orange caret cut at the logo's angle, then the buttons and the preview arrive. Only two lines type: the opening and the statement. Tied to the scroll, the preview grows to its full size and app windows rise into their panels. The agent's answer slides out of the website picture, then the orange bar wipes over the login in 0.9s.
- **Typed lines** are laid out in full from the start, so nothing below them shifts, and screen readers get the whole sentence at once.
- **The preview** plays only while on screen, has a Pause button, and does not start by itself with reduced motion.

**The At Once Rule.** With reduced motion, every state shows at once. Entrances, slides, wipes and size changes are off, and nothing waits for an animation before it can be read or used.

## Do's and Don'ts

### Do:

- **Do** use the five shades and Source Sans 3 in the app and on the website.
- **Do** keep orange for the main action, the chosen tab and the hidden secret.
- **Do** cut the ends of the secret bar like the logo's stroke.
- **Do** keep text contrast at 4.5 to 1 or more, and put #252422 text on orange.
- **Do** keep corners at 10px, 8px and 6px on both surfaces.
- **Do** make any new shade a step between two of the five.
- **Do** keep the early-release warning next to the download button, in the same view and in strong text.
- **Do** build every app font, picture and logo into the program. The content security policy allows only the app's own files and inline image data, and a test fails if the page files mention an outside address.
- **Do** check the app in reduced motion at 480 by 740, with Windows set to light and to dark, and the website in reduced motion from 320px wide.

### Don't:

- **Don't** redraw, recolour, stretch or retype the logo. Use the files in `website/brand/`.
- **Don't** put a product logo in the permission question or beside a program in "Using 1Key now".
- **Don't** load site icons for saved items. They use letter tiles.
- **Don't** load fonts, scripts, pictures or anything else from the internet on either surface.
- **Don't** show a saved secret in the app, not even a made-up one for looks. Show the bar. Backup codes are the one exception, shown once when they are made.
- **Don't** use orange for repeated row buttons, decoration or running text.
- **Don't** render the logo, a key or a padlock in 3D or use one as a picture. Show the product.
- **Don't** add gradients, glows, coloured letter tiles or shadows under cards.
- **Don't** make a state depend on motion. It must be complete when animations are off.
