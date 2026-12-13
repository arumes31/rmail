# README visuals

| File | What it is | How to change it |
| --- | --- | --- |
| `banner-{light,dark}.svg` | Animated hero banner (1280×320) | Edit the SVG by hand |
| `features-{light,dark}.svg` | Feature cards with animated icons | Edit the SVG by hand |
| `how-it-works-{light,dark}.svg` | Request flow with moving dashes | Edit the SVG by hand |
| `../social-preview.png` | Link preview (1280×640) | Screenshot of `banner-dark.svg` on `#0f141a`, after the intro (~4 s) |
| `../../assets/readme/demo.{gif,mp4}`, `calendar.png` | Webmail walkthrough and calendar screenshot | `sh scripts/record-demo.sh` |

Rules for the SVGs, because GitHub loads them through `<img>`:

- No external fonts or images. Use the system font stack
  (`system-ui, -apple-system, "Segoe UI", Roboto, sans-serif`).
- Animate only `opacity`, `transform` and `stroke-dashoffset`. A CSS
  `transform` replaces an element's `transform` attribute, so put the animated
  class on an inner `<g>` inside the positioned one.
- Keep `@media (prefers-reduced-motion: reduce)` and make sure the final,
  static frame shows everything.
- Light and dark files must stay in step; only the colours differ.
- Keep each file under 1 MB (they are a few KB).

`scripts/record-demo.sh` starts a fresh device lab, seeds five synthetic
messages, runs `scripts/demo/demo.spec.mjs` in Chromium at 1920×1080 with a
drawn pointer, writes the 1080p MP4 and a 1280 px GIF, and deletes the lab.
It needs only Docker.
