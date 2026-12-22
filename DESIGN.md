# ShieldCheck design

Direction: **Highlighter + Signal**. A printed message on a desk, marked with a highlighter, and one block of signal colour for the answer. Colour structure is adapted from the Wise and IBM entries in [awesome-design-md](https://github.com/VoltAgent/awesome-design-md).

Expression level: L1, a trust tool people use when they are worried. Calm and high contrast, with one memorable moment.

**Signature moment:** the scanned link set as large as it fits, with the part someone had to register marked in yellow.

## Tokens

They live in `:root` (light) and `:root[data-theme="dark"]` in `frontend/styles.css`. Do not use a colour outside them.

| Role | Token | Use |
|---|---|---|
| Page, sheet | `--surface-0`, `--surface-1` | Cool grey page, white sheet |
| Text | `--text-1`, `--text-2`, `--text-3` | Primary, secondary, large grey link parts only |
| Marker | `--marker`, `--on-marker` | Only the link owner and the logo. Text on it is dark in both themes |
| Signal | `--safe`, `--caution`, `--danger` | Only the verdict block |
| Danger text | `--danger-text` | Bad findings and errors on the page or sheet |

Type is one self-hosted family, Anek Latin, at weights 400 and 500. Its condensed width is for the verdict and the link. Everything else is normal width, sentence case, 16px or larger.

## Logo

A shield split by the slash of a web address: what comes before the slash is who you are dealing with. The yellow half is the marker, the other half takes the text colour. `favicon.svg` puts it on an ink tile with a wider slash so it survives 16px. Keep the slash at 15 degrees and clear space of half the shield's width.

## Dark mode

- An inky blue-black, never pure black. The sheet is lighter than the page. Marker and signal blocks are the same in both themes, so a verdict always looks the same.
- `theme.js` runs before the first paint. The first visit follows the device, then the choice is kept in `localStorage`.
- The switch throws ink: splats land from the switch outwards, then bleed together (1s). Back to light, the ink drains into the switch. Pressing again turns the ink around from where it is.
- The ink is a generated `clip-path` on the page's View Transition, so there are no images. Browsers without it, and `prefers-reduced-motion`, switch at once.

## Rules

- Never rely on colour alone: every verdict also says what to do.
- A check that failed is shown as failed.
- Motion is the verdict arriving (250ms), the marker stroke (600ms) and the theme ink (1s). All are off under `prefers-reduced-motion`.
- No inline scripts, styles or third-party files. The CSP blocks them.
- Insert scan data with `textContent`, never `innerHTML`.
