# ShieldCheck design

Direction: **Highlighter + Signal**. A printed message on a desk, marked with a highlighter, and one block of signal colour for the answer. Colour structure is adapted from the Wise and IBM entries in [awesome-design-md](https://github.com/VoltAgent/awesome-design-md).

Expression level: L1, a trust tool people use when they are worried. Calm and high contrast, with one memorable moment.

**Signature moment:** the scanned link set as large as it fits, with the part someone had to register marked in yellow.

## Tokens

They live in `:root` in `frontend/styles.css`. Do not use a colour outside them.

| Role | Token | Use |
|---|---|---|
| Page, sheet | `--surface-0`, `--surface-1` | Cool grey page, white sheet |
| Text | `--text-1`, `--text-2`, `--text-3` | Primary, secondary, large grey link parts only |
| Marker | `--marker` | Only the link owner and the logo |
| Signal | `--safe`, `--caution`, `--danger` | Only the verdict block, bad findings and errors |

Type is one self-hosted family, Anek Latin, at weights 400 and 500. Its condensed width is for the verdict and the link. Everything else is normal width, sentence case, 16px or larger.

## Rules

- Never rely on colour alone: every verdict also says what to do.
- A check that failed is shown as failed.
- Motion is the verdict arriving (250ms) and the marker stroke (600ms). Both are off under `prefers-reduced-motion`.
- No inline scripts, styles or third-party files. The CSP blocks them.
- Insert scan data with `textContent`, never `innerHTML`.
