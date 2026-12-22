# Skill ledger

| Step | Source | Applied | Where |
|---|---|---|---|
| Level and archetype | UI playbook part 12 | L1 trust tool: no intro, WebGL or smooth-scroll library | `DESIGN.md` |
| Tokens and motion | ULTIMATE A3, A4 | Easing, durations, radius, press scale | `frontend/styles.css` `:root` |
| Quality filter | unslop, hallmark | No emoji, eyebrows or gradients; weights 400 and 500; `sloplint` has 0 FAIL | `frontend/` |
| Copy | copywriting | Concrete lines, no invented proof | `frontend/index.html` |
| Logo | logo-design | Concepts, SVG audit, 16px and reversed tests; "One slash" chosen by the owner | `frontend/favicon.svg`, `frontend/index.html` |
| Theme ink | micro-transitions (dark-mode wipe), interrupt-ui | Generated ink splats reveal the dark page, reversible midway | `frontend/theme.js` |
| Worst-case data | break-ui | Very long link, markup in model output, every error state | `frontend/app.js` |
| Headers and CSP | security 08 | Strict CSP without inline code, CORS allow-list | `frontend/vercel.json`, `backend/main.py` |
| Abuse and errors | security 17 | Rate limits, size caps, fail closed, generic errors | `backend/main.py`, `backend/scanner.py` |
| LLM | security 18 | Message kept apart from instructions, output validated | `backend/llm_analysis.py` |

Applied from the library's summaries, not the full `SKILL.md` files. Unused: GSAP, Lenis, React Three Fiber, React Bits, Hairline, Astryx and 21st, because a plain static page at L1 does not need them.

`sloplint` REFLEX kept: pure white for the sheet, inputs and text on signal colours, for maximum contrast.
