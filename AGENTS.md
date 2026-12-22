# Standing rules

- Interface work follows `DESIGN.md`: level L1, tokens in `frontend/styles.css`, signature moment is the highlighted link owner.
- Read the matching skill in `.claude/skills/` or `.agents/skills/` (local, not committed) before a design step.
- Check pages at 1440, 390 and 320 wide, with a long link and each verdict.
- Before finishing: run `pytest tests/test_security.py`, and confirm no error text or API key can reach the browser.
- Work on a branch. `main` may deploy automatically. `v1.0-original` is the version before the redesign.
