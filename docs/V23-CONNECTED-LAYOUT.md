# TALOS V23 Sanctum — Connected layout patch

Apply this overlay to the existing V23 Sanctum project, not to an empty directory.
It updates only the two stylesheet files and the Streamlit workbench renderer.
The approved Sanctum artwork, core modules, configuration, SQLite intelligence
records, reports, and Ollama settings are not in the patch.

1. Stop the existing server with Ctrl+C in its PowerShell window.
2. Put TALOS-V23-Connected-UI-Patch.zip beside app.py in your V23 folder.
3. Run:
   `Expand-Archive -LiteralPath ".\TALOS-V23-Connected-UI-Patch.zip" -DestinationPath $PWD.Path -Force`
4. Run `python -m streamlit run app.py` and refresh the browser.

## Changes
- Connected status strips, shared intelligence panels, record rows with thin
  separators, compact controls and a single Forge evidence grid.
- Unified mission decisions, report and research panels; matching shared control
  styles across Codex and legacy investigation tools.
- Explicit horizontal Altair chart: record count on x, threat category on y.
- Corrected Streamlit's negative Markdown margin in compact layouts; responsive
  status and fact grids.

## Verification
- 88 automated unit tests passed.
- UI smoke passed with temporary database fixtures and mocked local AI.
- Rendered browser checks visited Citadel, Oracle, Forge, Arena, Archive,
  Research Lab, Codex, IP and domain investigation, tabletop and KEV lab;
  checked Citadel at desktop and mobile widths and the horizontal chart.
  No browser page errors observed.
- This is a presentation change, not a new intelligence classifier or model.
  No live feed or Ollama integration test was performed for this patch.
  Windows-specific rendering has not been independently tested.
