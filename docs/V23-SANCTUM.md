# V23 Sanctum — release notes

This release is a complete V23 application bundle, suitable for an overlay onto an existing V23 folder. It includes the V23.1 workbench, its classification fixes and the interactive Arena.

## Design

- Original AI-generated guardian-vault wallpaper based on the user's existing mask artwork. Full-width Citadel showcase, darker wallpaper behind working screens.
- Warm obsidian, patinated bronze, parchment text, matching gold controls. Native success, error and warning colors retain meaning; informational notices use bronze.
- Persistent desktop sidebar; native Streamlit collapse control remains. On narrow screens the sidebar collapses and the hero adapts to a vertical layout.
- Matching globe, domain progress dial, ATT&CK explorer and legacy investigation panels.
- Only the artwork is served in the static directory. No remote artwork, font, CSS or JavaScript dependency.
- Existing favicon and original banner are retained as legacy assets.

## Upgrade on Windows

First close Streamlit (Ctrl+C), make a backup, and put the downloaded ZIP in the existing V23 folder.

```powershell
cd "$HOME\OneDrive\Desktop\TALOS\V23"
Expand-Archive -LiteralPath ".\AOTIS-TALOS-V23-Sanctum-Final.zip" -DestinationPath $PWD.Path -Force
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python -m scripts.smoke_ui
python -m streamlit run app.py --server.address 127.0.0.1
```

The dependencies pin Streamlit 1.68.0, the version used in verification. An existing installation with that version does not need a new download. No new model is necessary: the already-installed local Ollama model is compatible. Double-click START-TALOS.bat to launch instead of using the last command.

Do not delete the existing V23 folder or data directory. Local DB files and generated reports are deliberately excluded from this archive. This release neither performs a database migration nor changes the model or feed APIs.

## Verification scope

88 unit tests, the synthetic-data/mocked-Ollama UI acceptance smoke, CSS syntax and local browser checks of all seven primary views. Desktop and narrow Citadel layouts were visually inspected. This is not a new test of live source availability, Ollama model accuracy, or Windows-specific rendering. Research claims still require independent annotations and held-out evaluation. The existing report snapshots are not retroactively rewritten.
