# TALOS V23 readability patch

Apply this small overlay only to the V23 Final 321 release. Stop Streamlit first, extract directly into the V23 folder with overwrite, then restart. It contains no database, credentials, AI model or wallpaper.

- Compact source brief: flattened Canadian advisories show the reported issue, clearly qualified single-product version mentions and update guidance. Other records show bounded complete sentences or a title and source link, rather than a very long paragraph.
- Native Streamlit toolbar chrome is hidden. Preserve the sidebar's reopening control (verified against the pinned Streamlit 1.68 component markup).
- Arena no longer shows the decorative clock/case prefix or free-text reasoning field. Multiple-choice decisions and feedback remain; saved report identities and old research records are unchanged.
- PDF reports now contain the source and main findings, training context, choices and feedback, actions and relevant limitations. Full original evidence and metadata remain in JSON. A representative completed Samba scenario rendered to one readable A4 page; larger records may use more pages.
- Codex technique descriptions omit inline citation markers and raw Markdown link syntax for readability. The bundled MITRE dataset is unchanged.
- Verification: 105 unit tests and 29 UI smoke checks passed. UI tests use mocked Ollama and temporary databases; browser visual appearance and live inference still need verification on the target Windows machine.
