from pathlib import Path

project = 'sdv-org-cert'
release = (Path(__file__).resolve().parents[2] / 'VERSION').read_text().strip()
language = 'de'
html_theme = 'alabaster'
