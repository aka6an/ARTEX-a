#!/usr/bin/env bash
# render-diagrams.sh
#
# Renders every Mermaid source in diagrams/ to an SVG in images/.
# The Markdown files embed the same Mermaid text directly, which GitHub draws natively; the SVG files
# are for slides, documents and anywhere else that cannot render Mermaid. Labels are plain SVG text
# (htmlLabels is off in diagrams/mermaid-config.json) so the files also open outside a browser.
#
# Requires: Node.js 18+, and Google Chrome or Chromium.
# Usage:    tools/render-diagrams.sh
#           CHROME_PATH=/path/to/chrome tools/render-diagrams.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
src="$root/diagrams"
out="$root/images"

chrome="${CHROME_PATH:-}"
if [[ -z "$chrome" ]]; then
  for candidate in google-chrome google-chrome-stable chromium chromium-browser; do
    if command -v "$candidate" >/dev/null 2>&1; then
      chrome="$(command -v "$candidate")"
      break
    fi
  done
fi
if [[ -z "$chrome" ]]; then
  echo "No Chrome or Chromium found. Set CHROME_PATH to the browser binary." >&2
  exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
printf '{"executablePath":"%s","args":["--no-sandbox","--disable-gpu"]}\n' "$chrome" > "$work/puppeteer.json"

mkdir -p "$out"
count=0
for file in "$src"/*.mmd; do
  name="$(basename "$file" .mmd)"
  echo "Rendering $name"
  PUPPETEER_SKIP_DOWNLOAD=1 npx --yes @mermaid-js/mermaid-cli@11 \
    --input "$file" \
    --output "$out/$name.svg" \
    --configFile "$src/mermaid-config.json" \
    --puppeteerConfigFile "$work/puppeteer.json" \
    --backgroundColor white \
    --quiet
  # Mermaid relies on CSS to keep the spaces between words. Renderers that are not browsers (Office,
  # librsvg, some PDF tools) need the XML attribute instead, or the words run together.
  sed -i.bak -E '0,/<svg /s//<svg xml:space="preserve" /' "$out/$name.svg"
  rm -f "$out/$name.svg.bak"
  count=$((count + 1))
done
echo "Rendered $count diagrams to ${out#"$root"/}/"
