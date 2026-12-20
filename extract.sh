#!/usr/bin/env bash
# extract.sh — download, unpack, and analyze a Chrome/Edge Web Store extension.
#
# Usage:
#   ./extract.sh <identifier> [--no-beautify]
#
# <identifier> can be:
#   - a Chrome Web Store URL:  https://chromewebstore.google.com/detail/<slug>/<32-char-id>
#                               (also accepts the legacy chrome.google.com/webstore/detail/... form)
#   - a bare 32-character extension ID (lowercase a-p), e.g. cjpalhdlnbpafiamejdnhcphjbkeiagm
#
# Uses the same undocumented-but-stable Google Web Store update endpoint that
# the `chrome://extensions` auto-updater itself uses. No API key needed.
#
# Output: extractions/<name>-<version>-<id-prefix>/
#           extension/    unpacked source (CRX header stripped, then unzipped)
#           ANALYSIS.md   automated characteristics report
#           <id>.crx      the raw signed package

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTROOT="${HERE}/extractions"
mkdir -p "$OUTROOT"

BEAUTIFY=1
POSITIONAL=()
for a in "$@"; do
  case "$a" in
    --no-beautify) BEAUTIFY=0 ;;
    *) POSITIONAL+=("$a") ;;
  esac
done
set -- "${POSITIONAL[@]}"

arg="${1:?usage: extract.sh <chrome-web-store-url|32-char-extension-id> [--no-beautify]}"

id=""
if [[ "$arg" =~ ([a-p]{32}) ]]; then
  id="${BASH_REMATCH[1]}"
fi
if [[ -z "$id" ]]; then
  echo "Could not find a 32-character extension ID (letters a-p only) in: $arg" >&2
  exit 1
fi

echo ">> extension id: ${id}" >&2

tmpdir=$(mktemp -d "${OUTROOT}/.tmp-${id}.XXXXXX")
trap 'rm -rf "$tmpdir"' EXIT

crx="${tmpdir}/${id}.crx"
url="https://clients2.google.com/service/update2/crx?response=redirect&prodversion=120.0.0.0&acceptformat=crx2,crx3&x=id%3D${id}%26uc"

echo ">> downloading ${url}" >&2
curl -sL -o "$crx" "$url"

if [[ "$(head -c4 "$crx" 2>/dev/null)" != "Cr24" ]]; then
  echo "Download did not return a CRX file — extension may be unpublished, region-restricted, or Google changed the endpoint." >&2
  echo "First 200 bytes of the response:" >&2
  head -c 200 "$crx" >&2
  echo "" >&2
  exit 1
fi

zip="${tmpdir}/${id}.zip"
python3 "${HERE}/strip_crx.py" "$crx" "$zip"

extdir="${tmpdir}/extension"
mkdir -p "$extdir"
echo ">> unzipping into ${extdir}/" >&2
unzip -q "$zip" -d "$extdir"

manifest="${extdir}/manifest.json"
name="$id"
version="unknown"
if [[ -f "$manifest" ]]; then
  raw_name=$(jq -r '.name // empty' "$manifest" 2>/dev/null || true)
  # extension names are sometimes an i18n placeholder ("__MSG_appName__") —
  # not resolvable without picking a locale, so just fall back to the id.
  if [[ -n "$raw_name" && "$raw_name" != __MSG_* ]]; then
    slug=$(printf '%s' "$raw_name" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9]+/-/g; s/^-+|-+$//g')
    [[ -n "$slug" ]] && name="$slug"
  fi
  version=$(jq -r '.version // "unknown"' "$manifest" 2>/dev/null || echo unknown)
fi

final="${name}-${version}-${id:0:8}"
outdir="${OUTROOT}/${final}"
rm -rf "$outdir"
mkdir -p "$outdir"
mv "$crx" "$outdir/"
mv "$extdir" "$outdir/extension"

if [[ "$BEAUTIFY" == "1" ]] && command -v npx >/dev/null 2>&1; then
  echo ">> beautifying minified .js under 1MB (this can take a moment)..." >&2
  find "$outdir/extension" -name '*.js' -not -path '*/node_modules/*' -size -1M -print0 2>/dev/null \
    | xargs -0 -I{} npx --yes js-beautify -r -q "{}" 2>/dev/null || true

  # the 1MB cap above exists to avoid burning minutes on huge vendor bundles, but that
  # means it can silently skip the files you actually want to read: the background
  # service worker/scripts and content scripts. Beautify those regardless of size.
  manifest_for_entry="${outdir}/extension/manifest.json"
  entryfiles=()
  while IFS= read -r f; do [[ -n "$f" ]] && entryfiles+=("$f"); done < <(jq -r '
    [.background.service_worker // empty]
    + (.background.scripts // [])
    + [.content_scripts // [] | .[].js // [] | .[]]
    | flatten | .[]
  ' "$manifest_for_entry" 2>/dev/null)
  for entryfile in "${entryfiles[@]}"; do
    entrypath="${outdir}/extension/${entryfile}"
    if [[ -f "$entrypath" ]]; then
      echo ">> beautifying entry point: ${entryfile}" >&2
      npx --yes js-beautify -r -q "$entrypath" 2>/dev/null || true
    fi
  done
fi

echo ">> analyzing..." >&2
"${HERE}/analyze.sh" "$outdir" "$id" "$name" "$version"

echo "" >&2
echo "Done: ${outdir}" >&2
echo "  extension/    unpacked source" >&2
echo "  ANALYSIS.md   characteristics report" >&2
