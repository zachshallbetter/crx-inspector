#!/usr/bin/env bash
# analyze.sh — generate ANALYSIS.md for an already-unpacked Chrome extension.
# Called by extract.sh, or standalone: ./analyze.sh <outdir> <id> <name> <version>

set -uo pipefail

outdir="${1:?outdir required}"
id="${2:-unknown}"
name="${3:-unknown}"
version="${4:-unknown}"

ext="${outdir}/extension"
pkg="${ext}/manifest.json"
report="${outdir}/ANALYSIS.md"

# macOS has no `timeout`/`gtimeout` by default — portable soft-timeout wrapper.
# trap ensures the watcher is reaped even if this function returns/exits abnormally
# (e.g. mid-run resource exhaustion) instead of only on the happy path.
run_with_timeout() {
  local secs="$1"; shift
  "$@" &
  local pid=$!
  ( sleep "$secs" && kill -TERM "$pid" 2>/dev/null ) &
  local watcher=$!
  trap 'kill "$watcher" 2>/dev/null; wait "$watcher" 2>/dev/null' RETURN
  wait "$pid" 2>/dev/null
  local status=$?
  return $status
}

# scope for content greps: everything except node_modules and source maps
scope_files() {
  find "$ext" -type f \
    \( -name '*.js' -o -name '*.json' -o -name '*.html' \) \
    -not -path '*/node_modules/*' \
    -not -name '*.map' 2>/dev/null
}

# excludes manifest.json — its "permissions"/URL fields are handled separately
# and shouldn't double up as "notable API usage" hits.
scope_code_files() {
  scope_files | grep -v '/manifest\.json$'
}

flags=()

{
echo "# ${name} (${id}) — Chrome Extension Analysis"
echo ""
echo "- **Version:** ${version}"
echo "- **Extension ID:** ${id}"
echo "- **Store listing:** https://chromewebstore.google.com/detail/${id}"
echo "- **Extracted:** $(date '+%Y-%m-%d %H:%M %Z')"
echo ""

# ---------- Manifest overview ----------
echo "## Manifest"
echo ""
if [[ -f "$pkg" ]]; then
  jq -r '
    "- **name:** \(.name // "n/a")",
    "- **description:** \(.description // "n/a")",
    "- **manifest_version:** \(.manifest_version // "n/a")",
    "- **homepage_url:** \(.homepage_url // "n/a")",
    "- **update_url:** \(.update_url // "n/a (Web Store default)")",
    "- **minimum_chrome_version:** \(.minimum_chrome_version // "n/a")"
  ' "$pkg" 2>/dev/null
  echo ""

  mv2=$(jq -r 'if .manifest_version == 2 then "yes" else "no" end' "$pkg" 2>/dev/null)
  if [[ "$mv2" == "yes" ]]; then
    flags+=("Manifest V2 — deprecated by Chrome; background pages run persistently rather than as a service worker, and it predates several MV3 security restrictions (stricter CSP, no remote code).")
  fi
  if jq -e '.update_url // empty | test("google") | not' "$pkg" >/dev/null 2>&1; then
    flags+=("Custom update_url (not the Web Store default) — this copy may self-update from a third-party server outside Web Store review.")
  fi

  echo "### Permissions"
  echo '```'
  jq -r '.permissions // [] | .[]' "$pkg" 2>/dev/null
  echo '```'
  echo ""
  echo "### Host permissions"
  echo '```'
  jq -r '(.host_permissions // []) + ((.permissions // []) | map(select(test("://") or . == "<all_urls>"))) | unique | .[]' "$pkg" 2>/dev/null
  echo '```'
  echo ""

  if jq -e '((.host_permissions // []) + (.permissions // [])) | index("<all_urls>")' "$pkg" >/dev/null 2>&1; then
    flags+=("Requests <all_urls> — can read/modify every page you visit, on every site.")
  fi
  sensitive_perms=$(jq -r '.permissions // [] | .[]' "$pkg" 2>/dev/null | grep -iE '^(cookies|history|downloads|tabs|webRequest|webRequestBlocking|debugger|management|proxy|privacy|nativeMessaging|clipboardRead|clipboardWrite|geolocation)$' || true)
  if [[ -n "$sensitive_perms" ]]; then
    echo "**Sensitive permissions declared:**"
    echo '```'
    echo "$sensitive_perms"
    echo '```'
    flags+=("Declares sensitive permissions: $(echo "$sensitive_perms" | tr '\n' ' ')")
    echo ""
  fi
  if jq -e '.permissions // [] | index("nativeMessaging")' "$pkg" >/dev/null 2>&1; then
    flags+=("nativeMessaging permission — can talk to a companion native executable installed on the OS, escaping the browser sandbox entirely.")
  fi

  echo "### Background"
  bgtype=$(jq -r 'if .background.service_worker then "service_worker (MV3): \(.background.service_worker)" elif .background.scripts then "scripts (MV2, persistent=\(.background.persistent // true)): \(.background.scripts | join(", "))" elif .background.page then "page (MV2): \(.background.page)" else "none declared" end' "$pkg" 2>/dev/null)
  echo "- ${bgtype}"
  echo ""

  echo "### Content scripts"
  jq -r '.content_scripts // [] | to_entries[] | "- matches: \(.value.matches | join(", "))  |  run_at: \(.value.run_at // "document_idle")  |  all_frames: \(.value.all_frames // false)  |  world: \(.value.world // "ISOLATED")"' "$pkg" 2>/dev/null
  echo ""
  if jq -e '.content_scripts // [] | any(.world == "MAIN")' "$pkg" >/dev/null 2>&1; then
    flags+=("At least one content script runs in the page's own MAIN world (not the isolated sandbox) — it shares the page's JS context directly, a stronger capability than typical content scripts.")
  fi
  if jq -e '.content_scripts // [] | any(.matches // [] | index("<all_urls>"))' "$pkg" >/dev/null 2>&1; then
    flags+=("A content script matches <all_urls> — injected into every page you load.")
  fi

  cs_count=$(jq -r '.content_scripts // [] | length' "$pkg" 2>/dev/null || echo 0)
  war_count=$(jq -r '.web_accessible_resources // [] | length' "$pkg" 2>/dev/null || echo 0)
  echo "### Other manifest surface"
  echo "- content_scripts entries: ${cs_count}"
  echo "- web_accessible_resources entries: ${war_count}"
  csp=$(jq -r '.content_security_policy // (.content_security_policy.extension_pages // empty) // empty' "$pkg" 2>/dev/null)
  [[ -n "$csp" && "$csp" != "null" ]] && echo "- content_security_policy: \`${csp}\`"
  if jq -e '.externally_connectable // empty' "$pkg" >/dev/null 2>&1; then
    echo "- externally_connectable: $(jq -c '.externally_connectable' "$pkg" 2>/dev/null)"
    flags+=("Declares externally_connectable — other extensions or specific websites can message this extension directly.")
  fi
  if jq -e '.oauth2 // empty' "$pkg" >/dev/null 2>&1; then
    echo "- oauth2 client_id: $(jq -r '.oauth2.client_id // "n/a"' "$pkg" 2>/dev/null), scopes: $(jq -r '.oauth2.scopes // [] | join(", ")' "$pkg" 2>/dev/null)"
    flags+=("Uses chrome.identity/oauth2 — authenticates against a Google (or configured) OAuth client.")
  fi
  echo ""
else
  echo "_No manifest.json found — extraction may have failed._"
  echo ""
fi

# ---------- Network endpoints ----------
echo "## Network endpoints referenced in code"
echo ""
urls_file=$(mktemp)
scope_files | xargs -I{} grep -ohE "https?://[a-zA-Z0-9._-]+(:[0-9]+)?" "{}" 2>/dev/null | sort -u > "$urls_file" 2>/dev/null || true
domain_count=$(wc -l < "$urls_file" | tr -d ' ')
if [[ "$domain_count" -gt 0 ]]; then
  echo '```'
  head -40 "$urls_file"
  [[ "$domain_count" -gt 40 ]] && echo "... (+$((domain_count - 40)) more)"
  echo '```'
  known_trackers=$(grep -iE 'google-analytics|googletagmanager|segment\.(io|com)|mixpanel|amplitude|sentry\.io|posthog|fullstory|hotjar|bugsnag|rollbar|datadoghq|app-insights|applicationinsights|clarity\.ms|doubleclick|umami|plausible\.io|usefathom|matomo|piwik|simpleanalytics|goatcounter|statcounter|getclicky|heap\.io|pendo\.io|intercom\.(io|com)|chartbeat|newrelic|logrocket|mouseflow|luckyorange|telemetrydeck|aptabase|cloudflareinsights|snowplow' "$urls_file" || true)
  if [[ -n "$known_trackers" ]]; then
    echo ""
    echo "**Known telemetry/tracking domains:**"
    echo '```'
    echo "$known_trackers"
    echo '```'
    flags+=("Talks to known telemetry/tracking domains: $(echo "$known_trackers" | tr '\n' ' ')")
  fi
  flags+=("References ${domain_count} distinct external host(s) in code — review for data exfiltration surface.")
else
  echo "_No literal http(s) URLs found in scanned source (may build URLs dynamically)._"
fi
rm -f "$urls_file"
echo ""

# ---------- Notable API usage (browser-relevant) ----------
echo "## Notable API usage"
echo ""
grep_pat() {
  local pat="$1" label="$2"
  local files hits
  # every one of these flags got manually re-grepped for context during real use this
  # session (grep -l gives a filename, not evidence) — show actual matched lines up
  # front instead, same treatment the architecture-fingerprint section already gets.
  # cut -c1-220 guards against the same giant-single-line blowup the secrets scan hit.
  files=$(scope_code_files | xargs grep -lE "$pat" 2>/dev/null | sed "s#^${ext}/##" | head -10)
  if [[ -n "$files" ]]; then
    hits=$(scope_code_files | xargs grep -nE "$pat" 2>/dev/null | sed "s#^${ext}/##" | cut -c1-220 | head -8)
    echo "**${label}:**"
    echo '```'
    echo "$hits"
    echo '```'
    flags+=("Uses ${label}: $(echo "$files" | tr '\n' ' ' | cut -c1-200)")
    echo ""
  fi
}
grep_pat '\beval\(' 'eval()'
grep_pat 'new Function\(' 'new Function() (dynamic code execution)'
grep_pat 'chrome\.(cookies|history|downloads|debugger|management|proxy|privacy)\.' 'sensitive chrome.* API calls'
grep_pat 'chrome\.webRequest\.' 'chrome.webRequest (can observe/block/modify every network request)'
grep_pat 'chrome\.scripting\.executeScript|chrome\.tabs\.executeScript' 'programmatic script injection'
grep_pat '<script[^>]+src=["\'"'"']https?:' 'remotely-hosted <script src> (Web Store policy generally prohibits this)'
grep_pat '\.postMessage\(' 'postMessage (cross-context messaging — check origin validation)'
grep_pat 'chrome\.storage\.(local|sync)\.set' 'chrome.storage writes'
# self-hosted analytics libraries use arbitrary custom domains, so the URL-keyword
# check above can miss them entirely — match the client library's own call pattern
# instead (works regardless of what domain it's pointed at).
grep_pat 'window\.umami\.track\(|_paq\.push\(|window\.plausible\(|fathom\.trackPageview\(|goatcounter\.count\(|heap\.track\(|pendo\.track\(' 'self-hosted/embedded analytics library calls (Umami/Matomo/Plausible/Fathom/GoatCounter/Heap/Pendo)'

# ---------- Secrets scan ----------
echo "## Potential embedded secrets (manual review needed)"
echo ""
secret_hits=$(scope_files | xargs grep -nE \
  '(AKIA[0-9A-Z]{16}|sk_live_[0-9a-zA-Z]{10,}|sk_test_[0-9a-zA-Z]{10,}|ghp_[0-9a-zA-Z]{30,}|xox[baprs]-[0-9a-zA-Z-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|[aA][pP][iI][_-]?[kK][eE][yY][[:space:]]*[:=][[:space:]]*['\''"][0-9a-zA-Z_-]{16,}['\''"])' \
  2>/dev/null | sed "s#${ext}/##" | cut -c1-300 | head -15)
if [[ -n "$secret_hits" ]]; then
  echo '```'
  echo "$secret_hits"
  echo '```'
  flags+=("Possible hardcoded secret/key literals found — verify these are not live credentials.")
else
  echo "_No obvious secret patterns (AWS keys, Stripe keys, GitHub tokens, PEM blocks) found._"
fi
echo ""

# ---------- Native / unusual binaries ----------
echo "## Native binaries / unusual file types"
echo ""
natives=$(find "$ext" -type f \( -name '*.node' -o -name '*.exe' -o -name '*.dll' -o -name '*.so' -o -name '*.dylib' -o -name '*.wasm' \) 2>/dev/null | sed "s#${ext}/##")
if [[ -n "$natives" ]]; then
  native_count=$(echo "$natives" | wc -l | tr -d ' ')
  echo '```'
  echo "$natives" | head -30
  [[ "$native_count" -gt 30 ]] && echo "... (+$((native_count - 30)) more)"
  echo '```'
  flags+=("Ships native/compiled binaries (${native_count} file(s)) — cannot be source-reviewed, only run.")
else
  echo "_None found._"
fi
echo ""

# ---------- Code structure / obfuscation ----------
echo "## Code structure"
echo ""
has_unbundled=""
best_srcfiles=0
while IFS= read -r d; do
  [[ -z "$d" ]] && continue
  n=$(find "$d" -maxdepth 3 \( -name '*.js' -o -name '*.ts' \) -not -path '*/node_modules/*' 2>/dev/null | wc -l | tr -d ' ')
  if [[ "$n" -gt "$best_srcfiles" ]]; then
    best_srcfiles="$n"
    has_unbundled="$d"
  fi
done < <(find "$ext" -type d -iname 'src' -not -path '*/node_modules/*' 2>/dev/null)
has_maps=$(find "$ext" -name '*.map' -not -path '*/node_modules/*' 2>/dev/null | head -1)

mainfiles=()
mv2_bg_scripts=$(jq -r '.background.scripts // [] | .[]' "$pkg" 2>/dev/null)
mv3_bg_sw=$(jq -r '.background.service_worker // empty' "$pkg" 2>/dev/null)
[[ -n "$mv3_bg_sw" ]] && mainfiles+=("$mv3_bg_sw")
while IFS= read -r f; do [[ -n "$f" ]] && mainfiles+=("$f"); done <<< "$mv2_bg_scripts"
while IFS= read -r f; do [[ -n "$f" ]] && mainfiles+=("$f"); done < <(jq -r '.content_scripts // [] | .[].js // [] | .[]' "$pkg" 2>/dev/null)

for mainfile in "${mainfiles[@]}"; do
  mainpath="${ext}/${mainfile}"
  [[ -f "$mainpath" ]] || continue
  bytes=$(wc -c < "$mainpath" | tr -d ' ')
  lines=$(wc -l < "$mainpath" | tr -d ' ')
  avglen=$(( lines > 0 ? bytes / lines : 0 ))
  echo "- \`${mainfile}\`: ${bytes} bytes, ${lines} lines, avg ${avglen} bytes/line"
  if [[ "$avglen" -gt 500 ]]; then
    echo "  → high bytes/line ratio suggests **minified/bundled** code."
    flags+=("\`${mainfile}\` is minified/bundled (~${avglen} bytes/line) — beautify before reading, or find the unbundled source if present.")
  fi
  hexids=$(grep -ohE '_0x[0-9a-fA-F]{4,8}\b' "$mainpath" 2>/dev/null | sort -u | wc -l | tr -d ' ')
  if [[ "$hexids" -ge 20 ]]; then
    echo "  → **${hexids} distinct \`_0x*\` hex identifiers** — javascript-obfuscator-style array/hex obfuscation, not just minification. bytes/line will NOT catch this."
    flags+=("\`${mainfile}\` uses javascript-obfuscator-style hex-identifier + string-array obfuscation (${hexids} distinct _0x* identifiers) — logic is deliberately hidden, not merely bundled.")
    if command -v npx >/dev/null 2>&1; then
      deob_out="${mainpath%.js}.deobfuscated.js"
      echo "  → running [restringer](https://www.npmjs.com/package/restringer) to resolve the string array (up to ~4 min)..." >&2
      if run_with_timeout 240 npx --yes restringer --sandbox node -o "$deob_out" "$mainpath" >/dev/null 2>&1 \
         && [[ -s "$deob_out" ]]; then
        new_hexids=$(grep -ohE '_0x[0-9a-fA-F]{4,8}\b' "$deob_out" 2>/dev/null | sort -u | wc -l | tr -d ' ')
        echo "  → **deobfuscated copy:** \`${deob_out#${ext}/}\` (${hexids}→${new_hexids} residual hex identifiers) — **read this instead of the raw file.**"
        flags+=("Auto-deobfuscated \`${mainfile}\` with restringer — read \`${deob_out#${ext}/}\` instead.")
      else
        rm -f "$deob_out"
        echo "  → attempted automatic deobfuscation with restringer, but it failed or timed out (240s cap) — fall back to manual review of the beautified original."
      fi
    else
      echo "  → \`npx\` not available — skipped automatic deobfuscation."
    fi
  fi
done
if [[ -n "$has_unbundled" ]]; then
  echo "- unbundled source tree present: \`${has_unbundled#${ext}/}\` (${best_srcfiles} files) — **readable, prefer this over the bundle**."
  flags+=("Ships unbundled compiled source at \`${has_unbundled#${ext}/}\` (${best_srcfiles} files) — read that instead of the minified entry.")
fi
if [[ -n "$has_maps" ]]; then
  echo "- source maps present (e.g. \`${has_maps#${ext}/}\`) — can reconstruct near-original source."
  flags+=("Source maps included — original source is fully recoverable.")
else
  echo "- no source maps found."
fi
echo ""

# ---------- Architecture fingerprints ----------
# Known technique *shapes*, browser-extension-flavored. Mechanizes the "where to look"
# part of understanding how an extension works; still requires reading the match in
# context to understand *why* it matters.
# Placed AFTER Code structure/obfuscation on purpose: scope_code_files will pick up a
# restringer-deobfuscated copy if one was just written above, so fingerprints can match
# techniques hidden behind javascript-obfuscator string-array indirection — scanning
# the raw obfuscated file here would miss them.
echo "## Architecture fingerprints"
echo ""
echo "_Known technique signatures, matched mechanically. Each hit shows up to 3 sample lines — read them in context before concluding anything; a fingerprint match is a pointer, not a verdict._"
echo ""
fingerprint() {
  local pat="$1" label="$2" meaning="$3"
  local hits
  hits=$(scope_code_files | xargs grep -nE "$pat" 2>/dev/null | sed "s#^${ext}/##" | cut -c1-220 | head -3)
  if [[ -n "$hits" ]]; then
    echo "**${label}**"
    echo "> ${meaning}"
    echo '```'
    echo "$hits"
    echo '```'
    echo ""
    flags+=("Architecture fingerprint — ${label}: ${meaning}")
  fi
}
fingerprint 'chrome\.runtime\.sendMessage\(|chrome\.runtime\.onMessage\.' \
  'Content-script ↔ background message passing' \
  'Standard extension IPC — content script and background/service-worker communicate via chrome.runtime messaging rather than shared state; check message shapes for what data crosses that boundary.'
fingerprint 'chrome\.declarativeNetRequest\.' \
  'Declarative network request rewriting' \
  "MV3's replacement for webRequestBlocking — rewrites/blocks requests via static or dynamic rulesets rather than an in-process handler; can modify headers/redirect/block without seeing request bodies."
fingerprint 'chrome\.offscreen\.' \
  'Offscreen document (MV3 workaround)' \
  'MV3 service workers can die and lack DOM APIs — an offscreen document keeps a hidden page alive for things like clipboard access, audio, or DOM parsing that the service worker itself cannot do.'
fingerprint 'chrome\.runtime\.connectNative\(' \
  'Native messaging host connection' \
  'Connects to a companion native executable installed on the OS (paired with the nativeMessaging permission) — the actual escape hatch out of the browser sandbox, not just a permission declaration.'
fingerprint 'chrome\.identity\.(launchWebAuthFlow|getAuthToken)\(' \
  'chrome.identity OAuth flow' \
  "Uses Chrome's built-in OAuth flow (vs. a bundled SDK) — check the requested scopes and redirect URI handling."
fingerprint 'ConfigCatFeatureFlagService|getClient\((['\''"])configcat|LDClient|launchdarkly|statsig\.|getUnleashClient|flagsmith\.' \
  'Remote feature-flag / config SaaS' \
  'Feature availability is decided by a live call to a feature-flag backend, not hardcoded in the shipped bundle — behavior can change without a store update.'
fingerprint '_pendingBYOKUsage|\bBYOK\b|bringYourOwnKey' \
  'Bring-your-own-key (BYOK) provider architecture' \
  'User-supplied API keys are stored and used to call a third-party API directly — check where the key is persisted (chrome.storage vs elsewhere) and whether it is ever sent anywhere besides the provider itself.'
echo ""

# ---------- File stats ----------
echo "## Package stats"
echo ""
totalsize=$(du -sh "$ext" 2>/dev/null | cut -f1)
filecount=$(find "$ext" -type f -not -path '*/node_modules/*' 2>/dev/null | wc -l | tr -d ' ')
echo "- total unpacked size: ${totalsize}"
echo "- files: ${filecount}"
echo ""
echo "**Largest files:**"
echo '```'
find "$ext" -type f -exec du -h {} + 2>/dev/null | sort -rh | head -8 | sed "s#${ext}/##"
echo '```'
echo ""

# ---------- Summary ----------
echo "## Summary: notable characteristics"
echo ""
if [[ ${#flags[@]} -eq 0 ]]; then
  echo "- Nothing unusual flagged by automated heuristics — looks like a standard, low-surface extension."
else
  # Convergence check: independent signals agreeing is a stronger tell than any single
  # flag alone — every extraction we cross-checked by hand this session bore that out
  # (real findings always had 2+ independent signals; false positives never did).
  # Architecture fingerprints (message passing, feature-flag SaaS, etc.) are excluded
  # on purpose — those are notable, not risk signals, and would just inflate the count
  # for larger/more sophisticated extensions without meaning anything about safety.
  risk_categories=(
    'hardcoded secret'
    'hex-identifier|obfuscat'
    'native/compiled binaries|native binaries'
    'child_process'
    'eval\('
    'new Function\('
    'known telemetry|tracking domain'
    'nativeMessaging'
    'sensitive permissions'
  )
  hit_count=0
  for cat in "${risk_categories[@]}"; do
    for f in "${flags[@]}"; do
      if [[ "$f" =~ $cat ]]; then
        hit_count=$((hit_count + 1))
        break
      fi
    done
  done
  if [[ "$hit_count" -ge 3 ]]; then
    echo "**${hit_count} independent risk signals converge on this extension** — no single flag below is unusual alone, but this many agreeing is a stronger tell than any one of them. Prioritize manual review."
    echo ""
  fi
  for f in "${flags[@]}"; do
    echo "- ${f}"
  done
fi
echo ""
echo "_This report is heuristic (grep/jq-based) — verify anything flagged by reading the actual source before drawing conclusions._"

} > "$report"

echo ">> wrote ${report}" >&2
