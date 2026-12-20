# CRX Inspector

Shell and Python scripts that download a Chrome or Edge Web Store extension, strip the CRX header, unpack it, make the JavaScript readable, and write an `ANALYSIS.md` report focused on the browser-extension threat model. It is the sibling of [vsix-inspector](../vsix-inspector): same idea, different ecosystem.

## What it does

`extract.sh` takes a Chrome Web Store URL or a bare extension ID, downloads the signed `.crx` package, converts it to a plain zip with `strip_crx.py`, unpacks it into `extractions/`, beautifies the code, and runs `analyze.sh`. The report covers the manifest and its permissions, network endpoints, sensitive `chrome.*` API usage, possible embedded secrets, native binaries, code structure and obfuscation, and known architecture patterns. It is a starting point for manual review, not a verdict.

## Features

- Accepts a Chrome Web Store URL (the current `chromewebstore.google.com/detail/...` form or the legacy `chrome.google.com/webstore/detail/...` form) or a bare 32-character extension ID.
- Downloads through the same Google update endpoint the `chrome://extensions` auto-updater calls, so no API key or Web Store API access is needed.
- Parses both CRX2 and CRX3 headers in pure Python with no dependencies.
- Checks for the `Cr24` magic bytes before continuing, so an unpublished or region-restricted extension fails with a clear message instead of a corrupt file.
- Beautifies minified `.js` under 1 MB, and always beautifies the background service worker, background scripts and content scripts regardless of size.
- Flags MV2 (deprecated), non-default `update_url`, `<all_urls>`, sensitive permissions, and `MAIN`-world content scripts.
- Detects `javascript-obfuscator`-style code in entry points and runs restringer to write a deobfuscated copy.

## How it works

**CRX format.** A `.crx` is a zip archive with a small binary header in front: the magic `Cr24`, a little-endian version number, then either a CRX2 public key and signature block or a CRX3 protobuf header. `strip_crx.py` reads the version, computes where the zip starts (`16 + pubkey_len + sig_len` for CRX2, `12 + header_len` for CRX3), and writes the rest to a `.zip` that `unzip` handles normally.

**`extract.sh`** extracts the 32-character ID (letters `a` to `p`) from the argument, downloads from `clients2.google.com/service/update2/crx`, strips and unzips into a temporary folder, then names the output folder from the manifest's `name` and `version`. If the name is an i18n placeholder such as `__MSG_appName__`, it uses the extension ID instead, since resolving it would mean picking a locale. Entry points for the size-exempt beautify pass come from a `jq` query over `background.service_worker`, `background.scripts` and every `content_scripts[].js`.

**`analyze.sh`** can run on its own against an existing extraction. It largely mirrors vsix-inspector's report, adapted for browser extensions:

- **Manifest**: name, MV2 vs MV3, `update_url` (flagged when it is not the Web Store default, because the extension could then self-update from a third-party server outside Web Store review), permissions and host permissions with `<all_urls>` called out, sensitive permissions (`cookies`, `history`, `downloads`, `tabs`, `webRequest`, `debugger`, `management`, `proxy`, `nativeMessaging` and others), background type, content scripts (matches, `run_at`, `all_frames`, and `world: MAIN` vs `ISOLATED`; MAIN-world scripts share the page's own JS context), `web_accessible_resources`, CSP, `externally_connectable`, and `oauth2` or `chrome.identity` usage.
- **Network endpoints**: every literal `http(s)://` host in code, with known trackers flagged separately.
- **Notable API usage**: `eval` and `new Function`, sensitive `chrome.*` calls (`cookies`, `history`, `downloads`, `debugger`, `management`, `proxy`, `privacy`), `chrome.webRequest`, programmatic script injection (`chrome.scripting.executeScript`, `chrome.tabs.executeScript`), remotely hosted `<script src>` (generally a Web Store policy violation), `postMessage` (verify origin checks), and `chrome.storage` writes.
- **Potential embedded secrets**: the same pattern scan as vsix-inspector.
- **Native binaries**: `.node`, `.exe`, `.dll`, `.so`, `.dylib` and `.wasm` files.
- **Code structure and obfuscation**: checks every background and content-script entry point for minification and `_0x*` hex-identifier obfuscation, and runs restringer (240 s cap, same leak-safe timeout wrapper as vsix-inspector) when it finds it.
- **Architecture fingerprints**: extension messaging, `declarativeNetRequest`, offscreen documents, native messaging via `connectNative`, `chrome.identity` OAuth flows, feature-flag SDKs and bring-your-own-key handling.
- **Package stats** and a deduplicated **Summary**.

## What this explores

- Getting at the shipped code of a browser extension without installing it.
- Parsing a signed package format by hand to reach the archive inside.
- Turning the manifest's permission and content-script model into a readable risk summary.
- Reusing one static-analysis approach across two extension ecosystems.

## Tech stack

- Bash and Python 3 (standard library only)
- `curl`, `unzip`, `jq`, `find` and standard GNU/BSD userland
- Optional via `npx`: `js-beautify` and `restringer`

## Getting started

Requirements: `curl`, `unzip`, `jq`, `python3`, `find`. `npx` is optional; without it, the beautify and deobfuscation steps are skipped.

```bash
./extract.sh <identifier> [--no-beautify]
```

Examples:

```bash
./extract.sh cjpalhdlnbpafiamejdnhcphjbkeiagm
./extract.sh 'https://chromewebstore.google.com/detail/ublock-origin/cjpalhdlnbpafiamejdnhcphjbkeiagm'
```

To re-run the report on an existing extraction:

```bash
./analyze.sh extractions/<name>-<version>-<id-prefix> <id> <name> <version>
```

To strip a CRX header by hand:

```bash
python3 strip_crx.py in.crx out.zip
```

### Output

Each run produces `extractions/<name>-<version>-<id-prefix>/`:

- `extension/`: the unpacked extension, with `manifest.json` at the root and JavaScript beautified in place
- `ANALYSIS.md`: the report
- `<id>.crx`: the raw signed package

`extractions/` is gitignored. It holds third-party code that is not part of this project.

### Limitations

- Unpublished, region-restricted or otherwise inaccessible extensions fail at the download step with a clear error.
- Extensions whose manifest name is an i18n placeholder are stored under their ID instead of a readable name.

## Project structure

```
extract.sh     Resolve ID, download, strip header, unzip, beautify, then call analyze.sh
strip_crx.py   CRX2/CRX3 header stripper
analyze.sh     Build ANALYSIS.md for an unpacked extension
extractions/   Downloaded extensions (gitignored)
```

## License

MIT © Zach Shallbetter. This license covers the scripts only. Extensions downloaded into `extractions/` belong to their authors and keep their own licenses.

Built by [Zach Shallbetter](https://zachshallbetter.com).
