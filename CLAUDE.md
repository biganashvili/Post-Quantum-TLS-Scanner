# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A Manifest V3 Chrome extension. It checks whether the current page's TLS connection is post-quantum safe, colors the toolbar icon (green/amber/red/gray/blue), and shows a popup with ratings for each part of the connection and NIST-aligned fixes. There is no build step, bundler or dependencies: the extension loads straight from the repo root (`chrome://extensions` → Developer mode → Load unpacked).

## Commands

```sh
npm test        # node test/run.mjs: x509 parser + assessment tests
npm run icons   # python3 tools/make_icons.py: regenerates icons/*.png (stdlib only, no PIL)
node --check src/<file>.js   # quick syntax check (there is no linter)
```

- The tests generate real certificates by running `openssl` and need **OpenSSL 3.5+** on PATH (for the ML-DSA-65 cert).
- `test/run.mjs` is a hand-rolled runner (`test(name, fn)` + `node:assert`) with no filter option. To run a single case, comment out the others or call `assess()`/`parseCertificate()` directly from a `node -e` / `.mjs` snippet.
- The extension runtime parts (`background.js`, `probe.js`, `icons.js`, `popup/`) use `chrome.*` APIs and `OffscreenCanvas`, so the Node tests can't cover them. Check them by loading the unpacked extension.

## Architecture

The data flow crosses several files:

1. **`src/background.js`** (module service worker) listens to `webNavigation.onCommitted` / `onDOMContentLoaded` for the main frame and calls `scan(tabId, url)`.
   - On commit, a tab is set to `scanning` (or `idle` when auto-scan is off) and the icon is painted. The scan itself runs at DOMContentLoaded.
   - Results are cached per origin for 30 min in `chrome.storage.session` (`origin:<origin>`). The current state of each tab is stored as `tab:<tabId>`, because the service worker can be killed at any time and in-memory state is lost.
   - Settings (`{ auto }`) live in `chrome.storage.local`.
   - Every state change goes through `setTabState()`, which saves the state, repaints the icon and broadcasts a `{type:"state"}` message to the popup.
2. **`src/probe.js`** gets the negotiated TLS parameters through `chrome.debugger` (Chrome has no other extension API for them). It attaches, then:
   - **Primary:** `Security.enable`, which fires `Security.visibleSecurityStateChanged` immediately with `certificateSecurityState` (protocol, `keyExchangeGroup` such as `X25519MLKEM768`, cipher, base64 DER chain). This was confirmed on Chrome 159.
   - **Fallback:** `Network.enable` plus a same-origin `HEAD` fetch injected with `Runtime.evaluate`, then the response's `securityDetails` and `Network.getCertificate`.

   It always detaches in `finally`. Concurrent probes of the same tab are deduplicated through `inFlight`.
3. **`src/x509.js`** is a minimal DER parser. It extracts only the signature algorithm OID, the SPKI algorithm, RSA modulus bits or EC curve, and the subject/issuer CN. To recognize new algorithms (e.g. composite or FN-DSA), add their OIDs to `OID_NAMES`.
4. **`src/assess.js`** holds the **pure** classification logic (no `chrome.*`, so it can be tested in Node).
   - `assess(info)` returns `{ verdict, headline, summary, components[], recommendations[] }`. The popup renders this shape directly, so keep the two in sync.
5. **`popup/popup.js`** sends `{type:"get"}`. The background scans on demand if the tab has no state or a stale origin. The popup then re-renders on `state` broadcasts. Other messages: `rescan` (forces a scan past the cache) and `settings`.
6. **`src/icons.js`** draws the state icons at runtime with `OffscreenCanvas`. The static `icons/*.png` are only the neutral default used by the manifest.

## Assessment policy (deliberate choices; keep them unless asked)

- **Key exchange decides the verdict.** "Harvest now, decrypt later" is the current threat.
  - Group contains `MLKEM` → pass, `Kyber` → warn (amber), anything else → fail (red).
- **Classical certificates (RSA/ECDSA/EdDSA) get warn, not fail.** Publicly trusted ML-DSA certs aren't available yet. NIST IR 8547 deprecates them after 2030 and disallows them after 2035. Only RSA < 2048 or SHA-1 in the chain fails.
- **AES-128-GCM passes** with a low-priority "prefer AES-256 (CNSA 2.0)" tip. CBC, 3DES and RC4 fail.
- **TLS 1.3/QUIC passes**, TLS 1.2 gets warn, older versions fail. Plain `http:` is red. Non-http(s) pages are gray/`na`.
- **Overall:** green = key exchange passes and nothing fails ("Fully quantum-safe" only if the cert chain is also ML-DSA/SLH-DSA). Amber = Kyber draft and nothing fails. Otherwise red.

## Known constraints

- While the debugger is attached, Chrome shows a "started debugging this browser" bar for about a second. The per-origin cache and the auto-scan toggle exist to keep this rare.
- The extension reports the browser's own connection: TLS-inspecting proxies show their own settings, not the site's. Only the main document's origin is checked, not subresources.
- `package.json` has `"type": "module"` only so Node can run the ES-module sources and tests. Chrome ignores it.
