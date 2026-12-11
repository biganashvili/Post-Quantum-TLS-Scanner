# Post-Quantum TLS Scanner (Chrome extension)

Checks whether the TLS connection to the current page is **post-quantum safe** and explains what to change to follow NIST PQC guidance.

| Icon | Meaning |
|---|---|
| 🟢 green ✓ | Key exchange uses ML-KEM (FIPS 203), e.g. `X25519MLKEM768`, and nothing else is weak |
| 🟠 amber ! | Pre-standard Kyber draft (`X25519Kyber768Draft00`) |
| 🔴 red ✕ | Classical key exchange (X25519 / P-256 / RSA), plain HTTP, or another weak setting |
| ⚪ gray – | Not applicable (chrome://, file://) or the check failed |
| 🔵 blue | Scanning |

Click the icon to see the protocol, key exchange, cipher and certificate chain. Each one gets a pass/warn/fail rating and a prioritized list of fixes, with server config examples and links to FIPS 203/204/205, NIST IR 8547, SP 800-227 and SP 800-52r2.

## Install (unpacked)

1. Open `chrome://extensions` and turn on **Developer mode**.
2. Click **Load unpacked** and select this folder.

## How it works

Chrome gives extensions no regular API for the negotiated TLS parameters. The extension briefly attaches `chrome.debugger` to the tab and reads `Security.visibleSecurityStateChanged` (the data behind DevTools > Security). If that fails, it sends a same-origin `HEAD` request and reads `Network.responseReceived.securityDetails`. It then detaches. The leaf certificate and chain are parsed locally (`src/x509.js`). Nothing leaves the browser. See the [privacy policy](PRIVACY.md).

Trade-offs:
- While the debugger is attached, Chrome shows a "Post-Quantum TLS Scanner started debugging this browser" bar for about a second. Results are cached per origin for 30 minutes to keep this rare. You can turn off **Scan pages automatically** in the popup so pages are scanned only when you click. Launching Chrome with `--silent-debugger-extension-api` hides the bar.
- The extension reports the connection *your browser* made. A corporate TLS-inspection proxy will show its own settings, not the site's.
- Only the main document's origin is checked, not third-party subresources.

## Assessment logic (`src/assess.js`)

- **Key exchange** drives the verdict. "Harvest now, decrypt later" is today's threat, and it only affects confidentiality.
- **Certificate** RSA/ECDSA gets *warn*, not fail. Publicly trusted ML-DSA certificates aren't available yet. NIST IR 8547 deprecates these algorithms after 2030 and disallows them after 2035.
- **Cipher** AES-128-GCM passes (NIST considers it adequate) with a low-priority tip to prefer AES-256 (CNSA 2.0). CBC, 3DES and RC4 fail.
- **Protocol** TLS 1.3/QUIC passes, TLS 1.2 gets warn, older versions fail.

## Development

```sh
npm test          # x509 parser + assessment tests (needs OpenSSL 3.5+ for the ML-DSA cert)
npm run icons     # regenerate icons/*.png
```

Toolbar state icons are drawn at runtime with `OffscreenCanvas` (`src/icons.js`).
