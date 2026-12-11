# Privacy Policy: Post-Quantum TLS Scanner

_Last updated: December 11, 2026_

Post-Quantum TLS Scanner is a Chrome extension that shows whether the TLS connection of the page you are viewing is post-quantum safe. This policy explains what the extension accesses, and what it does and does not do with that data.

## Summary

The extension does not collect, transmit, sell or share any personal or browsing data. All processing happens locally in your browser. It has no servers, no analytics, no advertising and no third-party code.

## What the extension accesses, and why

| Data | Why | Where it goes |
|---|---|---|
| URL of the current tab | To know which site to check and to show the result for the tab you are viewing | Stays in your browser |
| The page's TLS connection details: protocol version, key exchange group, cipher and server certificate chain | To rate the connection against NIST post-quantum guidance | Stays in your browser |
| Your "Scan pages automatically" setting | To remember your choice | `chrome.storage.local` in your browser |

The extension does **not** read page content, form input, passwords, cookies, browsing history, or any personal or financial information.

## How the connection details are read

Chrome has no regular extension API for a page's TLS parameters. The extension therefore attaches Chrome's debugger to the tab for about a second, reads the same security information that DevTools shows on its Security panel, and detaches right away. While it is attached, Chrome shows a "started debugging this browser" notice.

If that information is not available, the extension makes one `HEAD` request without credentials (cookies are not sent) to the **same website you are already visiting**, and reads the connection details of that response. No request is ever made to any other server.

## Storage and retention

- **Scan results** (the website's origin, its TLS details and parsed certificate information) are cached for 30 minutes in `chrome.storage.session`, so the debugger doesn't need to attach again on every page load. Chrome clears this storage when the browser closes, and a tab's result is removed when the tab closes.
- **Settings** are kept in `chrome.storage.local` until you change them or uninstall the extension.

None of this data is synced to your Google account or sent anywhere.

## Permissions

- **debugger**: to read the negotiated TLS parameters of the current tab, as described above.
- **tabs**: to read the active tab's URL and to clear stored results when a tab closes.
- **webNavigation**: to detect when a tab loads a new page, so the scan can run automatically.
- **storage**: to store the settings and short-lived cache described above.

## Third parties

The extension shares no data with third parties. The popup contains links to public NIST documents. They open only if you click them, and they go straight to those sites.

## Changes

If this policy changes, the updated version will be published in this file with a new "Last updated" date.

## Contact

For questions about this policy, please open an issue in this project's GitHub repository.
