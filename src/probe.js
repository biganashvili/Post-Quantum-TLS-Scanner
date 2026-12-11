// Reads the negotiated TLS parameters of a tab's main document through the
// Chrome DevTools Protocol (chrome.debugger). Chrome exposes this data
// (key exchange group, cipher, certificate chain) only through DevTools.

const CDP_VERSION = "1.3";
const inFlight = new Map(); // tabId -> Promise

function waitForEvent(tabId, predicate, timeoutMs) {
  return new Promise((resolve) => {
    const onEvent = (source, method, params) => {
      if (source.tabId !== tabId) return;
      const hit = predicate(method, params);
      if (hit) {
        cleanup();
        resolve(hit);
      }
    };
    const timer = setTimeout(() => {
      cleanup();
      resolve(null);
    }, timeoutMs);
    function cleanup() {
      clearTimeout(timer);
      chrome.debugger.onEvent.removeListener(onEvent);
    }
    chrome.debugger.onEvent.addListener(onEvent);
  });
}

// Primary path: Security domain reports the visible security state of the
// committed page (the same data shown in DevTools > Security).
async function viaSecurityDomain(target) {
  const wait = waitForEvent(
    target.tabId,
    (method, params) =>
      method === "Security.visibleSecurityStateChanged" &&
      params.visibleSecurityState &&
      params.visibleSecurityState.certificateSecurityState
        ? params.visibleSecurityState.certificateSecurityState
        : null,
    1500,
  );
  await chrome.debugger.sendCommand(target, "Security.enable");
  const s = await wait;
  if (!s) return null;
  return {
    source: "security",
    protocol: s.protocol,
    keyExchange: s.keyExchange,
    keyExchangeGroup: s.keyExchangeGroup,
    cipher: s.cipher,
    mac: s.mac,
    certificates: s.certificate || [],
  };
}

// Fallback: issue a same-origin HEAD request from the page and read the
// securityDetails of its response (it reuses the page's TLS connection).
async function viaNetworkDomain(target, url) {
  const origin = new URL(url).origin;
  await chrome.debugger.sendCommand(target, "Network.enable");
  const wait = waitForEvent(
    target.tabId,
    (method, params) =>
      method === "Network.responseReceived" &&
      params.response &&
      params.response.securityDetails &&
      params.response.url.startsWith(origin)
        ? params.response
        : null,
    5000,
  );
  await chrome.debugger.sendCommand(target, "Runtime.evaluate", {
    expression: `fetch(${JSON.stringify(url)}, {method: "HEAD", cache: "no-store", credentials: "omit"}).then(() => 0, () => 0)`,
    awaitPromise: false,
  });
  const resp = await wait;
  if (!resp) return null;
  const d = resp.securityDetails;
  let certificates = [];
  try {
    const cert = await chrome.debugger.sendCommand(target, "Network.getCertificate", { origin });
    certificates = cert.tableNames || [];
  } catch {
    /* chain unavailable */
  }
  return {
    source: "network",
    protocol: resp.protocol === "h3" ? "QUIC" : d.protocol,
    keyExchange: d.keyExchange,
    keyExchangeGroup: d.keyExchangeGroup,
    cipher: d.cipher,
    mac: d.mac,
    certificates,
  };
}

async function doProbe(tabId, url) {
  const target = { tabId };
  await chrome.debugger.attach(target, CDP_VERSION);
  try {
    let info = null;
    try {
      info = await viaSecurityDomain(target);
    } catch {
      /* fall through */
    }
    if (!info || !info.protocol) info = await viaNetworkDomain(target, url);
    if (!info) throw new Error("Chrome did not report TLS details for this page.");
    return info;
  } finally {
    try {
      await chrome.debugger.detach(target);
    } catch {
      /* tab may be gone */
    }
  }
}

export function probeTab(tabId, url) {
  if (inFlight.has(tabId)) return inFlight.get(tabId);
  const p = doProbe(tabId, url).finally(() => inFlight.delete(tabId));
  inFlight.set(tabId, p);
  return p;
}
