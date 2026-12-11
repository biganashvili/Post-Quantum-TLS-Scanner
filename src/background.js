import { assess } from "./assess.js";
import { parseCertificate } from "./x509.js";
import { probeTab } from "./probe.js";
import { iconImageData } from "./icons.js";

const CACHE_TTL_MS = 30 * 60 * 1000;
const DEFAULT_SETTINGS = { auto: true };

const tabKey = (tabId) => `tab:${tabId}`;
const originKey = (origin) => `origin:${origin}`;

async function getSettings() {
  const { settings } = await chrome.storage.local.get("settings");
  return { ...DEFAULT_SETTINGS, ...(settings || {}) };
}

async function setTabState(tabId, state) {
  await chrome.storage.session.set({ [tabKey(tabId)]: state });
  await paint(tabId, state);
  chrome.runtime.sendMessage({ type: "state", tabId, state }).catch(() => {});
}

async function getTabState(tabId) {
  const r = await chrome.storage.session.get(tabKey(tabId));
  return r[tabKey(tabId)] || null;
}

const TITLES = {
  green: "Post-Quantum TLS Scanner: post-quantum key exchange",
  amber: "Post-Quantum TLS Scanner: pre-standard PQ key exchange",
  red: "Post-Quantum TLS Scanner: NOT post-quantum safe",
  gray: "Post-Quantum TLS Scanner: not applicable / not scanned",
  scanning: "Post-Quantum TLS Scanner: scanning…",
};

async function paint(tabId, state) {
  let verdict = "gray";
  if (state.status === "scanning") verdict = "scanning";
  else if (state.status === "done") verdict = state.result.verdict;
  try {
    await chrome.action.setIcon({ tabId, imageData: iconImageData(verdict) });
    await chrome.action.setTitle({ tabId, title: TITLES[verdict] });
  } catch {
    /* tab closed */
  }
}

function buildResult(url, raw) {
  const chain = [];
  for (const der of raw.certificates || []) {
    try {
      chain.push(parseCertificate(der));
    } catch {
      /* skip unparsable cert */
    }
  }
  const info = { url, ...raw, chain };
  delete info.certificates;
  return { info, result: assess(info) };
}

async function scan(tabId, url, { force = false } = {}) {
  const u = new URL(url);
  if (u.protocol === "http:") {
    return setTabState(tabId, { status: "done", url, origin: u.origin, result: assess({ url }), ts: Date.now() });
  }
  if (u.protocol !== "https:") {
    return setTabState(tabId, { status: "na", url, reason: "Only http(s) pages can be checked." });
  }

  if (!force) {
    const cached = (await chrome.storage.session.get(originKey(u.origin)))[originKey(u.origin)];
    if (cached && Date.now() - cached.ts < CACHE_TTL_MS) {
      return setTabState(tabId, { status: "done", url, origin: u.origin, ...cached, cached: true });
    }
  }

  await setTabState(tabId, { status: "scanning", url, origin: u.origin });
  try {
    const raw = await probeTab(tabId, url);
    const { info, result } = buildResult(url, raw);
    const entry = { info, result, ts: Date.now() };
    await chrome.storage.session.set({ [originKey(u.origin)]: entry });
    // Only apply if the tab is still on the same origin.
    const tab = await chrome.tabs.get(tabId).catch(() => null);
    if (tab && tab.url && new URL(tab.url).origin === u.origin) {
      await setTabState(tabId, { status: "done", url, origin: u.origin, ...entry });
    }
  } catch (e) {
    await setTabState(tabId, { status: "error", url, origin: u.origin, error: String(e && e.message ? e.message : e) });
  }
}

// --- Navigation hooks -------------------------------------------------------

chrome.webNavigation.onCommitted.addListener(async ({ tabId, frameId, url }) => {
  if (frameId !== 0) return;
  let u;
  try {
    u = new URL(url);
  } catch {
    return;
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    return setTabState(tabId, { status: "na", url, reason: "Only http(s) pages can be checked." });
  }
  if (u.protocol === "http:") return scan(tabId, url);
  const cached = (await chrome.storage.session.get(originKey(u.origin)))[originKey(u.origin)];
  if (cached && Date.now() - cached.ts < CACHE_TTL_MS) {
    return setTabState(tabId, { status: "done", url, origin: u.origin, ...cached, cached: true });
  }
  const { auto } = await getSettings();
  await setTabState(tabId, auto ? { status: "scanning", url, origin: u.origin } : { status: "idle", url, origin: u.origin });
});

chrome.webNavigation.onDOMContentLoaded.addListener(async ({ tabId, frameId, url }) => {
  if (frameId !== 0 || !url.startsWith("https:")) return;
  const { auto } = await getSettings();
  if (!auto) return;
  const state = await getTabState(tabId);
  if (state && state.status === "done" && state.origin === new URL(url).origin) return;
  scan(tabId, url);
});

chrome.tabs.onRemoved.addListener((tabId) => chrome.storage.session.remove(tabKey(tabId)));

// --- Popup messaging --------------------------------------------------------

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    if (msg.type === "get") {
      const tab = await chrome.tabs.get(msg.tabId);
      let state = await getTabState(msg.tabId);
      if (!state || (state.status === "idle" && tab.url) || (state.url && tab.url && new URL(state.url).origin !== new URL(tab.url).origin)) {
        // Not scanned yet (e.g. tab opened before install, or auto-scan off): scan on demand.
        scan(msg.tabId, tab.url);
        state = { status: "scanning", url: tab.url };
      }
      sendResponse({ state, settings: await getSettings() });
    } else if (msg.type === "rescan") {
      const tab = await chrome.tabs.get(msg.tabId);
      scan(msg.tabId, tab.url, { force: true });
      sendResponse({ ok: true });
    } else if (msg.type === "settings") {
      const settings = { ...(await getSettings()), ...msg.settings };
      await chrome.storage.local.set({ settings });
      sendResponse({ settings });
    }
  })().catch((e) => sendResponse({ error: String(e) }));
  return true;
});
