const $ = (id) => document.getElementById(id);

function el(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  Object.assign(e, props);
  for (const k of kids) if (k != null) e.append(k);
  return e;
}

let tabId;

function setVerdict(cls, headline, host, summary) {
  $("verdict").className = `verdict ${cls}`;
  $("headline").textContent = headline;
  $("host").textContent = host || "";
  $("summary").textContent = summary || "";
}

function render(state) {
  $("components-section").hidden = true;
  $("recs-section").hidden = true;
  $("chain-section").hidden = true;
  $("summary").classList.remove("error");

  const host = state.url ? safeHost(state.url) : "";

  if (state.status === "scanning") {
    return setVerdict("scanning", "Scanning TLS…", host, "Reading the negotiated TLS parameters.");
  }
  if (state.status === "na") {
    return setVerdict("gray", "Not applicable", host, state.reason);
  }
  if (state.status === "idle") {
    return setVerdict("gray", "Not scanned", host, "Click Re-scan to check this page.");
  }
  if (state.status === "error") {
    setVerdict("gray", "Could not check", host, state.error);
    $("summary").classList.add("error");
    return;
  }

  const r = state.result;
  setVerdict(r.verdict, r.headline, host + (state.cached ? " · cached" : ""), r.summary);

  if (r.components.length) {
    const table = $("components");
    table.replaceChildren(
      ...r.components.map((c) =>
        el(
          "tr",
          {},
          el("td", { className: "name", textContent: c.name }),
          el(
            "td",
            { className: "value" },
            el("span", { className: `pill ${c.status}`, textContent: c.status }),
            el("code", { textContent: c.value }),
            el("div", { className: "detail", textContent: c.detail }),
          ),
        ),
      ),
    );
    $("components-section").hidden = false;
  }

  if (r.recommendations.length) {
    $("recs").replaceChildren(...r.recommendations.map(renderRec));
    $("recs-section").hidden = false;
  }

  const chain = state.info && state.info.chain;
  if (chain && chain.length) {
    $("chain").replaceChildren(
      ...chain.map((c, i) =>
        el(
          "li",
          {},
          el("strong", { textContent: c.subject || "(no CN)" }),
          ` · ${i === 0 ? "leaf" : i === chain.length - 1 ? "root/last" : "intermediate"} · key ${keyDesc(c)} · signed ${c.signatureAlgorithm}`,
        ),
      ),
    );
    $("chain-section").hidden = false;
  }
}

function renderRec(rec) {
  const li = el(
    "li",
    {},
    el("div", { className: "rec-title" }, el("span", { className: `pill ${rec.priority}`, textContent: rec.priority }), rec.title),
    el("div", { className: "rec-detail", textContent: rec.detail }),
  );
  if (rec.snippets && rec.snippets.length) {
    const d = el("details", { className: "snippet" }, el("summary", { textContent: "Example server configuration" }));
    for (const s of rec.snippets) {
      d.append(el("div", { className: "snippet-label", textContent: s.label }), el("pre", { textContent: s.code }));
    }
    li.append(d);
  }
  if (rec.refs && rec.refs.length) {
    li.append(
      el("div", { className: "refs" }, ...rec.refs.map((ref) => el("a", { href: ref.url, target: "_blank", rel: "noopener", textContent: ref.label }))),
    );
  }
  return li;
}

function keyDesc(c) {
  if (c.publicKeyAlgorithm === "RSA" || c.publicKeyAlgorithm === "RSASSA-PSS") return `RSA-${c.keyBits}`;
  if (c.publicKeyAlgorithm === "EC") return `ECDSA ${c.curve || ""}`.trim();
  return c.publicKeyAlgorithm;
}

function safeHost(url) {
  try {
    return new URL(url).host || url;
  } catch {
    return url;
  }
}

chrome.runtime.onMessage.addListener((msg) => {
  if (msg.type === "state" && msg.tabId === tabId) render(msg.state);
});

$("rescan").addEventListener("click", () => chrome.runtime.sendMessage({ type: "rescan", tabId }));
$("auto").addEventListener("change", (e) => chrome.runtime.sendMessage({ type: "settings", settings: { auto: e.target.checked } }));

(async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  tabId = tab.id;
  const resp = await chrome.runtime.sendMessage({ type: "get", tabId });
  if (resp.error) return setVerdict("gray", "Error", "", resp.error);
  $("auto").checked = resp.settings.auto;
  render(resp.state);
})();
