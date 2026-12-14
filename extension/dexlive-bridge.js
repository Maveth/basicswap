// The test page talks to this script. The page never receives the keys.
// The script is allowed on any host. It only answers on the swap page.

const SIGNER_VERSION = chrome.runtime.getManifest().version;

function onDex() {
  const path = location.pathname.replace(/\/+$/, "") || "/";
  return path === "/dexlive" || path.endsWith("/dexlive");
}

let retired = false;

function retire() {
  if (retired) return;
  retired = true;
  window.postMessage({ source: "riptide-signer", op: "reload", version: SIGNER_VERSION }, "*");
}

function alive() {
  if (retired) return false;
  try {
    const failed = chrome.runtime.lastError;
    if (failed && /invalidated/i.test(failed.message || "")) {
      retire();
      return false;
    }
    return !failed;
  } catch (err) {
    retire();
    return false;
  }
}

function ask(message, done) {
  if (retired) return;
  try {
    chrome.runtime.sendMessage(message, (reply) => {
      if (!alive()) return;
      if (done) done(reply);
    });
  } catch (err) {
    retire();
  }
}

function readStore(keys, done) {
  if (retired) return;
  try {
    chrome.storage.local.get(keys, (value) => {
      if (!alive()) return;
      done(value || {});
    });
  } catch (err) {
    retire();
  }
}

function writeStore(value, done) {
  if (retired) return;
  try {
    chrome.storage.local.set(value, () => {
      if (!alive()) return;
      if (done) done();
    });
  } catch (err) {
    retire();
  }
}

function report(paired) {
  const root = document.documentElement;
  if (root) root.dataset.riptideSigner = SIGNER_VERSION;
  window.postMessage({
    source: "riptide-signer",
    op: "pong",
    version: SIGNER_VERSION,
    paired: Boolean(paired),
  }, "*");
}

function hello() {
  ask({ op: "session" }, (reply) => {
    if (reply && typeof reply.paired === "boolean") report(reply.paired);
  });
}

function pairFromPage(relay, code) {
  readStore(["paired", "signer"], (current) => {
    if (current.paired && current.signer) {
      report(true);
      return;
    }
    writeStore({ relay, code }, () => {
      ask({ op: "pair" }, (reply) => {
        if (reply && reply.ok) {
          report(true);
          return;
        }
        readStore(["paired", "signer"], (still) => {
          if (still.paired && still.signer) {
            report(true);
            return;
          }
          window.postMessage({
            source: "riptide-signer",
            op: "enroll-failed",
            version: SIGNER_VERSION,
            error: reply && reply.error,
          }, "*");
        });
      });
    });
  });
}

if (onDex()) {
  hello();
  try {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === "local" && (changes.paired || changes.signer)) hello();
    });
  } catch (err) {
    retire();
  }

  const pageQuery = new URLSearchParams(location.search);
  if (pageQuery.get("code") && pageQuery.get("relay")) {
    pairFromPage(pageQuery.get("relay"), pageQuery.get("code"));
  }

  window.addEventListener("message", (event) => {
    if (event.source !== window || !event.data || event.data.source !== "riptide-dexlive") return;
    if (event.data.op === "ping") {
      hello();
      return;
    }
    if (event.data.op === "disconnect") {
      ask({ op: "disconnect" }, (reply) => {
        if (reply && reply.ok) {
          report(false);
          window.postMessage({ source: "riptide-signer", op: "disconnected", version: SIGNER_VERSION }, "*");
          return;
        }
        window.postMessage({
          source: "riptide-signer",
          op: "disconnect-failed",
          error: reply && reply.error,
        }, "*");
      });
      return;
    }
    if (event.data.op === "funds") {
      ask({ op: "funds", coin: event.data.coin }, (reply) => {
        const row = reply || {};
        window.postMessage({
          source: "riptide-signer",
          op: "funds",
          coin: event.data.coin,
          mode: row.mode || "",
          online: Boolean(row.online),
          approval: row.approval || "",
          spendable: row.spendable == null ? null : row.spendable,
          locked: row.locked == null ? 0 : row.locked,
          reason: row.reason || "",
        }, "*");
      });
      return;
    }
    if (event.data.op === "balance") {
      ask({ op: "balance", coin: event.data.coin }, (reply) => {
        window.postMessage({
          source: "riptide-signer",
          op: "balance",
          coin: event.data.coin,
          amount: reply ? reply.amount : null,
          spendable: reply ? reply.spendable : null,
          locked: reply ? reply.locked : null,
          reason: reply ? reply.reason : null,
          approval: reply ? reply.approval : "",
        }, "*");
      });
      return;
    }
    if (event.data.op === "enroll" && event.data.code && event.data.relay) {
      pairFromPage(event.data.relay, event.data.code);
      return;
    }
    if (event.data.op === "buy" && event.data.offer) {
      ask({ op: "stage", offer: event.data.offer }, (reply) => {
        if (reply && reply.ok) {
          window.postMessage({
            source: "riptide-signer",
            op: "staged",
            state: reply.state || "",
            detail: reply.detail || "",
            auto: reply.auto === true,
          }, "*");
          return;
        }
        window.postMessage({
          source: "riptide-signer",
          op: "stage-failed",
          error: (reply && reply.error) || "The extension did not take the trade.",
        }, "*");
      });
    }
  });
}
