import { review } from "./review.js";

const trades = document.querySelector("#trades");
const statusReply = await chrome.runtime.sendMessage({ op: "status" });
for (const swap of (statusReply && statusReply.swaps) || []) {
  const item = document.createElement("li");
  item.textContent = swap.state + " · " + swap.side + " " + swap.amount + " · " + swap.detail;
  trades.append(item);
}

const title = document.querySelector("#title");
const fields = document.querySelector("#fields");
const reason = document.querySelector("#reason");
const yes = document.querySelector("#yes");
const no = document.querySelector("#no");
let willSign = false;
let closeOnly = false;

function needsSig(request) {
  return Array.isArray(request && request.sighashes) && request.sighashes.length > 0;
}

function showAutoNotice(text) {
  title.textContent = "Auto approve is on";
  document.title = "Auto approve is on";
  reason.className = "";
  reason.textContent = text;
  yes.hidden = true;
  no.textContent = "Close";
  closeOnly = true;
}

function row(name, value) {
  const term = document.createElement("dt");
  const detail = document.createElement("dd");
  term.textContent = name;
  detail.textContent = value;
  fields.append(term, detail);
}

function showRequest(pending) {
  row("Coin", pending.coin);
  row("Step", pending.purpose);
  row("Amount", pending.amount);
  row("Address", pending.address);
  row("Lock time", String(pending.locktime));
  const inputs = Array.isArray(pending.sighashes) ? pending.sighashes.length : 0;
  if (pending.tx) row("Unsigned lock", pending.tx.slice(0, 18) + "…");
  if (inputs) {
    row("Inputs to sign", String(inputs));
    willSign = true;
  }
  if (pending.purpose === "claim" && pending.counterparty_lock) {
    row("Their lock", pending.counterparty_lock.txid);
  }
  if (!pending.tx && !inputs) {
    reason.className = "";
    reason.textContent = "Approving records this amount. This offer has no counterparty lock key, so there is no transaction to sign and nothing is broadcast.";
  }
  yes.disabled = false;
}

const approval = statusReply && statusReply.approval === "manual" ? "manual" : "auto";
const stored = await chrome.storage.session.get(["pending", "staged", "autoNotice"]);
let pending = stored.pending;
if (!pending) {
  const polled = await chrome.runtime.sendMessage({ op: "poll" });
  pending = polled && polled.ok ? polled.result?.request : null;
}
const verdict = pending ? review(pending) : { ok: false, reason: "Nothing is waiting." };
const sendingReply = !pending && statusReply && Array.isArray(statusReply.to_seal) && statusReply.to_seal.length > 0;
if (sendingReply) {
  reason.textContent = "The reply is signed. Sending it now.";
  chrome.runtime.sendMessage({ op: "publish-saved" });
}
if (sendingReply) {
  yes.hidden = true;
  no.textContent = "Close";
} else if (verdict.ok && approval === "auto" && !needsSig(pending)) {
  const recorded = await chrome.runtime.sendMessage({ op: "decide", approved: true });
  if (!recorded || !recorded.ok) {
    reason.className = "bad";
    reason.textContent = (recorded && recorded.error) || "Auto approve did not reach the relay.";
  } else {
    showAutoNotice("This amount was recorded. Nothing was signed or broadcast. Open the signer to watch the swap.");
  }
} else if (verdict.ok) {
  showRequest(pending);
  if (approval === "auto") {
    reason.className = "";
    reason.textContent = "Auto approve does not sign a chain transaction. This step waits for Approve.";
  }
} else if (stored.autoNotice) {
  showAutoNotice(stored.autoNotice.detail || "This amount was recorded. Open the signer to watch the swap.");
} else if (stored.staged) {
  row("From /dexlive", stored.staged.side || "");
  row("Amount", stored.staged.amount || stored.staged.size || "");
  row("Up to", stored.staged.max || "");
  row("Minimum", stored.staged.min || "");
  row("Price", stored.staged.price || "");
  row("Coin", stored.staged.coin || "");
  reason.textContent = pending ? verdict.reason : "The page sent this offer. The relay has not asked for an approval yet.";
} else if (!sendingReply) {
  reason.textContent = verdict.reason;
}

yes.addEventListener("click", async () => {
  yes.disabled = true;
  const reply = await chrome.runtime.sendMessage({ op: "decide", approved: true });
  if (!reply || !reply.ok) {
    reason.className = "bad";
    reason.textContent = (reply && reply.error) || "The relay did not take the approval.";
    return;
  }
  reason.className = "";
  reason.textContent = willSign
    ? "The lock was signed and sent to the relay. It was not broadcast."
    : "Recorded. Nothing was signed or broadcast.";
});

no.addEventListener("click", async () => {
  if (!closeOnly) await chrome.runtime.sendMessage({ op: "decide", approved: false });
  window.close();
});
