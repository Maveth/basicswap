import { review } from "./review.js";

const fields = document.querySelector("#fields");
const reason = document.querySelector("#reason");
const yes = document.querySelector("#yes");

function row(name, value) {
  const term = document.createElement("dt");
  const detail = document.createElement("dd");
  term.textContent = name;
  detail.textContent = value;
  fields.append(term, detail);
}

const stored = await chrome.storage.session.get(["pending", "staged"]);
let pending = stored.pending;
if (!pending && stored.staged) {
  row("From /dexlive", stored.staged.side || "");
  row("Size", stored.staged.size || "");
  row("Price", stored.staged.price || "");
  row("Coin", stored.staged.coin || "");
  reason.textContent = "The test page sent this offer. Chain signing is the next step.";
} else {
  if (!pending) {
    const polled = await chrome.runtime.sendMessage({ op: "poll" });
    pending = polled.ok ? polled.result?.request : null;
  }
  const verdict = pending ? review(pending) : { ok: false, reason: "Nothing is waiting." };
  if (!verdict.ok) {
    reason.textContent = verdict.reason;
  } else {
  row("Coin", pending.coin);
  row("Step", pending.purpose);
  row("Amount", pending.amount);
  row("Address", pending.address);
  row("Lock time", String(pending.locktime));
  if (pending.purpose === "claim") row("Their lock", pending.counterparty_lock.txid);
  yes.disabled = false;
  }
}

yes.addEventListener("click", async () => {
  yes.disabled = true;
  const reply = await chrome.runtime.sendMessage({ op: "decide", approved: true });
  reason.textContent = reply.ok ? "Signed and sent to the relay." : reply.error;
});

document.querySelector("#no").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ op: "decide", approved: false });
  window.close();
});
