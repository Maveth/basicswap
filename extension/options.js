import { theme } from "./theme.js";

const root = document.documentElement;
root.style.setProperty("--bg", theme.bg);
root.style.setProperty("--panel", theme.panel);
root.style.setProperty("--border", theme.border);
root.style.setProperty("--text", theme.text);
root.style.setProperty("--muted", theme.muted);
root.style.setProperty("--accent", theme.accent);
root.style.setProperty("--accent2", theme.accent2);
document.querySelector("#brand").textContent = theme.name + " " + chrome.runtime.getManifest().version;

const MODE = { public: "Public Electrum", private: "Private Electrum", rpc: "Own node", offline: "Offline" };
const DEFAULT_RELAY = "http://192.168.1.195:12720";
const shell = document.querySelector("#shell");
const siteBtn = document.querySelector("#siteBtn");
const backupBtn = document.querySelector("#backupBtn");
const pairBar = document.querySelector("#pairBar");
const updateNote = document.querySelector("#updateNote");
const lockBtn = document.querySelector("#lockBtn");
const loadFile = document.querySelector("#loadFile");

const PILLS = [
  [
    { id: "xbt", tag: "XBT" },
    { id: "btc", tag: "SPM" },
    { id: "usdc", tag: "USDC" },
  ],
  [
    { id: "xmr", tag: "XMR" },
    { id: "ltc", tag: "LTC" },
    { id: "eth", tag: "ETH", later: "ETH uses BasicSwap's contract swap. This signer does not derive it yet." },
  ],
];

let openId = "xbt";
let openTool = "";
let settingsOpen = false;
let siteOpen = false;
let tradesOpen = true;
let openTrade;
let tradeFilter = "all";

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function siteLabel(stored) {
  const saved = Boolean(stored.paired && stored.signer);
  if (stored.sessionEnded) return { name: theme.name, connected: false, ended: true };
  return { name: saved ? theme.name : "Not connected", connected: saved, ended: false };
}

function paintSite(stored) {
  const { connected, ended } = siteLabel(stored);
  siteBtn.setAttribute("aria-checked", connected && !ended ? "true" : "false");
  siteBtn.classList.toggle("ended", Boolean(ended));
}

function compareVer(left, right) {
  const a = String(left).split(".").map((part) => parseInt(part, 10) || 0);
  const b = String(right).split(".").map((part) => parseInt(part, 10) || 0);
  const count = Math.max(a.length, b.length);
  for (let i = 0; i < count; i++) {
    const gap = (a[i] || 0) - (b[i] || 0);
    if (gap) return gap < 0 ? -1 : 1;
  }
  return 0;
}

async function publishedSigner() {
  const origins = ["http://192.168.1.195:8088", "https://riptide.maveth.ca", "https://dex.maveth.ca"];
  for (const origin of origins) {
    try {
      const res = await fetch(origin + "/static/signer.json", { cache: "no-store" });
      if (!res.ok) continue;
      const body = await res.json();
      if (!body.version) continue;
      return { version: body.version, url: new URL(body.url || "/static/riptide-signer.zip", origin).href };
    } catch {
      continue;
    }
  }
  return null;
}

function coinText(value) {
  const n = Number(value) || 0;
  return n.toFixed(8).replace(/0+$/, "").replace(/\.$/, "") || "0";
}


function render(wallets, stored, swaps) {
  paintSite(stored);
  const locked = Boolean(stored.locked);
  backupBtn.classList.toggle("hide", locked || stored.setup);
  lockBtn.textContent = locked ? "Load backup" : "Lock";
  shell.replaceChildren();
  fillPair(stored, swaps);
  if (stored.setup || locked) {
    shell.append(loadPanel(!locked));
    return;
  }
  shell.append(optionsCard(stored, swaps));
  shell.append(coinBlock(wallets, stored, swaps));
  shell.append(tradeBlock(stored, swaps));
}

function optionsCard(stored, swaps) {
  const box = el("section", "", "panel opts");
  box.append(switchLabel("Auto-approve trades", (stored.approval || "auto") === "auto", async (on) => {
    stored.approval = on ? "auto" : "manual";
    await chrome.storage.local.set({ approval: stored.approval });
    if (stored.paired && stored.signer) await chrome.runtime.sendMessage({ op: "set-approval", mode: stored.approval });
    render(wallets, stored, swaps);
  }));
  box.append(switchLabel("Public Electrum balance", stored.publicElectrum === true, async (on) => {
    stored.publicElectrum = on;
    await chrome.storage.local.set({ publicElectrum: on });
    render(wallets, stored, swaps);
    refreshLive();
  }));
  return box;
}

function switchLabel(text, on, change) {
  const wrap = el("label", text);
  const toggle = el("button");
  toggle.type = "button";
  toggle.className = "switch";
  toggle.setAttribute("role", "switch");
  toggle.setAttribute("aria-checked", on ? "true" : "false");
  toggle.append(el("i"));
  toggle.addEventListener("click", (event) => {
    event.preventDefault();
    change(toggle.getAttribute("aria-checked") !== "true");
  });
  wrap.append(toggle);
  return wrap;
}

function coinBlock(wallets, stored, swaps) {
  const root = el("div", "", "rows");
  const six = el("div", "", "six");
  PILLS.forEach((group) => {
    const row = el("div", "", "coinrow");
    group.forEach((pill) => {
      const wallet = wallets[pill.id];
      const quiet = !tradedHere(pill.id, stored.pairs);
      const card = el("button", "", "coin" + (openId === pill.id ? " open" : "") + (pill.later || quiet ? " later" : "") + (quiet ? " quiet" : ""));
      card.type = "button";
      const amounts = walletAmounts(wallet);
      card.append(el("b", pill.tag), el("em", amounts.balance == null ? "—" : coinText(amounts.balance)));
      card.addEventListener("click", () => {
        openId = openId === pill.id ? "" : pill.id;
        openTool = "";
        settingsOpen = false;
        render(wallets, stored, swaps);
      });
      row.append(card);
    });
    six.append(row);
  });
  root.append(six);
  const pill = PILLS.flat().find((item) => item.id === openId);
  if (pill) root.append(coinDetail(pill, wallets, stored, swaps));
  return root;
}

function coinDetail(pill, wallets, stored, swaps) {
  const box = el("div", "", "panel detail");
  if (pill.later || !wallets[pill.id]) {
    box.append(el("p", pill.later || "This coin is not on this signer yet.", "muted"));
    return box;
  }
  const wallet = wallets[pill.id];
  if (!tradedHere(pill.id, stored.pairs)) {
    box.append(el("p", "This site does not trade " + pill.tag + ".", "muted"));
  }
  const amounts = walletAmounts(wallet);
  const text = (value) => value == null ? "—" : coinText(value);
  [
    ["Balance", text(amounts.balance)],
    ["Available", text(amounts.available)],
    ["Pending", coinText(amounts.pending)],
    ["In trades", coinText(amounts.inTrades)],
    ["Locked", coinText(amounts.locked)],
    ["CBM", coinText(amounts.cbm)],
  ].forEach((pair) => box.append(stat(pair[0], pair[1])));
  if (wallet.balance == null && wallet.balanceReason) box.append(el("p", wallet.balanceReason, "muted"));
  const acts = el("div", "", "acts");
  [["send", "Send"], ["receive", "Receive"], ["tx", "Transactions"], ["connection", "Connection"]].forEach((item) => {
    const act = el("button", item[1], "act" + (openTool === item[0] ? " on" : ""));
    act.type = "button";
    act.addEventListener("click", () => {
      openTool = openTool === item[0] ? "" : item[0];
      settingsOpen = openTool === "send" || openTool === "connection";
      render(wallets, stored, swaps);
    });
    acts.append(act);
  });
  box.append(acts);
  if (openTool === "send") box.append(sendForm());
  if (openTool === "receive") box.append(receiveForm(pill.id, wallet));
  if (openTool === "tx") box.append(txList(wallet));
  if (openTool === "connection") box.append(connectionForm(pill.id, wallet, stored, swaps));
  return box;
}

function tradedHere(id, pairs) {
  if (!Array.isArray(pairs)) return true;
  return pairs.some((pair) => Array.isArray(pair) && pair.map((name) => String(name).toLowerCase()).includes(id));
}

function walletAmounts(wallet) {
  const available = wallet && wallet.balance != null ? Number(wallet.balance) : null;
  const pending = Number(wallet && wallet.pendingCoins) || 0;
  const inTrades = 0;
  const locked = 0;
  const cbm = Number(wallet && wallet.lockedCoins) || 0;
  return {
    balance: available == null ? null : available + pending + inTrades + locked + cbm,
    available,
    pending,
    inTrades,
    locked,
    cbm,
  };
}

function stat(label, value) {
  const row = el("div", "", "stat");
  row.append(el("span", label), document.createTextNode(value));
  return row;
}

function sendForm() {
  const form = el("div", "", "tool");
  form.append(labeled("To", "to"), labeled("Amount", "amount"));
  const go = el("button", "Review send", "act primary");
  go.type = "button";
  const note = el("p", "", "muted");
  go.addEventListener("click", () => {
    note.textContent = "The chain signature for a send is the next piece. Nothing was broadcast.";
  });
  form.append(go, note);
  return form;
}

function receiveForm(id, wallet) {
  const form = el("div", "", "tool");
  const code = el("code", wallet.address || "", "addr");
  const fresh = el("button", "Get new address", "act");
  fresh.type = "button";
  fresh.addEventListener("click", async () => {
    const reply = await chrome.runtime.sendMessage({ op: "new-address", coin: id });
    if (reply && reply.address) {
      code.textContent = reply.address;
      wallet.address = reply.address;
    } else if (reply && reply.error) {
      code.textContent = reply.error;
    }
  });
  form.append(code, fresh);
  return form;
}

function txList(wallet) {
  const form = el("div", "", "tool");
  const txs = wallet.txs || [];
  if (!txs.length) form.append(stat("Transactions", "none"));
  txs.forEach((tx) => {
    const line = el("div", "", "tx");
    const id = tx.txid ? tx.txid.slice(0, 8) + "…" + tx.txid.slice(-4) : "output";
    line.append(el("span", (tx.state || "tx") + " · " + id), document.createTextNode(coinText(tx.amount)));
    form.append(line);
  });
  return form;
}

function loadPanel(includeCreate) {
  const box = el("div", "", "panel");
  box.append(el("h2", includeCreate ? "Set up a wallet" : "Load a wallet"));
  box.append(el("p", includeCreate ? "Create a new phrase, load a backup file, or type the words." : "Load a backup file, or type the 12 or 24 words.", "muted"));
  if (includeCreate) {
    const create = el("button", "Create new wallet", "act");
    create.type = "button";
    create.addEventListener("click", async () => {
      const reply = await chrome.runtime.sendMessage({ op: "create" });
      if (!reply || !reply.mnemonic) {
        box.append(el("p", (reply && reply.error) || "A wallet was not created.", "muted"));
        return;
      }
      box.append(el("p", "Write these words down. Download wallets in the header keeps a copy.", "muted"));
      box.append(el("p", reply.mnemonic));
      const go = el("button", "Continue", "act");
      go.type = "button";
      go.addEventListener("click", () => location.reload());
      box.append(go);
    });
    box.append(create);
  }
  const file = el("button", "Load backup file", "act");
  file.type = "button";
  file.addEventListener("click", () => loadFile.click());
  const words = document.createElement("textarea");
  words.rows = 4;
  words.placeholder = "word1 word2 word3 ...";
  const use = el("button", "Use these words", "act");
  use.type = "button";
  use.addEventListener("click", async () => {
    const reply = await chrome.runtime.sendMessage({ op: "load", file: { mnemonic: words.value } });
    if (reply && reply.ok) location.reload();
    else box.append(el("p", (reply && reply.error) || "Those words were not accepted.", "muted"));
  });
  box.append(file, words, use);
  return box;
}

function tradeFinished(swap) {
  return swap.state === "complete" || (Boolean(swap.claim_sent) && !swap.claim_error);
}

function shortId(value) {
  const text = String(value || "");
  if (text.length < 16) return text;
  return text.slice(0, 8) + "…" + text.slice(-6);
}

function tradeSteps(swap) {
  const leader = String(swap.receive_coin || "XBT").toUpperCase();
  const follower = String(swap.pay_coin || swap.coin || "BTC").toUpperCase();
  const theirConfs = Number(swap.their_lock_confs || 0);
  const ourConfs = Number(swap.confirmations || 0);
  const leaderLocked = Boolean(swap.their_lock_txid);
  const followerSent = Boolean(swap.txid || swap.broadcast);
  const claimed = ((Boolean(swap.claim_sent) && !swap.claim_error) || swap.state === "complete");
  const followerConfirmed = followerSent && (ourConfs >= 1 || claimed);
  const released = claimed || swap.state === "claim";
  const steps = [
    ["Bid sent", true],
    ["Accepted", leaderLocked || Boolean(swap.their_lock_ok)],
    [leader + " locked" + (leaderLocked ? " · " + shortId(swap.their_lock_txid) + " · " + (theirConfs > 0 ? theirConfs + " confirmations" : "in mempool") : ""), leaderLocked],
    [follower + " lock sent" + (swap.txid ? " · " + shortId(swap.txid) : ""), followerSent],
    [follower + " lock confirmed" + (followerSent ? " · " + (ourConfs > 0 ? ourConfs + " confirmations" : (swap.claim_sent ? "confirmed" : "in mempool")) : ""), followerConfirmed],
    [leader + " lock released", released],
    [leader + " claimed", claimed],
    ["Complete", claimed],
  ];
  const current = steps.findIndex((step) => !step[1]);
  return steps.map((step, index) => ({
    label: step[0],
    status: current < 0 || index < current ? "done" : index === current ? "current" : "",
  }));
}

function connectionForm(id, wallet, stored, swaps) {
  const box = el("div", "", "tool");
  const mode = document.createElement("select");
  for (const [value, label] of Object.entries(MODE)) {
    const option = el("option", label);
    option.value = value;
    if (wallet.mode === value) option.selected = true;
    mode.append(option);
  }
  const priv = el("div");
  priv.append(labeled("Electrum host:port", "electrum", wallet.electrum));
  const rpc = el("div");
  rpc.append(labeled("Node URL", "rpc", wallet.rpc), labeled("RPC user", "user", wallet.user), labeled("RPC password", "password", "", "password"));
  const apply = () => {
    priv.classList.toggle("hide", mode.value !== "private");
    rpc.classList.toggle("hide", mode.value !== "rpc");
  };
  mode.addEventListener("change", apply);
  apply();
  const save = el("button", "Save", "act primary");
  save.type = "button";
  const saved = el("p", "", "muted");
  save.addEventListener("click", async () => {
    const reply = await chrome.runtime.sendMessage({
      op: "save-wallet",
      coin: id,
      settings: {
        mode: mode.value,
        electrum: priv.querySelector("[name=electrum]").value,
        rpc: rpc.querySelector("[name=rpc]").value,
        user: rpc.querySelector("[name=user]").value,
        password: rpc.querySelector("[name=password]").value,
      },
    });
    wallet.mode = mode.value;
    saved.textContent = reply && reply.error ? reply.error : "Saved.";
    render(wallets, stored, swaps);
  });
  box.append(mode, priv, rpc, save, saved);
  return box;
}

function tradeBlock(stored, swaps) {
  const box = el("section", "", "trades");
  const rows = swaps || [];
  const counts = { active: 0, ok: 0, bad: 0, all: rows.length };
  rows.forEach((swap) => {
    const rank = tradeRank(swap);
    if (rank === 0) counts.active += 1;
    else if (rank === 1) counts.ok += 1;
    else counts.bad += 1;
  });
  const head = el("div", "", "trades-head");
  const title = el("button", "Trades", "trades-title");
  title.type = "button";
  title.addEventListener("click", () => {
    tradesOpen = !tradesOpen;
    render(wallets, stored, swaps);
  });
  const pills = el("div", "", "pills");
  [["active", counts.active], ["ok", counts.ok], ["bad", counts.bad], ["all", counts.all]].forEach((item) => {
    const pill = el("button", String(item[1]), "pill " + item[0] + (tradeFilter === item[0] ? " on" : ""));
    pill.type = "button";
    pill.addEventListener("click", () => {
      tradeFilter = item[0];
      tradesOpen = true;
      render(wallets, stored, swaps);
    });
    pills.append(pill);
  });
  head.append(title, pills);
  box.append(head);
  if (!tradesOpen) return box;
  const ordered = rows.filter((swap) => {
    const rank = tradeRank(swap);
    if (tradeFilter === "active") return rank === 0;
    if (tradeFilter === "ok") return rank === 1;
    if (tradeFilter === "bad") return rank === 2;
    return true;
  }).sort((a, b) => tradeRank(a) - tradeRank(b));
  if (!ordered.length) {
    const empty = tradeFilter === "bad"
      ? "No failed trades."
      : stored.sessionEnded
        ? "The connection ended. Pair again from the site. The wallet is still here."
        : stored.paired
          ? "No trades."
          : "Pair with a site to walk a swap. Wallets still send and receive on their own.";
    box.append(el("p", empty, "muted"));
    return box;
  }
  if (openTrade === undefined) {
    const current = ordered.find((row) => tradeRank(row) === 0);
    openTrade = current ? current.id : "";
  }
  ordered.forEach((swap) => box.append(tradeRow(swap)));
  return box;
}

function tradeRank(swap) {
  if (swap.state === "failed") return 2;
  if (tradeFinished(swap)) return 1;
  return 0;
}

function tradeRow(swap) {
  const kind = swap.state === "failed" ? "bad" : tradeFinished(swap) ? "ok" : "progress";
  const word = swap.state === "failed" ? "Failed" : tradeFinished(swap) ? "Succeeded" : "In progress";
  const card = el("div", "", "panel trade" + (openTrade === swap.id ? " open" : ""));
  const line = el("button", "", "line");
  line.type = "button";
  const left = el("span");
  left.append(el("span", word, "tag " + kind), document.createTextNode("  " + (swap.side || "") + " " + (swap.amount || "") + " " + (swap.coin || "")));
  line.append(left);
  line.addEventListener("click", () => {
    openTrade = openTrade === swap.id ? "" : swap.id;
    render(wallets, stored, swaps);
  });
  card.append(line);
  if (openTrade === swap.id) card.append(swapCard(swap));
  return card;
}

function swapCard(swap) {
  const list = el("div", "", "steps");
  tradeSteps(swap).forEach((step) => {
    const row = el("div", "", "step " + step.status);
    row.append(el("i", "", "box"), el("span", step.label));
    list.append(row);
  });
  const wrap = el("div", "", "more");
  if (swap.state === "failed") {
    wrap.append(el("p", "Recovery"));
    wrap.append(el("p", "Funds from a trade that did not finish are recovered here.", "muted"));
  }
  if (swap.detail) wrap.append(el("p", swap.detail, "muted"));
  wrap.append(list);
  const rec = swap.recovery || {};
  const rows = [
    ["Address", rec.address],
    ["Address path", rec.address_path],
    ["Coin key path", rec.coin_key_path],
    ["Our lock key", rec.our_pubkey],
    ["Their lock key", rec.their_pubkey],
    ["Sighash", rec.sighash],
    ["Lock script", rec.lock_script],
    ["Fee sats", rec.fee_sats],
    ["Change sats", rec.change_sats],
    ["Unsigned lock", rec.tx],
    ["Note", rec.note],
  ];
  for (const [name, value] of rows) {
    if (value === undefined || value === null || value === "") continue;
    wrap.append(el("div", name + ": " + value, "recover"));
  }
  const inputs = rec.inputs || [];
  for (const input of inputs) {
    wrap.append(el("div", "Input " + input.txid + ":" + input.vout + " · " + input.value + " sats", "recover"));
  }
  return wrap;
}


function fillPair(stored, swaps) {
  pairBar.replaceChildren();
  const { connected, ended } = siteLabel(stored);
  if (!siteOpen || connected) {
    pairBar.hidden = true;
    return;
  }
  pairBar.hidden = false;
  pairBar.append(el("p", ended ? "The site lost this connection. Paste a new pairing link." : "Paste the pairing link from the site.", "muted"));
  pairBar.append(labeled("Pairing link", "link", ""));
  const go = el("button", "Pair", "act primary");
  go.type = "button";
  const out = el("p", "", "muted");
  go.addEventListener("click", async () => {
    let parsed;
    try {
      parsed = parsePairLink(pairBar.querySelector("[name=link]").value);
    } catch (err) {
      out.textContent = err.message;
      return;
    }
    await chrome.storage.local.set({ relay: parsed.relay, code: parsed.code });
    const reply = await chrome.runtime.sendMessage({ op: "pair" });
    out.textContent = reply && reply.ok ? "Paired." : (reply && reply.error) || "Not paired.";
    if (reply && reply.ok) {
      stored.paired = true;
      stored.signer = true;
      stored.sessionEnded = false;
      if (reply.result && Array.isArray(reply.result.pairs)) stored.pairs = reply.result.pairs;
      stored.relay = parsed.relay;
      siteOpen = false;
      render(wallets, stored, swaps);
    }
  });
  const row = el("div", "", "row");
  row.append(go);
  pairBar.append(row, out);
}

function parsePairLink(text) {
  const url = new URL(text.trim());
  const code = url.searchParams.get("code");
  const relay = url.searchParams.get("relay");
  if (!code || !relay) throw new Error("Paste the pairing link from the site.");
  return { code, relay };
}

function labeled(text, name, value, type) {
  const wrap = el("label", text);
  const input = document.createElement("input");
  input.name = name;
  input.value = value || "";
  input.type = type || "text";
  input.autocomplete = "off";
  wrap.append(input);
  return wrap;
}

async function downloadBackup() {
  const reply = await chrome.runtime.sendMessage({ op: "backup" });
  if (!reply || reply.error) return;
  const blob = new Blob([JSON.stringify(reply.file, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = el("a");
  link.href = url;
  link.download = "signer-wallet-backup.json";
  link.click();
  URL.revokeObjectURL(url);
}

const [walletReply, stored, statusReply] = await Promise.all([
  chrome.runtime.sendMessage({ op: "wallet" }),
  chrome.storage.local.get(["relay", "paired", "signer", "offered", "pairs", "approval", "publicElectrum"]),
  chrome.runtime.sendMessage({ op: "status" }),
]);
const wallets = (walletReply && walletReply.wallets) || {};
stored.locked = Boolean(walletReply && walletReply.locked);
stored.setup = Boolean(walletReply && walletReply.setup);
let swaps = (statusReply && statusReply.swaps) || [];
if (stored.approval !== "auto" && stored.approval !== "manual") {
  stored.approval = "auto";
  await chrome.storage.local.set({ approval: "auto" });
}
if (stored.paired && stored.signer) {
  await chrome.runtime.sendMessage({ op: "set-approval", mode: stored.approval });
}

function applyBalance(id, bal) {
  if (!wallets[id] || !bal) return;
  wallets[id].balance = bal.spendable != null ? bal.spendable : bal.amount != null ? bal.amount : wallets[id].balance;
  wallets[id].pendingCoins = bal.pending != null ? Number(bal.pending) : wallets[id].pendingCoins || 0;
  wallets[id].txs = Array.isArray(bal.txs) ? bal.txs : wallets[id].txs || [];
  wallets[id].balanceReason = bal.reason || "";
  wallets[id].lockedCoins = bal.locked != null ? bal.locked : 0;
}

async function refreshLive() {
  const livePromise = chrome.runtime.sendMessage({ op: "status" });
  if (!stored.relay) stored.relay = DEFAULT_RELAY;
  let chainStatus = {};
  if (stored.relay) {
    try {
      const [info, chains] = await Promise.all([
        fetch(new URL("/v1/info", stored.relay)).then((res) => res.json()),
        fetch(new URL("/v1/chains", stored.relay)).then((res) => res.json()),
      ]);
      stored.offered = Object.keys(info.coins || {});
      stored.backends = info.coins || {};
      if (Array.isArray(info.pairs)) {
        stored.pairs = info.pairs;
        chrome.storage.local.set({ pairs: info.pairs });
      }
      chainStatus = chains || {};
      await chrome.storage.local.set({ offered: stored.offered });
    } catch {
      stored.offered = stored.offered || [];
    }
  }
  for (const id of Object.keys(wallets)) {
    if (wallets[id].mode === "offline") wallets[id].online = null;
    else if (wallets[id].mode === "public") wallets[id].online = chainStatus[id] === true ? true : chainStatus[id] === false ? false : null;
  }
  const live = await livePromise;
  let sessionChanged = false;
  if (live && Array.isArray(live.pairs)) stored.pairs = live.pairs;
  if (live && Array.isArray(live.swaps)) {
    swaps = live.swaps;
    if (stored.sessionEnded) {
      stored.sessionEnded = false;
      sessionChanged = true;
    }
  } else if (live && /unknown signer/i.test(String(live.error || ""))) {
    if (!stored.sessionEnded) {
      stored.sessionEnded = true;
      siteOpen = true;
      sessionChanged = true;
    }
  }
  await Promise.all(Object.keys(wallets).map(async (id) => {
    if (wallets[id].mode === "offline" || (wallets[id].mode === "public" && !stored.publicElectrum)) {
      wallets[id].online = null;
      wallets[id].balance = null;
      wallets[id].balanceReason = "";
      return;
    }
    if (wallets[id].mode === "rpc") {
      const ping = await chrome.runtime.sendMessage({ op: "chain", coin: id });
      wallets[id].online = Boolean(ping && ping.ok);
    }
    const bal = await chrome.runtime.sendMessage({ op: "balance", coin: id });
    applyBalance(id, bal);
  }));
  if ((!settingsOpen && !siteOpen) || sessionChanged) render(wallets, stored, swaps);
}

chrome.runtime.onMessage.addListener((message) => {
  if (!message || message.op !== "balance-ready" || !wallets[message.coin]) return;
  applyBalance(message.coin, message);
  if (!settingsOpen && !siteOpen) render(wallets, stored, swaps);
});

render(wallets, stored, swaps);
await refreshLive();
setInterval(() => {
  if (!document.hidden) refreshLive();
}, 5000);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) refreshLive();
});
backupBtn.addEventListener("click", downloadBackup);

const currentVersion = chrome.runtime.getManifest().version;
const published = await publishedSigner();
if (published && compareVer(currentVersion, published.version) < 0) {
  updateNote.hidden = false;
  updateNote.textContent = "This signer is " + currentVersion + ". The current one is " + published.version + ". Back up your wallets before you replace it.";
  const grab = el("button", "Download the new signer", "act");
  grab.type = "button";
  grab.addEventListener("click", () => {
    const yes = confirm("Back up your wallets before you replace the signer. Download wallets is in this header. Download the new signer now?");
    if (yes) window.open(published.url, "_blank");
  });
  updateNote.append(document.createElement("br"), grab);
}
lockBtn.addEventListener("click", async () => {
  if (stored.locked || stored.setup) return;
  const yes = confirm("Lock removes the wallets from this signer. Download the wallets first, or you will need to enter the 24 word phrase to open them again.");
  if (!yes) return;
  const reply = await chrome.runtime.sendMessage({ op: "lock" });
  if (reply && reply.locked) {
    stored.locked = true;
    render({}, stored, swaps);
  }
});
loadFile.addEventListener("change", async () => {
  const picked = loadFile.files && loadFile.files[0];
  loadFile.value = "";
  if (!picked) return;
  let parsed;
  try {
    const text = await picked.text();
    try {
      parsed = JSON.parse(text);
    } catch (err) {
      parsed = { mnemonic: text.trim() };
    }
  } catch {
    return;
  }
  const reply = await chrome.runtime.sendMessage({ op: "load", file: parsed });
  if (reply && reply.ok) location.reload();
});
siteBtn.addEventListener("click", async (event) => {
  event.preventDefault();
  const on = siteBtn.getAttribute("aria-checked") === "true";
  if (on) {
    const yes = confirm("Disconnect this signer from the site? Your wallets stay in the extension.");
    if (!yes) return;
    await chrome.runtime.sendMessage({ op: "disconnect" });
    stored.paired = false;
    stored.signer = "";
    stored.sessionEnded = false;
    siteOpen = false;
    render(wallets, stored, swaps);
    return;
  }
  siteOpen = !siteOpen;
  render(wallets, stored, swaps);
});
render(wallets, stored, swaps);
