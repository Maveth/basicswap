// Talks to the light relay on the extension's own channel.
// The page the user is browsing is not given the keys or the session.

import { canonical, review } from "./review.js";
import { bytesToHex, hexToBytes, openSmsg, sealSmsg, signNostr } from "./seal.js";
import { pubkeyOf } from "./otves.js";
import { adaptorOpenCoin, adaptorSignCoin, addressIndexes, backupFile, bidProof, coinKind, coinScript, createWallet, loadBackup, lockWallets, messagePub, newReceive, rpcBalance, rpcReachable, saveConnection, signChallenge, signDigests, signSharedSpend, walletState } from "./wallet.js";

const text = new TextEncoder();
const bytes = new TextDecoder();
const DEFAULT_RELAY = "http://192.168.1.195:12720";

async function load() {
  const stored = await chrome.storage.local.get(["relay", "code", "channelKeys", "approvalKeys", "paired", "signer"]);
  if (!stored.relay) stored.relay = DEFAULT_RELAY;
  return stored;
}

async function save(values) {
  await chrome.storage.local.set(values);
}

function rawPublic(key) {
  return crypto.subtle.exportKey("raw", key);
}

function hex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function unhex(value) {
  const out = new Uint8Array(value.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(value.slice(i * 2, i * 2 + 2), 16);
  return out;
}

async function approvalKey() {
  const stored = await load();
  if (stored.approvalKeys) {
    const privateKey = await crypto.subtle.importKey(
      "pkcs8",
      unhex(stored.approvalKeys.private),
      { name: "Ed25519" },
      true,
      ["sign"]
    );
    const publicKey = await crypto.subtle.importKey(
      "raw",
      unhex(stored.approvalKeys.public),
      { name: "Ed25519" },
      true,
      ["verify"]
    );
    return { privateKey, publicKey };
  }
  const made = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const priv = await crypto.subtle.exportKey("pkcs8", made.privateKey);
  const pub = await rawPublic(made.publicKey);
  await save({ approvalKeys: { private: hex(priv), public: hex(pub) } });
  return made;
}

async function channelKeys() {
  const stored = await load();
  if (stored.channelKeys) {
    const privateKey = await crypto.subtle.importKey(
      "pkcs8",
      unhex(stored.channelKeys.private),
      { name: "X25519" },
      true,
      ["deriveBits"]
    );
    const publicKey = await crypto.subtle.importKey(
      "raw",
      unhex(stored.channelKeys.public),
      { name: "X25519" },
      true,
      []
    );
    return { privateKey, publicKey };
  }
  const made = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const priv = await crypto.subtle.exportKey("pkcs8", made.privateKey);
  const pub = await rawPublic(made.publicKey);
  await save({ channelKeys: { private: hex(priv), public: hex(pub) } });
  return made;
}

async function sessionKey(privateKey, peerHex) {
  const peer = await crypto.subtle.importKey("raw", unhex(peerHex), { name: "X25519" }, false, []);
  const bits = await crypto.subtle.deriveBits(
    { name: "X25519", public: peer },
    privateKey,
    256
  );
  // HKDF with the same salt and info the relay uses.
  const base = await crypto.subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: text.encode("basicswap-light-v1"), info: text.encode("channel") },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function seal(key, obj) {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const body = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce },
    key,
    text.encode(canonical(obj))
  ));
  const out = new Uint8Array(nonce.length + body.length);
  out.set(nonce, 0);
  out.set(body, nonce.length);
  return out;
}

async function open(key, blob) {
  const raw = new Uint8Array(blob);
  const decoded = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: raw.slice(0, 12) },
    key,
    raw.slice(12)
  );
  return JSON.parse(bytes.decode(decoded));
}

export async function pairRelay() {
  const stored = await load();
  const channel = await channelKeys();
  const approval = await approvalKey();
  const channelPublic = hex(await rawPublic(channel.publicKey));
  const approvalPublic = hex(await rawPublic(approval.publicKey));
  const res = await fetch(new URL("/v1/pair", stored.relay), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      code: stored.code,
      channel_public: channelPublic,
      approval_public: approvalPublic,
    }),
  });
  if (!res.ok) {
    const detail = await res.text();
    let message = detail;
    try {
      const parsed = JSON.parse(detail);
      if (parsed && parsed.error) message = parsed.error;
    } catch (err) {
      message = detail;
    }
    throw new Error(message);
  }
  const body = await res.json();
  await save({ paired: body.channel_public, signer: body.signer_id });
  if (Array.isArray(body.pairs)) await chrome.storage.local.set({ pairs: body.pairs });
  if (body.challenge) {
    try {
      const signed = await signChallenge(body.challenge);
      await box({ op: "wallet", message_public: signed.public, message_proof: signed.proof });
    } catch (err) {
      // The pipe is up. A wallet that is not loaded yet can prove itself on a later connect.
    }
  }
  await publishSaved().catch(() => {});
  return body;
}

export async function disconnectRelay() {
  const stored = await load();
  if (stored.paired && stored.signer && stored.relay) {
    try {
      await box({ op: "disconnect" });
    } catch (err) {
      // The relay may already have dropped this signer. Local pairing still ends.
    }
  }
  await chrome.storage.local.remove(["paired", "signer", "code"]);
}

async function box(message) {
  const stored = await load();
  const channel = await channelKeys();
  const key = await sessionKey(channel.privateKey, stored.paired);
  const res = await fetch(new URL("/v1/box", stored.relay), {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream", "X-Signer": stored.signer },
    body: await seal(key, message),
  });
  if (!res.ok) throw new Error(await res.text());
  return open(key, await res.arrayBuffer());
}

function b64(bytes) {
  let text = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    text += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(text);
}

const VIEW_SLOT = "a5".repeat(32);
const VIEW_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

async function viewKeyFor(swapId) {
  const saved = await chrome.storage.local.get(["viewKeys"]);
  const map = saved.viewKeys && typeof saved.viewKeys === "object" ? saved.viewKeys : {};
  const existing = map[swapId];
  if (typeof existing === "string" && /^[0-9a-f]{64}$/i.test(existing)) return existing.toLowerCase();
  let secret = "";
  do {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    secret = [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
  } while (BigInt("0x" + secret) === 0n || BigInt("0x" + secret) >= VIEW_N);
  map[swapId] = secret;
  await chrome.storage.local.set({ viewKeys: map });
  return secret;
}

async function viewPubs() {
  const saved = await chrome.storage.local.get(["viewKeys"]);
  const map = saved.viewKeys && typeof saved.viewKeys === "object" ? saved.viewKeys : {};
  const pubs = {};
  for (const [id, secret] of Object.entries(map)) {
    if (typeof secret === "string" && /^[0-9a-f]{64}$/i.test(secret)) pubs[id] = pubkeyOf(secret);
  }
  return pubs;
}

async function rememberKeys(swapId, indexes) {
  const saved = await chrome.storage.local.get(["swapKeys"]);
  const map = saved.swapKeys && typeof saved.swapKeys === "object" ? saved.swapKeys : {};
  map[swapId] = indexes;
  await chrome.storage.local.set({ swapKeys: map });
}

async function indexFor(swapId, coin) {
  const saved = await chrome.storage.local.get(["swapKeys"]);
  const row = saved.swapKeys && saved.swapKeys[swapId];
  if (row && Number.isInteger(row[coin]) && row[coin] >= 0) return row[coin];
  return null;
}

function insertViewKey(plainHex, secretHex) {
  if (typeof plainHex !== "string" || !plainHex.toLowerCase().startsWith("05")) return plainHex;
  const marker = "3a20" + VIEW_SLOT;
  const at = plainHex.toLowerCase().indexOf(marker);
  if (at < 0) return plainHex;
  return plainHex.slice(0, at) + "3a20" + secretHex + plainHex.slice(at + marker.length);
}

export async function sealBid(result) {
  if (!result || !result.bid_plain || !result.maker_pk || !result.swap) return result;
  const saved = await chrome.storage.local.get(["msgPriv"]);
  if (typeof saved.msgPriv !== "string") {
    throw new Error("This signer has no message key, so it cannot send the reply.");
  }
  const now = Math.floor(Date.now() / 1000);
  const plain = result.swap.id ? insertViewKey(result.bid_plain, await viewKeyFor(result.swap.id)) : result.bid_plain;
  const sealed = await sealSmsg(saved.msgPriv, result.maker_pk, hexToBytes(plain), now, 3600);
  const event = await signNostr(saved.msgPriv, now, b64(sealed), now + 3600);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", hexToBytes(plain)));
  await box({ op: "sealed-bid", swap_id: result.swap.id, event, plain_sha256: bytesToHex(digest) });
  return result;
}

export async function openSwap(offer) {
  const pay = String(offer.pay_coin || (offer.side === "sell" ? "xbt" : offer.coin || "xbt")).toLowerCase();
  const receive = pay === "xbt" ? String(offer.coin || "btc").toLowerCase() : "xbt";
  const indexes = await addressIndexes([pay, receive]);
  const info = await coinScript(pay, indexes[pay]);
  const recv = await coinScript(receive, indexes[receive]);
  let proof = null;
  let proofError = "";
  try {
    proof = await bidProof(pay, offer.id, indexes[pay]);
  } catch (err) {
    proofError = String(err && err.message ? err.message : err);
  }
  if (!proof || !proof.pub || String(proof.proof || "").length !== 128) {
    return { ok: false, error: proofError || "The spend-key proof was not built. The bid was not sent." };
  }
  const msgPub = await messagePub();
  const result = await box({
    op: "open_swap",
    offer: {
      ...offer,
      pay_coin: pay,
      receive_coin: receive,
      pay_amount: String(offer.pay_amount || offer.amount || ""),
      address: info.address,
      scripthash: info.scripthash,
      our_pubkey: info.pubkey,
      spk: info.spk,
      pkaf: recv.pubkey,
      dest: recv.address,
      bid_pub: proof ? proof.pub : "",
      bid_proof: proof ? proof.proof : "",
      msg_pub: msgPub,
    },
  });
  if (result && result.swap && result.swap.id) {
    await rememberKeys(result.swap.id, { [pay]: indexes[pay], [receive]: indexes[receive] });
  }
  return result;
}

async function fundsFor(coin) {
  const local = await chrome.storage.local.get(["approval"]);
  let approval = local.approval === "auto" ? "auto" : "manual";
  try {
    const status = await tradeStatus();
    if (status && (status.approval === "auto" || status.approval === "manual")) approval = status.approval;
  } catch (err) {
    approval = local.approval === "auto" ? "auto" : "manual";
  }
  try {
    const info = await coinScript(coin);
    if (!info.address) return { coin, mode: "missing", online: false, approval, reason: "This wallet has no address." };
    if (info.mode === "offline") return { coin, mode: "offline", online: false, approval, reason: "This wallet is offline." };
    const bal = await balanceFor(coin);
    const spendable = bal.spendable == null ? bal.amount : bal.spendable;
    const online = info.mode !== "offline" && spendable != null && !bal.reason;
    return {
      coin,
      mode: info.mode,
      online,
      approval,
      spendable,
      locked: bal.locked || 0,
      amount: bal.amount,
      reason: bal.reason || (online ? "" : "This wallet's chain did not answer."),
    };
  } catch (err) {
    const locked = Boolean(err && err.locked);
    return {
      coin,
      mode: locked ? "locked" : "missing",
      online: false,
      approval,
      reason: locked ? "Wallets are locked." : (err && err.message) || "This wallet is not in the extension.",
    };
  }
}

const balanceFlight = {};

async function readChain(coin) {
  if (coinKind(coin) === "xmr") {
    return { amount: null, reason: "The view key stays in this signer. A chain scan is not running yet." };
  }
  const info = await coinScript(coin);
  if (info.mode === "offline") return { amount: null, reason: "This wallet is offline." };
  if (info.mode === "rpc") return rpcBalance(coin);
  const stored = await load();
  if (!stored.relay) return { amount: null, reason: "The light server reads public Electrum." };
  try {
    const res = await fetch(new URL("/v1/balance", stored.relay), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ coin, address: info.address, scripthash: info.scripthash || "" }),
    });
    const body = await res.json();
    if (!res.ok) return { amount: null, reason: (body && body.error) || "Balance was not read." };
    return body;
  } catch (err) {
    return { amount: null, reason: "The light server did not answer." };
  }
}

async function savedBalance(coin) {
  const stored = await chrome.storage.local.get(["balanceCache"]);
  return (stored.balanceCache || {})[coin] || null;
}

async function rememberBalance(coin, body) {
  if (!body || body.amount == null) return;
  const stored = await chrome.storage.local.get(["balanceCache"]);
  const cache = stored.balanceCache || {};
  cache[coin] = { ...body, at: Date.now() };
  await chrome.storage.local.set({ balanceCache: cache });
}

function refreshBalance(coin) {
  if (balanceFlight[coin]) return balanceFlight[coin];
  balanceFlight[coin] = readChain(coin).then(async (body) => {
    await rememberBalance(coin, body);
    chrome.runtime.sendMessage({ op: "balance-ready", coin, ...(body || {}) }).catch(() => {});
    return body;
  }).catch(() => {
    return { amount: null, reason: "The light server did not answer." };
  }).finally(() => {
    delete balanceFlight[coin];
  });
  return balanceFlight[coin];
}

async function balanceFor(coin) {
  const cached = await savedBalance(coin);
  const age = cached && cached.at ? Date.now() - cached.at : Infinity;
  if (cached && cached.amount != null && age < 20 * 1000) return cached;
  if (cached && cached.amount != null) {
    const fresh = await refreshBalance(coin);
    return fresh && fresh.amount != null ? fresh : cached;
  }
  refreshBalance(coin);
  return { amount: null, spendable: null, locked: 0, reason: "Reading the balance." };
}

export async function tradeStatus() {
  const stored = await load();
  if (!stored.paired || !stored.signer) return { swaps: [] };
  return box({ op: "status" });
}

async function approvalMode() {
  const local = await chrome.storage.local.get(["approval"]);
  let approval = local.approval === "manual" ? "manual" : "auto";
  try {
    const status = await tradeStatus();
    if (status && (status.approval === "auto" || status.approval === "manual")) approval = status.approval;
  } catch (err) {
    approval = local.approval === "manual" ? "manual" : "auto";
  }
  return approval;
}

export async function poll() {
  const stored = await load();
  if (!stored.paired || !stored.relay || !stored.signer) return null;
  const channel = await channelKeys();
  const key = await sessionKey(channel.privateKey, stored.paired);
  const res = await fetch(new URL("/v1/box", stored.relay), {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream", "X-Signer": stored.signer },
    body: await seal(key, { op: "next" }),
  });
  if (!res.ok) throw new Error(await res.text());
  const reply = await open(key, await res.arrayBuffer());
  const request = reply.request;
  if (!request) return null;
  const verdict = review(request);
  await chrome.storage.session.set({ pending: request, verdict });
  if (verdict.ok) chrome.action.setBadgeText({ text: "1" });
  return { request, verdict };
}

export async function decide(approved) {
  const stored = await chrome.storage.session.get(["pending", "verdict"]);
  const local = await load();
  if (!stored.pending || !stored.verdict?.ok || !approved) {
    await chrome.storage.session.remove(["pending", "verdict"]);
    chrome.action.setBadgeText({ text: "" });
    return { ok: false };
  }
  const swapId = stored.pending.swap_id;
  let chain_sigs = [];
  if (Array.isArray(stored.pending.sighashes) && stored.pending.sighashes.length) {
    chain_sigs = await signDigests(stored.pending.coin, stored.pending.sighashes, await indexFor(swapId, stored.pending.coin));
  }
  let adaptor_ct = "";
  const adaptor = stored.pending.adaptor;
  if (adaptor && typeof adaptor.msg === "string" && typeof adaptor.encrypt_pub === "string") {
    const coin = adaptor.coin || stored.pending.coin;
    adaptor_ct = await adaptorSignCoin(coin, adaptor.msg, adaptor.encrypt_pub, await indexFor(swapId, coin));
  }
  let shared_sig = "";
  const shared = stored.pending.shared_spend;
  if (shared && typeof shared.ct === "string" && typeof shared.opened === "string" && typeof shared.sighash === "string") {
    const coin = shared.coin || stored.pending.coin;
    shared_sig = await signSharedSpend(
      coin,
      shared.encrypt_pub,
      shared.ct,
      shared.opened,
      shared.sighash,
      shared.type,
      await indexFor(swapId, coin)
    );
  }
  let adaptor_sig = "";
  const opening = stored.pending.adaptor_open;
  if (opening && typeof opening.ct === "string") {
    const coin = opening.coin || stored.pending.coin;
    adaptor_sig = await adaptorOpenCoin(coin, opening.ct, await indexFor(swapId, coin));
  }
  const approval = await approvalKey();
  const signature = await crypto.subtle.sign(
    { name: "Ed25519" },
    approval.privateKey,
    text.encode(canonical(stored.pending))
  );
  const channel = await channelKeys();
  const key = await sessionKey(channel.privateKey, local.paired);
  const res = await fetch(new URL("/v1/box", local.relay), {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream", "X-Signer": local.signer },
    body: await seal(key, {
      op: "decision",
      id: stored.pending.id,
      signature: hex(signature),
      chain_sigs,
      adaptor_ct,
      adaptor_sig,
      shared_sig,
    }),
  });
  await chrome.storage.session.remove(["pending", "verdict"]);
  chrome.action.setBadgeText({ text: "" });
  if (!res.ok) throw new Error(await res.text());
  const opened = await open(key, await res.arrayBuffer());
  if (opened && opened.reply_plain && opened.maker_pk && opened.swap_id) {
    try {
      await sealBid({
        bid_plain: opened.reply_plain,
        maker_pk: opened.maker_pk,
        swap: { id: opened.swap_id },
      });
    } catch (err) {
      opened.seal_error = String(err);
    }
  }
  return opened;
}

function fromB64(text) {
  const raw = atob(text);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

async function pullEvents() {
  const stored = await load();
  if (!stored.paired || !stored.signer) return;
  try {
    const saved = await chrome.storage.local.get(["msgPriv"]);
    if (typeof saved.msgPriv === "string") {
      const reply = await box({ op: "events" });
      for (const item of (reply && reply.events) || []) {
        try {
          const openedMsg = await openSmsg(saved.msgPriv, fromB64(item.raw));
          await box({
            op: "opened",
            payload: bytesToHex(openedMsg.payload),
            from_pub: openedMsg.fromPub,
            view_pubs: await viewPubs(),
          });
        } catch (err) {
          continue;
        }
      }
    }
  } catch (err) {
    // The event read can fail. A waiting signature is still signed below.
  }
  await publishSaved();
  await signWaiting();
}

async function publishSaved() {
  const stored = await load();
  if (!stored.paired || !stored.signer) return;
  const status = await box({ op: "status" });
  for (const item of (status && status.to_seal) || []) {
    try {
      await sealBid({
        bid_plain: item.reply_plain,
        maker_pk: item.maker_pk,
        swap: { id: item.swap_id },
      });
    } catch (err) {
      const message = String(err && err.message ? err.message : err);
      await box({ op: "seal-report", swap_id: item.swap_id, error: message }).catch(() => {});
    }
  }
}

async function signWaiting() {
  if (await approvalMode() !== "auto") return false;
  let signed = false;
  for (let i = 0; i < 4; i++) {
    const polled = await poll();
    if (!polled?.request || !polled.verdict?.ok) break;
    await decide(true);
    signed = true;
  }
  if (signed) chrome.action.setBadgeText({ text: "" });
  return signed;
}

setInterval(() => {
  pullEvents().catch(() => {});
}, 15000);

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message.op === "chain") {
    rpcReachable(message.coin).then((info) => sendResponse(info)).catch(() => sendResponse({ ok: false }));
    return true;
  }
  if (message.op === "balance") {
    Promise.all([
      balanceFor(message.coin),
      chrome.storage.local.get(["approval"]),
    ]).then(([result, stored]) => sendResponse({
      ...result,
      approval: stored.approval === "manual" ? "manual" : "auto",
    })).catch((err) => sendResponse({ amount: null, reason: String(err) }));
    return true;
  }
  if (message.op === "funds") {
    fundsFor(message.coin).then((result) => sendResponse(result)).catch((err) => sendResponse({ coin: message.coin, online: false, reason: String(err) }));
    return true;
  }
  if (message.op === "wallet") {
    walletState().then((wallets) => sendResponse({ wallets })).catch((err) => sendResponse(err.setup ? { setup: true } : err.locked ? { locked: true } : { error: String(err) }));
    return true;
  }
  if (message.op === "create") {
    createWallet().then((info) => sendResponse(info)).catch((err) => sendResponse({ error: String(err) }));
    return true;
  }
  if (message.op === "lock") {
    lockWallets().then((info) => sendResponse(info)).catch((err) => sendResponse({ error: String(err) }));
    return true;
  }
  if (message.op === "load") {
    loadBackup(message.file).then((info) => sendResponse(info)).catch((err) => sendResponse({ error: String(err) }));
    return true;
  }
  if (message.op === "new-address") {
    newReceive(message.coin).then((info) => sendResponse(info)).catch((err) => sendResponse({ error: String(err) }));
    return true;
  }
  if (message.op === "save-wallet") {
    saveConnection(message.coin, message.settings).then((info) => sendResponse(info)).catch((err) => sendResponse({ error: String(err) }));
    return true;
  }
  if (message.op === "backup") {
    backupFile().then((file) => sendResponse({ file })).catch((err) => sendResponse({ error: String(err) }));
    return true;
  }
  if (message.op === "stage" && message.offer) {
    chrome.storage.session.set({ staged: message.offer });
    openSwap(message.offer).then(async (result) => {
      if (!result || result.ok === false) {
        sendResponse({ ok: false, error: (result && result.error) || "The bid was not sent." });
        return;
      }
      try {
        await sealBid(result);
      } catch (err) {
        result.seal_error = String(err);
      }
      const approval = await approvalMode();
      let recorded = false;
      if (approval === "auto") {
        recorded = await signWaiting();
      } else {
        await poll().catch(() => null);
      }
      const waiting = await poll().catch(() => null);
      const autoDone = approval === "auto" && recorded && !waiting?.request;
      if (autoDone) {
        await chrome.storage.session.set({
          autoNotice: {
            detail: "This amount was recorded. Nothing was signed or broadcast. Open the signer to watch the swap.",
          },
        });
        await chrome.storage.session.remove(["staged", "pending", "verdict"]);
        chrome.action.setBadgeText({ text: "" });
      } else {
        await chrome.storage.session.remove(["autoNotice"]);
        chrome.action.setBadgeText({ text: "1" });
      }
      chrome.windows.create({
        url: chrome.runtime.getURL("approve.html"),
        type: "popup",
        width: 420,
        height: 640,
      });
      sendResponse({
        ok: true,
        auto: autoDone,
        state: autoDone ? "approved" : result.swap && result.swap.state,
        detail: autoDone
          ? "Auto approve is on. This amount was recorded. Watch the swap in the signer."
          : result.swap && result.swap.detail,
      });
    }).catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
  if (message.op === "publish-saved") {
    publishSaved().then(() => sendResponse({ ok: true })).catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
  if (message.op === "status") {
    tradeStatus().then((result) => sendResponse(result)).catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
  if (message.op === "set-approval") {
    box({ op: "set_approval", mode: message.mode }).then((result) => sendResponse(result)).catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
  if (message.op === "session") {
    (async () => {
      const stored = await load();
      const local = Boolean(stored.paired && stored.signer);
      let live = local;
      if (local) {
        try {
          await tradeStatus();
        } catch (err) {
          if (/unknown signer/i.test(String(err))) live = false;
        }
      }
      return { paired: local && live, version: chrome.runtime.getManifest().version };
    })().then((result) => sendResponse(result)).catch((err) => sendResponse({ error: String(err) }));
    return true;
  }
  if (message.op === "disconnect") {
    disconnectRelay().then(() => sendResponse({ ok: true })).catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  }
  const run = message.op === "pair" ? pairRelay : message.op === "poll" ? poll : message.op === "decide" ? () => decide(message.approved) : null;
  if (!run) return;
  run().then((result) => sendResponse({ ok: true, result })).catch((err) => sendResponse({ ok: false, error: String(err) }));
  return true;
});
