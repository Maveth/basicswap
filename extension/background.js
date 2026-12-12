// Talks to the light relay on the extension's own channel.
// The page the user is browsing is not given the keys or the session.

import { canonical, review } from "./review.js";

const text = new TextEncoder();
const bytes = new TextDecoder();

async function load() {
  return chrome.storage.local.get(["relay", "code", "channelKeys", "approvalKeys", "paired"]);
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
  if (!res.ok) throw new Error(await res.text());
  const body = await res.json();
  await save({ paired: body.channel_public });
  return body;
}

export async function poll() {
  const stored = await load();
  if (!stored.paired || !stored.relay) return null;
  const channel = await channelKeys();
  const key = await sessionKey(channel.privateKey, stored.paired);
  const res = await fetch(new URL("/v1/box", stored.relay), {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream" },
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
    headers: { "Content-Type": "application/octet-stream" },
    body: await seal(key, {
      op: "decision",
      id: stored.pending.id,
      signature: hex(signature),
    }),
  });
  await chrome.storage.session.remove(["pending", "verdict"]);
  chrome.action.setBadgeText({ text: "" });
  if (!res.ok) throw new Error(await res.text());
  return open(key, await res.arrayBuffer());
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message.op === "stage" && message.offer) {
    chrome.storage.session.set({ staged: message.offer });
    chrome.action.setBadgeText({ text: "1" });
    sendResponse({ ok: true });
    return;
  }
  const run = message.op === "pair" ? pairRelay : message.op === "poll" ? poll : message.op === "decide" ? () => decide(message.approved) : null;
  if (!run) return;
  run().then((result) => sendResponse({ ok: true, result })).catch((err) => sendResponse({ ok: false, error: String(err) }));
  return true;
});
