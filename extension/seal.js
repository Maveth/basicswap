// Seal a BasicSwap payload the way the node does, then sign the Nostr event.
// The message private key stays in this file's caller. It is not sent.

import { getPublicKey, getSharedSecret, signAsync, etc, ProjectivePoint, Signature } from "./vendor/noble-secp256k1.js";
import { ripemd160 } from "./vendor/ripemd160.js";

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function concat(...parts) {
  const size = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(size);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

async function sha256(data) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

async function sha512(data) {
  return new Uint8Array(await crypto.subtle.digest("SHA-512", data));
}

async function hmacSha256(key, data) {
  const cryptoKey = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, data));
}

function u32le(value) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, true);
  return out;
}

function u64le(value) {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value), true);
  return out;
}

function u64be(value) {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value), false);
  return out;
}

async function aesCbc(key, iv, plain) {
  const cryptoKey = await crypto.subtle.importKey("raw", key, { name: "AES-CBC" }, false, ["encrypt"]);
  return new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv }, cryptoKey, plain));
}

function leBelowTarget(hash, target) {
  let acc = 0n;
  for (let i = 0; i < 32; i++) acc |= BigInt(hash[i]) << (8n * BigInt(i));
  return acc <= target;
}

export async function sealSmsg(privHex, theirPubHex, payload, timestamp, ttl = 3600) {
  const priv = hexToBytes(privHex);
  const their = hexToBytes(theirPubHex);
  const stamp = u64be(timestamp);
  const rHash = await sha256(concat(new TextEncoder().encode("smsg"), priv, their, payload, stamp));
  const iv = (await sha256(concat(new TextEncoder().encode("smsg_iv"), rHash))).slice(0, 16);
  const shared = await sha256(getSharedSecret(rHash, their, true));
  const mixed = await sha512(shared);
  const keyE = mixed.slice(0, 32);
  const keyM = mixed.slice(32);
  const payloadHash = await sha256(await sha256(payload));
  const made = await signAsync(payloadHash, priv, { lowS: true });
  const r = hexToBytes(made.r.toString(16).padStart(64, "0"));
  const s = hexToBytes(made.s.toString(16).padStart(64, "0"));
  const rec = 27 + Number(made.recovery) + 4;
  const signature = concat(new Uint8Array([rec]), r, s);
  const pub = getPublicKey(priv, true);
  const pkh = ripemd160(await sha256(pub));
  const plain = concat(
    new Uint8Array([249, 0]),
    pkh,
    signature,
    u32le(payload.length),
    payload,
  );
  const cipher = await aesCbc(keyE, iv, plain);
  const version = new Uint8Array([2, 1]);
  let nonce = new Uint8Array(4);
  let message = concat(
    new Uint8Array(4),
    nonce,
    version,
    new Uint8Array(1),
    u64le(timestamp),
    u32le(ttl),
    iv,
    getPublicKey(rHash, true),
    await hmacSha256(keyM, concat(u64le(timestamp), iv, cipher)),
    u32le(cipher.length),
    cipher,
  );
  const target = 0xffffffn << (8n * 27n);
  for (let i = 0; i < 1000000; i++) {
    const mac = await hmacSha256(concat(nonce, nonce, nonce, nonce, nonce, nonce, nonce, nonce), message.slice(4));
    if (leBelowTarget(mac, target)) {
      message = concat(mac.slice(0, 4), message.slice(4));
      return message;
    }
    const next = new DataView(nonce.buffer).getUint32(0, true) + 1;
    nonce = u32le(next);
    message = concat(message.slice(0, 4), nonce, message.slice(8));
  }
  throw new Error("the sealed message did not find proof of work");
}

function taggedHash(tag, msg) {
  const name = new TextEncoder().encode(tag);
  return sha256(name).then((mark) => sha256(concat(mark, mark, msg)));
}

function numTo32(value) {
  return hexToBytes(value.toString(16).padStart(64, "0"));
}

export async function signNostr(privHex, createdAt, content, expiration) {
  const priv = hexToBytes(privHex);
  const pubFull = getPublicKey(priv, true);
  const x = pubFull.slice(1);
  const pubkey = bytesToHex(x);
  const tags = [["t", "bsx"], ["expiration", String(expiration)]];
  const body = new TextEncoder().encode(JSON.stringify([0, pubkey, createdAt, 4859, tags, content]));
  const id = await sha256(body);
  let d = etc.bytesToNumberBE(priv);
  if (pubFull[0] === 3) d = N - d;
  const aux = new Uint8Array(32);
  const nonce = etc.bytesToNumberBE(await taggedHash("BIP0340/nonce", concat(numTo32(d), x, id, aux))) % N;
  let k = nonce;
  let R = ProjectivePoint.fromPrivateKey(numTo32(k));
  const rBytes = R.toRawBytes(true);
  if (rBytes[0] === 3) k = (N - k) % N;
  const rx = rBytes.slice(1);
  const challenge = etc.bytesToNumberBE(await taggedHash("BIP0340/challenge", concat(rx, x, id))) % N;
  const sig = concat(rx, numTo32((k + challenge * d) % N));
  return {
    id: bytesToHex(id),
    pubkey,
    created_at: createdAt,
    kind: 4859,
    tags,
    content,
    sig: bytesToHex(sig),
  };
}

export async function openSmsg(privHex, message) {
  if (message.length < 108) throw new Error("the sealed message is too short");
  const view = new DataView(message.buffer, message.byteOffset, message.byteLength);
  const timestamp = Number(view.getBigUint64(11, true));
  const iv = message.slice(23, 39);
  const point = message.slice(39, 72);
  const mac = message.slice(72, 104);
  const length = view.getUint32(104, true);
  const cipher = message.slice(108);
  if (cipher.length !== length) throw new Error("the sealed message length does not match");
  const priv = hexToBytes(privHex);
  const shared = await sha256(getSharedSecret(priv, point, true));
  const mixed = await sha512(shared);
  const expect = await hmacSha256(mixed.slice(32), concat(u64le(timestamp), iv, cipher));
  if (bytesToHex(expect) !== bytesToHex(mac)) throw new Error("the sealed message mac does not match");
  const cryptoKey = await crypto.subtle.importKey("raw", mixed.slice(0, 32), { name: "AES-CBC" }, false, ["decrypt"]);
  const plain = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-CBC", iv }, cryptoKey, cipher));
  if (plain[0] !== 249) throw new Error("the sealed message version is not recognised");
  const payload = plain.slice(2 + 20 + 65 + 4);
  const msgHash = await sha256(await sha256(payload));
  const recId = (plain[22] - 27) & 3;
  const fromPoint = Signature.fromCompact(plain.slice(23, 87)).addRecoveryBit(recId).recoverPublicKey(msgHash);
  const fromPub = fromPoint.toRawBytes(true);
  const expectPkh = plain.slice(2, 22);
  const gotPkh = ripemd160(await sha256(fromPub));
  if (bytesToHex(gotPkh) !== bytesToHex(expectPkh)) throw new Error("the sealed message signer does not match");
  return { payload, fromPub: bytesToHex(fromPub) };
}

export { hexToBytes, bytesToHex };
