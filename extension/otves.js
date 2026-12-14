// Connor's ecdsaotves, from basicswap/secp256k1 src/modules/ecdsaotves/main_impl.h.
// The signing key stays in the extension. The server only receives the ciphertext.

import { etc, ProjectivePoint } from "./vendor/noble-secp256k1.js";

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const ALGO_NONCE = new TextEncoder().encode("ECDSAOTVES/nonce");
const ALGO_DLEQ = new TextEncoder().encode("DLEQDLEQDLEQDLEQ");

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

async function hmacSha256(key, data) {
  const cryptoKey = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, data));
}

function numTo32(value) {
  return hexToBytes((value % N).toString(16).padStart(64, "0"));
}

function bytesToNum(bytes) {
  return etc.bytesToNumberBE(bytes);
}

function mod(value) {
  const out = value % N;
  return out < 0n ? out + N : out;
}

function inv(value) {
  let a = mod(value);
  let result = 1n;
  let base = a;
  let exp = N - 2n;
  while (exp > 0n) {
    if (exp & 1n) result = mod(result * base);
    base = mod(base * base);
    exp >>= 1n;
  }
  return result;
}

async function rfc6979(key32, msg32, data32, algo16) {
  const keydata = concat(key32, msg32, data32, algo16);
  let V = new Uint8Array(32).fill(0x01);
  let K = new Uint8Array(32);
  const step = async (k, ...parts) => hmacSha256(k, concat(...parts));
  K = await step(K, V, new Uint8Array([0x00]), keydata);
  V = await step(K, V);
  K = await step(K, V, new Uint8Array([0x01]), keydata);
  V = await step(K, V);
  V = await step(K, V);
  return V;
}

function reduce32(bytes) {
  const value = bytesToNum(bytes);
  return value >= N ? value - N : value;
}

export async function adaptorSign(signKeyHex, encryptPubHex, msgHex) {
  const sk = hexToBytes(signKeyHex);
  const pkE = hexToBytes(encryptPubHex);
  const msgBytes = hexToBytes(msgHex);
  if (sk.length !== 32 || pkE.length !== 33 || msgBytes.length !== 32) {
    throw new Error("adaptor sign inputs are the wrong length");
  }
  const sec = bytesToNum(sk);
  const msg = reduce32(msgBytes);
  if (sec <= 0n || sec >= N || msg === 0n) throw new Error("adaptor sign key or message is invalid");
  const pkHash = await sha256(pkE);
  const nonceBytes = await rfc6979(sk, numTo32(msg), pkHash, ALGO_NONCE);
  const non = bytesToNum(nonceBytes);
  if (non <= 0n || non >= N) throw new Error("adaptor nonce is invalid");
  const dleqBytes = await rfc6979(sk, numTo32(msg), pkHash, ALGO_DLEQ);
  const nonDleq = bytesToNum(dleqBytes);
  if (nonDleq <= 0n || nonDleq >= N) throw new Error("adaptor proof nonce is invalid");
  const R1 = ProjectivePoint.fromPrivateKey(numTo32(non)).toRawBytes(true);
  const PE = ProjectivePoint.fromHex(pkE);
  const R2p = PE.mul(non);
  const R2 = R2p.toRawBytes(true);
  const K1 = ProjectivePoint.fromPrivateKey(numTo32(nonDleq)).toRawBytes(true);
  const K2 = PE.mul(nonDleq).toRawBytes(true);
  const c = bytesToNum(await sha256(concat(R1, R2, K1, K2))) % N;
  const r = mod(nonDleq - mod(c * non));
  const r2x = bytesToNum(R2.slice(1)) % N;
  if (r2x === 0n) throw new Error("adaptor R2.x is zero");
  const s = mod(inv(non) * mod(msg + mod(r2x * sec)));
  if (s === 0n) throw new Error("adaptor s is zero");
  return bytesToHex(concat(R1, R2, numTo32(s), K1, K2, numTo32(r)));
}

function derInt(value) {
  let hex = value.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  if (parseInt(hex.slice(0, 2), 16) >= 0x80) hex = "00" + hex;
  const len = (hex.length / 2).toString(16).padStart(2, "0");
  return "02" + len + hex;
}

function parseDerS(derHex) {
  const der = hexToBytes(derHex);
  if (der.length < 8 || der[0] !== 0x30 || der[2] !== 0x02) {
    throw new Error("opened signature is not DER");
  }
  const rLen = der[3];
  const sTag = 4 + rLen;
  if (der[sTag] !== 0x02) throw new Error("opened signature is not DER");
  const sLen = der[sTag + 1];
  return bytesToNum(der.slice(sTag + 2, sTag + 2 + sLen));
}

// Public recovery of the encrypt key. The result is a private key and stays here.
export function adaptorRecover(encryptPubHex, ctHex, derSigHex) {
  const pub = encryptPubHex.toLowerCase();
  const ct = hexToBytes(ctHex);
  if (pub.length !== 66 || ct.length !== 196) throw new Error("adaptor recover inputs are the wrong length");
  const sct = bytesToNum(ct.slice(66, 98));
  const opened = parseDerS(derSigHex);
  if (sct <= 0n || sct >= N || opened <= 0n || opened >= N) throw new Error("adaptor recover scalars are invalid");
  let scalar = mod(sct * inv(opened));
  const compressed = (value) => bytesToHex(ProjectivePoint.fromPrivateKey(numTo32(value)).toRawBytes(true));
  if (compressed(scalar) !== pub) scalar = mod(-scalar);
  if (compressed(scalar) !== pub) throw new Error("adaptor recover did not match the encrypt key");
  return bytesToHex(numTo32(scalar));
}

export function adaptorDecrypt(encKeyHex, ctHex) {
  const key = bytesToNum(hexToBytes(encKeyHex));
  const ct = hexToBytes(ctHex);
  if (key <= 0n || key >= N || ct.length !== 196) throw new Error("adaptor decrypt inputs are the wrong length");
  const s = bytesToNum(ct.slice(66, 98));
  if (s <= 0n || s >= N) throw new Error("adaptor s is invalid");
  let opened = mod(s * inv(key));
  if (opened > N / 2n) opened = N - opened;
  const r2x = bytesToNum(ct.slice(34, 66)) % N;
  if (r2x === 0n || opened === 0n) throw new Error("adaptor signature is invalid");
  const body = derInt(r2x) + derInt(opened);
  const der = "30" + (body.length / 2).toString(16).padStart(2, "0") + body;
  return der;
}

// Private keys added here stay in the extension. The server only sees the pubkey sum.
export function addPrivate(leftHex, rightHex) {
  const left = bytesToNum(hexToBytes(leftHex));
  const right = bytesToNum(hexToBytes(rightHex));
  if (left <= 0n || left >= N || right <= 0n || right >= N) throw new Error("shared key is invalid");
  const sum = mod(left + right);
  if (sum === 0n) throw new Error("shared key is zero");
  return bytesToHex(numTo32(sum));
}

export function pubkeyOf(scalarHex) {
  return bytesToHex(ProjectivePoint.fromPrivateKey(hexToBytes(scalarHex)).toRawBytes(true));
}

export { hexToBytes, bytesToHex };
