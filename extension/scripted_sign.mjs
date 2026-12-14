// Test-key signer for the scripted swap pass. It uses the extension's own
// sign, adaptor, and seal functions. It does not read the wallet.

import { readFileSync } from "fs";
import { signAsync } from "./vendor/noble-secp256k1.js";
import { adaptorDecrypt, adaptorRecover, adaptorSign, addPrivate, pubkeyOf } from "./otves.js";
import { sealSmsg } from "./seal.js";

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function derInt(value) {
  let hex = value.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  if (parseInt(hex.slice(0, 2), 16) >= 0x80) hex = "00" + hex;
  return "02" + (hex.length / 2).toString(16).padStart(2, "0") + hex;
}

async function signDigest(secretHex, sighashHex, sighashType) {
  const made = (await signAsync(sighashHex, hexToBytes(secretHex), { lowS: true })).normalizeS();
  const body = derInt(made.r) + derInt(made.s);
  const der = "30" + (body.length / 2).toString(16).padStart(2, "0") + body;
  return der + Number(sighashType).toString(16).padStart(2, "0");
}

async function bidProof(secretHex, offerIdHex) {
  const pub = hexToBytes(pubkeyOf(secretHex));
  const label = new TextEncoder().encode("proof kbsf owned for swap");
  const body = new Uint8Array(label.length + pub.length + 28);
  body.set(label, 0);
  body.set(pub, label.length);
  body.set(hexToBytes(offerIdHex), label.length + pub.length);
  const hash = bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", body)));
  const made = (await signAsync(hash, hexToBytes(secretHex), { lowS: true })).normalizeS();
  const r = made.r.toString(16).padStart(64, "0");
  const s = made.s.toString(16).padStart(64, "0");
  return { pub: bytesToHex(pub), proof: r + s };
}

const request = JSON.parse(readFileSync(0, "utf8"));
let answer = {};
if (request.op === "pubs") {
  answer = {};
  for (const [name, secret] of Object.entries(request.keys)) answer[name] = pubkeyOf(secret);
} else if (request.op === "proof") {
  answer = await bidProof(request.secret, request.offer);
} else if (request.op === "sign") {
  answer = { sig: await signDigest(request.secret, request.sighash, request.type) };
} else if (request.op === "adaptor") {
  answer = { ct: await adaptorSign(request.secret, request.encrypt, request.msg) };
} else if (request.op === "open") {
  answer = { der: adaptorDecrypt(request.secret, request.ct) };
} else if (request.op === "shared") {
  const recovered = adaptorRecover(request.encrypt_pub, request.ct, request.opened);
  const sum = addPrivate(request.local, recovered);
  answer = { sig: await signDigest(sum, request.sighash, request.type), pub: pubkeyOf(sum) };
} else if (request.op === "seal") {
  const sealed = await sealSmsg(request.sender, request.their, hexToBytes(request.payload), request.timestamp, 3600);
  answer = { raw: bytesToHex(sealed) };
} else {
  throw new Error("unknown op");
}
process.stdout.write(JSON.stringify(answer));
