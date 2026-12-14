// BIP39 phrase. The passphrase is empty, matching BasicSwap's extkeyimportmaster default.

import { WORDLIST } from "./vendor/bip39-english.js";

const text = new TextEncoder();

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

function wordsOf(mnemonic) {
  return mnemonic.normalize("NFKD").trim().toLowerCase().split(/\s+/).filter(Boolean);
}

function bitsFromIndexes(indexes) {
  let bits = "";
  for (const index of indexes) bits += index.toString(2).padStart(11, "0");
  return bits;
}

export async function validMnemonic(mnemonic) {
  const words = wordsOf(mnemonic || "");
  if (words.length !== 12 && words.length !== 24) return false;
  const indexes = words.map((word) => WORDLIST.indexOf(word));
  if (indexes.some((index) => index < 0)) return false;
  const bits = bitsFromIndexes(indexes);
  const checksumBits = bits.length / 33;
  const entropyBits = bits.slice(0, bits.length - checksumBits);
  const checksum = bits.slice(bits.length - checksumBits);
  const entropy = new Uint8Array(entropyBits.length / 8);
  for (let i = 0; i < entropy.length; i++) entropy[i] = parseInt(entropyBits.slice(i * 8, i * 8 + 8), 2);
  const hash = await sha256(entropy);
  const hashBits = [...hash].map((b) => b.toString(2).padStart(8, "0")).join("");
  return hashBits.slice(0, checksumBits) === checksum;
}

export async function mnemonicToSeed(mnemonic) {
  if (!(await validMnemonic(mnemonic))) throw new Error("That is not a 12 or 24 word phrase.");
  const password = text.encode(wordsOf(mnemonic).join(" "));
  const salt = text.encode("mnemonic");
  const key = await crypto.subtle.importKey("raw", password, "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-512", salt, iterations: 2048 },
    key,
    512
  );
  return new Uint8Array(bits);
}

export async function newMnemonic() {
  const entropy = crypto.getRandomValues(new Uint8Array(32));
  const hash = await sha256(entropy);
  const entropyBits = [...entropy].map((b) => b.toString(2).padStart(8, "0")).join("");
  const checksum = [...hash].map((b) => b.toString(2).padStart(8, "0")).join("").slice(0, 8);
  const bits = entropyBits + checksum;
  const words = [];
  for (let i = 0; i < bits.length; i += 11) words.push(WORDLIST[parseInt(bits.slice(i, i + 11), 2)]);
  return words.join(" ");
}
