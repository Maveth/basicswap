// Connor's coin-key method. A 24-word phrase becomes the Particl default account
// m/44'/44'/0'. Each coin key is that account at 44445555'/1'/<coin>/1.
// Addresses are then m/84'/<bip44>'/0'/0/i from a new seed of that coin key.
// The old single-seed account-1 wallet is discarded.

import { getPublicKey, signAsync } from "./vendor/noble-secp256k1.js";
import { adaptorDecrypt, adaptorRecover, adaptorSign, addPrivate } from "./otves.js";
import { ripemd160 } from "./vendor/ripemd160.js";
import { mnemonicToSeed, newMnemonic, validMnemonic } from "./phrase.js";
import { checksumAddress, ed25519Public, keccak256, xmrAddress, xmrSubaddress } from "./coinmath.js";

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const H = 0x80000000;
const COINS = {
  btc: { name: "SPAMcoin", tag: "SPM", kind: "segwit", coinIndex: 2, bip44: 0, hrp: "bc", path: "m/84'/0'/0'/0" },
  xbt: { name: "Bitcoin", tag: "XBT", kind: "segwit", coinIndex: 23, bip44: 0, hrp: "bc", path: "m/84'/0'/0'/0" },
  ltc: { name: "Litecoin", tag: "LTC", kind: "segwit", coinIndex: 3, bip44: 2, hrp: "ltc", path: "m/84'/2'/0'/0" },
  usdc: { name: "USDC", tag: "USDC", kind: "evm", coinIndex: 21, path: "m/44'/44'/0'/44445555'/1'/21'/0'" },
  xmr: { name: "Monero", tag: "XMR", kind: "xmr", coinIndex: 6, path: "m/44'/44'/0'/44445555'/1'/6" },
};

const ED_L = 2n ** 252n + 27742317777372353535851937790883648493n;

export function coinKind(coin) {
  return (COINS[coin] && COINS[coin].kind) || "";
}

// Public Electrum servers. The browser cannot open these ports itself.
// The light relay connects to them. Disconnecting from a site keeps this list.
export const PUBLIC_ELECTRUM = {
  btc: ["electrum.blockstream.info:50002"],
  xbt: ["electrum.lazarus-xbt.xyz:50002", "pool.paperclip-xbt.xyz:50002", "electrum.bitcoinxor.org:50002"],
  ltc: ["electrum-ltc.bysh.me:50002"],
};

export function knownCoins() {
  return Object.keys(COINS);
}

// Connor's coin list. Only entries in COINS get keys. The rest stay hidden
// until this signer can derive them and the website offers them.
export function coinCatalog() {
  return [
    ["part", "Particl"],
    ["btc", "SPAMcoin"],
    ["ltc", "Litecoin"],
    ["dcr", "Decred"],
    ["nmc", "Namecoin"],
    ["xmr", "Monero"],
    ["wow", "Wownero"],
    ["pivx", "PIVX"],
    ["dash", "Dash"],
    ["firo", "Firo"],
    ["bch", "Bitcoin Cash"],
    ["doge", "Dogecoin"],
    ["eth", "Ethereum"],
    ["stable", "USDC"],
    ["arc", "Arc"],
    ["xbt", "Bitcoin"],
  ].map(([id, name]) => ({ id, name, ready: Boolean(COINS[id]) }));
}

function bytesToBig(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) + BigInt(b);
  return n;
}

function bigTo32(n) {
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

function ser32(n) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n);
  return out;
}

async function hmac512(key, data) {
  const cryptoKey = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-512" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, data));
}

async function masterKey(seed) {
  const I = await hmac512(new TextEncoder().encode("Bitcoin seed"), seed);
  return { k: I.slice(0, 32), c: I.slice(32) };
}

async function childKey(parent, index) {
  const hardened = index >= H;
  const data = new Uint8Array(37);
  if (hardened) {
    data[0] = 0;
    data.set(parent.k, 1);
  } else {
    data.set(getPublicKey(parent.k, true), 0);
  }
  data.set(ser32(index), 33);
  const I = await hmac512(parent.c, data);
  const ki = (bytesToBig(I.slice(0, 32)) + bytesToBig(parent.k)) % N;
  if (ki === 0n) throw new Error("unusable child key");
  return { k: bigTo32(ki), c: I.slice(32) };
}

async function step(node, index, hard) {
  return childKey(node, index + (hard ? H : 0));
}

async function coinSeed(mnemonic, coin) {
  const spec = COINS[coin];
  const root = await masterKey(await mnemonicToSeed(mnemonic));
  let node = root;
  node = await step(node, 44, true);
  node = await step(node, 44, true);
  node = await step(node, 0, true);
  node = await step(node, 44445555, true);
  node = await step(node, 1, true);
  node = await step(node, spec.coinIndex, false);
  node = await step(node, 1, false);
  return node.k;
}

function chosenIndex(row, index) {
  if (Number.isInteger(index) && index >= 0) return index;
  return Math.max(0, (row.next || 1) - 1);
}

async function accountNode(mnemonic) {
  const root = await masterKey(await mnemonicToSeed(mnemonic));
  let node = root;
  node = await step(node, 44, true);
  node = await step(node, 44, true);
  node = await step(node, 0, true);
  return node;
}

function edScalarOk(secret) {
  const n = bytesToBig(secret);
  return n > 8n && n < ED_L;
}

async function xmrSecret(mnemonic, keyNum) {
  let node = await accountNode(mnemonic);
  node = await step(node, 44445555, true);
  node = await step(node, 1, true);
  node = await step(node, COINS.xmr.coinIndex, false);
  node = await step(node, keyNum, false);
  for (let nonce = 1; nonce <= 1000; nonce++) {
    const child = await step(node, nonce, false);
    if (edScalarOk(child.k)) return child.k;
  }
  throw new Error("no ed25519 key");
}

async function evmSecret(mnemonic, index) {
  let node = await accountNode(mnemonic);
  node = await step(node, 44445555, true);
  node = await step(node, 1, true);
  node = await step(node, COINS.usdc.coinIndex, true);
  node = await step(node, index, true);
  return node.k;
}

async function evmAccount(secret) {
  const pub = getPublicKey(secret, false);
  const hash = keccak256(pub.subarray(1));
  return { address: checksumAddress(hash.subarray(12)), scripthash: "", pubkey: "", spk: "" };
}

async function xmrAccount(mnemonic, index) {
  const view = await xmrSecret(mnemonic, 1);
  const spend = await xmrSecret(mnemonic, 2);
  const spendPub = ed25519Public(spend);
  const address = index > 0 ? xmrSubaddress(view, spendPub, index) : xmrAddress(spendPub, ed25519Public(view));
  return { address, scripthash: "", pubkey: "", spk: "" };
}

async function keyAt(mnemonic, coin, index) {
  const spec = COINS[coin];
  if (!spec || spec.kind !== "segwit") throw new Error("this coin does not use a script key");
  let node = await masterKey(await coinSeed(mnemonic, coin));
  node = await step(node, 84, true);
  node = await step(node, spec.bip44, true);
  node = await step(node, 0, true);
  node = await step(node, 0, false);
  node = await step(node, index, false);
  return node.k;
}

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

function polymod(values) {
  const gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const value of values) {
    const top = chk >> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ value;
    for (let i = 0; i < 5; i++) if ((top >> i) & 1) chk ^= gen[i];
  }
  return chk;
}

function hrpExpand(hrp) {
  const out = [];
  for (const ch of hrp) out.push(ch.charCodeAt(0) >> 5);
  out.push(0);
  for (const ch of hrp) out.push(ch.charCodeAt(0) & 31);
  return out;
}

function bech32(hrp, data) {
  const values = hrpExpand(hrp).concat(data, [0, 0, 0, 0, 0, 0]);
  const mod = polymod(values) ^ 1;
  const checksum = [];
  for (let i = 0; i < 6; i++) checksum.push((mod >> (5 * (5 - i))) & 31);
  return hrp + "1" + data.concat(checksum).map((d) => CHARSET[d]).join("");
}

function convertBits(data, from, to) {
  let acc = 0;
  let bits = 0;
  const out = [];
  const maxv = (1 << to) - 1;
  for (const value of data) {
    acc = (acc << from) | value;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((acc >> bits) & maxv);
    }
  }
  if (bits) out.push((acc << (to - bits)) & maxv);
  return out;
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

async function addressFor(secret, hrp) {
  const pub = getPublicKey(secret, true);
  const hash = ripemd160(await sha256(pub));
  const words = convertBits(Array.from(hash), 8, 5);
  const script = new Uint8Array(22);
  script[0] = 0x00;
  script[1] = 0x14;
  script.set(hash, 2);
  const scripthash = Array.from(await sha256(script)).reverse().map((b) => b.toString(16).padStart(2, "0")).join("");
  const pubkey = [...pub].map((b) => b.toString(16).padStart(2, "0")).join("");
  const spk = "0014" + [...hash].map((b) => b.toString(16).padStart(2, "0")).join("");
  return { address: bech32(hrp, [0].concat(words)), hash, scripthash, pubkey, spk };
}

function blankCoin(id) {
  return {
    path: COINS[id].path,
    next: 0,
    current: "",
    addresses: [],
    mode: "public",
    electrum: "",
    ssl: true,
    rpc: "",
    user: "",
    password: "",
  };
}

async function ensureSeed() {
  const stored = await chrome.storage.local.get(["mnemonic", "walletScheme", "walletSeed", "wallets", "walletsLocked"]);
  if (stored.walletsLocked) {
    const err = new Error("Wallets are locked.");
    err.locked = true;
    throw err;
  }
  let mnemonic = stored.mnemonic || "";
  let wallets = stored.wallets || {};
  if (!(await validMnemonic(mnemonic))) {
    const err = new Error("Choose a wallet.");
    err.setup = true;
    throw err;
  }
  if (stored.walletScheme !== 2 || stored.walletSeed) {
    wallets = {};
    await chrome.storage.local.remove(["walletSeed"]);
    await chrome.storage.local.set({ mnemonic, walletScheme: 2 });
  }
  let changed = stored.walletScheme !== 2 || Boolean(stored.walletSeed);
  for (const id of Object.keys(COINS)) {
    if (!wallets[id]) {
      wallets[id] = blankCoin(id);
      changed = true;
    }
    wallets[id].path = COINS[id].path;
    if (!wallets[id].current) {
      const made = await derive(mnemonic, id, 0);
      wallets[id].current = made.address;
      wallets[id].addresses = [made.address];
      wallets[id].next = 1;
      changed = true;
    }
  }
  if (changed) await chrome.storage.local.set({ wallets });
  return { mnemonic, wallets };
}

async function derive(mnemonic, coin, index) {
  const spec = COINS[coin];
  if (!spec) throw new Error("unknown coin");
  if (spec.kind === "evm") return evmAccount(await evmSecret(mnemonic, 0));
  if (spec.kind === "xmr") return xmrAccount(mnemonic, index);
  const secret = await keyAt(mnemonic, coin, index);
  return addressFor(secret, spec.hrp);
}

export async function deriveAddress(mnemonic, coin, index) {
  return derive(mnemonic, coin, index || 0);
}

export async function createWallet() {
  const mnemonic = await newMnemonic();
  await chrome.storage.local.remove(["walletSeed", "wallets"]);
  await chrome.storage.local.set({ mnemonic, walletScheme: 2, walletsLocked: false });
  const made = await ensureSeed();
  return { ok: true, mnemonic: made.mnemonic };
}

export async function walletState() {
  const { wallets } = await ensureSeed();
  const view = {};
  for (const id of Object.keys(COINS)) {
    const row = wallets[id];
    view[id] = {
      name: COINS[id].name,
      tag: COINS[id].tag,
      electrumServers: PUBLIC_ELECTRUM[id] || [],
      path: row.path,
      address: row.current,
      addresses: row.addresses,
      mode: row.mode || "public",
      electrum: row.electrum || "",
      ssl: row.ssl !== false,
      rpc: row.rpc || "",
      user: row.user || "",
    };
  }
  return view;
}

export async function newReceive(coin) {
  if (!COINS[coin]) throw new Error("unknown coin");
  const { mnemonic, wallets } = await ensureSeed();
  if (COINS[coin].kind === "evm") {
    const made = await derive(mnemonic, coin, 0);
    wallets[coin].current = made.address;
    wallets[coin].addresses = [made.address];
    wallets[coin].next = 1;
    await chrome.storage.local.set({ wallets });
    return { address: made.address, path: COINS[coin].path };
  }
  const index = wallets[coin].next || 0;
  const made = await derive(mnemonic, coin, index);
  wallets[coin].addresses = (wallets[coin].addresses || []).concat(made.address);
  wallets[coin].current = made.address;
  wallets[coin].next = index + 1;
  await chrome.storage.local.set({ wallets });
  return { address: made.address, path: `${COINS[coin].path}/${index}` };
}

export async function saveConnection(coin, settings) {
  if (!COINS[coin]) throw new Error("unknown coin");
  const { wallets } = await ensureSeed();
  const mode = settings.mode || "public";
  if (!["public", "private", "rpc", "offline"].includes(mode)) throw new Error("unknown connection");
  wallets[coin].mode = mode;
  wallets[coin].electrum = (settings.electrum || "").trim();
  wallets[coin].ssl = settings.ssl !== false;
  wallets[coin].rpc = (settings.rpc || "").trim();
  wallets[coin].user = settings.user || "";
  if (settings.password) wallets[coin].password = settings.password;
  await chrome.storage.local.set({ wallets });
  return { ok: true };
}

export async function backupFile() {
  const { mnemonic, wallets } = await ensureSeed();
  const msgPriv = await messageSecret();
  const coins = {};
  for (const id of Object.keys(COINS)) {
    coins[id] = {
      name: COINS[id].name,
      tag: COINS[id].tag,
      coin_index: COINS[id].coinIndex,
      path: wallets[id].path,
      next: wallets[id].next,
      addresses: wallets[id].addresses,
    };
  }
  return {
    product: "riptide-signer",
    version: 2,
    mnemonic,
    msg_priv: msgPriv,
    note: "24-word phrase. Each coin key is m/44'/44'/0'/44445555'/1'/<coin>/1, then addresses are m/84'/<bip44>'/0'/0/i. The message key is stored too, because a reinstall must keep an open bid.",
    coins,
  };
}

export async function lockWallets() {
  await chrome.storage.local.remove(["walletSeed", "mnemonic", "wallets", "walletScheme"]);
  await chrome.storage.local.set({ walletsLocked: true });
  return { locked: true };
}

export async function loadBackup(file) {
  const mnemonic = typeof file === "string" ? file : file && file.mnemonic;
  if (!(await validMnemonic(mnemonic || ""))) throw new Error("Import a 12 or 24 word phrase.");
  if (file && typeof file.msg_priv === "string" && /^[0-9a-f]{64}$/i.test(file.msg_priv)) {
    await chrome.storage.local.set({ msgPriv: file.msg_priv });
  }
  const wallets = {};
  const saved = file && file.coins ? file.coins : {};
  for (const id of Object.keys(COINS)) {
    const src = saved[id] || {};
    wallets[id] = blankCoin(id);
    wallets[id].addresses = Array.isArray(src.addresses) ? src.addresses.filter((item) => typeof item === "string") : [];
    wallets[id].next = Number.isInteger(src.next) ? src.next : wallets[id].addresses.length;
    wallets[id].current = wallets[id].addresses[wallets[id].addresses.length - 1] || "";
    if (!wallets[id].current) {
      const made = await derive(mnemonic, id, 0);
      wallets[id].current = made.address;
      wallets[id].addresses = [made.address];
      wallets[id].next = 1;
    }
  }
  await chrome.storage.local.remove(["walletSeed"]);
  await chrome.storage.local.set({ mnemonic, walletScheme: 2, wallets, walletsLocked: false });
  return { ok: true };
}

export async function walletInfo() {
  const view = await walletState();
  const out = {};
  for (const id of Object.keys(view)) {
    if (view[id] && view[id].address) out[id] = view[id].address;
  }
  return out;
}

const FORK_HEIGHT = 961640;

function maturity(coin, height) {
  if (coin === "xbt" && height >= FORK_HEIGHT) return 25920;
  return 100;
}

function splitUnspents(result, coin) {
  const tip = Number(result && result.height) || 0;
  let spendable = 0;
  let locked = 0;
  let pending = 0;
  const txs = [];
  for (const utxo of (result && result.unspents) || []) {
    const amount = Number(utxo.amount) || 0;
    const height = Number(utxo.height) || 0;
    const confs = height > 0 ? tip - height + 1 : 0;
    let state = "confirmed";
    if (height <= 0) {
      pending += amount;
      state = "pending";
    } else if (utxo.coinbase && confs < maturity(coin, height)) {
      locked += amount;
      state = "locked";
    } else spendable += amount;
    txs.push({ txid: utxo.txid || "", amount, height, state });
  }
  return { spendable, locked, pending, amount: spendable, txs };
}

function derInt(value) {
  let hex = value.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  if (parseInt(hex.slice(0, 2), 16) >= 0x80) hex = "00" + hex;
  return "02" + (hex.length / 2).toString(16).padStart(2, "0") + hex;
}

export async function addressIndexes(coins) {
  const { wallets } = await ensureSeed();
  const out = {};
  for (const coin of coins) {
    const row = wallets[coin];
    if (!row) throw new Error("unknown coin");
    out[coin] = chosenIndex(row);
  }
  return out;
}

export async function adaptorOpenCoin(coin, ctHex, index) {
  const { mnemonic, wallets } = await ensureSeed();
  const row = wallets[coin];
  if (!row) throw new Error("unknown coin");
  const secret = await keyAt(mnemonic, coin, chosenIndex(row, index));
  return adaptorDecrypt(bytesToHex(secret), ctHex);
}

export async function signSharedSpend(coin, encryptPubHex, ctHex, derSigHex, sighashHex, sighashType, index) {
  const { mnemonic, wallets } = await ensureSeed();
  const row = wallets[coin];
  if (!row) throw new Error("unknown coin");
  const local = await keyAt(mnemonic, coin, chosenIndex(row, index));
  const recovered = adaptorRecover(encryptPubHex, ctHex, derSigHex);
  const secretHex = addPrivate(bytesToHex(local), recovered);
  const made = (await signAsync(sighashHex, hexToBytes(secretHex), { lowS: true })).normalizeS();
  const body = derInt(made.r) + derInt(made.s);
  const der = "30" + (body.length / 2).toString(16).padStart(2, "0") + body;
  return der + Number(sighashType).toString(16).padStart(2, "0");
}

export async function adaptorSignCoin(coin, msgHex, encryptPubHex, index) {
  const { mnemonic, wallets } = await ensureSeed();
  const row = wallets[coin];
  if (!row) throw new Error("unknown coin");
  const secret = await keyAt(mnemonic, coin, chosenIndex(row, index));
  return adaptorSign(bytesToHex(secret), encryptPubHex, msgHex);
}

export async function signDigests(coin, digests, index) {
  const { mnemonic, wallets } = await ensureSeed();
  const row = wallets[coin];
  if (!row) throw new Error("unknown coin");
  const secret = await keyAt(mnemonic, coin, chosenIndex(row, index));
  const sigs = [];
  for (const item of digests || []) {
    const made = (await signAsync(item.sighash, secret, { lowS: true })).normalizeS();
    const body = derInt(made.r) + derInt(made.s);
    const der = "30" + (body.length / 2).toString(16).padStart(2, "0") + body;
    sigs.push({ index: item.index, sig: der + Number(item.type).toString(16).padStart(2, "0") });
  }
  return sigs;
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function bidProof(coin, offerIdHex, index) {
  const id = String(offerIdHex || "").toLowerCase();
  if (!/^[0-9a-f]{56}$/.test(id)) throw new Error("offer id is not 28 bytes");
  const { mnemonic, wallets } = await ensureSeed();
  const row = wallets[coin];
  if (!row) throw new Error("unknown coin");
  const secret = await keyAt(mnemonic, coin, chosenIndex(row, index));
  const pub = getPublicKey(secret, true);
  const label = new TextEncoder().encode("proof kbsf owned for swap");
  const body = new Uint8Array(label.length + pub.length + 28);
  body.set(label, 0);
  body.set(pub, label.length);
  body.set(hexToBytes(id), label.length + pub.length);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", body));
  const made = await signAsync(hash, secret, { lowS: true });
  const r = made.r.toString(16).padStart(64, "0");
  const s = made.s.toString(16).padStart(64, "0");
  return { pub: bytesToHex(pub), proof: r + s };
}

async function messageSecret() {
  const saved = await chrome.storage.local.get(["msgPriv"]);
  if (typeof saved.msgPriv === "string" && /^[0-9a-f]{64}$/i.test(saved.msgPriv)) return saved.msgPriv;
  const { mnemonic } = await ensureSeed();
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("riptide message key\n" + mnemonic)));
  const secret = bytesToHex(digest);
  await chrome.storage.local.set({ msgPriv: secret });
  return secret;
}

export async function messagePub() {
  const secret = await messageSecret();
  const pub = getPublicKey(hexToBytes(secret), true);
  return bytesToHex(pub);
}

export async function signChallenge(challengeHex) {
  const secret = await messageSecret();
  const prefix = new TextEncoder().encode("riptide wallet\n");
  const challenge = hexToBytes(String(challengeHex || ""));
  const body = new Uint8Array(prefix.length + challenge.length);
  body.set(prefix, 0);
  body.set(challenge, prefix.length);
  const digest = bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", body)));
  const made = (await signAsync(digest, hexToBytes(secret), { lowS: true })).normalizeS();
  return {
    public: bytesToHex(getPublicKey(hexToBytes(secret), true)),
    proof: made.r.toString(16).padStart(64, "0") + made.s.toString(16).padStart(64, "0"),
  };
}

export async function coinScript(coin, index) {
  const { mnemonic, wallets } = await ensureSeed();
  const row = wallets[coin];
  if (!row) throw new Error("unknown coin");
  const made = await derive(mnemonic, coin, chosenIndex(row, index));
  return {
    address: row.current,
    scripthash: made.scripthash,
    pubkey: made.pubkey,
    spk: made.spk,
    mode: row.mode,
    rpc: row.rpc,
    user: row.user,
    password: row.password,
  };
}

export async function rpcBalance(coin) {
  const { wallets } = await ensureSeed();
  const chain = wallets[coin];
  if (!chain || chain.mode !== "rpc" || !chain.rpc) {
    return { amount: null, reason: chain && chain.mode === "public" ? "Public Electrum is read by the light server." : "No private node is saved for this wallet." };
  }
  const address = chain.current;
  const res = await fetch(chain.rpc, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Authorization": "Basic " + btoa((chain.user || "") + ":" + (chain.password || "")),
    },
    body: JSON.stringify({
      jsonrpc: "1.0",
      id: "signer",
      method: "scantxoutset",
      params: ["start", ["addr(" + address + ")"]],
    }),
  });
  const body = await res.json();
  if (body.error) return { amount: null, reason: body.error.message || "node refused the balance" };
  return { address, ...splitUnspents(body.result, coin) };
}

export async function rpcReachable(coin) {
  const { wallets } = await ensureSeed();
  const chain = wallets[coin];
  if (!chain || chain.mode !== "rpc" || !chain.rpc) return { ok: false };
  const res = await fetch(chain.rpc, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Authorization": "Basic " + btoa((chain.user || "") + ":" + (chain.password || "")),
    },
    body: JSON.stringify({ jsonrpc: "1.0", id: "signer", method: "getblockcount", params: [] }),
  });
  const body = await res.json();
  return { ok: Boolean(body && body.error == null && Number.isFinite(body.result)) };
}
