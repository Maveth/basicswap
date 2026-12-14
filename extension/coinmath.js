// Address math for coins that are not a segwit script.
// USDC is an Arc account: keccak of the uncompressed secp256k1 key.
// XMR is ed25519. The scalar is the big-endian BIP32 secret, the same
// bytes Connor passes to ed25519_get_pubkey.

const L = 2n ** 252n + 27742317777372353535851937790883648493n;
const Q = 2n ** 255n - 19n;

const RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const ROT = [
  [0, 36, 3, 41, 18],
  [1, 44, 10, 45, 2],
  [62, 6, 43, 15, 61],
  [28, 55, 25, 21, 56],
  [27, 20, 39, 8, 14],
];

function rot64(x, n) {
  const s = BigInt(n);
  return ((x << s) | (x >> (64n - s))) & ((1n << 64n) - 1n);
}

function keccak256(bytes) {
  const rate = 136;
  const state = Array.from({ length: 25 }, () => 0n);
  const msg = new Uint8Array(bytes.length + rate);
  msg.set(bytes);
  msg[bytes.length] = 0x01;
  let offset = 0;
  const blocks = Math.ceil((bytes.length + 1) / rate) || 1;
  const padded = new Uint8Array(blocks * rate);
  padded.set(msg.subarray(0, Math.min(msg.length, padded.length)));
  padded[padded.length - 1] |= 0x80;
  for (let block = 0; block < blocks; block++) {
    for (let i = 0; i < rate; i += 8) {
      let lane = 0n;
      for (let b = 0; b < 8; b++) lane |= BigInt(padded[offset + i + b]) << BigInt(8 * b);
      state[i / 8] ^= lane;
    }
    offset += rate;
    keccakF(state);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = Number((state[Math.floor(i / 8)] >> BigInt(8 * (i % 8))) & 0xffn);
  return out;
}

function keccakF(a) {
  for (let round = 0; round < 24; round++) {
    const c = [0n, 0n, 0n, 0n, 0n];
    for (let x = 0; x < 5; x++) c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    const d = [0n, 0n, 0n, 0n, 0n];
    for (let x = 0; x < 5; x++) d[x] = c[(x + 4) % 5] ^ rot64(c[(x + 1) % 5], 1);
    for (let i = 0; i < 25; i++) a[i] ^= d[i % 5];
    const b = Array.from({ length: 25 }, () => 0n);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) b[y + 5 * ((2 * x + 3 * y) % 5)] = rot64(a[x + 5 * y], ROT[x][y]);
    }
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        const i = x + 5 * y;
        a[i] = b[i] ^ ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y]);
        a[i] &= (1n << 64n) - 1n;
      }
    }
    a[0] ^= RC[round];
  }
}

export function checksumAddress(raw) {
  const hex = [...raw].map((b) => b.toString(16).padStart(2, "0")).join("");
  const digest = keccak256(new TextEncoder().encode(hex));
  let out = "0x";
  for (let i = 0; i < hex.length; i++) {
    const ch = hex[i];
    const high = (digest[Math.floor(i / 2)] >> (i % 2 ? 0 : 4)) & 0xf;
    out += high >= 8 ? ch.toUpperCase() : ch;
  }
  return out;
}

function mod(n) {
  const r = n % Q;
  return r >= 0n ? r : r + Q;
}

function modPow(base, exp, modulus) {
  let result = 1n;
  let b = base % modulus;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % modulus;
    b = (b * b) % modulus;
    e >>= 1n;
  }
  return result;
}

function inv(x) {
  return modPow(mod(x), Q - 2n, Q);
}

const D = mod(-121665n * inv(121666n));
const II = modPow(2n, (Q - 1n) / 4n, Q);

function xrecover(y) {
  const y2 = mod(y * y);
  const xx = mod((y2 - 1n) * inv(mod(D * y2 + 1n)));
  let x = modPow(xx, (Q + 3n) / 8n, Q);
  if (mod(x * x - xx) !== 0n) x = mod(x * II);
  if (x % 2n !== 0n) x = Q - x;
  return x;
}

const BY = mod(4n * inv(5n));
const BX = xrecover(BY);
const BASE = [BX, BY, 1n, mod(BX * BY)];

function edwards(p, q) {
  const [x1, y1, z1, t1] = p;
  const [x2, y2, z2, t2] = q;
  const a = mod((y1 - x1) * (y2 - x2));
  const b = mod((y1 + x1) * (y2 + x2));
  const c = mod(2n * t1 * t2 * D);
  const dd = mod(2n * z1 * z2);
  const e = mod(b - a);
  const f = mod(dd - c);
  const g = mod(dd + c);
  const h = mod(b + a);
  return [mod(e * f), mod(g * h), mod(f * g), mod(e * h)];
}

function scalarmult(point, scalar) {
  let p = point;
  let out = [0n, 1n, 1n, 0n];
  let e = scalar;
  while (e > 0n) {
    if (e & 1n) out = edwards(out, p);
    p = edwards(p, p);
    e >>= 1n;
  }
  return out;
}

function encodePoint(point) {
  const zinv = inv(point[2]);
  const x = mod(point[0] * zinv);
  const y = mod(point[1] * zinv);
  const out = new Uint8Array(32);
  let rest = y;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(rest & 0xffn);
    rest >>= 8n;
  }
  if (x & 1n) out[31] |= 0x80;
  return out;
}

function decodePoint(bytes) {
  let y = 0n;
  for (let i = 0; i < 32; i++) y |= BigInt(bytes[i]) << BigInt(8 * i);
  const sign = (y >> 255n) & 1n;
  y &= (1n << 255n) - 1n;
  let x = xrecover(y);
  if ((x & 1n) !== sign) x = Q - x;
  return [x, y, 1n, mod(x * y)];
}

export function ed25519Public(secret) {
  const scalar = BigInt("0x" + [...secret].map((b) => b.toString(16).padStart(2, "0")).join(""));
  return encodePoint(scalarmult(BASE, scalar % L));
}

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_SIZE = [0, 2, 3, 5, 6, 7, 9, 10, 11];

function encodeBlock(data) {
  let num = 0n;
  for (const byte of data) num = (num << 8n) | BigInt(byte);
  const size = B58_SIZE[data.length];
  const out = Array(size).fill(B58[0]);
  let i = size - 1;
  while (num > 0n) {
    out[i] = B58[Number(num % 58n)];
    num /= 58n;
    i -= 1;
  }
  return out.join("");
}

function moneroBase58(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 8) out += encodeBlock(bytes.subarray(i, Math.min(i + 8, bytes.length)));
  return out;
}

export function xmrAddress(spendPub, viewPub, prefix = 18) {
  const body = new Uint8Array(1 + 64);
  body[0] = prefix;
  body.set(spendPub, 1);
  body.set(viewPub, 33);
  const check = keccak256(body).subarray(0, 4);
  const full = new Uint8Array(body.length + 4);
  full.set(body);
  full.set(check, body.length);
  return moneroBase58(full);
}

export function xmrSubaddress(viewSecret, spendPub, index) {
  const viewLe = new Uint8Array(viewSecret).reverse();
  const data = new Uint8Array(8 + 32 + 4 + 4);
  data.set(new TextEncoder().encode("SubAddr"), 0);
  data.set(viewLe, 8);
  data[40] = index & 0xff;
  data[41] = (index >> 8) & 0xff;
  data[42] = (index >> 16) & 0xff;
  data[43] = (index >> 24) & 0xff;
  let m = 0n;
  const hashed = keccak256(data);
  for (let i = 0; i < 32; i++) m |= BigInt(hashed[i]) << BigInt(8 * i);
  m %= L;
  const view = BigInt("0x" + [...viewSecret].map((b) => b.toString(16).padStart(2, "0")).join("")) % L;
  const spend = decodePoint(spendPub);
  const D = edwards(spend, scalarmult(BASE, m));
  const C = scalarmult(D, view);
  return xmrAddress(encodePoint(D), encodePoint(C), 42);
}

export { keccak256 };
