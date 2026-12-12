// What the signer is willing to show and approve.
// A claim reveals the secret, so it has to carry the other side's lock.

const PURPOSES = new Set(["bid", "lock", "refund", "claim"]);

function sortKeys(value) {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) out[key] = sortKeys(value[key]);
    return out;
  }
  return value;
}

export function canonical(obj) {
  return JSON.stringify(sortKeys(obj));
}

export function review(request) {
  if (!request || typeof request !== "object") return { ok: false, reason: "The request is empty." };
  if (!PURPOSES.has(request.purpose)) {
    return { ok: false, reason: "This is not a bid, lock, refund, or claim." };
  }
  for (const key of ["id", "coin", "amount", "address"]) {
    if (typeof request[key] !== "string" || !request[key]) {
      return { ok: false, reason: `The request is missing ${key}.` };
    }
  }
  if (!Number.isInteger(request.locktime) || request.locktime < 0) {
    return { ok: false, reason: "The lock time is missing." };
  }
  if (request.purpose === "claim") {
    const other = request.counterparty_lock;
    const txid = other && other.txid;
    const raw = other && other.raw;
    if (!/^[0-9a-fA-F]{64}$/.test(txid || "") || typeof raw !== "string" || raw.length < 20) {
      return { ok: false, reason: "A claim needs the other side's lock." };
    }
  }
  return { ok: true };
}
