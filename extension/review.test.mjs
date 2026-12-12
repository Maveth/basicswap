import assert from "node:assert/strict";
import test from "node:test";
import { canonical, review } from "./review.js";

const lock = {
  id: "abc",
  coin: "xbt",
  purpose: "lock",
  amount: "100000",
  address: "bc1qexample",
  locktime: 900000,
};

test("a lock with the fields the window shows is acceptable", () => {
  assert.equal(review(lock).ok, true);
});

test("a claim without the other lock is refused", () => {
  const claim = { ...lock, purpose: "claim" };
  assert.equal(review(claim).ok, false);
  assert.match(review(claim).reason, /other side/);
});

test("canonical bytes do not depend on key order", () => {
  assert.equal(canonical({ b: 1, a: { d: 2, c: 3 } }), canonical({ a: { c: 3, d: 2 }, b: 1 }));
});
