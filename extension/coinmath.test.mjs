import { ed25519Public, keccak256, xmrAddress, xmrSubaddress } from "./coinmath.js";

const hex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");

function check(name, got, want) {
  if (got !== want) {
    console.error(name);
    console.error("got ", got);
    console.error("want", want);
    process.exit(1);
  }
}

check("empty", hex(keccak256(new Uint8Array())), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
check("abc", hex(keccak256(new TextEncoder().encode("abc"))), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");

const secret = Uint8Array.from("0b4c6e34c21b910f92c7985a8093de526f5f8677a112a8c672d1098139b70e0f".match(/../g).map((b) => parseInt(b, 16)));
const pub = ed25519Public(secret);
check("pubkey", hex(pub), "5c26c518fb698e91a5858c33e9075488c55c235f391162fe9e6cbd4f694f80aa");
check(
  "address",
  xmrAddress(pub, pub),
  "457emNDacmbRMxLopSWeRyPsrGSQKjXiHjb84cCLNe47VVhtt4gZ3SDRMxLopSWeRyPsrGSQKjXiHjb84cCLNe47LEXa3TQ"
);
const sub = xmrSubaddress(secret, pub, 1);
if (!sub.startsWith("8")) {
  console.error("subaddress", sub);
  process.exit(1);
}
console.log("coinmath ok", sub.slice(0, 8));
