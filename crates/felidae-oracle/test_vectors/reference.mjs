#!/usr/bin/env node
// Check the enrollment vectors against the browser extension's RFC 8785 (JCS) encoding,
// independently of the Rust canonicalizer the oracle uses. canonicalizeJCS below mirrors
// @freedomofpress/crypto-browser 0.3.0 (src/canonicalize.ts), which the extension hashes
// enrollments with since webcat#303; copied rather than installed, to keep this dependency-free.
//
//   node reference.mjs [enrollment.json]
//
// On a mismatch, the reference values are printed, ready to paste into a new vector.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

// Keys sorted by UTF-16 code unit; strings and numbers exactly as JSON.stringify writes them.
// Throws on NaN, Infinity, undefined and anything else JSON cannot hold.
function canonicalizeJCS(v) {
  if (["string", "boolean"].includes(typeof v) || v === null || Number.isFinite(v)) {
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return `[${v.map(canonicalizeJCS).join(",")}]`;
  if (typeof v === "object") {
    const members = Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonicalizeJCS(v[k])}`);
    return `{${members.join(",")}}`;
  }
  throw new TypeError("cannot encode " + String(v));
}

const path = process.argv[2] ?? new URL("enrollment.json", import.meta.url);
let failed = 0;
for (const { name, document, canonical, sha256 } of JSON.parse(readFileSync(path, "utf8")).accept) {
  // A string is the body as served; any other value stands for its serialization.
  const body = canonicalizeJCS(typeof document === "string" ? JSON.parse(document) : document);
  const reference = { canonical: body, sha256: createHash("sha256").update(body).digest("hex") };
  const ok = reference.canonical === canonical && reference.sha256 === sha256;
  console.log(`${ok ? "ok  " : "FAIL"} ${name}`);
  if (!ok) console.log(JSON.stringify(reference, null, 2)), failed++;
}
process.exit(failed ? 1 : 0);
