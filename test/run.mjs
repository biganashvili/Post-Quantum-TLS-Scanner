// Node tests for the pure logic (x509 parsing + assessment).
// Usage: node test/run.mjs   (needs OpenSSL 3.5+ on PATH for the ML-DSA cert)
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";
import { parseCertificate } from "../src/x509.js";
import { assess } from "../src/assess.js";

const dir = mkdtempSync(join(tmpdir(), "pqc-test-"));
function makeCert(name, keyArgs, extra = []) {
  const key = join(dir, `${name}.key`);
  const crt = join(dir, `${name}.der`);
  execFileSync("openssl", ["genpkey", ...keyArgs, "-out", key], { stdio: "pipe" });
  execFileSync("openssl", ["req", "-x509", "-key", key, "-subj", `/CN=${name}.test`, "-days", "1", ...extra, "-outform", "DER", "-out", crt], { stdio: "pipe" });
  return readFileSync(crt).toString("base64");
}

let passed = 0;
function test(name, fn) {
  fn();
  passed++;
  console.log("ok -", name);
}

const rsa = makeCert("rsa", ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], ["-sha256"]);
const rsa1024 = makeCert("rsa1024", ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024"], ["-sha256"]);
const ec = makeCert("ec", ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"], ["-sha384"]);
const mldsa = makeCert("mldsa", ["-algorithm", "ML-DSA-65"]);

test("parse RSA-2048", () => {
  const c = parseCertificate(rsa);
  assert.equal(c.publicKeyAlgorithm, "RSA");
  assert.equal(c.keyBits, 2048);
  assert.equal(c.signatureAlgorithm, "sha256WithRSAEncryption");
  assert.equal(c.subject, "rsa.test");
});

test("parse RSA-1024", () => assert.equal(parseCertificate(rsa1024).keyBits, 1024));

test("parse ECDSA P-384", () => {
  const c = parseCertificate(ec);
  assert.equal(c.publicKeyAlgorithm, "EC");
  assert.equal(c.curve, "P-384");
  assert.equal(c.signatureAlgorithm, "ecdsa-with-SHA384");
});

test("parse ML-DSA-65", () => {
  const c = parseCertificate(mldsa);
  assert.equal(c.publicKeyAlgorithm, "ML-DSA-65");
  assert.equal(c.signatureAlgorithm, "ML-DSA-65");
});

const base = { url: "https://example.test/", protocol: "TLS 1.3", keyExchange: "", cipher: "AES_128_GCM" };

test("hybrid ML-KEM + classical cert => green", () => {
  const r = assess({ ...base, keyExchangeGroup: "X25519MLKEM768", chain: [parseCertificate(ec)] });
  assert.equal(r.verdict, "green");
  assert.equal(r.headline, "Quantum-safe key exchange");
  assert.ok(r.recommendations.some((x) => /ML-DSA/.test(x.title)));
  assert.ok(!r.recommendations.some((x) => /ML-KEM key exchange/.test(x.title)));
});

test("ML-KEM + ML-DSA => fully quantum-safe", () => {
  const r = assess({ ...base, cipher: "AES_256_GCM", keyExchangeGroup: "X25519MLKEM768", chain: [parseCertificate(mldsa)] });
  assert.equal(r.verdict, "green");
  assert.equal(r.headline, "Fully quantum-safe");
  assert.equal(r.recommendations.length, 0);
});

test("X25519 only => red with ML-KEM recommendation", () => {
  const r = assess({ ...base, keyExchangeGroup: "X25519", chain: [parseCertificate(rsa)] });
  assert.equal(r.verdict, "red");
  assert.equal(r.recommendations[0].title, "Enable hybrid ML-KEM key exchange (X25519MLKEM768)");
});

test("Kyber draft => amber", () => {
  const r = assess({ ...base, keyExchangeGroup: "X25519Kyber768Draft00", chain: [parseCertificate(rsa)] });
  assert.equal(r.verdict, "amber");
});

test("TLS 1.2 ECDHE CBC => red with TLS1.3 + AEAD recs", () => {
  const r = assess({ ...base, protocol: "TLS 1.2", keyExchange: "ECDHE_RSA", keyExchangeGroup: "P-256", cipher: "AES_128_CBC", mac: "HMAC-SHA1", chain: [parseCertificate(rsa)] });
  assert.equal(r.verdict, "red");
  const titles = r.recommendations.map((x) => x.title);
  assert.ok(titles.includes("Enable TLS 1.3"));
  assert.ok(titles.includes("Use AEAD cipher suites only"));
});

test("ML-KEM but weak RSA-1024 cert => red", () => {
  const r = assess({ ...base, keyExchangeGroup: "X25519MLKEM768", chain: [parseCertificate(rsa1024)] });
  assert.equal(r.verdict, "red");
});

test("plain HTTP => red", () => assert.equal(assess({ url: "http://example.test/" }).verdict, "red"));

test("QUIC with ML-KEM => green", () => {
  const r = assess({ ...base, protocol: "QUIC", keyExchangeGroup: "X25519MLKEM768", chain: [parseCertificate(ec)] });
  assert.equal(r.verdict, "green");
});

console.log(`\n${passed} tests passed`);
