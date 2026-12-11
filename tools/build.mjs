// Packs the extension into build/post-quantum-tls-scanner-<version>.zip (for the Chrome Web Store)
// and build/post-quantum-tls-scanner-<version>.crx (CRX3, for self-hosting / drag-and-drop install).
// The CRX signing key is build/key.pem; it is created on first run and must be kept
// to ship updates under the same extension ID.
//
//   node tools/build.mjs

import { execFileSync } from "node:child_process";
import { createHash, createPublicKey, generateKeyPairSync, sign } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const OUT = join(ROOT, "build");
const FILES = ["manifest.json", "src", "popup", "icons"];

const { version } = JSON.parse(readFileSync(join(ROOT, "manifest.json"), "utf8"));
const base = `post-quantum-tls-scanner-${version}`;
const zipPath = join(OUT, `${base}.zip`);
const crxPath = join(OUT, `${base}.crx`);
const keyPath = join(OUT, "key.pem");

mkdirSync(OUT, { recursive: true });
rmSync(zipPath, { force: true });
rmSync(crxPath, { force: true });

// -X drops macOS extra attributes; exclude Finder litter.
execFileSync("zip", ["-qrX", zipPath, ...FILES, "-x", "*.DS_Store"], { cwd: ROOT, stdio: "inherit" });
const zip = readFileSync(zipPath);

if (!existsSync(keyPath)) {
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  writeFileSync(keyPath, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  console.log(`created ${keyPath} (keep it: it defines the extension ID)`);
}
const privateKey = readFileSync(keyPath, "utf8");
const spki = createPublicKey(privateKey).export({ type: "spki", format: "der" });

// Minimal protobuf encoding for the CRX3 header (only length-delimited fields are needed).
const varint = (n) => {
  const out = [];
  for (; n > 0x7f; n >>>= 7) out.push((n & 0x7f) | 0x80);
  out.push(n);
  return Buffer.from(out);
};
const field = (num, bytes) => Buffer.concat([varint((num << 3) | 2), varint(bytes.length), bytes]);

// SignedData { crx_id = 1 }: first 16 bytes of SHA-256(SPKI).
const crxId = createHash("sha256").update(spki).digest().subarray(0, 16);
const signedData = field(1, crxId);

const lenLE = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const signature = sign("sha256", Buffer.concat([
  Buffer.from("CRX3 SignedData\x00", "latin1"), lenLE(signedData.length), signedData, zip,
]), privateKey);

// CrxFileHeader { sha256_with_rsa = 2 (AsymmetricKeyProof { public_key = 1, signature = 2 }), signed_header_data = 10000 }
const header = Buffer.concat([
  field(2, Buffer.concat([field(1, spki), field(2, signature)])),
  field(10000, signedData),
]);

writeFileSync(crxPath, Buffer.concat([Buffer.from("Cr24"), lenLE(3), lenLE(header.length), header, zip]));

// Extension ID: crx_id hex mapped 0-f -> a-p.
const id = [...crxId.toString("hex")].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join("");
console.log(`${zipPath}\n${crxPath}\nextension ID: ${id}`);
