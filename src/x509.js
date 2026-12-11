// Minimal DER / X.509 parser: just enough to read the signature algorithm,
// the subject public key algorithm and key size, and the subject/issuer CN.

function readTLV(bytes, pos) {
  const tag = bytes[pos];
  let len = bytes[pos + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + bytes[pos + 2 + i];
    hdr += n;
  }
  const start = pos + hdr;
  return { tag, start, end: start + len, next: start + len };
}

function children(bytes, tlv) {
  const out = [];
  let p = tlv.start;
  while (p < tlv.end) {
    const c = readTLV(bytes, p);
    out.push(c);
    p = c.next;
  }
  return out;
}

function decodeOID(bytes, tlv) {
  const parts = [];
  let val = 0;
  for (let i = tlv.start; i < tlv.end; i++) {
    val = val * 128 + (bytes[i] & 0x7f);
    if (!(bytes[i] & 0x80)) {
      if (parts.length === 0) {
        const first = val < 80 ? Math.floor(val / 40) : 2;
        parts.push(first, val - first * 40);
      } else {
        parts.push(val);
      }
      val = 0;
    }
  }
  return parts.join(".");
}

const OID_NAMES = {
  // Public key algorithms
  "1.2.840.113549.1.1.1": "RSA",
  "1.2.840.113549.1.1.10": "RSASSA-PSS",
  "1.2.840.10045.2.1": "EC",
  "1.3.101.112": "Ed25519",
  "1.3.101.113": "Ed448",
  // EC curves
  "1.2.840.10045.3.1.7": "P-256",
  "1.3.132.0.34": "P-384",
  "1.3.132.0.35": "P-521",
  // Signature algorithms
  "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
  "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
  "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
  "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
  "1.2.840.10045.4.1": "ecdsa-with-SHA1",
  "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
  "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
  "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
  // NIST PQC (FIPS 204 / FIPS 205)
  "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
  "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
  "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
  "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
  "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
  "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
  "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
  "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
  "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
  "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
  "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
  "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
  "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
  "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
  "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
};

export function oidName(oid) {
  return OID_NAMES[oid] || oid;
}

function readCN(bytes, nameTlv) {
  // Name ::= SEQUENCE OF SET OF AttributeTypeAndValue
  let cn = null;
  let o = null;
  for (const rdn of children(bytes, nameTlv)) {
    for (const atv of children(bytes, rdn)) {
      const [typ, val] = children(bytes, atv);
      const oid = decodeOID(bytes, typ);
      const text = new TextDecoder().decode(bytes.subarray(val.start, val.end));
      if (oid === "2.5.4.3") cn = text;
      if (oid === "2.5.4.10") o = text;
    }
  }
  return cn || o || "";
}

function bitLength(bytes, intTlv) {
  let s = intTlv.start;
  while (s < intTlv.end && bytes[s] === 0) s++;
  if (s >= intTlv.end) return 0;
  return (intTlv.end - s) * 8 - Math.clz32(bytes[s]) + 24;
}

export function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * Parse a DER certificate (Uint8Array or base64 string).
 * Returns { subject, issuer, signatureAlgorithm, publicKeyAlgorithm, keyBits, curve }.
 */
export function parseCertificate(input) {
  const bytes = typeof input === "string" ? base64ToBytes(input) : input;
  const cert = readTLV(bytes, 0);
  const [tbs, sigAlg] = children(bytes, cert);
  const tbsFields = children(bytes, tbs);
  let i = 0;
  if (tbsFields[0].tag === 0xa0) i++; // explicit version
  // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
  const issuer = tbsFields[i + 2];
  const subject = tbsFields[i + 4];
  const spki = tbsFields[i + 5];

  const sigOid = decodeOID(bytes, children(bytes, sigAlg)[0]);

  const [spkiAlg, spkiKey] = children(bytes, spki);
  const algParts = children(bytes, spkiAlg);
  const keyOid = decodeOID(bytes, algParts[0]);
  let publicKeyAlgorithm = oidName(keyOid);
  let keyBits = null;
  let curve = null;

  if (publicKeyAlgorithm === "RSA" || publicKeyAlgorithm === "RSASSA-PSS") {
    // BIT STRING -> leading unused-bits byte, then RSAPublicKey SEQUENCE
    const rsa = readTLV(bytes, spkiKey.start + 1);
    const [modulus] = children(bytes, rsa);
    keyBits = bitLength(bytes, modulus);
  } else if (publicKeyAlgorithm === "EC" && algParts[1] && algParts[1].tag === 0x06) {
    curve = oidName(decodeOID(bytes, algParts[1]));
    keyBits = { "P-256": 256, "P-384": 384, "P-521": 521 }[curve] || null;
  }

  return {
    subject: readCN(bytes, subject),
    issuer: readCN(bytes, issuer),
    signatureAlgorithm: oidName(sigOid),
    publicKeyAlgorithm,
    keyBits,
    curve,
  };
}
