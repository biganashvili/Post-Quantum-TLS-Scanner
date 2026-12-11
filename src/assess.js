// Turns raw TLS connection details into a post-quantum assessment with
// NIST-aligned recommendations. Pure logic: no chrome.* APIs, so it can be
// unit tested in Node.

export const REFS = {
  FIPS203: { label: "FIPS 203 – ML-KEM", url: "https://csrc.nist.gov/pubs/fips/203/final" },
  FIPS204: { label: "FIPS 204 – ML-DSA", url: "https://csrc.nist.gov/pubs/fips/204/final" },
  FIPS205: { label: "FIPS 205 – SLH-DSA", url: "https://csrc.nist.gov/pubs/fips/205/final" },
  IR8547: { label: "NIST IR 8547 – Transition to PQC Standards", url: "https://csrc.nist.gov/pubs/ir/8547/ipd" },
  SP800227: { label: "SP 800-227 – Recommendations for KEMs", url: "https://csrc.nist.gov/pubs/sp/800/227/final" },
  SP80052: { label: "SP 800-52r2 – TLS Guidelines", url: "https://csrc.nist.gov/pubs/sp/800/52/r2/final" },
};

const PQ_SIG = /^(ML-DSA|SLH-DSA|FN-DSA)/i;

function classifyProtocol(protocol) {
  const p = (protocol || "").toUpperCase();
  if (p.includes("QUIC") || p === "TLS 1.3") {
    return { status: "pass", detail: `${protocol}: supports hybrid post-quantum key exchange.` };
  }
  if (p === "TLS 1.2") {
    return {
      status: "warn",
      detail: "TLS 1.2 is still allowed by NIST SP 800-52r2, but browsers offer hybrid post-quantum key exchange only over TLS 1.3.",
    };
  }
  return { status: "fail", detail: `${protocol || "Unknown protocol"} is obsolete and insecure.` };
}

function classifyKeyExchange(kx, group) {
  const g = group || "";
  if (/MLKEM/i.test(g)) {
    const hybrid = /X25519|P-?256|P-?384|SECP/i.test(g);
    return {
      status: "pass",
      pq: true,
      detail: hybrid
        ? `${g}: a hybrid of ML-KEM (FIPS 203) and a classical key exchange. Protected against "harvest now, decrypt later".`
        : `${g}: pure ML-KEM (FIPS 203). Quantum-resistant.`,
    };
  }
  if (/KYBER/i.test(g)) {
    return {
      status: "warn",
      pq: true,
      detail: `${g}: pre-standard Kyber draft. It is quantum-resistant, but it is not the final FIPS 203 ML-KEM and clients are dropping it.`,
    };
  }
  if (!g && /^RSA$/i.test(kx || "")) {
    return {
      status: "fail",
      pq: false,
      detail: "Static RSA key exchange: no forward secrecy and broken by Shor's algorithm. Recorded traffic can be decrypted later.",
    };
  }
  return {
    status: "fail",
    pq: false,
    detail: `${g || kx || "Classical key exchange"} is classical (ECDH/DH) and can be broken by a quantum computer running Shor's algorithm. Traffic recorded today could be decrypted later ("harvest now, decrypt later").`,
  };
}

function classifyCipher(cipher, mac) {
  const c = (cipher || "").toUpperCase();
  if (/AES_256_GCM|AES-256-GCM|CHACHA20/.test(c)) {
    return { status: "pass", detail: `${cipher}: 256-bit symmetric key keeps about 128-bit security even against Grover's algorithm.` };
  }
  if (/AES_128_GCM|AES-128-GCM/.test(c)) {
    return {
      status: "pass",
      detail: `${cipher}: NIST still considers AES-128 adequate against quantum attacks. CNSA 2.0 and high-assurance profiles prefer AES-256.`,
      note: "aes128",
    };
  }
  if (/CBC|3DES|RC4|DES/.test(c)) {
    return { status: "fail", detail: `${cipher}${mac ? " + " + mac : ""}: legacy cipher. Use an AEAD cipher (AES-GCM or ChaCha20-Poly1305).` };
  }
  return { status: "info", detail: cipher || "Unknown cipher" };
}

function describeKey(cert) {
  if (!cert) return "unknown";
  if (cert.publicKeyAlgorithm === "RSA" || cert.publicKeyAlgorithm === "RSASSA-PSS") return `RSA-${cert.keyBits}`;
  if (cert.publicKeyAlgorithm === "EC") return `ECDSA ${cert.curve || ""}`.trim();
  return cert.publicKeyAlgorithm;
}

function classifyCertificate(chain) {
  const leaf = chain && chain[0];
  if (!leaf) return { status: "info", pq: false, detail: "Certificate chain was not available." };
  const key = describeKey(leaf);
  const sigs = chain.map((c) => c.signatureAlgorithm);

  if (/SHA1/i.test(sigs.slice(0, -1).join(" "))) {
    return { status: "fail", pq: false, detail: `${key}: the chain uses SHA-1 signatures, which are broken.` };
  }
  if ((leaf.publicKeyAlgorithm === "RSA" || leaf.publicKeyAlgorithm === "RSASSA-PSS") && leaf.keyBits < 2048) {
    return { status: "fail", pq: false, detail: `${key}: below the NIST minimum of 2048-bit RSA.` };
  }
  if (PQ_SIG.test(leaf.publicKeyAlgorithm) && chain.slice(0, -1).every((c) => PQ_SIG.test(c.signatureAlgorithm))) {
    return { status: "pass", pq: true, detail: `${key} certificate chain: quantum-resistant signatures (FIPS 204/205).` };
  }
  return {
    status: "warn",
    pq: false,
    detail: `${key} (signed with ${leaf.signatureAlgorithm}): quantum-vulnerable. NIST IR 8547 deprecates it after 2030 and disallows it after 2035. Today a quantum attacker could only forge it in real time, so this is less urgent than key exchange.`,
  };
}

function buildRecommendations(c) {
  const recs = [];
  if (c.keyExchange.status === "fail") {
    recs.push({
      priority: "high",
      title: "Enable hybrid ML-KEM key exchange (X25519MLKEM768)",
      detail:
        "This is the most urgent step: it protects today's traffic from future decryption. Your browser already offers X25519MLKEM768, so the server just needs to accept it.",
      snippets: [
        { label: "OpenSSL 3.5+ / nginx", code: "ssl_protocols TLSv1.3 TLSv1.2;\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;" },
        { label: "Apache httpd (OpenSSL 3.5+)", code: "SSLProtocol -all +TLSv1.3 +TLSv1.2\nSSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1" },
        { label: "Go 1.24+ / Caddy", code: "// Enabled by default; make sure CurvePreferences\n// does not exclude tls.X25519MLKEM768" },
        { label: "CDN / load balancer", code: "Cloudflare: on by default for client connections.\nAWS ALB/NLB/CloudFront: choose a TLS security policy with PQ (ML-KEM) support.\nOther CDNs: check for a \"post-quantum\" or \"ML-KEM\" option." },
      ],
      refs: [REFS.FIPS203, REFS.SP800227],
    });
  }
  if (c.keyExchange.status === "warn") {
    recs.push({
      priority: "high",
      title: "Replace the Kyber draft with standardized ML-KEM",
      detail: "Upgrade your TLS library (OpenSSL 3.5+, BoringSSL, AWS-LC, Go 1.24+) and offer X25519MLKEM768 instead of X25519Kyber768Draft00.",
      refs: [REFS.FIPS203],
    });
  }
  if (c.protocol.status !== "pass") {
    recs.push({
      priority: c.protocol.status === "fail" ? "high" : "medium",
      title: "Enable TLS 1.3",
      detail: "Hybrid post-quantum key exchange needs TLS 1.3. NIST SP 800-52r2 requires TLS 1.3 support. Keep TLS 1.2 only for legacy clients and disable anything older.",
      refs: [REFS.SP80052],
    });
  }
  if (c.cipher.status === "fail") {
    recs.push({
      priority: "high",
      title: "Use AEAD cipher suites only",
      detail: "Disable CBC, 3DES and RC4 suites. Prefer TLS_AES_256_GCM_SHA384 and TLS_CHACHA20_POLY1305_SHA256.",
      refs: [REFS.SP80052],
    });
  } else if (c.cipher.note === "aes128") {
    recs.push({
      priority: "low",
      title: "Optional: prefer AES-256-GCM",
      detail: "AES-128 is acceptable under NIST guidance. If you follow CNSA 2.0 or want a larger margin, put TLS_AES_256_GCM_SHA384 first.",
      refs: [REFS.IR8547],
    });
  }
  if (c.certificate.status === "fail") {
    recs.push({
      priority: "high",
      title: "Reissue the certificate with modern parameters",
      detail: "Use RSA-2048+ or ECDSA P-256/P-384 with SHA-256 or stronger signatures.",
      refs: [REFS.IR8547],
    });
  }
  if (!c.certificate.pq && c.certificate.status !== "info") {
    recs.push({
      priority: "medium",
      title: "Plan migration to ML-DSA certificates (2030–2035)",
      detail:
        "Publicly trusted ML-DSA (FIPS 204) certificates are not widely available yet. Now: build an inventory of keys and certificates, automate renewal (ACME), and make sure your stack can handle larger certificates. Once CAs and browsers support them, adopt ML-DSA or composite certificates, well before the 2035 cutoff for RSA and ECDSA.",
      refs: [REFS.FIPS204, REFS.FIPS205, REFS.IR8547],
    });
  }
  return recs;
}

/**
 * @param {object} info { url, protocol, keyExchange, keyExchangeGroup, cipher, mac, chain }
 */
export function assess(info) {
  const url = new URL(info.url);
  if (url.protocol === "http:") {
    return {
      verdict: "red",
      headline: "Not encrypted (HTTP)",
      summary: "This page uses no TLS at all, so it has no protection against classical or quantum attackers.",
      components: [],
      recommendations: [
        {
          priority: "high",
          title: "Serve the site over HTTPS with TLS 1.3",
          detail: "Get a certificate (for example via ACME/Let's Encrypt), redirect HTTP to HTTPS, enable HSTS, and enable X25519MLKEM768 key exchange.",
          refs: [REFS.SP80052, REFS.FIPS203],
        },
      ],
    };
  }

  const components = {
    protocol: classifyProtocol(info.protocol),
    keyExchange: classifyKeyExchange(info.keyExchange, info.keyExchangeGroup),
    cipher: classifyCipher(info.cipher, info.mac),
    certificate: classifyCertificate(info.chain),
  };

  const anyFail = Object.values(components).some((c) => c.status === "fail");
  let verdict;
  let headline;
  if (components.keyExchange.status === "pass" && !anyFail) {
    verdict = "green";
    headline = components.certificate.pq ? "Fully quantum-safe" : "Quantum-safe key exchange";
  } else if (components.keyExchange.status === "warn" && !anyFail) {
    verdict = "amber";
    headline = "Pre-standard post-quantum key exchange";
  } else {
    verdict = "red";
    headline = components.keyExchange.pq ? "Weak TLS configuration" : "Not post-quantum safe";
  }

  const summary =
    verdict === "green"
      ? components.certificate.pq
        ? "Key exchange and authentication both use NIST post-quantum algorithms."
        : "Traffic is protected against \"harvest now, decrypt later\". Server authentication still uses classical cryptography, which is normal today but must migrate by 2035."
      : verdict === "amber"
        ? "Uses a draft post-quantum algorithm that has been replaced by FIPS 203 ML-KEM."
        : "Traffic to this site could be recorded now and decrypted once a large enough quantum computer exists.";

  return {
    verdict,
    headline,
    summary,
    components: [
      { name: "Protocol", value: info.protocol || "?", ...components.protocol },
      { name: "Key exchange", value: info.keyExchangeGroup || info.keyExchange || "?", ...components.keyExchange },
      { name: "Cipher", value: info.cipher || "?", ...components.cipher },
      { name: "Certificate", value: info.chain && info.chain[0] ? describeKey(info.chain[0]) : "?", ...components.certificate },
    ],
    recommendations: buildRecommendations(components),
  };
}
