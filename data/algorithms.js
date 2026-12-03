// PQC.LIST — Algorithm Reference, CNSA 2.0 Timeline & NSA Immediate Action Data
// Updated: December 2026 (NSA Press Release 4662430 / NIST FIPS 203, 204, 205)

window.PQC_DATA = window.PQC_DATA || {};

window.PQC_DATA.PROFILES = {
  hybrid: {
    id: 'hybrid',
    name: 'Hybrid Modern',
    badge: 'Recommended',
    badgeTone: 'emerald',
    tlsGroups: 'X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1',
    tlsMin: 'TLS 1.3',
    kexPrimary: 'X25519MLKEM768 (FIPS 203 + X25519)',
    summary:
      'Combines NIST ML-KEM-768 with classical X25519 in TLS 1.3 and OpenSSH. Mitigates Harvest-Now-Decrypt-Later (HNDL) today while remaining interoperable with modern browsers, CDNs, and OSes.',
    cnsaNote: 'Aligned with IETF / Chrome / Firefox / Cloudflare / OpenSSL 3.5+ production defaults.'
  },
  cnsa2: {
    id: 'cnsa2',
    name: 'CNSA 2.0 Strict',
    badge: 'NSS / DoD Level 5',
    badgeTone: 'amber',
    tlsGroups: 'SecP384r1MLKEM1024:MLKEM1024:X25519MLKEM768',
    tlsMin: 'TLS 1.3 Only',
    kexPrimary: 'ML-KEM-1024 / SecP384r1MLKEM1024 (NIST Level 5)',
    summary:
      'Enforces NSA Commercial National Security Algorithm Suite 2.0 parameters: ML-KEM-1024, ML-DSA-87, LMS/XMSS for firmware, AES-256-GCM, and SHA-384/512. Strictly disables TLS 1.2 and weaker curves.',
    cnsaNote: 'Required for new National Security System (NSS) acquisitions starting Jan 1, 2027.'
  },
  compat: {
    id: 'compat',
    name: 'Transitional',
    badge: 'Legacy Fallback',
    badgeTone: 'slate',
    tlsGroups: 'X25519MLKEM768:X25519:prime256v1:secp384r1',
    tlsMin: 'TLS 1.3 + Hardened TLS 1.2',
    kexPrimary: 'X25519MLKEM768 preferred, ECDHE TLS 1.2 fallback',
    summary:
      'Prefers hybrid post-quantum key exchange for every TLS 1.3 client while retaining hardened AEAD-only TLS 1.2 fallbacks for legacy enterprise clients, appliances, and middleboxes.',
    cnsaNote: 'Use only during active migration; log TLS 1.2 clients to burn down legacy dependencies.'
  }
};

window.PQC_DATA.ALGORITHMS = [
  {
    name: 'ML-KEM-1024',
    former: 'CRYSTALS-Kyber-1024',
    standard: 'FIPS 203',
    category: 'Key Encapsulation (KEM)',
    family: 'Module Lattice',
    nistLevel: 'Level 5 (AES-256 eq.)',
    pubKeyBytes: '1,568 B',
    sigOrCtBytes: '1,568 B (ct)',
    status: 'cnsa2',
    statusLabel: 'CNSA 2.0 Required',
    replaces: 'RSA-KEM, ECDH (P-384), DH',
    notes: 'Mandatory NSA CNSA 2.0 key establishment algorithm for NSS & high-assurance systems. Hybridized as SecP384r1MLKEM1024 in TLS 1.3.'
  },
  {
    name: 'X25519MLKEM768',
    former: 'X25519Kyber768 (draft)',
    standard: 'IETF / FIPS 203',
    category: 'Hybrid TLS & SSH KEX',
    family: 'ECC + Module Lattice',
    nistLevel: 'Level 3 + Classical 128-bit',
    pubKeyBytes: '1,216 B',
    sigOrCtBytes: '1,120 B (ct)',
    status: 'recommended',
    statusLabel: 'Internet Default',
    replaces: 'X25519-only, ECDHE P-256',
    notes: 'Default hybrid key exchange in OpenSSL 3.5+, Go 1.24+, Chrome, Firefox, Safari, Cloudflare, AWS, GCP, and OpenSSH 10 (mlkem768x25519-sha256).'
  },
  {
    name: 'ML-KEM-768',
    former: 'CRYSTALS-Kyber-768',
    standard: 'FIPS 203',
    category: 'Key Encapsulation (KEM)',
    family: 'Module Lattice',
    nistLevel: 'Level 3 (AES-192 eq.)',
    pubKeyBytes: '1,184 B',
    sigOrCtBytes: '1,088 B (ct)',
    status: 'recommended',
    statusLabel: 'Recommended',
    replaces: 'RSA-2048/3072, ECDH P-256',
    notes: 'Primary NIST general-purpose KEM. Fast keygen and encapsulation with compact wire footprint (~1.1 KB).'
  },
  {
    name: 'ML-DSA-87',
    former: 'CRYSTALS-Dilithium5',
    standard: 'FIPS 204',
    category: 'Digital Signature',
    family: 'Module Lattice',
    nistLevel: 'Level 5 (AES-256 eq.)',
    pubKeyBytes: '2,592 B',
    sigOrCtBytes: '4,627 B (sig)',
    status: 'cnsa2',
    statusLabel: 'CNSA 2.0 Required',
    replaces: 'RSA-PSS 3072+, ECDSA P-384',
    notes: 'Mandatory NSA CNSA 2.0 general-purpose signature algorithm for certificates, TLS authentication, and code/document signing.'
  },
  {
    name: 'ML-DSA-65',
    former: 'CRYSTALS-Dilithium3',
    standard: 'FIPS 204',
    category: 'Digital Signature',
    family: 'Module Lattice',
    nistLevel: 'Level 3 (AES-192 eq.)',
    pubKeyBytes: '1,952 B',
    sigOrCtBytes: '3,309 B (sig)',
    status: 'recommended',
    statusLabel: 'Recommended',
    replaces: 'RSA-2048, ECDSA P-256, Ed25519',
    notes: 'Balanced commercial default for general-purpose PQC signing (JWTs, X.509 leaf certs, API auth). Native in OpenSSL 3.5, JDK 24, Node 24.7+.'
  },
  {
    name: 'LMS / XMSS',
    former: 'Leighton-Micali / eXtended Merkle',
    standard: 'NIST SP 800-208',
    category: 'Stateful Hash Signature',
    family: 'Hash-Based (Stateful)',
    nistLevel: 'Level 5 (SHA-256/512)',
    pubKeyBytes: '56–64 B',
    sigOrCtBytes: '2.5–9 KB (sig)',
    status: 'cnsa2',
    statusLabel: 'CNSA 2.0 Firmware',
    replaces: 'RSA/ECDSA firmware signing',
    notes: 'NSA CNSA 2.0 required for software & firmware signing and hardware roots of trust. Strict state management required (never reuse a one-time index).'
  },
  {
    name: 'SLH-DSA (SHA2/SHAKE-256)',
    former: 'SPHINCS+',
    standard: 'FIPS 205',
    category: 'Stateless Hash Signature',
    family: 'Hash-Based (Stateless)',
    nistLevel: 'Level 1 / 3 / 5',
    pubKeyBytes: '32–64 B',
    sigOrCtBytes: '7.8–49.8 KB (sig)',
    status: 'recommended',
    statusLabel: 'Conservative Backup',
    replaces: 'Long-lived Root CAs, offline signing',
    notes: 'Security relies strictly on hash function collision/preimage resistance (zero lattice assumptions). Ideal for offline root CAs & software release verification.'
  },
  {
    name: 'HQC',
    former: 'Hamming Quasi-Cyclic',
    standard: 'NIST Draft (Selected 2025)',
    category: 'Backup KEM',
    family: 'Error-Correcting Codes',
    nistLevel: 'Level 1 / 3 / 5',
    pubKeyBytes: '2,249–7,245 B',
    sigOrCtBytes: '4,481–14,469 B (ct)',
    status: 'emerging',
    statusLabel: 'Non-Lattice Backup',
    replaces: 'Backup to ML-KEM',
    notes: 'Selected by NIST as the code-based backup KEM to provide algorithmic diversity if lattice assumptions are ever weakened.'
  },
  {
    name: 'AES-256-GCM / SHA-384 / SHA-512',
    former: 'Symmetric & Hash',
    standard: 'FIPS 197 / FIPS 180-4',
    category: 'Symmetric & Hashing',
    family: 'Symmetric / Sponge',
    nistLevel: 'Quantum-Safe (Grover)',
    pubKeyBytes: '32 B key',
    sigOrCtBytes: '16 B tag / 48–64 B hash',
    status: 'cnsa2',
    statusLabel: 'CNSA 2.0 Required',
    replaces: 'AES-128 (for CNSA 2.0), SHA-1, SHA-256 (NSS)',
    notes: 'Grover’s algorithm only halves symmetric security asymptotically; 256-bit keys and 384+ bit hashes remain quantum-resistant without replacement.'
  },
  {
    name: 'RSA (2048 / 3072 / 4096)',
    former: 'Legacy Public-Key',
    standard: 'Deprecated for PQ',
    category: 'Legacy Asymmetric',
    family: 'Integer Factorization',
    nistLevel: 'Broken by CRQC (Shor)',
    pubKeyBytes: '256–512 B',
    sigOrCtBytes: '256–512 B',
    status: 'deprecated',
    statusLabel: 'Quantum-Vulnerable',
    replaces: 'Migrate to ML-KEM + ML-DSA',
    notes: 'Vulnerable to Shor’s algorithm and immediate Harvest-Now-Decrypt-Later interception. Do not use for new long-lived key exchange or root trust.'
  },
  {
    name: 'ECDH / ECDSA / X25519 / Ed25519 (Standalone)',
    former: 'Classical Elliptic Curve',
    standard: 'Hybridize or Migrate',
    category: 'Legacy Asymmetric',
    family: 'Elliptic Curve DLP',
    nistLevel: 'Broken by CRQC (Shor)',
    pubKeyBytes: '32–96 B',
    sigOrCtBytes: '64–96 B',
    status: 'deprecated',
    statusLabel: 'Hybrid Only',
    replaces: 'Wrap in X25519MLKEM768 / SecP384r1MLKEM1024',
    notes: 'Safe today ONLY when paired in a hybrid scheme with ML-KEM (for KEX) or during transitional certificate validation while transitioning to ML-DSA.'
  }
];

window.PQC_DATA.TIMELINE = [
  {
    year: '2024–2025',
    phase: 'Standards Finalized & Web/Cloud Prefer',
    state: 'past',
    items: [
      'NIST finalized FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA).',
      'OpenSSL 3.5 LTS, Go 1.24, OpenSSH 10.0, JDK 24, and Node 24.7 shipped native ML-KEM/ML-DSA.',
      'CNSA 2.0 target for Software/Firmware Signing (LMS/XMSS) and Cloud/Web Services to support & prefer PQC.'
    ]
  },
  {
    year: 'Dec 2026',
    phase: 'NSA Immediate Transition Advisory (Current)',
    state: 'current',
    items: [
      'Dec 2, 2026 (PR 4662430): NSA advises immediate acceleration to PQC following frontier AI cryptanalytic disclosures & HNDL urgency.',
      'Traditional networking gear (routers, VPNs, firewalls) reaches CNSA 2.0 "support and prefer" milestone.',
      'Final preparation month before the Jan 1, 2027 NSS new-acquisition enforcement gate.'
    ]
  },
  {
    year: 'Jan 2027',
    phase: 'NSS Procurement Mandate & OS Prefer',
    state: 'upcoming',
    items: [
      'Jan 1, 2027: All newly acquired National Security System (NSS) products must be CNSA 2.0 compliant (unless formally waived).',
      'Operating Systems hit CNSA 2.0 "support and prefer" milestone.',
      'NIAP begins archiving evaluation certificates for purely classical (RSA/ECC-only) products.'
    ]
  },
  {
    year: '2030',
    phase: 'Exclusive Use: Networking & Firmware',
    state: 'future',
    items: [
      'Dec 31, 2030: Hard phase-out of legacy NSS hardware unable to run CNSA 2.0.',
      'Exclusive CNSA 2.0 enforcement for traditional networking equipment and software/firmware signing (LMS/XMSS).',
      'Niche & constrained IoT/OT devices begin supporting & preferring PQC.'
    ]
  },
  {
    year: '2033–2035',
    phase: 'Full Ecosystem Exclusive Transition',
    state: 'future',
    items: [
      '2033: Exclusive CNSA 2.0 use for operating systems, web/cloud services, custom applications, and constrained devices.',
      '2035: National Security Memorandum 10 (NSM-10) deadline for complete quantum-resistant U.S. federal infrastructure.'
    ]
  }
];

window.PQC_DATA.CHECKLIST = [
  {
    id: 'cbom',
    priority: 'P0 · Week 1',
    title: 'Build a Cryptographic Bill of Materials (CBOM)',
    detail:
      'Inventory every TLS endpoint, SSH bastion, VPN gateway, internal CA, JWT/API signer, KMS key, and firmware signing pipeline. Flag long-retention data (>5 yr confidentiality) first.'
  },
  {
    id: 'tls-edge',
    priority: 'P0 · Week 1–2',
    title: 'Enable Hybrid ML-KEM on Public Edge & Load Balancers',
    detail:
      'Flip CloudFront/Cloudflare/Azure Front Door/GCP LB and AWS ALB policies to X25519MLKEM768 or ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 to neutralize Harvest-Now-Decrypt-Later immediately.'
  },
  {
    id: 'openssl-upgrade',
    priority: 'P1 · Month 1',
    title: 'Upgrade Base Images to OpenSSL 3.5+ / Go 1.24+ / OpenSSH 10+',
    detail:
      'Audit base OS containers (Debian 13+, Ubuntu 24.04/26.04, RHEL 10, Alpine 3.22+) and verify native ML-KEM support without third-party liboqs hacks.'
  },
  {
    id: 'mtu-test',
    priority: 'P1 · Month 1',
    title: 'Test Middleboxes for 1.4 KB TLS ClientHello Fragmentation',
    detail:
      'Hybrid ML-KEM ClientHello messages span ~1,400 bytes (2 TCP segments). Verify corporate firewalls, WAFs, and DPI proxies do not stall or drop multi-packet ClientHellos.'
  },
  {
    id: 'firmware-signing',
    priority: 'P1 · Quarter 1',
    title: 'Prioritize Firmware, Container & Hardware Root-of-Trust Signing',
    detail:
      'Per NSA Dec 2026 guidance, hardware and embedded roots of trust have the longest replacement lifecycles. Plan LMS/XMSS (CNSA 2.0) or ML-DSA/SLH-DSA verification keys in silicon/bootloaders now.'
  },
  {
    id: 'vendor-clauses',
    priority: 'P2 · Ongoing',
    title: 'Enforce CNSA 2.0 Clauses in Vendor & SaaS Procurement',
    detail:
      'Require PQC roadmaps, crypto-agility guarantees, and FIPS 203/204/205 support in all new RFPs ahead of the January 1, 2027 NSS acquisition gate.'
  }
];
