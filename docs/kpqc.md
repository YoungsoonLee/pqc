# KpqC: Korean post-quantum algorithms

**English** | [한국어](kpqc.ko.md)

South Korea ran its own post-quantum cryptography competition, **KpqC**, alongside the NIST process. The final selection was announced in **January 2025**:

| Algorithm | Type | Based on | Closest NIST standard |
|---|---|---|---|
| **SMAUG-T** | KEM / public-key encryption | Module lattices (MLWE/MLWR) | ML-KEM (FIPS 203) |
| **NTRU+** | KEM / public-key encryption | NTRU lattices | ML-KEM (FIPS 203) |
| **HAETAE** | Digital signature | Module lattices; a close relative of ML-DSA with more compact signatures | ML-DSA (FIPS 204) |
| **AIMer** | Digital signature | Symmetric primitives (the AIM function), not lattices; larger signatures | SLH-DSA (FIPS 205) |

The competition started with 16 submissions in November 2022.

## Korea's migration timeline

- **2023**: the government published a national PQC migration master plan with the goal of moving national cryptographic systems to PQC step by step **by 2035**.
- **September 2025**: a cross-ministry implementation plan followed. Pilot migrations in sectors such as healthcare, defence and finance run from 2025 to 2028.
- **2026**: news reports say an earlier deadline for critical systems (national secrets, critical infrastructure) is under discussion; at the time of writing it was not final.
- **November 2026**: the National Intelligence Service (NIS) and the National Security Research Institute published **draft** guidance for national and public institutions: cryptographic security criteria and a PQC migration guidebook, including how to prioritise systems by importance and risk.

Requirements for your system depend on the final NIS guidance. Treat this page as orientation, not as compliance advice.

## How this tool helps

The first steps are the same whichever algorithms you end up using:

1. **Inventory**: `pqc scan` lists every place that uses quantum-vulnerable cryptography. The NIS guidebook draft also asks for prioritisation, which the HIGH (harvest-now-decrypt-later) / MEDIUM (signatures) split supports.
2. **KpqC advice**: `pqc scan --kpqc` adds the KpqC alternatives to each fix suggestion, so the report can be used in Korean public-sector planning.
3. **Track progress in CI**: `pqc scan --format sarif` and the GitHub Action report findings to code scanning, so the inventory stays up to date.
4. **Quick wins now**: `pqc fix` and `pqc proxy` turn on hybrid ML-KEM key exchange for TLS today. This removes the most urgent risk (recorded traffic) while the national algorithm choices are finalised.

## What this tool does not do (yet)

The `hybrid` library and `pqc proxy` use the **NIST** algorithms (ML-KEM, ML-DSA) from the Go standard library. **KpqC algorithms are not implemented**: there is no KpqC implementation in the Go standard library, and this project does not write its own cryptographic primitives.

The `hybrid` wire format was designed for this: every key, ciphertext and signature carries an algorithm-suite identifier, so KpqC suites can be added later without breaking stored data, once vetted Go implementations are available. Building that kind of **crypto agility** into your own systems now is the most useful preparation, whichever algorithms are finally required.

## Sources

- [PQShield: South Korea announces winners of KpqC competition](https://pqshield.com/?p=7048)
- [PostQuantum.com: South Korea's KpqC algorithms](https://postquantum.com/security-pqc/south-korea-kpqc-pqc-algorithms/)
- [SMAUG-T and HAETAE project site](https://sites.google.com/view/smaug-and-haetae/home)
- [KpqC bulletin](https://groups.google.com/g/kpqc-bulletin)
- [Byline Network: NIS publishes draft public-sector cryptography migration guidance (Korean)](https://byline.network/2026/11/16-746/)
- [Byline Network: Government expands PQC migration to five areas; crypto agility is key (Korean)](https://byline.network/2026/01/28-578/)
- [Boan News: "Finish quantum-security migration by 2035" (Korean)](https://m.boannews.com/html/detail.html?idx=139068)
