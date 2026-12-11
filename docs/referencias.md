# Referências

## Padrão e vetores

- NIST. **FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard.** Agosto de 2024.
  <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf>
- NIST ACVP-Server, vetores `ML-KEM-keyGen-FIPS203` e `ML-KEM-encapDecap-FIPS203`
  (commit `c719d09`), mais a revisão `ML-KEM-encapDecap-FIPS203-tr1` (261 casos, todos
  diferentes dos da pasta principal). <https://github.com/usnistgov/ACVP-Server>

- NIST. **FIPS 204: Module-Lattice-Based Digital Signature Standard.** Agosto de 2024.
  <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf>
- NIST ACVP-Server, vetores `ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204` e
  `ML-DSA-sigVer-FIPS204` (commit `c719d09`, 75 + 360 + 180 casos).

- NIST. **FIPS 205: Stateless Hash-Based Digital Signature Standard.** Agosto de 2024.
  <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf>
- NIST ACVP-Server, vetores `SLH-DSA-keyGen-FIPS205`, `SLH-DSA-sigGen-FIPS205` e
  `SLH-DSA-sigVer-FIPS205` (commit `c719d09`, 120 + 624 + 504 casos).

## Artigos

- Oded Regev. **On lattices, learning with errors, random linear codes, and cryptography.**
  STOC 2005. (O problema LWE.)
- Joppe Bos et al. **CRYSTALS-Kyber: a CCA-secure module-lattice-based KEM.** IEEE EuroS&P 2018.
- Peter L. Montgomery. **Modular multiplication without trial division.** Mathematics of
  Computation 44(170), 1985.
- Paul Barrett. **Implementing the Rivest Shamir and Adleman public key encryption algorithm
  on a standard digital signal processor.** CRYPTO 1986.
- Eiichiro Fujisaki, Tatsuaki Okamoto. **Secure integration of asymmetric and symmetric
  encryption schemes.** CRYPTO 1999. (A transformação por trás da rejeição implícita.)
- Vadim Lyubashevsky. **Fiat-Shamir with aborts: applications to lattice and factoring-based
  signatures.** ASIACRYPT 2009, 598–616. (O laço de rejeição do ML-DSA.)

- Jean-Philippe Aumasson et al. **SPHINCS+: Submission to the NIST post-quantum project, v.3.1.**
  2022. <https://sphincs.org/data/sphincs+-r3.1-specification.pdf> (O SLH-DSA antes de virar FIPS 205.)
- Andreas Hülsing et al. **XMSS: eXtended Merkle Signature Scheme.** RFC 8391, 2018.
- Leon Groot Bruinderink, Andreas Hülsing. **"Oops, I did it again": security of one-time
  signatures under two-message attacks.** SAC 2017. (O que acontece quando uma WOTS assina duas vezes.)
- Ralph C. Merkle. **Secrecy, Authentication, and Public Key Systems.** Tese, Stanford, 1979.
  (As árvores de hash.)

## Vazamento de tempo

- Bernstein et al. **KyberSlash: Exploiting secret-dependent division timings in Kyber
  implementations.** IACR TCHES 2025(2), 209–234. <https://doi.org/10.46586/tches.v2025.i2.209-234>
  · <https://kyberslash.cr.yp.to/>

## Híbrido e TLS 1.3

- draft-ietf-tls-ecdhe-mlkem-05 (26/05/2026): <https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/>
- RFC 7748 (X25519), RFC 5869 (HKDF), RFC 8439 (ChaCha20-Poly1305), RFC 8446 (TLS 1.3) e
  RFC 8448 (exemplos de TLS 1.3): <https://www.rfc-editor.org/>
- Identidade do servidor: RFC 6979 (ECDSA determinístico e vetores P-256), RFC 5280 (X.509),
  RFC 6125 (nome no certificado, curinga); NIST FIPS 186-5 (ECDSA) e SP 800-186 (curva P-256).

## Reticulados

- A. K. Lenstra, H. W. Lenstra Jr., L. Lovász. **Factoring polynomials with rational
  coefficients.** Mathematische Annalen 261 (1982), 515–534. (O LLL.)
- Henri Cohen. **A Course in Computational Algebraic Number Theory.** Springer, 1993. (LLL inteiro,
  Algoritmo 2.6.7.)
- Ravi Kannan. **Minkowski's convex body theorem and integer programming.** Mathematics of
  Operations Research 12(3), 1987. (O embutimento.)
- C. P. Schnorr, M. Euchner. **Lattice basis reduction: improved practical algorithms and solving
  subset sum problems.** Mathematical Programming 66 (1994). (BKZ e a enumeração.)
- Nicolas Gama, Phong Q. Nguyen. **Predicting lattice reduction.** EUROCRYPT 2008. (O fator δ.)

- Jan-Pieter D'Anvers, Qian Guo, Thomas Johansson, Alexander Nilsson, Frederik Vercauteren, Ingrid
  Verbauwhede. **Decryption failure attacks on IND-CCA secure lattice-based schemes.** PKC 2019.
  LNCS 11443, p. 565–598. <https://doi.org/10.1007/978-3-030-17259-6_19> (Por que a taxa de falha
  tem de ser tão pequena, e o *failure boosting* do capítulo 13.)

## Código

- pq-crystals/kyber, pasta `ref/` (commit `3edd5af`): <https://github.com/pq-crystals/kyber>
- pq-crystals/security-estimates, `Kyber_failure.py` e `proba_util.py` (commit `75c2694`): o script
  dos autores para a taxa de falha. <https://github.com/pq-crystals/security-estimates>
- GiacomoPope/kyber-py (outra implementação em Python puro): <https://github.com/GiacomoPope/kyber-py>
- GiacomoPope/dilithium-py (ML-DSA em Python puro): <https://github.com/GiacomoPope/dilithium-py>

## Notícia de dezembro de 2026 e adoção

- Trail of Bits (01/12/2026):
  <https://blog.trailofbits.com/2026/12/01/answering-your-questions-about-anthropics-lattice-cryptography-results/>
- Artigos e formalização em Lean: <https://github.com/anthropics/formal-math/tree/lattice-papers/lattices>
- Cloudflare, *Post-quantum cryptography is still safe* (01/12/2026): <https://blog.cloudflare.com/pq-is-still-safe/>
- Cloudflare, *Project Quantum Leap* (03/12/2026): <https://blog.cloudflare.com/project-quantum-leap/>
- Cloudflare Radar, criptografia pós-quântica: <https://radar.cloudflare.com/post-quantum>
- InfoQ, Cloudflare e IPsec pós-quântico (março de 2026):
  <https://www.infoq.com/news/2026/03/cloudflare-post-quantum-ipsec>
