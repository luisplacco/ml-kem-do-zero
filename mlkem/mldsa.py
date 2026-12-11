"""ML-DSA (FIPS 204, agosto de 2024): a assinatura digital pós-quântica, "prima" do ML-KEM.

Mesma família (Module-LWE, polinômios de grau < 256, NTT), outro problema: em vez de combinar
um segredo, provar que quem assina tem a chave privada. Cada função cita o número do algoritmo
no FIPS 204. De estudo: sem tempo constante, como o resto do repositório.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

N = 256
Q = 8380417  # 2^23 - 2^13 + 1
D = 13
ZETA = 1753  # raiz 512-ésima primitiva da unidade módulo q: aqui a NTT é completa


@dataclass(frozen=True)
class Parametros:
    nome: str
    tau: int
    lam: int
    gamma1: int
    gamma2: int
    k: int
    l: int
    eta: int
    omega: int

    @property
    def beta(self) -> int:
        return self.tau * self.eta


ML_DSA_44 = Parametros("ML-DSA-44", 39, 128, 1 << 17, (Q - 1) // 88, 4, 4, 2, 80)
ML_DSA_65 = Parametros("ML-DSA-65", 49, 192, 1 << 19, (Q - 1) // 32, 6, 5, 4, 55)
ML_DSA_87 = Parametros("ML-DSA-87", 60, 256, 1 << 19, (Q - 1) // 32, 8, 7, 2, 75)
PARAMETROS = {p.nome: p for p in (ML_DSA_44, ML_DSA_65, ML_DSA_87)}


def H(s: bytes, n: int) -> bytes:
    return hashlib.shake_256(s).digest(n)


class _Fluxo:
    """Lê um XOF (SHAKE) byte a byte, pedindo mais saída quando acaba (o hashlib não tem "squeeze")."""

    def __init__(self, xof, semente: bytes):
        self.h = xof(semente)
        self.buf = self.h.digest(1024)
        self.pos = 0

    def ler(self, n: int) -> bytes:
        while self.pos + n > len(self.buf):
            self.buf = self.h.digest(2 * len(self.buf))
        r = self.buf[self.pos:self.pos + n]
        self.pos += n
        return r


def bitlen(x: int) -> int:
    return x.bit_length()


def mod_pm(r: int, alfa: int) -> int:
    """r mod± alfa: representante em (-alfa/2, alfa/2]."""
    r %= alfa
    return r - alfa if r > alfa // 2 else r


# ------------------------------------------------------------------ empacotamento (Alg. 16–21)


def _bits_para_bytes(valores: list[int], largura: int) -> bytes:
    acc = 0
    for i, v in enumerate(valores):
        acc |= v << (i * largura)
    return acc.to_bytes(len(valores) * largura // 8, "little")


def _bytes_para_valores(dados: bytes, largura: int) -> list[int]:
    acc = int.from_bytes(dados, "little")
    m = (1 << largura) - 1
    return [(acc >> (i * largura)) & m for i in range(N)]


def simple_bit_pack(w: list[int], b: int) -> bytes:  # Alg. 16
    return _bits_para_bytes(w, bitlen(b))


def bit_pack(w: list[int], a: int, b: int) -> bytes:  # Alg. 17
    return _bits_para_bytes([b - x for x in w], bitlen(a + b))


def simple_bit_unpack(v: bytes, b: int) -> list[int]:  # Alg. 18
    return _bytes_para_valores(v, bitlen(b))


def bit_unpack(v: bytes, a: int, b: int) -> list[int]:  # Alg. 19
    return [b - x for x in _bytes_para_valores(v, bitlen(a + b))]


def hint_bit_pack(h: list[list[int]], p: Parametros) -> bytes:  # Alg. 20
    y = bytearray(p.omega + p.k)
    indice = 0
    for i in range(p.k):
        for j in range(N):
            if h[i][j]:
                y[indice] = j
                indice += 1
        y[p.omega + i] = indice
    return bytes(y)


def hint_bit_unpack(y: bytes, p: Parametros):  # Alg. 21; devolve None no lugar de ⊥
    h = [[0] * N for _ in range(p.k)]
    indice = 0
    for i in range(p.k):
        if y[p.omega + i] < indice or y[p.omega + i] > p.omega:
            return None
        primeiro = indice
        while indice < y[p.omega + i]:
            if indice > primeiro and y[indice - 1] >= y[indice]:
                return None  # posições têm de vir em ordem crescente: uma assinatura, uma codificação
            h[i][y[indice]] = 1
            indice += 1
    if any(y[i] for i in range(indice, p.omega)):
        return None
    return h


# ------------------------------------------------------------------ chaves e assinatura (Alg. 22–28)


def pk_encode(rho: bytes, t1: list[list[int]]) -> bytes:
    return rho + b"".join(simple_bit_pack(t, (1 << (bitlen(Q - 1) - D)) - 1) for t in t1)


def pk_decode(pk: bytes, p: Parametros):
    tam = 32 * (bitlen(Q - 1) - D)
    return pk[:32], [simple_bit_unpack(pk[32 + i * tam:32 + (i + 1) * tam], (1 << (bitlen(Q - 1) - D)) - 1) for i in range(p.k)]


def sk_encode(rho, K, tr, s1, s2, t0, p: Parametros) -> bytes:
    sk = rho + K + tr
    sk += b"".join(bit_pack(s, p.eta, p.eta) for s in s1)
    sk += b"".join(bit_pack(s, p.eta, p.eta) for s in s2)
    sk += b"".join(bit_pack(t, (1 << (D - 1)) - 1, 1 << (D - 1)) for t in t0)
    return sk


def sk_decode(sk: bytes, p: Parametros):
    rho, K, tr = sk[:32], sk[32:64], sk[64:128]
    te = 32 * bitlen(2 * p.eta)
    pos = 128
    s1 = [bit_unpack(sk[pos + i * te:pos + (i + 1) * te], p.eta, p.eta) for i in range(p.l)]
    pos += p.l * te
    s2 = [bit_unpack(sk[pos + i * te:pos + (i + 1) * te], p.eta, p.eta) for i in range(p.k)]
    pos += p.k * te
    td = 32 * D
    t0 = [bit_unpack(sk[pos + i * td:pos + (i + 1) * td], (1 << (D - 1)) - 1, 1 << (D - 1)) for i in range(p.k)]
    return rho, K, tr, s1, s2, t0


def sig_encode(c_til: bytes, z, h, p: Parametros) -> bytes:
    return c_til + b"".join(bit_pack(zi, p.gamma1 - 1, p.gamma1) for zi in z) + hint_bit_pack(h, p)


def sig_decode(sig: bytes, p: Parametros):
    tc = p.lam // 4
    tz = 32 * (1 + bitlen(p.gamma1 - 1))
    z = [bit_unpack(sig[tc + i * tz:tc + (i + 1) * tz], p.gamma1 - 1, p.gamma1) for i in range(p.l)]
    return sig[:tc], z, hint_bit_unpack(sig[tc + p.l * tz:], p)


def w1_encode(w1, p: Parametros) -> bytes:
    return b"".join(simple_bit_pack(w, (Q - 1) // (2 * p.gamma2) - 1) for w in w1)


def tamanho_pk(p: Parametros) -> int:
    return 32 + 32 * p.k * (bitlen(Q - 1) - D)


def tamanho_assinatura(p: Parametros) -> int:
    return p.lam // 4 + p.l * 32 * (1 + bitlen(p.gamma1 - 1)) + p.omega + p.k


# ------------------------------------------------------------------ amostragem (Alg. 29–34)


def sample_in_ball(rho: bytes, p: Parametros) -> list[int]:  # Alg. 29
    f = _Fluxo(hashlib.shake_256, rho)
    sinais = int.from_bytes(f.ler(8), "little")
    c = [0] * N
    for i in range(N - p.tau, N):
        j = f.ler(1)[0]
        while j > i:
            j = f.ler(1)[0]
        c[i] = c[j]
        c[j] = -1 if (sinais >> (i + p.tau - N)) & 1 else 1
    return c


def rej_ntt_poly(rho: bytes) -> list[int]:  # Alg. 30 (com o Alg. 14)
    f = _Fluxo(hashlib.shake_128, rho)
    a: list[int] = []
    while len(a) < N:
        b0, b1, b2 = f.ler(3)
        z = ((b2 & 0x7F) << 16) | (b1 << 8) | b0
        if z < Q:
            a.append(z)
    return a


def _coef_meio_byte(b: int, eta: int):  # Alg. 15
    if eta == 2 and b < 15:
        return 2 - (b % 5)
    if eta == 4 and b < 9:
        return 4 - b
    return None


def rej_bounded_poly(rho: bytes, eta: int) -> list[int]:  # Alg. 31
    f = _Fluxo(hashlib.shake_256, rho)
    a: list[int] = []
    while len(a) < N:
        z = f.ler(1)[0]
        for v in (_coef_meio_byte(z & 15, eta), _coef_meio_byte(z >> 4, eta)):
            if v is not None and len(a) < N:
                a.append(v)
    return a


def expand_a(rho: bytes, p: Parametros):  # Alg. 32: note a ordem s, r dos bytes
    return [[rej_ntt_poly(rho + bytes([s, r])) for s in range(p.l)] for r in range(p.k)]


def expand_s(rho: bytes, p: Parametros):  # Alg. 33
    s1 = [rej_bounded_poly(rho + r.to_bytes(2, "little"), p.eta) for r in range(p.l)]
    s2 = [rej_bounded_poly(rho + (r + p.l).to_bytes(2, "little"), p.eta) for r in range(p.k)]
    return s1, s2


def expand_mask(rho: bytes, mu: int, p: Parametros):  # Alg. 34
    c = 1 + bitlen(p.gamma1 - 1)
    return [bit_unpack(H(rho + (mu + r).to_bytes(2, "little"), 32 * c), p.gamma1 - 1, p.gamma1) for r in range(p.l)]


# ------------------------------------------------------------------ arredondamentos e dicas (Alg. 35–40)


def power2round(r: int) -> tuple[int, int]:  # Alg. 35
    r %= Q
    r0 = mod_pm(r, 1 << D)
    return (r - r0) >> D, r0


def decompose(r: int, gamma2: int) -> tuple[int, int]:  # Alg. 36
    r %= Q
    r0 = mod_pm(r, 2 * gamma2)
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * gamma2), r0


def high_bits(r: int, gamma2: int) -> int:  # Alg. 37
    return decompose(r, gamma2)[0]


def low_bits(r: int, gamma2: int) -> int:  # Alg. 38
    return decompose(r, gamma2)[1]


def make_hint(z: int, r: int, gamma2: int) -> int:  # Alg. 39
    return int(high_bits(r, gamma2) != high_bits(r + z, gamma2))


def use_hint(h: int, r: int, gamma2: int) -> int:  # Alg. 40
    m = (Q - 1) // (2 * gamma2)
    r1, r0 = decompose(r, gamma2)
    if h and r0 > 0:
        return (r1 + 1) % m
    if h and r0 <= 0:
        return (r1 - 1) % m
    return r1


# ------------------------------------------------------------------ NTT (Alg. 41–42)


def bitrev8(m: int) -> int:
    return int(f"{m:08b}"[::-1], 2)


ZETAS = [pow(ZETA, bitrev8(m), Q) for m in range(256)]


def ntt(w: list[int]) -> list[int]:  # Alg. 41: 8 camadas, até grau 0
    a = list(w)
    m, length = 0, 128
    while length >= 1:
        for start in range(0, N, 2 * length):
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = z * a[j + length] % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
        length //= 2
    return a


def ntt_inv(a: list[int]) -> list[int]:  # Alg. 42
    w = list(a)
    m, length = 256, 1
    while length < N:
        for start in range(0, N, 2 * length):
            m -= 1
            z = -ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = z * (t - w[j + length]) % Q
        length *= 2
    return [8347681 * x % Q for x in w]  # 8347681 = 256^-1 mod q


def _mul(a, b):
    return [x * y % Q for x, y in zip(a, b)]


def _soma(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def _matriz_vetor(A_hat, v_hat):
    saida = []
    for linha in A_hat:
        acc = [0] * N
        for a, v in zip(linha, v_hat):
            acc = _soma(acc, _mul(a, v))
        saida.append(acc)
    return saida


def _norma_inf(vetor) -> int:
    return max(abs(mod_pm(x, Q)) for poli in vetor for x in poli)


# ------------------------------------------------------------------ ML-DSA interno (Alg. 6–8)


def keygen_internal(xi: bytes, p: Parametros) -> tuple[bytes, bytes]:  # Alg. 6
    sem = H(xi + bytes([p.k, p.l]), 128)
    rho, rho_l, K = sem[:32], sem[32:96], sem[96:]
    A_hat = expand_a(rho, p)
    s1, s2 = expand_s(rho_l, p)
    t = [_soma(ntt_inv(x), s) for x, s in zip(_matriz_vetor(A_hat, [ntt(s) for s in s1]), s2)]
    t1 = [[power2round(c)[0] for c in poli] for poli in t]
    t0 = [[power2round(c)[1] for c in poli] for poli in t]
    pk = pk_encode(rho, t1)
    tr = H(pk, 64)
    return pk, sk_encode(rho, K, tr, s1, s2, t0, p)


def sign_internal(sk: bytes, m_linha: bytes, rnd: bytes, p: Parametros, mu: bytes | None = None,
                  contador: list[int] | None = None) -> bytes:
    """Alg. 7. Com `mu` dado, pula o passo 6 ("external mu"). `contador` recebe o nº de voltas."""
    rho, K, tr, s1, s2, t0 = sk_decode(sk, p)
    s1_hat, s2_hat, t0_hat = [ntt(x) for x in s1], [ntt(x) for x in s2], [ntt(x) for x in t0]
    A_hat = expand_a(rho, p)
    if mu is None:
        mu = H(tr + m_linha, 64)
    rho2 = H(K + rnd + mu, 64)
    kappa = 0
    voltas = 0
    while True:
        voltas += 1
        y = expand_mask(rho2, kappa, p)
        w = [ntt_inv(x) for x in _matriz_vetor(A_hat, [ntt(x) for x in y])]
        w1 = [[high_bits(c, p.gamma2) for c in poli] for poli in w]
        c_til = H(mu + w1_encode(w1, p), p.lam // 4)
        c_hat = ntt(sample_in_ball(c_til, p))
        cs1 = [ntt_inv(_mul(c_hat, x)) for x in s1_hat]
        cs2 = [ntt_inv(_mul(c_hat, x)) for x in s2_hat]
        z = [_soma(a, b) for a, b in zip(y, cs1)]
        r0 = [[low_bits(a - b, p.gamma2) for a, b in zip(wi, ci)] for wi, ci in zip(w, cs2)]
        kappa += p.l
        if _norma_inf(z) >= p.gamma1 - p.beta or max(abs(x) for poli in r0 for x in poli) >= p.gamma2 - p.beta:
            continue  # rejeitado: z ou r0 revelariam algo da chave
        ct0 = [ntt_inv(_mul(c_hat, x)) for x in t0_hat]
        h = [[make_hint(-ct, wi - cs + ct, p.gamma2) for ct, wi, cs in zip(a, b, c)] for a, b, c in zip(ct0, w, cs2)]
        if _norma_inf(ct0) >= p.gamma2 or sum(map(sum, h)) > p.omega:
            continue
        if contador is not None:
            contador.append(voltas)
        return sig_encode(c_til, [[mod_pm(x, Q) for x in poli] for poli in z], h, p)


def verify_internal(pk: bytes, m_linha: bytes, sig: bytes, p: Parametros, mu: bytes | None = None) -> bool:  # Alg. 8
    if len(pk) != tamanho_pk(p) or len(sig) != tamanho_assinatura(p):
        return False
    rho, t1 = pk_decode(pk, p)
    c_til, z, h = sig_decode(sig, p)
    if h is None:
        return False
    A_hat = expand_a(rho, p)
    if mu is None:
        mu = H(H(pk, 64) + m_linha, 64)
    c_hat = ntt(sample_in_ball(c_til, p))
    az = _matriz_vetor(A_hat, [ntt(x) for x in z])
    ct1 = [_mul(c_hat, ntt([(c << D) % Q for c in t])) for t in t1]
    w_aprox = [ntt_inv([(a - b) % Q for a, b in zip(x, y)]) for x, y in zip(az, ct1)]
    w1 = [[use_hint(hb, wc, p.gamma2) for hb, wc in zip(hi, wi)] for hi, wi in zip(h, w_aprox)]
    return _norma_inf(z) < p.gamma1 - p.beta and c_til == H(mu + w1_encode(w1, p), p.lam // 4)


# ------------------------------------------------------------------ interfaces externas (Alg. 2–5)

# OIDs 2.16.840.1.101.3.4.2.x em DER (o FIPS 204 mostra SHA-256, SHA-512 e SHAKE128; os outros seguem
# a mesma numeração do NIST).
_PRE_HASH = {
    "SHA2-256": (1, lambda m: hashlib.sha256(m).digest()),
    "SHA2-384": (2, lambda m: hashlib.sha384(m).digest()),
    "SHA2-512": (3, lambda m: hashlib.sha512(m).digest()),
    "SHA2-224": (4, lambda m: hashlib.sha224(m).digest()),
    "SHA2-512/224": (5, lambda m: hashlib.new("sha512_224", m).digest()),
    "SHA2-512/256": (6, lambda m: hashlib.new("sha512_256", m).digest()),
    "SHA3-224": (7, lambda m: hashlib.sha3_224(m).digest()),
    "SHA3-256": (8, lambda m: hashlib.sha3_256(m).digest()),
    "SHA3-384": (9, lambda m: hashlib.sha3_384(m).digest()),
    "SHA3-512": (10, lambda m: hashlib.sha3_512(m).digest()),
    "SHAKE-128": (11, lambda m: hashlib.shake_128(m).digest(32)),
    "SHAKE-256": (12, lambda m: hashlib.shake_256(m).digest(64)),
}


def mensagem_formatada(m: bytes, ctx: bytes, pre_hash: str | None = None) -> bytes:
    """M' dos Alg. 2–5: 0 ‖ |ctx| ‖ ctx ‖ M (puro) ou 1 ‖ |ctx| ‖ ctx ‖ OID ‖ PH(M) (pré-hash)."""
    if len(ctx) > 255:
        raise ValueError("contexto com mais de 255 bytes")
    if pre_hash is None:
        return bytes([0, len(ctx)]) + ctx + m
    n, ph = _PRE_HASH[pre_hash]
    oid = bytes([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, n])
    return bytes([1, len(ctx)]) + ctx + oid + ph(m)


def sign(sk: bytes, m: bytes, ctx: bytes, rnd: bytes, p: Parametros, pre_hash: str | None = None) -> bytes:
    return sign_internal(sk, mensagem_formatada(m, ctx, pre_hash), rnd, p)


def verify(pk: bytes, m: bytes, sig: bytes, ctx: bytes, p: Parametros, pre_hash: str | None = None) -> bool:
    if len(ctx) > 255:
        return False
    return verify_internal(pk, mensagem_formatada(m, ctx, pre_hash), sig, p)
