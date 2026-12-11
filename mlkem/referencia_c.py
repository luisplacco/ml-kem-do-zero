"""Decifrando a NTT do código de referência em C (github.com/pq-crystals/kyber, pasta ref/).

Lido no commit 3edd5af (ref/ntt.c, ref/reduce.c, ref/reduce.h). O código C não usa
`% q`: divisão é cara num processador. Ele usa dois truques, reproduzidos aqui com
aritmética de 16 e 32 bits *com sinal*, imitando o C (inclusive o "estouro" que dá a volta):

- **Redução de Montgomery** (`montgomery_reduce`): para multiplicar a * b mod q, guarda os
  números multiplicados por R = 2^16 ("forma de Montgomery") e reduz com uma
  multiplicação, uma subtração e um deslocamento de 16 bits, sem dividir por q.
  O resultado sai como a * b * R^-1 mod q.
- **Redução de Barrett** (`barrett_reduce`): aproxima a / q por (a * v) >> 26, com
  v = round(2^26 / q) = 20159, e subtrai o múltiplo de q.

Os ζ do C já vêm multiplicados por R (forma de Montgomery) e centrados em
[-(q-1)/2, (q-1)/2]. `zetas_como_no_c()` recalcula a tabela pela fórmula; o teste
confere que ela é igual, número a número, à tabela fixa do `ntt.c`.

Código de referência sob domínio público (CC0) ou Apache 2.0, conforme o LICENSE dele.
"""

from __future__ import annotations

from .nucleo import N, Q, ZETA, bitrev7

MONT = -1044  # 2^16 mod q, centrado (reduce.h)
QINV = -3327  # q^-1 mod 2^16, centrado (reduce.h)


def i16(x: int) -> int:
    """Converte para int16_t como o C faz (dá a volta em 2^16)."""
    x &= 0xFFFF
    return x - 0x10000 if x >= 0x8000 else x


def i32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x >= 0x80000000 else x


def montgomery_reduce(a: int) -> int:
    """Para -q*2^15 <= a < q*2^15, devolve t ≡ a * 2^-16 (mod q), com -q < t < q."""
    a = i32(a)
    t = i16(i16(a) * QINV)
    return i16((a - t * Q) >> 16)


def barrett_reduce(a: int) -> int:
    """Devolve o representante de a mod q centrado em 0 (entre -(q-1)/2 e (q-1)/2)."""
    a = i16(a)
    v = ((1 << 26) + Q // 2) // Q  # 20159
    t = (v * a + (1 << 25)) >> 26
    return i16(a - i16(t * Q))


def fqmul(a: int, b: int) -> int:
    return montgomery_reduce(i32(i16(a) * i16(b)))


def zetas_como_no_c() -> list[int]:
    """A tabela `zetas[128]` do ntt.c: MONT * 17^bitrev7(i) mod q, centrada."""
    tabela = []
    for i in range(128):
        z = MONT * pow(ZETA, bitrev7(i), Q) % Q
        if z > Q // 2:
            z -= Q
        tabela.append(z)
    return tabela


ZETAS_C = zetas_como_no_c()


def ntt_c(r: list[int], vigia: list[int] | None = None) -> list[int]:
    """`ntt()` do C: sem reduzir depois de somar (redução "preguiçosa").

    Se `vigia` for uma lista, guarda nela o maior |valor| intermediário visto,
    para conferir que nada passa do limite de um int16_t.
    """
    r = list(r)
    k = 1
    length = 128
    while length >= 2:
        start = 0
        while start < N:
            zeta = ZETAS_C[k]
            k += 1
            for j in range(start, start + length):
                t = fqmul(zeta, r[j + length])
                if vigia is not None:  # valores *antes* de virar int16_t
                    vigia.append(max(abs(r[j] - t), abs(r[j] + t)))
                r[j + length] = i16(r[j] - t)
                r[j] = i16(r[j] + t)
            start = j + 1 + length
        length >>= 1
    return r


def invntt_c(r: list[int]) -> list[int]:
    """`invntt()` do C. O fator f = 1441 = MONT^2 / 128 mod q devolve tudo à forma normal
    depois do `basemul`, que tira um fator 2^16."""
    r = list(r)
    f = 1441
    k = 127
    length = 2
    while length <= 128:
        start = 0
        while start < N:
            zeta = ZETAS_C[k]
            k -= 1
            for j in range(start, start + length):
                t = r[j]
                r[j] = barrett_reduce(t + r[j + length])
                r[j + length] = i16(r[j + length] - t)
                r[j + length] = fqmul(zeta, r[j + length])
            start = j + 1 + length
        length <<= 1
    return [fqmul(x, f) for x in r]


def verify_c(a: bytes, b: bytes) -> int:
    """`verify()` do verify.c: OU de todos os XORs, sem parar no primeiro diferente.
    Devolve 0 se iguais e 1 se diferentes."""
    r = 0
    for x, y in zip(a, b):
        r |= x ^ y
    return ((-r) & 0xFFFFFFFFFFFFFFFF) >> 63


def cmov_c(r: bytes, x: bytes, b: int) -> bytes:
    """`cmov()` do verify.c: copia x sobre r se b == 1, sem desvio."""
    b = (-b) & 0xFF
    return bytes(ri ^ (b & (ri ^ xi)) for ri, xi in zip(r, x))


# ---------------------------------------------------------------- KyberSlash (dez/2023)
#
# Antes de 01/12/2023, poly_tomsg fazia t = (((t << 1) + KYBER_Q/2) / KYBER_Q) & 1: uma
# divisão de um valor secreto. Em vários processadores a instrução DIV leva um tempo que
# depende dos números, e isso vazava o texto decifrado (KyberSlash1). Em 29/12/2023 a mesma
# troca chegou a poly_compress e polyvec_compress (KyberSlash2). A divisão por q virou
# "multiplica por uma aproximação de 2^s / q e desloca s bits", que leva tempo fixo.


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def tomsg_sem_divisao(t: int) -> int:
    """poly_tomsg depois da correção (commit bc8e640): 80635 = floor(2^28 / q)."""
    return (_u32(_u32((t << 1) + 1665) * 80635) >> 28) & 1


def compress4_sem_divisao(u: int) -> int:
    """poly_compress com 4 bits (ML-KEM-512 e 768), commit 272125f."""
    return (_u32(_u32((u << 4) + 1665) * 80635) >> 28) & 0xF


def compress5_sem_divisao(u: int) -> int:
    """poly_compress com 5 bits (ML-KEM-1024): 40318 = ceil(2^27 / q)."""
    return (_u32(_u32((u << 5) + 1664) * 40318) >> 27) & 0x1F


def basemul_c(a: tuple[int, int], b: tuple[int, int], zeta: int) -> tuple[int, int]:
    r0 = fqmul(a[1], b[1])
    r0 = fqmul(r0, zeta)
    r0 = i16(r0 + fqmul(a[0], b[0]))
    r1 = fqmul(a[0], b[1])
    r1 = i16(r1 + fqmul(a[1], b[0]))
    return r0, r1


def multiplicar_como_no_c(a: list[int], b: list[int]) -> list[int]:
    """Produto de dois polinômios pelo caminho do código C (poly_ntt, poly_basemul_montgomery,
    poly_invntt_tomont). Devolve coeficientes em [0, q)."""
    # poly_ntt = ntt() seguido de poly_reduce() (Barrett em cada coeficiente)
    A = [barrett_reduce(x) for x in ntt_c(a)]
    B = [barrett_reduce(x) for x in ntt_c(b)]
    h = [0] * N
    for i in range(64):  # o C faz dois pares por vez, com zeta e -zeta
        z = ZETAS_C[64 + i]
        h[4 * i], h[4 * i + 1] = basemul_c((A[4 * i], A[4 * i + 1]), (B[4 * i], B[4 * i + 1]), z)
        h[4 * i + 2], h[4 * i + 3] = basemul_c((A[4 * i + 2], A[4 * i + 3]), (B[4 * i + 2], B[4 * i + 3]), -z)
    return [x % Q for x in invntt_c(h)]
