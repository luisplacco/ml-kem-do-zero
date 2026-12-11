"""ML-KEM (FIPS 203) escrito a partir do padrão, algoritmo por algoritmo.

Cada função cita o número do algoritmo no FIPS 203 (agosto de 2024). Os nomes
seguem o padrão para facilitar a leitura lado a lado com o PDF.

AVISO: código de estudo. Não é de tempo constante (o Python e seus inteiros não são) e não
deve proteger nada de verdade. A comparação do decapsulamento usa hmac.compare_digest
desde a v0.3.0, mas isso sozinho não torna o resto do código seguro (capítulo 5).
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

N = 256
Q = 3329
ZETA = 17  # raiz 256-ésima primitiva da unidade módulo q


@dataclass(frozen=True)
class Parametros:
    nome: str
    k: int
    eta1: int
    eta2: int
    du: int
    dv: int


ML_KEM_512 = Parametros("ML-KEM-512", 2, 3, 2, 10, 4)
ML_KEM_768 = Parametros("ML-KEM-768", 3, 2, 2, 10, 4)
ML_KEM_1024 = Parametros("ML-KEM-1024", 4, 2, 2, 11, 5)
PARAMETROS = {p.nome: p for p in (ML_KEM_512, ML_KEM_768, ML_KEM_1024)}


# ------------------------------------------------------------ funções de hash (seção 4.1)


def H(s: bytes) -> bytes:
    return hashlib.sha3_256(s).digest()


def J(s: bytes) -> bytes:
    return hashlib.shake_256(s).digest(32)


def G(c: bytes) -> tuple[bytes, bytes]:
    d = hashlib.sha3_512(c).digest()
    return d[:32], d[32:]


def PRF(eta: int, s: bytes, b: int) -> bytes:
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


# ------------------------------------------------------------ conversões (seção 4.2.1)


def bits_to_bytes(b: list[int]) -> bytes:
    """Algoritmo 3. Bits em ordem little-endian dentro de cada byte."""
    saida = bytearray(len(b) // 8)
    for i, bit in enumerate(b):
        saida[i // 8] |= bit << (i % 8)
    return bytes(saida)


def bytes_to_bits(B: bytes) -> list[int]:
    """Algoritmo 4."""
    return [(byte >> j) & 1 for byte in B for j in range(8)]


def byte_encode(d: int, F: list[int]) -> bytes:
    """Algoritmo 5. Junta 256 inteiros de d bits cada num vetor de 32*d bytes."""
    b = [(a >> j) & 1 for a in F for j in range(d)]
    return bits_to_bytes(b)


def byte_decode(d: int, B: bytes) -> list[int]:
    """Algoritmo 6. Com d = 12 o resultado é reduzido mod q (é aqui que a checagem de módulo atua)."""
    m = Q if d == 12 else 1 << d
    b = bytes_to_bits(B)
    return [sum(b[i * d + j] << j for j in range(d)) % m for i in range(N)]


def compress(d: int, x: int) -> int:
    """Equação 4.7: arredonda (2^d / q) * x. Em inteiros: floor((2^(d+1) x + q) / 2q)."""
    return ((x << (d + 1)) + Q) // (2 * Q) % (1 << d)


def decompress(d: int, y: int) -> int:
    """Equação 4.8: arredonda (q / 2^d) * y, com meio arredondando para cima."""
    return (Q * y * 2 + (1 << d)) >> (d + 1)


# ------------------------------------------------------------ amostragem (seção 4.2.2)


def sample_ntt(B: bytes) -> list[int]:
    """Algoritmo 7. Amostragem por rejeição de 12 bits a partir do SHAKE128.

    O padrão não limita o laço (Apêndice B). O `hashlib` não tem "squeeze"
    incremental, mas `shake_128(B).digest(n)` sempre começa com os mesmos bytes,
    então pedimos mais bytes e continuamos de onde parou, sem limite.
    """
    xof = hashlib.shake_128(B)
    tamanho = 3 * 168  # 504 bytes: 3 blocos do SHAKE128
    fluxo = xof.digest(tamanho)
    pos = 0
    a: list[int] = []
    while len(a) < N:
        if pos + 3 > len(fluxo):
            tamanho *= 2
            fluxo = xof.digest(tamanho)
        C = fluxo[pos:pos + 3]
        pos += 3
        d1 = C[0] + 256 * (C[1] % 16)
        d2 = C[1] // 16 + 16 * C[2]
        if d1 < Q:
            a.append(d1)
        if d2 < Q and len(a) < N:
            a.append(d2)
    return a


def sample_poly_cbd(eta: int, B: bytes) -> list[int]:
    """Algoritmo 8. Distribuição binomial centrada: coeficientes entre -eta e +eta."""
    b = bytes_to_bits(B)
    f = []
    for i in range(N):
        x = sum(b[2 * i * eta + j] for j in range(eta))
        y = sum(b[2 * i * eta + eta + j] for j in range(eta))
        f.append((x - y) % Q)
    return f


# ------------------------------------------------------------ NTT (seção 4.3)


def bitrev7(i: int) -> int:
    return int(f"{i:07b}"[::-1], 2)


ZETAS = [pow(ZETA, bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(ZETA, 2 * bitrev7(i) + 1, Q) for i in range(128)]


def ntt(f: list[int]) -> list[int]:
    """Algoritmo 9. 7 camadas de "borboletas": 7 * 128 = 896 multiplicações."""
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def ntt_inv(f: list[int]) -> list[int]:
    """Algoritmo 10. Desfaz a NTT; 3303 é o inverso de 128 módulo q."""
    f = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [x * 3303 % Q for x in f]


def base_case_multiply(a0: int, a1: int, b0: int, b1: int, gamma: int) -> tuple[int, int]:
    """Algoritmo 12. (a0 + a1 X)(b0 + b1 X) mod (X^2 - gamma)."""
    return (a0 * b0 + a1 * b1 * gamma) % Q, (a0 * b1 + a1 * b0) % Q


def multiply_ntts(f: list[int], g: list[int]) -> list[int]:
    """Algoritmo 11. Multiplicação no domínio da NTT: 128 produtos de grau 1, independentes."""
    h = [0] * N
    for i in range(128):
        h[2 * i], h[2 * i + 1] = base_case_multiply(f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1], GAMMAS[i])
    return h


def somar(f: list[int], g: list[int]) -> list[int]:
    return [(a + b) % Q for a, b in zip(f, g)]


def subtrair(f: list[int], g: list[int]) -> list[int]:
    return [(a - b) % Q for a, b in zip(f, g)]


def produto_escalar(u: list[list[int]], v: list[list[int]]) -> list[int]:
    """Soma de multiply_ntts(u[i], v[i]): o "u^T ∘ v" do padrão."""
    acc = [0] * N
    for a, b in zip(u, v):
        acc = somar(acc, multiply_ntts(a, b))
    return acc


# ------------------------------------------------------------ K-PKE (seção 5)


def _matriz(rho: bytes, k: int) -> list[list[list[int]]]:
    """A[i][j] = SampleNTT(rho || j || i): note a ordem j, i dos bytes (Alg. 13, passo 5)."""
    return [[sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]


def kpke_keygen(p: Parametros, d: bytes) -> tuple[bytes, bytes]:
    """Algoritmo 13."""
    rho, sigma = G(d + bytes([p.k]))  # o byte k separa os domínios (novidade do FIPS 203)
    A = _matriz(rho, p.k)
    n = 0
    s = []
    for _ in range(p.k):
        s.append(sample_poly_cbd(p.eta1, PRF(p.eta1, sigma, n)))
        n += 1
    e = []
    for _ in range(p.k):
        e.append(sample_poly_cbd(p.eta1, PRF(p.eta1, sigma, n)))
        n += 1
    s_hat = [ntt(x) for x in s]
    e_hat = [ntt(x) for x in e]
    t_hat = [somar(produto_escalar(A[i], s_hat), e_hat[i]) for i in range(p.k)]
    ek = b"".join(byte_encode(12, t) for t in t_hat) + rho
    dk = b"".join(byte_encode(12, x) for x in s_hat)
    return ek, dk


def kpke_encrypt(p: Parametros, ek: bytes, m: bytes, r: bytes) -> bytes:
    """Algoritmo 14."""
    k = p.k
    t_hat = [byte_decode(12, ek[384 * i:384 * (i + 1)]) for i in range(k)]
    rho = ek[384 * k:384 * k + 32]
    A = _matriz(rho, k)
    n = 0
    y = []
    for _ in range(k):
        y.append(sample_poly_cbd(p.eta1, PRF(p.eta1, r, n)))
        n += 1
    e1 = []
    for _ in range(k):
        e1.append(sample_poly_cbd(p.eta2, PRF(p.eta2, r, n)))
        n += 1
    e2 = sample_poly_cbd(p.eta2, PRF(p.eta2, r, n))
    y_hat = [ntt(x) for x in y]
    # u = NTT^-1(A^T ∘ y) + e1: a transposta usa A[j][i]
    u = [somar(ntt_inv(produto_escalar([A[j][i] for j in range(k)], y_hat)), e1[i]) for i in range(k)]
    mu = [decompress(1, b) for b in byte_decode(1, m)]
    v = somar(somar(ntt_inv(produto_escalar(t_hat, y_hat)), e2), mu)
    c1 = b"".join(byte_encode(p.du, [compress(p.du, x) for x in poly]) for poly in u)
    c2 = byte_encode(p.dv, [compress(p.dv, x) for x in v])
    return c1 + c2


def kpke_decrypt(p: Parametros, dk: bytes, c: bytes) -> bytes:
    """Algoritmo 15."""
    k = p.k
    tam_u = 32 * p.du
    u = [[decompress(p.du, x) for x in byte_decode(p.du, c[tam_u * i:tam_u * (i + 1)])] for i in range(k)]
    v = [decompress(p.dv, x) for x in byte_decode(p.dv, c[tam_u * k:])]
    s_hat = [byte_decode(12, dk[384 * i:384 * (i + 1)]) for i in range(k)]
    w = subtrair(v, ntt_inv(produto_escalar(s_hat, [ntt(x) for x in u])))
    return byte_encode(1, [compress(1, x) for x in w])


# ------------------------------------------------------------ ML-KEM (seção 6)


def keygen_internal(p: Parametros, d: bytes, z: bytes) -> tuple[bytes, bytes]:
    """Algoritmo 16."""
    ek, dk_pke = kpke_keygen(p, d)
    return ek, dk_pke + ek + H(ek) + z


def encaps_internal(p: Parametros, ek: bytes, m: bytes) -> tuple[bytes, bytes]:
    """Algoritmo 17. Devolve (segredo compartilhado K, texto cifrado c)."""
    K, r = G(m + H(ek))
    return K, kpke_encrypt(p, ek, m, r)


def decaps_internal(p: Parametros, dk: bytes, c: bytes, *, detalhe: bool = False):
    """Algoritmo 18, com rejeição implícita.

    Se o texto cifrado foi adulterado, a recifragem não bate e a função devolve
    J(z || c): um valor pseudoaleatório, em vez de um erro. Quem atacou não
    descobre se a adulteração "funcionou". Com detalhe=True devolve também se aceitou:
    isso existe só para os testes e é exatamente o que o padrão proíbe fora deles.
    """
    k = p.k
    dk_pke = dk[:384 * k]
    ek_pke = dk[384 * k:768 * k + 32]
    h = dk[768 * k + 32:768 * k + 64]
    z = dk[768 * k + 64:768 * k + 96]
    m2 = kpke_decrypt(p, dk_pke, c)
    K2, r2 = G(m2 + h)
    K_rejeicao = J(z + c)
    c2 = kpke_encrypt(p, ek_pke, m2, r2)
    # O resultado desta comparação ("implicit reject") é dado intermediário secreto e não pode
    # sair do algoritmo "em forma nenhuma" (FIPS 203, texto do Alg. 18 e seção 3.3). Um tempo
    # que dependa de onde c e c2 diferem seria uma forma de sair. O "==" do Python para no
    # primeiro byte diferente; compare_digest olha todos.
    aceitou = hmac.compare_digest(c, c2)
    K = escolher_sem_desvio(aceitou, K2, K_rejeicao)
    return (K, aceitou) if detalhe else K


def escolher_sem_desvio(condicao: bool, se_sim: bytes, se_nao: bytes) -> bytes:
    """A ideia do cmov() do código C: escolher com máscara de bits, sem "if".

    mascara = 0xFF se condicao, senão 0x00; resultado = se_nao XOR (mascara AND (se_nao XOR se_sim)).
    Em C isso evita um desvio que o processador poderia prever (e vazar). Em Python é só
    ilustração: o próprio interpretador tem desvios por dentro.
    """
    mascara = -int(condicao) & 0xFF
    return bytes(n ^ (mascara & (n ^ s)) for s, n in zip(se_sim, se_nao))


# ------------------------------------------------------------ checagens de entrada (seção 7)


def checar_chave_encapsulamento(p: Parametros, ek: bytes) -> bool:
    """Seção 7.2: tamanho certo e todos os coeficientes em [0, q-1] (checagem de módulo)."""
    if len(ek) != 384 * p.k + 32:
        return False
    for i in range(p.k):
        trecho = ek[384 * i:384 * (i + 1)]
        if byte_encode(12, byte_decode(12, trecho)) != trecho:
            return False
    return True


def checar_chave_decapsulamento(p: Parametros, dk: bytes) -> bool:
    """Seção 7.3: tamanho certo e o hash guardado bate com o da chave pública embutida."""
    k = p.k
    if len(dk) != 768 * k + 96:
        return False
    return H(dk[384 * k:768 * k + 32]) == dk[768 * k + 32:768 * k + 64]


# ------------------------------------------------------------ versões com aleatoriedade (Alg. 19–21)


def keygen(p: Parametros) -> tuple[bytes, bytes]:
    import os

    return keygen_internal(p, os.urandom(32), os.urandom(32))


def encaps(p: Parametros, ek: bytes) -> tuple[bytes, bytes]:
    import os

    if not checar_chave_encapsulamento(p, ek):
        raise ValueError("chave de encapsulamento inválida")
    return encaps_internal(p, ek, os.urandom(32))


def decaps(p: Parametros, dk: bytes, c: bytes) -> bytes:
    if not checar_chave_decapsulamento(p, dk) or len(c) != 32 * (p.du * p.k + p.dv):
        raise ValueError("entrada de decapsulamento inválida")
    return decaps_internal(p, dk, c)
