"""ECDSA na curva P-256 (FIPS 186-5; curva em SP 800-186), do zero, para conferir o
CertificateVerify do TLS 1.3. k determinístico pela RFC 6979.

De estudo: coordenadas afins com inverso modular a cada soma (lento) e sem tempo constante.
Verificar só mexe com dados públicos; para assinar de verdade, isto vazaria a chave.
"""

from __future__ import annotations

import hashlib
import hmac

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551  # ordem do gerador
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
INFINITO = None


def na_curva(ponto) -> bool:
    if ponto is INFINITO:
        return True
    x, y = ponto
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0


def somar(p1, p2):
    if p1 is INFINITO:
        return p2
    if p2 is INFINITO:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return INFINITO  # P + (-P)
    if p1 == p2:
        inclinacao = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P  # tangente
    else:
        inclinacao = (y2 - y1) * pow(x2 - x1, -1, P) % P  # secante
    x3 = (inclinacao * inclinacao - x1 - x2) % P
    return x3, (inclinacao * (x1 - x3) - y1) % P


def multiplicar(k: int, ponto):
    """k·ponto por "dobra e soma", do bit mais alto para o mais baixo."""
    r = INFINITO
    for bit in bin(k)[2:]:
        r = somar(r, r)
        if bit == "1":
            r = somar(r, ponto)
    return r


def chave_publica(d: int):
    return multiplicar(d, G)


def _e(mensagem: bytes, hash_nome: str) -> int:
    """Os 256 bits mais à esquerda do hash, como inteiro (FIPS 186-5 §6.4.1)."""
    h = hashlib.new(hash_nome, mensagem).digest()
    e = int.from_bytes(h, "big")
    return e >> max(0, 8 * len(h) - 256)


def k_rfc6979(d: int, mensagem: bytes, hash_nome: str) -> int:
    """k determinístico (RFC 6979 §3.2): HMAC-DRBG alimentado pela chave e pelo hash."""
    h1 = hashlib.new(hash_nome, mensagem).digest()
    x = d.to_bytes(32, "big")
    h1_mod = (int.from_bytes(h1, "big") >> max(0, 8 * len(h1) - 256)) % N
    entrada = x + h1_mod.to_bytes(32, "big")
    tam = len(h1)
    V, K = b"\x01" * tam, b"\x00" * tam
    K = hmac.new(K, V + b"\x00" + entrada, hash_nome).digest()
    V = hmac.new(K, V, hash_nome).digest()
    K = hmac.new(K, V + b"\x01" + entrada, hash_nome).digest()
    V = hmac.new(K, V, hash_nome).digest()
    while True:
        T = b""
        while len(T) < 32:
            V = hmac.new(K, V, hash_nome).digest()
            T += V
        k = int.from_bytes(T[:32], "big")
        if 1 <= k < N:
            return k
        K = hmac.new(K, V + b"\x00", hash_nome).digest()
        V = hmac.new(K, V, hash_nome).digest()


def assinar(d: int, mensagem: bytes, hash_nome: str = "sha256", k: int | None = None) -> tuple[int, int]:
    if k is None:
        k = k_rfc6979(d, mensagem, hash_nome)
    r = multiplicar(k, G)[0] % N
    s = pow(k, -1, N) * (_e(mensagem, hash_nome) + r * d) % N
    if r == 0 or s == 0:
        raise ValueError("k ruim: troque k")
    return r, s


def verificar(publica, mensagem: bytes, r: int, s: int, hash_nome: str = "sha256") -> bool:
    """FIPS 186-5 §6.4.2. Recusa chave fora da curva e r, s fora de [1, n-1]."""
    if publica is INFINITO or not na_curva(publica) or not (1 <= r < N and 1 <= s < N):
        return False
    w = pow(s, -1, N)
    ponto = somar(multiplicar(_e(mensagem, hash_nome) * w % N, G), multiplicar(r * w % N, publica))
    return ponto is not INFINITO and ponto[0] % N == r


# ------------------------------------------------------------------ formatos usados no TLS


def ler_der_assinatura(der: bytes) -> tuple[int, int]:
    """ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER } (o formato do CertificateVerify)."""
    if der[0] != 0x30:
        raise ValueError("assinatura não é SEQUENCE")
    p, valores = 2, []
    if der[1] & 0x80:
        p = 2 + (der[1] & 0x7F)
    for _ in range(2):
        if der[p] != 0x02:
            raise ValueError("esperava INTEGER")
        tam = der[p + 1]
        valores.append(int.from_bytes(der[p + 2:p + 2 + tam], "big"))
        p += 2 + tam
    return valores[0], valores[1]


def ler_ponto(dados: bytes):
    """Ponto não comprimido: 0x04 ‖ x ‖ y (SEC 1 §2.3.4)."""
    if len(dados) != 65 or dados[0] != 4:
        raise ValueError("só ponto não comprimido de 65 bytes")
    return int.from_bytes(dados[1:33], "big"), int.from_bytes(dados[33:], "big")
