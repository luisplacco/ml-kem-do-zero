"""X25519 (RFC 7748, seção 5): Diffie-Hellman na curva Curve25519, a metade "clássica" do híbrido.

Escrito a partir do pseudocódigo da RFC (a "escada de Montgomery"). Como o resto do repositório,
é de estudo: os inteiros do Python não têm tempo constante.
"""

from __future__ import annotations

P = 2**255 - 19
A24 = 121665  # (486662 - 2) / 4, RFC 7748 seção 5
BASE = (9).to_bytes(32, "little")  # u = 9: o ponto base


def decodificar_escalar(k: bytes) -> int:
    """decodeScalar25519: "grampeia" a chave privada (zera 3 bits baixos, fixa o bit 254)."""
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def decodificar_u(u: bytes) -> int:
    """decodeUCoordinate com 255 bits: o bit mais alto do último byte é ignorado."""
    b = bytearray(u)
    b[31] &= 127
    return int.from_bytes(b, "little")


def _cswap(swap: int, a: int, b: int) -> tuple[int, int]:
    """Troca condicional com máscara (a RFC pede sem desvio; ver capítulo 5)."""
    mascara = -swap  # 0 ou ...111 (todos os bits ligados)
    dummy = mascara & (a ^ b)
    return a ^ dummy, b ^ dummy


def x25519(k: bytes, u: bytes) -> bytes:
    """A função X25519(k, u) da RFC 7748, seção 5."""
    kk = decodificar_escalar(k)
    x1 = decodificar_u(u) % P
    x2, z2, x3, z3 = 1, 0, x1, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (kk >> t) & 1
        swap ^= kt
        x2, x3 = _cswap(swap, x2, x3)
        z2, z3 = _cswap(swap, z2, z3)
        swap = kt
        A = (x2 + z2) % P
        AA = A * A % P
        B = (x2 - z2) % P
        BB = B * B % P
        E = (AA - BB) % P
        C = (x3 + z3) % P
        D = (x3 - z3) % P
        DA = D * A % P
        CB = C * B % P
        x3 = (DA + CB) ** 2 % P
        z3 = x1 * (DA - CB) ** 2 % P
        x2 = AA * BB % P
        z2 = E * (AA + A24 * E) % P
    x2, x3 = _cswap(swap, x2, x3)
    z2, z3 = _cswap(swap, z2, z3)
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def chave_publica(privada: bytes) -> bytes:
    return x25519(privada, BASE)


def segredo_compartilhado(privada: bytes, publica_do_outro: bytes) -> bytes:
    """X25519 + a checagem de "tudo zero" (RFC 7748 seção 6.1; obrigatória no TLS híbrido).

    Uma chave pública de ordem pequena faz o resultado ser zero, seja qual for a chave privada.
    A checagem faz OU de todos os bytes, sem parar no meio.
    """
    k = x25519(privada, publica_do_outro)
    acumulado = 0
    for b in k:
        acumulado |= b
    if acumulado == 0:
        raise ValueError("segredo X25519 todo zero: chave pública de ordem pequena")
    return k
