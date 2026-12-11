"""As peças simétricas que o TLS 1.3 usa depois da troca de chaves, em Python puro.

- HKDF-SHA256 (RFC 5869): transforma o segredo combinado em chaves.
- ChaCha20-Poly1305 (RFC 8439): cifra e autentica cada registro do TLS.

Servem aqui só para *provar* que o segredo híbrido está certo: se decifrar a resposta de um
servidor real, as duas pontas chegaram ao mesmo segredo. De estudo, sem tempo constante.
"""

from __future__ import annotations

import hashlib
import hmac
import struct

# ------------------------------------------------------------------ HKDF (RFC 5869)


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """Seção 2.2: PRK = HMAC-Hash(salt, IKM); salt vazio vira 32 zeros."""
    return hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, tamanho: int) -> bytes:
    """Seção 2.3: T(i) = HMAC(PRK, T(i-1) || info || i), concatenados até 'tamanho' bytes."""
    saida, t = b"", b""
    i = 1
    while len(saida) < tamanho:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        saida += t
        i += 1
    return saida[:tamanho]


# ------------------------------------------------------------------ ChaCha20 (RFC 8439, 2.1–2.4)

MASCARA32 = 0xFFFFFFFF


def _rotl(x: int, n: int) -> int:
    return ((x << n) & MASCARA32) | (x >> (32 - n))


def _quarto_de_rodada(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & MASCARA32; s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASCARA32; s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASCARA32; s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASCARA32; s[b] = _rotl(s[b] ^ s[c], 7)


def chacha20_bloco(chave: bytes, contador: int, nonce: bytes) -> bytes:
    """Seção 2.3: 64 bytes de fluxo. Estado 4x4 de palavras de 32 bits, 20 rodadas."""
    estado = (
        [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]  # "expand 32-byte k"
        + list(struct.unpack("<8I", chave))
        + [contador & MASCARA32]
        + list(struct.unpack("<3I", nonce))
    )
    s = list(estado)
    for _ in range(10):  # 10 rodadas duplas = 20 rodadas
        _quarto_de_rodada(s, 0, 4, 8, 12); _quarto_de_rodada(s, 1, 5, 9, 13)
        _quarto_de_rodada(s, 2, 6, 10, 14); _quarto_de_rodada(s, 3, 7, 11, 15)
        _quarto_de_rodada(s, 0, 5, 10, 15); _quarto_de_rodada(s, 1, 6, 11, 12)
        _quarto_de_rodada(s, 2, 7, 8, 13); _quarto_de_rodada(s, 3, 4, 9, 14)
    return struct.pack("<16I", *((a + b) & MASCARA32 for a, b in zip(s, estado)))


def chacha20_cifrar(chave: bytes, contador: int, nonce: bytes, texto: bytes) -> bytes:
    """Seção 2.4: XOR com o fluxo; cifrar e decifrar são a mesma operação."""
    saida = bytearray()
    for j in range(0, len(texto), 64):
        fluxo = chacha20_bloco(chave, contador + j // 64, nonce)
        saida += bytes(a ^ b for a, b in zip(texto[j:j + 64], fluxo))
    return bytes(saida)


# ------------------------------------------------------------------ Poly1305 (RFC 8439, 2.5)

P1305 = (1 << 130) - 5


def poly1305(chave: bytes, mensagem: bytes) -> bytes:
    """Seção 2.5: autenticador de uso único. r é "grampeado", s é somado no fim."""
    r = int.from_bytes(chave[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(chave[16:], "little")
    acc = 0
    for i in range(0, len(mensagem), 16):
        bloco = mensagem[i:i + 16] + b"\x01"  # o byte 0x01 marca o fim de cada bloco
        acc = (acc + int.from_bytes(bloco, "little")) * r % P1305
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


# ------------------------------------------------------------------ AEAD (RFC 8439, 2.6–2.8)


def _dados_autenticados(aad: bytes, cifrado: bytes) -> bytes:
    def preencher(x: bytes) -> bytes:
        return x + bytes(-len(x) % 16)

    return preencher(aad) + preencher(cifrado) + struct.pack("<QQ", len(aad), len(cifrado))


def aead_cifrar(chave: bytes, nonce: bytes, texto: bytes, aad: bytes) -> tuple[bytes, bytes]:
    chave_poly = chacha20_bloco(chave, 0, nonce)[:32]  # seção 2.6: bloco 0 gera a chave do Poly1305
    cifrado = chacha20_cifrar(chave, 1, nonce, texto)
    return cifrado, poly1305(chave_poly, _dados_autenticados(aad, cifrado))


def aead_decifrar(chave: bytes, nonce: bytes, cifrado: bytes, tag: bytes, aad: bytes) -> bytes:
    """Confere a tag ANTES de decifrar; tag errada = erro, sem devolver nada."""
    chave_poly = chacha20_bloco(chave, 0, nonce)[:32]
    if not hmac.compare_digest(poly1305(chave_poly, _dados_autenticados(aad, cifrado)), tag):
        raise ValueError("tag Poly1305 não confere: chave errada ou dado adulterado")
    return chacha20_cifrar(chave, 1, nonce, cifrado)
