"""O mínimo de TLS 1.3 (RFC 8446) para provar a troca de chaves híbrida contra um servidor real.

Faz só o começo do handshake: manda um ClientHello oferecendo X25519MLKEM768 e
TLS_CHACHA20_POLY1305_SHA256, lê o ServerHello, calcula as chaves de handshake e decifra a
primeira mensagem cifrada do servidor (EncryptedExtensions). **Não confere o certificado**:
prova que as duas pontas chegaram ao mesmo segredo, não que o servidor é quem diz ser.
"""

from __future__ import annotations

import hashlib
import os
import socket
import struct
from dataclasses import dataclass

from . import hibrido
from .simetricos import aead_decifrar, hkdf_expand, hkdf_extract

GRUPO_X25519MLKEM768 = 0x11EC  # draft-ietf-tls-ecdhe-mlkem, seção 7.1
CHACHA20_POLY1305_SHA256 = 0x1303
# ServerHello.random com este valor significa HelloRetryRequest (RFC 8446, seção 4.1.3).
RANDOM_HRR = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

# ------------------------------------------------------------------ agenda de chaves (seção 7.1)


def expand_label(segredo: bytes, rotulo: str, contexto: bytes, tamanho: int) -> bytes:
    """HKDF-Expand-Label: o rótulo ganha o prefixo "tls13 " e vai junto com o tamanho e o contexto."""
    r = b"tls13 " + rotulo.encode()
    info = struct.pack(">H", tamanho) + bytes([len(r)]) + r + bytes([len(contexto)]) + contexto
    return hkdf_expand(segredo, info, tamanho)


def derive_secret(segredo: bytes, rotulo: str, mensagens: bytes) -> bytes:
    return expand_label(segredo, rotulo, hashlib.sha256(mensagens).digest(), 32)


@dataclass
class ChavesHandshake:
    early_secret: bytes
    derived: bytes
    handshake_secret: bytes
    c_hs_traffic: bytes
    s_hs_traffic: bytes


def agenda_handshake(segredo_compartilhado: bytes, client_hello: bytes, server_hello: bytes) -> ChavesHandshake:
    """Do segredo da troca de chaves até os segredos de tráfego do handshake (sem PSK)."""
    early = hkdf_extract(b"", bytes(32))
    derived = derive_secret(early, "derived", b"")
    hs = hkdf_extract(derived, segredo_compartilhado)
    transcricao = client_hello + server_hello
    return ChavesHandshake(early, derived, hs,
                           derive_secret(hs, "c hs traffic", transcricao),
                           derive_secret(hs, "s hs traffic", transcricao))


def chave_e_iv(segredo_trafego: bytes, tamanho_chave: int = 32) -> tuple[bytes, bytes]:
    """Seção 7.3: chave e IV de cada sentido. ChaCha20 usa chave de 32 bytes; AES-128, 16."""
    return expand_label(segredo_trafego, "key", b"", tamanho_chave), expand_label(segredo_trafego, "iv", b"", 12)


def decifrar_registro(chave: bytes, iv: bytes, seq: int, cabecalho: bytes, corpo: bytes) -> tuple[int, bytes]:
    """Seção 5.2 e 5.3: nonce = iv XOR seq; AAD = os 5 bytes do cabeçalho do registro.

    O texto decifrado termina com o tipo real do conteúdo seguido de zeros de enchimento.
    """
    nonce = bytes(a ^ b for a, b in zip(iv, seq.to_bytes(12, "big")))
    claro = aead_decifrar(chave, nonce, corpo[:-16], corpo[-16:], cabecalho).rstrip(b"\x00")
    return claro[-1], claro[:-1]


# ------------------------------------------------------------------ ClientHello (seção 4.1.2)


def _ext(tipo: int, dados: bytes) -> bytes:
    return struct.pack(">HH", tipo, len(dados)) + dados


def montar_client_hello(host: str, compartilhamento: bytes, aleatorio: bytes, sessao: bytes) -> bytes:
    """Devolve a mensagem de handshake ClientHello (com o cabeçalho de 4 bytes, sem o do registro)."""
    nome = host.encode()
    extensoes = b"".join([
        _ext(0x0000, struct.pack(">HBH", len(nome) + 3, 0, len(nome)) + nome),              # server_name
        _ext(0x000A, struct.pack(">HH", 2, GRUPO_X25519MLKEM768)),                           # supported_groups
        _ext(0x000D, struct.pack(">H", 8) + struct.pack(">4H", 0x0403, 0x0804, 0x0401, 0x0807)),  # signature_algorithms
        _ext(0x002B, bytes([2]) + struct.pack(">H", 0x0304)),                                # supported_versions: só TLS 1.3
        _ext(0x0033, struct.pack(">H", len(compartilhamento) + 4)
             + struct.pack(">HH", GRUPO_X25519MLKEM768, len(compartilhamento)) + compartilhamento),  # key_share
    ])
    corpo = (struct.pack(">H", 0x0303) + aleatorio + bytes([len(sessao)]) + sessao
             + struct.pack(">HH", 2, CHACHA20_POLY1305_SHA256) + bytes([1, 0])
             + struct.pack(">H", len(extensoes)) + extensoes)
    return bytes([1]) + len(corpo).to_bytes(3, "big") + corpo


def ler_server_hello(msg: bytes) -> tuple[int, bytes]:
    """Devolve (suíte escolhida, key_share do servidor). Recusa HelloRetryRequest."""
    assert msg[0] == 2, "não é ServerHello"
    p = 4 + 2
    aleatorio = msg[p:p + 32]
    if aleatorio == RANDOM_HRR:
        raise ValueError("o servidor pediu HelloRetryRequest: recusou o grupo oferecido")
    p += 32
    p += 1 + msg[p]
    suite = struct.unpack(">H", msg[p:p + 2])[0]
    p += 3
    fim = p + 2 + struct.unpack(">H", msg[p:p + 2])[0]
    p += 2
    while p < fim:
        tipo, tam = struct.unpack(">HH", msg[p:p + 4])
        dados = msg[p + 4:p + 4 + tam]
        if tipo == 0x0033:
            grupo, n = struct.unpack(">HH", dados[:4])
            assert grupo == GRUPO_X25519MLKEM768, f"grupo inesperado 0x{grupo:04x}"
            return suite, dados[4:4 + n]
        p += 4 + tam
    raise ValueError("ServerHello sem key_share")


# ------------------------------------------------------------------ rede


def _ler_registro(sock: socket.socket) -> tuple[bytes, bytes]:
    def exatos(n: int) -> bytes:
        dados = b""
        while len(dados) < n:
            parte = sock.recv(n - len(dados))
            if not parte:
                raise ConnectionError("conexão fechada no meio de um registro")
            dados += parte
        return dados

    cabecalho = exatos(5)
    return cabecalho, exatos(struct.unpack(">H", cabecalho[3:5])[0])


@dataclass
class Sessao:
    """Tudo que é preciso para refazer as contas offline (nenhum dado de aplicação trafegou)."""
    host: str
    ip: str
    d: bytes
    z: bytes
    x25519_privada: bytes
    client_hello: bytes
    server_hello: bytes
    registros: list[tuple[bytes, bytes]]


def handshake(host: str, porta: int = 443, tempo_limite: float = 15) -> Sessao:
    """Conecta por IPv4, manda o ClientHello híbrido e guarda as respostas até o 1º registro cifrado."""
    d, z, x_priv = os.urandom(32), os.urandom(32), os.urandom(32)
    cliente = hibrido.Cliente.novo(d, z, x_priv)
    ch = montar_client_hello(host, cliente.compartilhamento, os.urandom(32), os.urandom(32))
    ip = socket.getaddrinfo(host, porta, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    with socket.create_connection((ip, porta), timeout=tempo_limite) as sock:
        sock.sendall(bytes([22, 3, 1]) + struct.pack(">H", len(ch)) + ch)
        registros = []
        server_hello = b""
        while True:
            cab, corpo = _ler_registro(sock)
            registros.append((cab, corpo))
            if cab[0] == 22 and not server_hello:
                server_hello = corpo  # aqui o ServerHello vem sozinho num registro de handshake
            elif cab[0] == 23:
                break  # primeiro registro cifrado: basta para a prova
            elif cab[0] == 21:
                raise ConnectionError(f"alerta do servidor: {corpo.hex()}")
    return Sessao(host, ip, d, z, x_priv, ch, server_hello, registros)


def provar(sessao: Sessao) -> dict:
    """Refaz tudo a partir da sessão gravada e decifra o 1º registro cifrado."""
    cliente = hibrido.Cliente.novo(sessao.d, sessao.z, sessao.x25519_privada)
    suite, share_servidor = ler_server_hello(sessao.server_hello)
    assert suite == CHACHA20_POLY1305_SHA256
    segredo = cliente.finalizar(share_servidor)
    chaves = agenda_handshake(segredo, sessao.client_hello, sessao.server_hello)
    chave, iv = chave_e_iv(chaves.s_hs_traffic)
    cab, corpo = next(r for r in sessao.registros if r[0][0] == 23)
    tipo, claro = decifrar_registro(chave, iv, 0, cab, corpo)
    return {"tipo_conteudo": tipo, "primeira_mensagem": claro[0], "tamanho_share_servidor": len(share_servidor),
            "segredo_compartilhado": segredo, "texto_claro": claro}
