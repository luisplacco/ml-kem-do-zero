"""Handshakes reais gravados (Cloudflare e Google, 11/12/2026), refeitos offline.

A tag Poly1305 do 1º registro cifrado só confere se o segredo de 64 bytes for idêntico ao do
servidor. Trocar um bit da metade ML-KEM ou da metade X25519 tem de fazer a tag falhar.
"""

import json
from pathlib import Path

import pytest

from mlkem import hibrido
from mlkem import tls13 as T

PASTA = Path(__file__).parent.parent / "vetores"
ARQUIVOS = sorted(PASTA.glob("handshake-*.json"))


def carregar(arq):
    j = json.loads(arq.read_text(encoding="utf-8"))
    h = bytes.fromhex
    return T.Sessao(j["host"], j["ip"], h(j["d"]), h(j["z"]), h(j["x25519_privada"]),
                    h(j["client_hello"]), h(j["server_hello"]), [(h(c), h(b)) for c, b in j["registros"]])


def test_ha_sessoes_gravadas():
    assert {a.stem for a in ARQUIVOS} >= {"handshake-cloudflare.com", "handshake-google.com"}


@pytest.mark.parametrize("arq", ARQUIVOS, ids=lambda a: a.stem)
def test_decifra_encrypted_extensions(arq):
    r = T.provar(carregar(arq))
    assert r["tamanho_share_servidor"] == 1120
    assert r["tipo_conteudo"] == 22 and r["primeira_mensagem"] == 8  # handshake / EncryptedExtensions


@pytest.mark.parametrize("arq", ARQUIVOS, ids=lambda a: a.stem)
@pytest.mark.parametrize("posicao,metade", [(0, "ML-KEM"), (63, "X25519")])
def test_um_bit_errado_no_segredo_derruba_a_tag(arq, posicao, metade, monkeypatch):
    original = hibrido.Cliente.finalizar

    def sabotado(self, share):
        s = bytearray(original(self, share))
        s[posicao] ^= 1
        return bytes(s)

    monkeypatch.setattr(hibrido.Cliente, "finalizar", sabotado)
    with pytest.raises(ValueError, match="tag Poly1305"):
        T.provar(carregar(arq))
