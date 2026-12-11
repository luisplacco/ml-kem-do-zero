"""HKDF (RFC 5869) e ChaCha20-Poly1305 (RFC 8439), com vetores extraídos do texto das RFCs."""

import json
from pathlib import Path

import pytest

from mlkem import simetricos as S

V = json.loads((Path(__file__).parent.parent / "vetores" / "rfc-simetricos.json").read_text())
h = bytes.fromhex


@pytest.mark.parametrize("n", [1, 2, 3])
def test_hkdf(n):
    c = V[f"hkdf_caso_{n}"]
    prk = S.hkdf_extract(h(c["salt"]), h(c["IKM"]))
    assert prk == h(c["PRK"])
    assert S.hkdf_expand(prk, h(c["info"]), c["L"]) == h(c["OKM"])


def test_chacha20_bloco():
    c = V["chacha20_bloco_2_3_2"]
    assert S.chacha20_bloco(h(c["chave"]), c["contador"], h(c["nonce"])) == h(c["bloco"])


def test_poly1305():
    c = V["poly1305_2_5_2"]
    assert S.poly1305(h(c["chave"]), h(c["mensagem"])) == h(c["tag"])


def test_aead_cifra_e_decifra():
    c = V["aead_2_8_2"]
    cifrado, tag = S.aead_cifrar(h(c["chave"]), h(c["nonce"]), h(c["texto"]), h(c["aad"]))
    assert cifrado == h(c["cifrado"]) and tag == h(c["tag"])
    assert S.aead_decifrar(h(c["chave"]), h(c["nonce"]), cifrado, tag, h(c["aad"])) == h(c["texto"])


def test_aead_recusa_um_bit_trocado():
    c = V["aead_2_8_2"]
    adulterado = bytearray(h(c["cifrado"]))
    adulterado[50] ^= 1
    with pytest.raises(ValueError):
        S.aead_decifrar(h(c["chave"]), h(c["nonce"]), bytes(adulterado), h(c["tag"]), h(c["aad"]))
