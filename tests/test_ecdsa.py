"""ECDSA P-256 contra a RFC 6979 (apêndice A.2.5) e o leitor de nomes do X.509."""

import json
from pathlib import Path

import pytest

from mlkem import ecdsa as E
from mlkem import x509

V = json.loads((Path(__file__).parent.parent / "vetores" / "rfc6979-p256.json").read_text(encoding="utf-8"))
X = int(V["x"], 16)
U = (int(V["Ux"], 16), int(V["Uy"], 16))


def test_gerador_e_chave_publica():
    assert E.na_curva(E.G)
    assert E.multiplicar(E.N, E.G) is E.INFINITO  # G tem ordem n
    assert E.chave_publica(X) == U


@pytest.mark.parametrize("a", V["assinaturas"], ids=lambda a: f'{a["hash"]}-{a["mensagem"]}')
def test_rfc6979(a):
    h = a["hash"].replace("-", "").lower()
    m = a["mensagem"].encode()
    assert E.k_rfc6979(X, m, h) == int(a["k"], 16)
    r, s = E.assinar(X, m, h)
    assert (r, s) == (int(a["r"], 16), int(a["s"], 16))
    assert E.verificar(U, m, r, s, h)


def test_recusa_assinatura_mexida():
    r, s = E.assinar(X, b"sample")
    assert not E.verificar(U, b"samplf", r, s)
    assert not E.verificar(U, b"sample", r, s + 1)
    assert not E.verificar(U, b"sample", 0, s)          # r fora de [1, n-1]
    assert not E.verificar(U, b"sample", r, E.N)        # s fora de [1, n-1]
    assert not E.verificar((U[0], U[1] + 1), b"sample", r, s)  # chave fora da curva


@pytest.mark.parametrize("host,nomes,esperado", [
    ("google.com", ["*.google.com", "google.com"], True),
    ("www.google.com", ["*.google.com"], True),
    ("google.com", ["*.google.com"], False),          # '*' não casa "nenhum rótulo"
    ("a.b.google.com", ["*.google.com"], False),      # nem dois rótulos
    ("Cloudflare.com.", ["cloudflare.com"], True),    # maiúsculas e ponto final
    ("evil.com", ["cloudflare.com"], False),
])
def test_nome_confere(host, nomes, esperado):
    assert x509.nome_confere(host, nomes) is esperado
