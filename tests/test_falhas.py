"""Taxa de falha de decifração (mlkem/falhas.py) contra o FIPS 203, o script dos autores e o K-PKE."""

import math
import random

import pytest

from mlkem import falhas as F
from mlkem import nucleo as M


def test_fronteira_da_decifracao():
    """Que erros ainda devolvem o bit certo: −832..832 para o bit 0, −832..831 para o bit 1."""
    meio = M.decompress(1, 1)
    for m, maior in ((0, 832), (1, 831)):
        certos = [e for e in range(-1000, 1001) if M.compress(1, (e + m * meio) % M.Q) == m]
        assert certos == list(range(-832, maior + 1))


def test_binomial_centrada():
    for eta in (1, 2, 3, 8):
        d = F.cbd(eta)
        assert math.isclose(sum(d.values()), 1.0)
        assert math.isclose(sum(x * x * p for x, p in d.items()), eta / 2)


def test_erro_de_compressao_com_10_bits():
    contagem = {c: round(p * M.Q) for c, p in F.erro_de_compressao(10).items()}
    assert contagem == {-2: 128, -1: 1024, 0: 1024, 1: 1024, 2: 129}


# Tabela 1 do FIPS 203 e o que o Kyber_failure.py (pq-crystals/security-estimates, commit 75c2694)
# imprime para os mesmos parâmetros.
ESPERADO = {
    "ML-KEM-512": (-138.8, -139.14),
    "ML-KEM-768": (-164.8, -165.24),
    "ML-KEM-1024": (-174.8, -175.20),
}


@pytest.mark.parametrize("nome", ESPERADO)
def test_tabela_1_e_script_dos_autores(nome):
    p = M.PARAMETROS[nome]
    d = F.distribuicao_do_erro(p)
    fips, script = ESPERADO[nome]
    assert round(math.log2(F.falha_por_mensagem(p, "fips", d)), 1) == fips
    assert round(math.log2(F.falha_por_mensagem(p, "script", d)), 2) == script
    exata = F.falha_por_mensagem(p, "exata", d)
    assert F.falha_por_mensagem(p, "script", d) < exata < F.falha_por_mensagem(p, "fips", d)


def test_brinquedo_previsto_bate_com_o_kpke():
    """k = 1, η = 1, d_u = 5, d_v = 3: a conta prevê uns 2% de coeficientes errados."""
    p = M.Parametros("brinquedo", 1, 1, 1, 5, 3)
    prevista = F.falha_por_coeficiente(p)
    rnd = random.Random(9)
    trocados = total = 0
    for _ in range(300):
        ek, dk = M.kpke_keygen(p, rnd.randbytes(32))
        m = rnd.randbytes(32)
        m2 = M.kpke_decrypt(p, dk, M.kpke_encrypt(p, ek, m, rnd.randbytes(32)))
        trocados += sum(bin(a ^ b).count("1") for a, b in zip(m, m2))
        total += M.N
    assert abs(trocados / total - prevista) < 0.15 * prevista
