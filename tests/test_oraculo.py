"""O K-PKE sozinho entrega o segredo; o ML-KEM, com a reencriptação, não (mlkem/oraculo.py)."""

import math
import random

import pytest

from mlkem import nucleo as M
from mlkem import oraculo as O


def test_valores_da_grade():
    """O que a descompressão produz, que é o que dá para pôr num texto cifrado."""
    g = O.valores_da_grade(4)
    assert len(g) == 16 and g[0] == 0 and g[4] == 832
    assert g == sorted(g)
    # e todo valor da grade volta para o mesmo índice ao ser comprimido
    assert [M.compress(4, v) for v in g] == list(range(16))


def test_bit_de_bate_com_a_fronteira_do_capitulo_12():
    """Compress₁ devolve 0 de −832 a 832 e 1 no resto (a fronteira medida no capítulo 12)."""
    assert [e for e in range(-1200, 1201) if O.bit_de(e) == 0] == list(range(-832, 833))


def test_assinatura_de_uma_consulta_conhecida():
    """x = 1.248, t = 832 marca −1 e +2, que não é um intervalo: a conta é mod q."""
    assert O.assinatura(2, 1248, 832) == (0, 1, 0, 0, 1)


@pytest.mark.parametrize("nome", ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"])
def test_consultas_minimas_separam_todos_os_valores(nome):
    p = M.PARAMETROS[nome]
    consultas = O.escolher_consultas(p)
    quantos = 2 * p.eta1 + 1
    assert len(consultas) == math.ceil(math.log2(quantos))  # o mínimo teórico é alcançado
    assinaturas = [O.assinatura(p.eta1, x, t) for x, t in consultas]
    assert len(O._grupos(assinaturas, quantos)) == quantos
    # as consultas usam só valores que cabem num texto cifrado
    assert all(x in O.valores_da_grade(p.du) and t in O.valores_da_grade(p.dv) for x, t in consultas)


def test_texto_cifrado_montado_tem_o_tamanho_certo_e_o_u_esperado():
    p = M.ML_KEM_768
    c = O.montar_texto_cifrado(p, 1, 419, 832)
    assert len(c) == 32 * (p.du * p.k + p.dv)
    tam_u = 32 * p.du
    u = [[M.decompress(p.du, y) for y in M.byte_decode(p.du, c[tam_u * i:tam_u * (i + 1)])] for i in range(p.k)]
    assert u[0] == [0] * M.N and u[2] == [0] * M.N
    assert u[1] == [419] + [0] * (M.N - 1)
    v = [M.decompress(p.dv, y) for y in M.byte_decode(p.dv, c[tam_u * p.k:])]
    assert v == [832] * M.N


@pytest.mark.parametrize("nome", ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"])
def test_kpke_entrega_o_segredo(nome):
    """3k consultas de decifração e o segredo sai inteiro, igual ao da chave."""
    p = M.PARAMETROS[nome]
    rnd = random.Random(len(nome))
    _, dk = M.kpke_keygen(p, rnd.randbytes(32))
    orc = O.Oraculo(p, dk)
    assert O.recuperar_s(p, orc, O.escolher_consultas(p)) == O.s_da_chave(p, dk)
    assert orc.consultas == 3 * p.k


def test_s_da_chave_bate_com_a_ntt():
    """s_da_chave desfaz a NTT: ntt(s) tem de voltar ao ŝ guardado na chave."""
    p = M.ML_KEM_512
    _, dk = M.kpke_keygen(p, random.Random(3).randbytes(32))
    s = O.s_da_chave(p, dk)
    assert all(abs(c) <= p.eta1 for poly in s for c in poly)
    s_hat = [M.byte_decode(12, dk[384 * i:384 * (i + 1)]) for i in range(p.k)]
    assert [M.ntt([c % M.Q for c in poly]) for poly in s] == s_hat


@pytest.mark.parametrize("nome", ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"])
def test_ml_kem_recusa_todos_os_textos_do_ataque(nome):
    """A reencriptação não fecha em nenhum: todos devolvem J(z‖c), e nada do segredo vaza."""
    p = M.PARAMETROS[nome]
    ek, dk = M.keygen(p)
    z = dk[768 * p.k + 64:768 * p.k + 96]
    for i in range(p.k):
        for x, t in O.escolher_consultas(p):
            c = O.montar_texto_cifrado(p, i, x, t)
            K, aceitou = M.decaps_internal(p, dk, c, detalhe=True)
            assert not aceitou
            assert K == M.J(z + c)
            assert M.decaps(p, dk, c) == K  # a interface pública devolve o mesmo, sem erro


def test_a_peca_fragil_continua_dentro_da_chave_de_ml_kem():
    """O K-PKE embutido numa chave de ML-KEM entrega s do mesmo jeito, se alguém o expuser."""
    p = M.ML_KEM_768
    ek, dk = M.keygen(p)
    dk_pke = dk[:384 * p.k]
    orc = O.Oraculo(p, dk_pke)
    assert O.recuperar_s(p, orc, O.escolher_consultas(p)) == O.s_da_chave(p, dk_pke)
