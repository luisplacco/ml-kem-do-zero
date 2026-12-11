"""Chance de falha condicionada ao ruído da cifragem (mlkem/boosting.py)."""

import math
import os
import random
import statistics

import pytest

from mlkem import boosting as B
from mlkem import falhas as F
from mlkem import nucleo as M

BRINQUEDO = M.Parametros("brinquedo", 1, 1, 1, 6, 3)


def test_soma_com_pesos_contra_a_conta_direta():
    """Pesos todos iguais a 1 têm de dar a soma de cópias da própria CBD."""
    direto = F.soma_de_copias(F.cbd(2), 7)
    com_pesos = B._soma_com_pesos(2, [1] * 7, F.PISO)
    assert set(direto) == set(com_pesos)
    assert all(math.isclose(direto[x], com_pesos[x], rel_tol=1e-12) for x in direto)


def test_peso_zero_nao_soma_nada():
    assert B._soma_com_pesos(3, [0, 0, 0], F.PISO) == {0: 1.0}
    com = B._soma_com_pesos(3, [0, 2, 0], F.PISO)
    sem = B._soma_com_pesos(3, [2], F.PISO)
    assert com == sem


def test_sinal_do_peso_nao_muda_nada():
    a = B._soma_com_pesos(2, [3, -4, 5], F.PISO)
    b = B._soma_com_pesos(2, [-3, 4, -5], F.PISO)
    assert a == b


def test_chance_cresce_com_o_peso():
    """Peso maior, cauda maior: é o que `extremo` supõe para servir de referência.

    Com os pesos todos pequenos a chance é exatamente 0: o erro não alcança q/4 (256 termos de ±1
    somam no máximo uns 515). As falhas só aparecem quando c_u entra, e é ele que manda no tamanho
    dos pesos."""
    p = BRINQUEDO
    kn = p.k * M.N
    maior_cu = max(abs(c) for c in F.erro_de_compressao(p.du))
    assert B.falha_condicionada(p, [p.eta1] * kn, [p.eta2] * kn, [p.eta2] * M.N) == 0.0
    chances = [B.falha_condicionada(p, [p.eta1] * kn, [peso] * kn, [p.eta2] * M.N)
               for peso in range(maior_cu // 2, p.eta2 + maior_cu + 1, 4)]
    assert chances == sorted(chances)
    assert chances[-1] <= B.extremo(p)


def test_extremo_acima_de_qualquer_cifragem_sorteada():
    p = BRINQUEDO
    ek, _ = M.kpke_keygen(p, os.urandom(32))
    ext = B.extremo(p)
    for _ in range(5):
        assert B.falha_condicionada(p, *B.ruido_da_cifragem(p, ek, os.urandom(32))) < ext


def test_ruido_da_cifragem_bate_com_o_algoritmo_14():
    """Os pesos têm de ser o ruído que o kpke_encrypt usou: e1 + (u' − u), coeficiente a coeficiente."""
    p = BRINQUEDO
    ek, _ = M.kpke_keygen(p, os.urandom(32))
    semente = os.urandom(32)
    r, pesos_s, e2 = B.ruido_da_cifragem(p, ek, semente)
    assert len(r) == len(pesos_s) == p.k * M.N and len(e2) == M.N
    assert all(abs(x) <= p.eta1 for x in r)
    maior_cu = max(abs(c) for c in F.erro_de_compressao(p.du))
    assert all(abs(x) <= p.eta2 + maior_cu for x in pesos_s)
    assert all(abs(x) <= p.eta2 for x in e2)
    # os pesos de r são os coeficientes de y, que o Algoritmo 14 tira do PRF com eta1 e nonce 0
    y = M.sample_poly_cbd(p.eta1, M.PRF(p.eta1, semente, 0))
    assert r == [x - M.Q if x > M.Q // 2 else x for x in y]


def test_ganho_da_escolha():
    chances = [1.0, 2.0, 3.0, 4.0]
    assert math.isclose(B.ganho_da_escolha(chances, 1), 2.5)       # média
    assert B.ganho_da_escolha(chances, 100) > 3.9                  # quase sempre a maior
    # escolhendo pelo critério invertido, pega as piores
    assert B.ganho_da_escolha(chances, 100, [4.0, 3.0, 2.0, 1.0]) < 1.1


def test_piso_grosso_nao_morde_a_cauda():
    """A conta com o piso de boosting tem de dar o mesmo que com o piso fino de falhas."""
    p = BRINQUEDO
    ek, _ = M.kpke_keygen(p, os.urandom(32))
    r, s, e2 = B.ruido_da_cifragem(p, ek, os.urandom(32))
    grosso = F.falha_por_coeficiente(p, "exata", B.distribuicao_condicionada(p, r, s, e2, B.PISO))
    fino = F.falha_por_coeficiente(p, "exata", B.distribuicao_condicionada(p, r, s, e2, F.PISO))
    assert math.isclose(grosso, fino, rel_tol=1e-9)


def test_piso_se_ajusta_quando_a_chance_e_pequena():
    """No ML-KEM de verdade a chance fica em 1e-56, bem abaixo do piso grosso: tem de se ajustar."""
    p = M.ML_KEM_768
    ek, _ = M.kpke_keygen(p, os.urandom(32))
    chance = B.falha_condicionada(p, *B.ruido_da_cifragem(p, ek, os.urandom(32)))
    assert 0 < chance < 1e-40


def test_media_das_condicionadas_perto_da_conta_do_capitulo_12():
    """A média das chances condicionadas é a chance do capítulo 12.

    A convergência é lenta (a distribuição é muito assimétrica: a média vem de poucas cifragens
    fortes), então o teste só exige a mesma ordem de grandeza, com poucas amostras."""
    p = BRINQUEDO
    rnd = random.Random(5)
    ek, _ = M.kpke_keygen(p, rnd.randbytes(32))
    chances = [B.falha_condicionada(p, *B.ruido_da_cifragem(p, ek, rnd.randbytes(32))) for _ in range(12)]
    alvo = F.falha_por_coeficiente(p)
    assert 0.2 * alvo < statistics.fmean(chances) < 5 * alvo


@pytest.mark.skipif(not os.environ.get("BOOSTING_LENTO"), reason="precisa de BOOSTING_LENTO=1")
def test_cifragem_forte_falha_mais_no_kpke_de_verdade():
    """Duas cifragens com chances previstas diferentes têm de falhar em proporções diferentes."""
    p = BRINQUEDO
    rnd = random.Random(11)
    ek, _ = M.kpke_keygen(p, rnd.randbytes(32))
    com_chance = sorted((B.falha_condicionada(p, *B.ruido_da_cifragem(p, ek, s)), s)
                        for s in (rnd.randbytes(32) for _ in range(20)))
    for prevista_na_chave, semente in (com_chance[0], com_chance[-1]):
        previstas, trocados = [], 0
        for _ in range(4000):
            eki, dki = M.kpke_keygen(p, rnd.randbytes(32))
            m = rnd.randbytes(32)
            m2 = M.kpke_decrypt(p, dki, M.kpke_encrypt(p, eki, m, semente))
            trocados += sum(bin(a ^ b).count("1") for a, b in zip(m, m2))
            if len(previstas) < 30:
                previstas.append(B.falha_condicionada(p, *B.ruido_da_cifragem(p, eki, semente)))
        prevista = statistics.fmean(previstas)
        medida = trocados / (4000 * M.N)
        assert abs(medida - prevista) < 0.4 * prevista, (prevista, medida, prevista_na_chave)
