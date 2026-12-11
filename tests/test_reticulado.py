"""LLL conferido com frações exatas, e o ataque ao LWE de brinquedo."""

import math
import random

import pytest

from mlkem import reticulado as R


def test_lll_reduz_e_preserva_o_reticulado():
    rnd = random.Random(7)
    feitos = 0
    while feitos < 25:
        d = rnd.randrange(2, 9)
        B = [[rnd.randrange(-60, 61) for _ in range(d)] for _ in range(d)]
        try:
            L = R.lll(B)
        except ValueError:
            continue  # base sorteada dependente: sorteia outra
        assert R.eh_lll_reduzida(L)
        # Mesmo volume (produto das normas de Gram-Schmidt = det(B)^2) ...
        assert math.prod(R.gram_schmidt_exato(B)[1]) == math.prod(R.gram_schmidt_exato(L)[1])
        feitos += 1


def test_lll_exemplo_classico():
    # Base com vetores longos e quase paralelos; o reticulado é Z^2 (det = 1).
    L = R.lll([[1, 0], [1000, 1]])
    assert sorted(map(sorted, map(lambda v: list(map(abs, v)), L))) == [[0, 1], [0, 1]]


def test_lll_recusa_dependentes():
    with pytest.raises(ValueError):
        R.lll([[1, 2, 3], [2, 4, 6]])


@pytest.mark.parametrize("n", [5, 10, 20])
def test_ataque_acha_o_segredo_em_lwe_pequeno(n):
    A, b, s, e = R.gerar_lwe(n, n, 3329, 2, random.Random(n))
    assert R.atacar(A, b, 3329, 2) == s


def test_o_vetor_curto_existe_na_base_de_ataque():
    # (e, s, 1) é combinação inteira das linhas: confere a construção, sem LLL.
    rnd = random.Random(3)
    A, b, s, e = R.gerar_lwe(6, 8, 97, 2, rnd)
    linhas = R.base_de_ataque(A, b, 97)
    m, n = 8, 6
    k = [(b[i] - sum(A[i][j] * s[j] for j in range(n)) - e[i]) // 97 for i in range(m)]
    alvo = [0] * (m + n + 1)
    coef = [-x for x in k] + s + [1]
    for c, linha in zip(coef, linhas):
        alvo = [x + c * y for x, y in zip(alvo, linha)]
    assert alvo == e + s + [1]


def test_ultima_coordenada_1_nao_basta():
    # Qualquer s' serve para montar um vetor do reticulado com última coordenada 1 que "passa" na
    # conta b - A s' ≡ e' (mod q): por isso o ataque tem de exigir que (e', s') seja curto.
    rnd = random.Random(7)
    A, b, s, e = R.gerar_lwe(6, 8, 97, 2, rnd)
    s_falso = [rnd.randrange(-40, 41) for _ in range(6)]
    e_falso = [(b[i] - sum(A[i][j] * s_falso[j] for j in range(6))) % 97 for i in range(8)]
    e_falso = [x - 97 if x > 48 else x for x in e_falso]
    assert all((b[i] - sum(A[i][j] * s_falso[j] for j in range(6)) - e_falso[i]) % 97 == 0 for i in range(8))
    assert max(map(abs, s_falso + e_falso)) > 2  # passa na conta, mas não é curto


def test_ataque_devolve_none_quando_nao_ha_vetor_curto():
    # b uniforme: não existe (e, s) pequeno, e o ataque não pode inventar um.
    rnd = random.Random(11)
    A, _, _, _ = R.gerar_lwe(6, 6, 3329, 2, rnd)
    b = [rnd.randrange(3329) for _ in range(6)]
    assert R.atacar(A, b, 3329, 2) is None


def test_unimodular_com_primeira_linha():
    import math
    rnd = random.Random(5)
    vistos = 0
    while vistos < 100:
        x = [rnd.randrange(-9, 10) for _ in range(rnd.randrange(2, 8))]
        if math.gcd(*x) != 1:
            continue
        W = R._unimodular_com_primeira_linha(x)
        assert W[0] == x
        assert math.prod(R.gram_schmidt_exato(W)[1]) == 1  # det² = 1
        vistos += 1


def test_bkz_mesmo_reticulado_e_lll_reduzido():
    import math
    rnd = random.Random(8)
    for _ in range(4):
        base = [[rnd.randrange(-50, 51) for _ in range(14)] for _ in range(14)]
        B = R.bkz(base, 6)
        assert math.prod(R.gram_schmidt_exato(B)[1]) == math.prod(R.gram_schmidt_exato(base)[1])
        assert R.eh_lll_reduzida(B)


def test_bkz_com_bloco_cheio_acha_o_menor_vetor():
    # Compara com busca exaustiva nos coeficientes -4..4 sobre a base LLL (se o menor vetor
    # estivesse fora dessa caixa, o BKZ acharia um MENOR e o teste falharia do mesmo jeito).
    import itertools
    rnd = random.Random(9)
    norma2 = lambda v: sum(c * c for c in v)
    for _ in range(4):
        base = [[rnd.randrange(-30, 31) for _ in range(5)] for _ in range(5)]
        L = R.lll(base)
        menor = min(norma2([sum(c * v[i] for c, v in zip(cs, L)) for i in range(5)])
                    for cs in itertools.product(range(-4, 5), repeat=5) if any(cs))
        assert norma2(R.bkz(base, 5)[0]) == menor
