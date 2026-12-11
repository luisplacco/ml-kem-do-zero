"""Probabilidade de falha de decifração do ML-KEM, pela distribuição exata do erro.

Ao decifrar, o K-PKE calcula w = v' − s·u'. Com t = A·s + e, u' = Aᵀ·r + e1 + c_u e
v' = t·r + e2 + c_v + ⌈q/2⌋·m, sobra

    w − ⌈q/2⌋·m = e·r − s·(e1 + c_u) + e2 + c_v

em que c_u e c_v são os erros de arredondar u e v na compressão (d_u e d_v bits). Cada coeficiente
desse erro é uma soma de k·n produtos (e·r e s·(e1 + c_u)) mais dois termos soltos. Para um
coeficiente, os produtos são de fato independentes (cada um usa um s_i e um parceiro diferentes).
A hipótese da conta, a mesma do script dos autores do Kyber, é outra: tratar c_u e c_v como
uniformes e independentes do resto do erro. Com ela, a distribuição exata da soma sai por convolução.
O coeficiente decifra errado quando o erro passa de q/4. Ver o capítulo 12 para onde essa hipótese
falha (o arredondamento de v depende de s·u).

Distribuições são dicionários {valor: probabilidade} em ponto flutuante; probabilidades abaixo de
PISO são descartadas (bem abaixo das caudas que interessam, perto de 2^-180).
"""

from __future__ import annotations

import math
from math import comb

from mlkem import nucleo as M

PISO = 1e-280

# Onde o K-PKE erra (conferido em `test_fronteira_da_decifracao`): Compress_1 devolve o bit certo
# para erro de −832 a 832 quando o bit é 0, e de −832 a 831 quando é 1. Por isso há três contas:
# a do script dos autores do Kyber (|e| ≥ 833), a exata (média dos dois bits) e a do FIPS 203,
# conservadora (|e| ≥ 832), que é a que reproduz a Tabela 1.
LIMITE = M.Q // 4  # 832

# math.sumprod existe desde o Python 3.12; antes, o mesmo produto escalar com fsum
_produto_escalar = getattr(math, "sumprod", None) or (lambda a, b: math.fsum(x * y for x, y in zip(a, b)))


def cbd(eta: int) -> dict[int, float]:
    """Binomial centrada: soma de eta bits menos soma de eta bits."""
    return {x: comb(2 * eta, eta + x) / 4 ** eta for x in range(-eta, eta + 1)}


def erro_de_compressao(d: int) -> dict[int, float]:
    """Decompress(Compress(x)) − x, centrado, com x uniforme em Z_q (enumerado nos q valores)."""
    contagem: dict[int, int] = {}
    for x in range(M.Q):
        c = (M.decompress(d, M.compress(d, x)) - x) % M.Q
        if c > M.Q // 2:
            c -= M.Q
        contagem[c] = contagem.get(c, 0) + 1
    return {c: n / M.Q for c, n in contagem.items()}


def _podar(dist: dict[int, float]) -> dict[int, float]:
    return {x: p for x, p in dist.items() if p > PISO}


def somar(a: dict[int, float], b: dict[int, float], piso: float = PISO) -> dict[int, float]:
    """Distribuição de X + Y, X e Y independentes (convolução).

    Cada termo c[k] = Σ a[i]·b[k − i] é um produto escalar entre um pedaço de a e um pedaço de b
    invertido, feito por math.sumprod (em C, com acumulação mais precisa que a soma comum; antes do
    Python 3.12, por math.fsum).

    `piso` descarta valores pequenos: sobe-se o piso quando a conta é mais grossa que 2^-180 e a
    distribuição é larga (ver mlkem/boosting.py), porque o custo é o produto das larguras."""
    a0, b0 = min(a), min(b)
    la, lb = max(a) - a0 + 1, max(b) - b0 + 1
    va = [a.get(a0 + i, 0.0) for i in range(la)]
    vb_inv = [b.get(b0 + i, 0.0) for i in range(lb)][::-1]
    saida = {}
    for k in range(la + lb - 1):
        i0, i1 = max(0, k - lb + 1), min(k, la - 1)
        valor = _produto_escalar(va[i0:i1 + 1], vb_inv[lb - 1 - k + i0:lb - k + i1])
        if valor > piso:
            saida[a0 + b0 + k] = valor
    return saida


def multiplicar(a: dict[int, float], b: dict[int, float]) -> dict[int, float]:
    """Distribuição de X · Y, X e Y independentes."""
    saida: dict[int, float] = {}
    for x, px in a.items():
        for y, py in b.items():
            saida[x * y] = saida.get(x * y, 0.0) + px * py
    return _podar(saida)


def soma_de_copias(dist: dict[int, float], vezes: int, piso: float = PISO) -> dict[int, float]:
    """Distribuição da soma de `vezes` cópias independentes (quadrados sucessivos)."""
    resultado = {0: 1.0}
    potencia = dist
    while vezes:
        if vezes & 1:
            resultado = somar(resultado, potencia, piso)
        vezes >>= 1
        if vezes:
            potencia = somar(potencia, potencia, piso)
    return resultado


def distribuicao_do_erro(p: M.Parametros) -> dict[int, float]:
    kn = p.k * M.N
    er = soma_de_copias(multiplicar(cbd(p.eta1), cbd(p.eta1)), kn)
    s_e1 = soma_de_copias(multiplicar(cbd(p.eta1), somar(cbd(p.eta2), erro_de_compressao(p.du))), kn)
    soltos = somar(cbd(p.eta2), erro_de_compressao(p.dv))
    return somar(somar(er, s_e1), soltos)


def cauda(dist: dict[int, float], limite: int = LIMITE) -> float:
    """P(|X| > limite)."""
    return math.fsum(p for x, p in dist.items() if abs(x) > limite)


def falha_por_coeficiente(p: M.Parametros, regra: str = "exata", dist: dict[int, float] | None = None) -> float:
    """Chance de um coeficiente decifrar errado.

    regra = "script": |e| ≥ 833 (security-estimates do pq-crystals);
            "exata":  média sobre o bit da mensagem: P(|e| ≥ 833) + P(e = 832)/2;
            "fips":   |e| ≥ 832 (reproduz a Tabela 1 do FIPS 203)."""
    d = distribuicao_do_erro(p) if dist is None else dist
    if regra == "script":
        return cauda(d, LIMITE)
    if regra == "fips":
        return cauda(d, LIMITE - 1)
    if regra == "exata":
        return cauda(d, LIMITE) + d.get(LIMITE, 0.0) / 2
    raise ValueError(regra)


def falha_por_mensagem(p: M.Parametros, regra: str = "exata", dist: dict[int, float] | None = None) -> float:
    """Cota da união: no máximo n vezes a chance de um coeficiente."""
    return M.N * falha_por_coeficiente(p, regra, dist)
