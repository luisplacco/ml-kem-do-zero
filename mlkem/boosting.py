"""Quanto a taxa de falha pode subir quando quem cifra escolhe a cifragem (failure boosting).

O capítulo 12 calcula a chance de falha com todo o ruído sorteado. Mas no ML-KEM quem cifra
**conhece** o ruído que usou (r, e1, e2 saem de um hash da mensagem) e conhece a chave pública, logo
conhece u e o arredondamento c_u. Só o ruído da chave (s e e) é que ele não conhece.

Fixado o ruído da cifragem, cada coeficiente do erro vira

    Σ_i e_i·a_i  −  Σ_i s_i·b_i  +  e2_j + c_v

com a = coeficientes de r e b = coeficientes de e1 + c_u **fixos**, e s, e ainda binomiais centrados.
Isso é uma soma de termos independentes com pesos conhecidos: a distribuição sai por convolução, como
no capítulo 12, e dá a chance de falha **condicionada àquela cifragem**. Quem cifra pode portanto
sortear mensagens, calcular essa chance para cada uma e mandar só as piores — a técnica de
D'Anvers et al. (PKC 2019).

O que este módulo serve para medir é o outro lado: quanto essa escolha rende. Os pesos têm valor
máximo (|r_i| ≤ η1 e |e1_i + c_u,i| ≤ η2 + max|c_u|), e `extremo` calcula a chance com todos eles no
máximo — um caso que nenhuma cifragem de verdade alcança, e que serve de referência para o quanto a
busca pode render.
"""

from __future__ import annotations

import math
from collections import Counter
import heapq
from functools import lru_cache

from mlkem import falhas as F
from mlkem import nucleo as M


# A conta condicionada não precisa de 2^-280: as chances que interessam aqui são de 1e-6 para cima,
# e a distribuição é larga (pesos de até η2 + max|c_u|). Com este piso, a massa jogada fora soma bem
# menos de 1e-20 e o custo cai muito, porque convoluir custa o produto das larguras.
PISO = 1e-30


@lru_cache(maxsize=4096)
def _copias_com_peso(eta: int, peso: int, n: int, piso: float) -> tuple[tuple[int, float], ...]:
    """Σ de n cópias de peso·CBD(eta). Em cache: os mesmos (peso, n) repetem muito entre cifragens."""
    escalada = {peso * x: p for x, p in F.cbd(eta).items()}
    return tuple(F.soma_de_copias(escalada, n, piso).items())


def _soma_com_pesos(eta: int, pesos: list[int], piso: float = PISO) -> dict[int, float]:
    """Distribuição de Σ pesos[i]·X_i, X_i independentes binomiais centrados de parâmetro eta.

    Pesos iguais entram juntos: para cada valor de peso, a soma de n cópias sai por quadrados
    sucessivos. Peso 0 não soma nada, e o sinal do peso não muda nada (a CBD é simétrica)."""
    pedacos = [dict(_copias_com_peso(eta, peso, n, piso))
               for peso, n in Counter(abs(w) for w in pesos).items() if peso]
    if not pedacos:
        return {0: 1.0}
    # junta sempre os dois pedaços mais estreitos: convoluir custa |a|·|b|, então o pior é deixar
    # um pedaço largo esperando e convoluí-lo várias vezes
    fila = [(len(d), i, d) for i, d in enumerate(pedacos)]
    heapq.heapify(fila)
    proximo = len(pedacos)
    while len(fila) > 1:
        (_, _, x), (_, _, y) = heapq.heappop(fila), heapq.heappop(fila)
        junto = F.somar(x, y, piso)
        heapq.heappush(fila, (len(junto), proximo, junto))
        proximo += 1
    return fila[0][2]


def distribuicao_condicionada(p: M.Parametros, r: list[int], e1_mais_cu: list[int],
                              e2: list[int] | None = None, piso: float = PISO) -> dict[int, float]:
    """Distribuição do erro de um coeficiente com o ruído da cifragem fixo.

    `r` e `e1_mais_cu` são os k·n coeficientes que multiplicam e e s (a ordem e os sinais não
    importam: cada coeficiente do produto negacíclico usa todos eles uma vez, com algum sinal).
    `e2` entra como histograma, o que dá a média sobre as n posições do coeficiente; c_v continua
    uniforme e independente, a mesma hipótese do capítulo 12."""
    dist = F.somar(_soma_com_pesos(p.eta1, r, piso), _soma_com_pesos(p.eta1, e1_mais_cu, piso), piso)
    soltos = F.cbd(p.eta2) if e2 is None else {v: n / len(e2) for v, n in Counter(e2).items()}
    return F.somar(F.somar(dist, soltos, piso), F.erro_de_compressao(p.dv), piso)


def falha_condicionada(p: M.Parametros, r: list[int], e1_mais_cu: list[int],
                       e2: list[int] | None = None, regra: str = "exata") -> float:
    """Chance de um coeficiente decifrar errado, com o ruído da cifragem fixo.

    Começa com o piso grosso (rápido) e repete com o piso fino se o resultado chegar perto dele, para
    o piso nunca morder a cauda que se quer medir."""
    piso = PISO
    while True:
        chance = F.falha_por_coeficiente(p, regra, distribuicao_condicionada(p, r, e1_mais_cu, e2, piso))
        if chance > 1e6 * piso or piso <= F.PISO:
            return chance
        piso = F.PISO


def extremo(p: M.Parametros, regra: str = "exata") -> float:
    """A chance com todos os pesos no valor máximo: |r_i| = η1 e |e1_i + c_u,i| = η2 + max|c_u|.

    Nenhuma cifragem de verdade chega perto disso (seria preciso que os 2·k·n coeficientes saíssem
    todos no extremo), então serve de referência do quanto a escolha da cifragem pode render.

    Não é um limite **provado**: que a cauda só cresça quando um peso cresce é o que se espera (somar
    um termo simétrico mais espalhado alarga a distribuição), mas as distribuições com peso têm
    buracos no suporte e a demonstração usual não se aplica direto. O que se sabe aqui é empírico: em
    `experimentos/boosting.py`, nenhuma das cifragens sorteadas passou deste valor."""
    maior_cu = max(abs(c) for c in F.erro_de_compressao(p.du))
    kn = p.k * M.N
    return falha_condicionada(p, [p.eta1] * kn, [p.eta2 + maior_cu] * kn, [p.eta2] * M.N, regra)


def ruido_da_cifragem(p: M.Parametros, ek: bytes, r: bytes) -> tuple[list[int], list[int], list[int]]:
    """Os pesos (r, e1 + c_u) e o e2 de uma cifragem, do jeito que quem cifra os vê.

    Repete o que o Algoritmo 14 faz com a semente `r`, e devolve o que determina a chance de falha
    daquela cifragem. Quem cifra consegue calcular tudo isso: só precisa da chave pública."""
    k = p.k
    t_hat = [M.byte_decode(12, ek[384 * i:384 * (i + 1)]) for i in range(k)]
    A = M._matriz(ek[384 * k:384 * k + 32], k)
    n = 0
    y = []
    for _ in range(k):
        y.append(M.sample_poly_cbd(p.eta1, M.PRF(p.eta1, r, n)))
        n += 1
    e1 = []
    for _ in range(k):
        e1.append(M.sample_poly_cbd(p.eta2, M.PRF(p.eta2, r, n)))
        n += 1
    e2 = M.sample_poly_cbd(p.eta2, M.PRF(p.eta2, r, n))
    y_hat = [M.ntt(x) for x in y]
    pesos_r: list[int] = []
    pesos_s: list[int] = []
    for i in range(k):
        u = M.somar(M.ntt_inv(M.produto_escalar([A[j][i] for j in range(k)], y_hat)), e1[i])
        for x, ruido in zip(u, e1[i]):
            cu = (M.decompress(p.du, M.compress(p.du, x)) - x) % M.Q
            if cu > M.Q // 2:
                cu -= M.Q
            pesos_s.append(_centrado(ruido) + cu)
        pesos_r += [_centrado(c) for c in y[i]]
    return pesos_r, pesos_s, [_centrado(c) for c in e2]


def _centrado(x: int) -> int:
    x %= M.Q
    return x - M.Q if x > M.Q // 2 else x


def ganho_da_escolha(chances: list[float], n: int, por: list[float] | None = None) -> float:
    """Chance esperada quando se sorteiam n cifragens e se manda a que parece pior.

    E[valor escolhido] = ∫ q dF(q)^n; com a amostra ordenada, F = i/C, e o i-ésimo pesa
    (i/C)^n − ((i−1)/C)^n. `por` é o critério de escolha, quando não é a própria chance: serve para
    medir quanto se perde escolhendo por um atalho (a soma dos quadrados dos pesos, digamos) em vez
    da chance exata, que custa uma convolução por candidato."""
    ordem = sorted(range(len(chances)), key=lambda i: chances[i] if por is None else por[i])
    c = len(ordem)
    return math.fsum(chances[j] * (((i + 1) / c) ** n - (i / c) ** n) for i, j in enumerate(ordem))


def atalho(r: list[int], e1_mais_cu: list[int]) -> float:
    """A soma dos quadrados dos pesos: a variância do erro, a menos de constantes.

    É o que dá para calcular por cifragem sem convolução nenhuma, e é com um atalho desse tipo que
    uma busca de verdade teria de escolher."""
    return math.fsum(x * x for x in r) + math.fsum(x * x for x in e1_mais_cu)
