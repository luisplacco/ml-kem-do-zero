"""LLL (Lenstra, Lenstra e Lovász, 1982) e um ataque a um LWE de brinquedo.

O LLL recebe uma base de um reticulado (vetores inteiros) e devolve outra base do MESMO
reticulado, com vetores mais curtos e mais perto de perpendiculares. É a ferramenta básica dos
ataques a LWE: se o segredo vira "o vetor mais curto" de um reticulado, achar vetores curtos
é achar o segredo.

Esta é a versão inteira (Cohen, "A Course in Computational Algebraic Number Theory",
Algoritmo 2.6.7): guarda d_i (determinantes de Gram) e λ_ij = d_j · μ_ij, todos inteiros, e
toda divisão é exata. Sem ponto flutuante, sem erro de arredondamento; mais lenta, mas certa.
"""

from __future__ import annotations

import random
from fractions import Fraction


def _arredondar(num: int, den: int) -> int:
    """Inteiro mais próximo de num/den (den > 0), sem passar por float."""
    return (2 * num + den) // (2 * den)


def lll(base: list[list[int]], delta: Fraction = Fraction(99, 100)) -> list[list[int]]:
    """Base LLL-reduzida (parâmetro delta) do reticulado gerado pelas linhas de `base`.

    As linhas têm de ser linearmente independentes. Índices de 1 a n, como no livro.
    """
    n = len(base)
    b = [None] + [list(map(int, v)) for v in base]
    a, c = delta.numerator, delta.denominator
    dot = lambda u, v: sum(x * y for x, y in zip(u, v))
    d = [1] + [0] * n  # d[0] = 1
    lam = [[0] * (n + 1) for _ in range(n + 1)]

    def red(k: int, l: int) -> None:
        if 2 * abs(lam[k][l]) > d[l]:
            q = _arredondar(lam[k][l], d[l])
            b[k] = [x - q * y for x, y in zip(b[k], b[l])]
            lam[k][l] -= q * d[l]
            for i in range(1, l):
                lam[k][i] -= q * lam[l][i]

    def swap(k: int, kmax: int) -> None:
        b[k], b[k - 1] = b[k - 1], b[k]
        for j in range(1, k - 1):
            lam[k][j], lam[k - 1][j] = lam[k - 1][j], lam[k][j]
        L = lam[k][k - 1]
        B = (d[k - 2] * d[k] + L * L) // d[k - 1]
        for i in range(k + 1, kmax + 1):
            t = lam[i][k]
            lam[i][k] = (d[k] * lam[i][k - 1] - L * t) // d[k - 1]
            lam[i][k - 1] = (B * t + L * lam[i][k]) // d[k]
        d[k - 1] = B

    d[1] = dot(b[1], b[1])
    k, kmax = 2, 1
    while k <= n:
        if k > kmax:  # Gram-Schmidt incremental, em inteiros
            kmax = k
            for j in range(1, k + 1):
                u = dot(b[k], b[j])
                for i in range(1, j):
                    u = (d[i] * u - lam[k][i] * lam[j][i]) // d[i - 1]
                if j < k:
                    lam[k][j] = u
                else:
                    if u == 0:
                        raise ValueError("vetores linearmente dependentes")
                    d[k] = u
        while True:
            red(k, k - 1)
            # Condição de Lovász: d_k d_{k-2} >= delta d_{k-1}^2 - λ^2 (multiplicada por c)
            if c * d[k] * d[k - 2] < a * d[k - 1] ** 2 - c * lam[k][k - 1] ** 2:
                swap(k, kmax)
                k = max(2, k - 1)
            else:
                for l in range(k - 2, 0, -1):
                    red(k, l)
                k += 1
                break
    return b[1:]


def gram_schmidt_exato(base: list[list[int]]) -> tuple[list[list[Fraction]], list[Fraction]]:
    """μ e |b*_i|² em frações exatas. Lento; só para os testes conferirem o LLL."""
    estrela: list[list[Fraction]] = []
    mu = [[Fraction(0)] * len(base) for _ in base]
    normas: list[Fraction] = []
    for i, v in enumerate(base):
        w = [Fraction(x) for x in v]
        for j in range(i):
            mu[i][j] = sum(Fraction(x) * y for x, y in zip(v, estrela[j])) / normas[j]
            w = [x - mu[i][j] * y for x, y in zip(w, estrela[j])]
        estrela.append(w)
        normas.append(sum(x * x for x in w))
    return mu, normas


def eh_lll_reduzida(base: list[list[int]], delta: Fraction = Fraction(99, 100)) -> bool:
    mu, normas = gram_schmidt_exato(base)
    tamanho = all(abs(mu[i][j]) <= Fraction(1, 2) for i in range(len(base)) for j in range(i))
    lovasz = all(normas[k] >= (delta - mu[k][k - 1] ** 2) * normas[k - 1] for k in range(1, len(base)))
    return tamanho and lovasz


# ------------------------------------------------------------------ BKZ


def _gso_float(base: list[list[int]]) -> tuple[list[list[float]], list[float]]:
    """μ e |b*_i|² em ponto flutuante. Só GUIA a enumeração: a base devolvida sai sempre do LLL exato."""
    estrela: list[list[float]] = []
    mu = [[0.0] * len(base) for _ in base]
    normas: list[float] = []
    for i, v in enumerate(base):
        w = [float(x) for x in v]
        for j in range(i):
            mu[i][j] = sum(a * b for a, b in zip(v, estrela[j])) / normas[j]
            w = [a - mu[i][j] * b for a, b in zip(w, estrela[j])]
        estrela.append(w)
        normas.append(sum(a * a for a in w))
    return mu, normas


def _enumerar(mu: list[list[float]], normas: list[float], k: int, h: int, raio: float) -> list[int] | None:
    """Vetor mais curto do bloco projetado π_k(b_k, ..., b_{h-1}) com norma² < raio (Schnorr–Euchner).

    Em coordenadas de b*_i, o vetor Σ x_j b_j projetado tem componente x_i + Σ_{j>i} μ_{j,i} x_j.
    Busca em profundidade do último índice para o primeiro, testando primeiro o inteiro mais
    próximo do centro e se afastando para os dois lados, e corta o galho assim que a soma parcial
    passa do melhor achado."""
    n = h - k
    melhor: list = [raio, None]
    x = [0] * n

    def descer(i: int, parcial: float) -> None:
        c = -sum(mu[k + j][k + i] * x[j] for j in range(i + 1, n))
        centro = round(c)
        for passo, inicio in ((1, centro), (-1, centro - 1)):
            xi = inicio
            while True:
                d2 = parcial + normas[k + i] * (xi - c) ** 2
                if d2 >= melhor[0]:
                    break
                x[i] = xi
                if i == 0:
                    if any(x):
                        melhor[0], melhor[1] = d2, list(x)
                else:
                    descer(i - 1, d2)
                xi += passo
        x[i] = 0

    descer(n - 1, 0.0)
    return melhor[1]


def _unimodular_com_primeira_linha(x: list[int]) -> list[list[int]]:
    """Matriz inteira de determinante ±1 cuja 1ª linha é x (mdc(x) = 1).

    Leva x a e_1 com operações de coluna do algoritmo de Euclides estendido e guarda a inversa
    delas: se x·V = e_1, então a 1ª linha de V⁻¹ é x."""
    n = len(x)
    x = list(x)
    W = [[int(i == j) for j in range(n)] for i in range(n)]
    for j in range(1, n):
        if x[j] == 0:
            continue
        a, b = x[0], x[j]
        # euclides estendido: u·a + v·b = g
        r0, r1, u0, u1, v0, v1 = a, b, 1, 0, 0, 1
        while r1:
            q = r0 // r1
            r0, r1, u0, u1, v0, v1 = r1, r0 - q * r1, u1, u0 - q * u1, v1, v0 - q * v1
        g, u, v = r0, u0, v0
        # coluna: [a, b]·[[u, -b/g], [v, a/g]] = [g, 0]; inversa: [[a/g, b/g], [-v, u]] nas linhas 0 e j
        W[0], W[j] = ([(a // g) * p + (b // g) * q_ for p, q_ in zip(W[0], W[j])],
                      [-v * p + u * q_ for p, q_ in zip(W[0], W[j])])
        x[0], x[j] = g, 0
    if x[0] == -1:
        W[0] = [-c for c in W[0]]
    elif x[0] != 1:
        raise ValueError("coeficientes com mdc diferente de 1")
    return W


def bkz(base: list[list[int]], beta: int, delta: Fraction = Fraction(99, 100), voltas_max: int = 20) -> list[list[int]]:
    """BKZ (Schnorr e Euchner, 1994) com blocos de tamanho beta. beta = 2 é praticamente o LLL.

    Em cada posição k acha o vetor mais curto do bloco projetado k..k+beta-1 e, se ele for
    mais curto que b*_k, põe na posição k e roda o LLL exato até o fim do bloco. Para quando uma
    volta inteira não muda nada (ou depois de voltas_max voltas)."""
    b = lll(base, delta)
    d = len(b)
    for _ in range(voltas_max):
        mudou = False
        mu, normas = _gso_float(b)  # só muda quando há inserção
        for k in range(d - 1):
            h = min(k + beta, d)
            x = _enumerar(mu, normas, k, h, 0.99 * normas[k])
            if x is None:
                continue
            W = _unimodular_com_primeira_linha(x)
            bloco = b[k:h]
            novo = [[sum(w * v[c] for w, v in zip(linha, bloco)) for c in range(len(bloco[0]))] for linha in W]
            b = lll(b[:k] + novo, delta) + b[h:]
            mu, normas = _gso_float(b)
            mudou = True
        if not mudou:
            break
    return lll(b, delta)  # as linhas depois do último bloco mexido ainda não foram reduzidas contra ele


# ------------------------------------------------------------------ LWE de brinquedo


def cbd(eta: int, rnd: random.Random) -> int:
    """Um coeficiente da binomial centrada, como no ML-KEM (entre -eta e eta)."""
    return sum(rnd.getrandbits(1) for _ in range(eta)) - sum(rnd.getrandbits(1) for _ in range(eta))


def gerar_lwe(n: int, m: int, q: int, eta: int, rnd: random.Random):
    """b = A s + e (mod q), com A uniforme m x n e s, e pequenos. LWE "puro", sem a estrutura de anel."""
    A = [[rnd.randrange(q) for _ in range(n)] for _ in range(m)]
    s = [cbd(eta, rnd) for _ in range(n)]
    e = [cbd(eta, rnd) for _ in range(m)]
    b = [(sum(A[i][j] * s[j] for j in range(n)) + e[i]) % q for i in range(m)]
    return A, b, s, e


def base_de_ataque(A: list[list[int]], b: list[int], q: int) -> list[list[int]]:
    """Reticulado em que (e, s, 1) é um vetor curto (ataque "primal" com embutimento de Kannan).

    Linhas (dimensão m + n + 1):
      q·e_i              (m linhas)  -> permitem somar múltiplos de q em cada equação
      (-A[:, j], e_j, 0) (n linhas)  -> uma por coordenada do segredo
      (b, 0, 1)          (1 linha)
    1·(b,0,1) + Σ s_j·(-A_j, e_j, 0) + Σ k_i·q·e_i = (b - A s + k q, s, 1) = (e, s, 1).
    """
    m, n = len(A), len(A[0])
    linhas = []
    for i in range(m):
        linhas.append([q if c == i else 0 for c in range(m)] + [0] * n + [0])
    for j in range(n):
        linhas.append([-A[i][j] for i in range(m)] + [1 if c == j else 0 for c in range(n)] + [0])
    linhas.append(list(b) + [0] * n + [1])
    return linhas


def atacar(A: list[list[int]], b: list[int], q: int, eta: int, beta: int | None = None) -> list[int] | None:
    """Roda o LLL (ou o BKZ com blocos de tamanho beta) e procura na base reduzida um vetor
    ±(e, s, 1) com e e s pequenos. Devolve s ou None.

    Cuidado com a "conferência" óbvia: b - A s - e ≡ 0 (mod q) vale para QUALQUER vetor do
    reticulado com última coordenada ±1, porque todos têm a forma (b - A s' + k q, s', 1). Ela não
    prova nada. O que separa o segredo dos outros vetores é ser curto: todas as coordenadas entre
    -eta e eta (eta é público, faz parte dos parâmetros).
    """
    m, n = len(A), len(A[0])
    base = base_de_ataque(A, b, q)
    for v in (lll(base) if beta is None else bkz(base, beta)):
        if abs(v[-1]) == 1 and max(map(abs, v[:-1])) <= eta:
            return [v[-1] * x for x in v[m:m + n]]
    return None
