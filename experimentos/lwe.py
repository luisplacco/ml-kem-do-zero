"""Gera docs/resultados-lwe.md. Rode da raiz:  python -m experimentos.lwe  [--n 10 20 30 ...]

Ataque primal (embutimento de Kannan + LLL) a LWE de brinquedo com q = 3329 e eta = 2, como no
ML-KEM, mas sem a estrutura de módulo e com n pequeno. Mede até onde o LLL acha o segredo e quão
"bom" é o vetor que ele acha num reticulado sem segredo plantado (fator de Hermite).
"""

from __future__ import annotations

import argparse
import math
import random
import statistics
import sys
import time
from pathlib import Path

from mlkem import __version__
from mlkem import reticulado as R

RAIZ = Path(__file__).resolve().parent.parent
Q, ETA, SEMENTES = 3329, 2, 3
HERMITE_NS = (10, 20, 30, 40, 50)
N_RUIDO, ETAS_RUIDO = 30, (2, 8, 16, 32, 48, 64, 96, 128, 192)


def dec(x: float, casas: int = 2) -> str:
    return f"{x:,.{casas}f}".replace(",", "X").replace(".", ",").replace("X", ".")


def norma(v) -> float:
    return math.sqrt(sum(x * x for x in v))


def heuristica_gaussiana(d: int, log_det: float) -> float:
    """Tamanho esperado do menor vetor de um reticulado "aleatório" de dimensão d e determinante det."""
    return math.sqrt(d / (2 * math.pi * math.e)) * math.exp(log_det / d)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, nargs="+", default=[5, 10, 15, 20, 25, 30, 35, 40, 45, 50])
    ns = ap.parse_args().n

    ataque = ["| n = m | dimensão | segredo achado | tempo médio do LLL | \\|(e, s, 1)\\| | esperado num reticulado aleatório | razão |",
              "|---:|---:|---:|---:|---:|---:|---:|"]
    hermite = ["| n = m | dimensão d | \\|b1\\| achado | det^(1/d) | fator de Hermite \\|b1\\|/det^(1/d) | raiz d-ésima (δ) |",
               "|---:|---:|---:|---:|---:|---:|"]
    for n in ns:
        d = 2 * n + 1
        log_det = n * math.log(Q)  # det = q^m, m = n
        gh = heuristica_gaussiana(d, log_det)
        acertos, tempos, curtos = 0, [], []
        for semente in range(SEMENTES):
            A, b, s, e = R.gerar_lwe(n, n, Q, ETA, random.Random(1000 * n + semente))
            t0 = time.perf_counter()
            acertos += R.atacar(A, b, Q, ETA) == s
            tempos.append(time.perf_counter() - t0)
            curtos.append(norma(e + s + [1]))
        alvo = statistics.mean(curtos)
        ataque.append(f"| {n} | {d} | {acertos} de {SEMENTES} | {dec(statistics.mean(tempos), 1)} s | "
                      f"{dec(alvo, 1)} | {dec(gh, 1)} | {dec(gh / alvo, 1)} |")

        print(f"n={n}: {acertos}/{SEMENTES} em {statistics.mean(tempos):.0f} s", flush=True)
        if n not in HERMITE_NS:
            continue
        # Mesmo reticulado, mas com b uniforme: não há vetor curto plantado.
        rnd = random.Random(7 + n)
        A, _, _, _ = R.gerar_lwe(n, n, Q, ETA, rnd)
        b = [rnd.randrange(Q) for _ in range(n)]
        b1 = min((norma(v) for v in R.lll(R.base_de_ataque(A, b, Q))))
        raiz_det = math.exp(log_det / d)
        fator = b1 / raiz_det
        hermite.append(f"| {n} | {d} | {dec(b1, 1)} | {dec(raiz_det, 1)} | {dec(fator, 3)} | {dec(fator ** (1 / d), 4)} |")

    ruido = ["| η | \\|(e, s, 1)\\| médio | razão (esperado ÷ segredo) | segredo achado |", "|---:|---:|---:|---:|"]
    n, d = N_RUIDO, 2 * N_RUIDO + 1
    gh = heuristica_gaussiana(d, n * math.log(Q))
    for eta in ETAS_RUIDO:
        acertos, curtos = 0, []
        for semente in range(SEMENTES):
            A, b, s, e = R.gerar_lwe(n, n, Q, eta, random.Random(10_000 * eta + semente))
            acertos += R.atacar(A, b, Q, eta) == s
            curtos.append(norma(e + s + [1]))
        alvo = statistics.mean(curtos)
        ruido.append(f"| {eta} | {dec(alvo, 1)} | {dec(gh / alvo, 2)} | {acertos} de {SEMENTES} |")
        print(f"eta={eta}: {acertos}/{SEMENTES}", flush=True)

    corpo = [
        "# Resultados: LWE de brinquedo contra o LLL",
        "",
        f"Gerado por `experimentos/lwe.py` (versão {__version__}, Python {sys.version_info[0]}.{sys.version_info[1]}).",
        f"q = {Q}, η = {ETA} (binomial centrada, como no ML-KEM), m = n equações, {SEMENTES} sorteios por n.",
        "",
        "Comando desta rodada: `python -m experimentos.lwe --n " + " ".join(map(str, ns)) + "`",
        "",
        "## 1. O ataque",
        "",
        "O segredo vira o vetor (e, s, 1) de um reticulado de dimensão 2n + 1 e determinante q^n. A",
        "coluna \"esperado\" é a heurística gaussiana √(d/(2πe))·det^(1/d): o tamanho típico do menor",
        "vetor de um reticulado aleatório com essa dimensão e esse determinante. A razão diz quantas",
        "vezes o vetor do segredo é menor que isso; quanto maior, mais fácil para o LLL.",
        "",
        *ataque,
        "",
        "## 2. Quão bom é o LLL: fator de Hermite",
        "",
        "O mesmo tipo de reticulado, mas com b sorteado ao acaso (não existe vetor curto plantado). O",
        "fator de Hermite compara o menor vetor que o LLL devolve com det^(1/d); a raiz d-ésima dele",
        "(δ) é a medida usada desde Gama e Nguyen (2008) para comparar algoritmos de redução.",
        "",
        *hermite,
        "",
        "Valores pequenos de d são ruidosos; δ é o número que se compara entre dimensões.",
        "",
        "## 3. Onde o LLL para: mais ruído",
        "",
        f"n = m = {N_RUIDO} fixo (dimensão {2 * N_RUIDO + 1}) e o ruído η crescendo. O reticulado é o mesmo; só o",
        "vetor do segredo fica mais comprido, e a razão cai.",
        "",
        *ruido,
        "",
    ]
    (RAIZ / "docs" / "resultados-lwe.md").write_text("\n".join(corpo), encoding="utf-8", newline="\n")
    print("gravado docs/resultados-lwe.md")


if __name__ == "__main__":
    main()
