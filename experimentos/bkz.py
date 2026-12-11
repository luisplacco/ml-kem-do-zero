"""Gera docs/resultados-bkz.md. Rode da raiz:  python -m experimentos.bkz

LLL contra BKZ com blocos de 10, 15 e 20, nas MESMAS instâncias da varredura de ruído do
experimentos/lwe.py (n = m = 30, dimensão 61, q = 3329): onde o LLL começa a falhar, até onde o BKZ
vai. E o fator δ de cada um num reticulado sem segredo plantado.
"""

from __future__ import annotations

import math
import random
import statistics
import sys
import time
from pathlib import Path

from mlkem import __version__
from mlkem import reticulado as R

from experimentos.lwe import N_RUIDO, Q, SEMENTES, dec, heuristica_gaussiana, norma

RAIZ = Path(__file__).resolve().parent.parent
ETAS = (96, 128, 192, 224, 256)
BETAS = (None, 10, 15, 20)  # None = só o LLL


def nome(beta: int | None) -> str:
    return "LLL" if beta is None else f"BKZ-{beta}"


def main() -> None:
    n, d = N_RUIDO, 2 * N_RUIDO + 1
    gh = heuristica_gaussiana(d, n * math.log(Q))

    cab = "| η | razão (esperado ÷ segredo) | " + " | ".join(nome(b) for b in BETAS) + " |"
    linhas = [cab, "|---:|---:|" + "---:|" * len(BETAS)]
    tempos = {b: [] for b in BETAS}
    for eta in ETAS:
        instancias = [R.gerar_lwe(n, n, Q, eta, random.Random(10_000 * eta + s)) for s in range(SEMENTES)]
        razao = gh / statistics.mean(norma(e + s + [1]) for _, _, s, e in instancias)
        celulas = []
        for beta in BETAS:
            acertos = 0
            for A, b, s, _ in instancias:
                t0 = time.perf_counter()
                acertos += R.atacar(A, b, Q, eta, beta) == s
                tempos[beta].append(time.perf_counter() - t0)
            celulas.append(f"{acertos} de {SEMENTES}")
            print(f"eta={eta} {nome(beta)}: {acertos}/{SEMENTES} ({sum(tempos[beta][-SEMENTES:]):.0f} s)", flush=True)
        linhas.append(f"| {eta} | {dec(razao, 2)} | " + " | ".join(celulas) + " |")

    # δ de cada algoritmo, no mesmo reticulado sem segredo (b uniforme)
    rnd = random.Random(7 + n)
    A, _, _, _ = R.gerar_lwe(n, n, Q, 2, rnd)
    b = [rnd.randrange(Q) for _ in range(n)]
    base = R.base_de_ataque(A, b, Q)
    raiz_det = math.exp(n * math.log(Q) / d)
    deltas = ["| Algoritmo | \\|b1\\| achado | δ | δ^d | tempo médio por ataque (tabela de cima) |", "|---|---:|---:|---:|---:|"]
    for beta in BETAS:
        reduzida = R.lll(base) if beta is None else R.bkz(base, beta)
        b1 = min(norma(v) for v in reduzida)
        delta = (b1 / raiz_det) ** (1 / d)
        deltas.append(f"| {nome(beta)} | {dec(b1, 1)} | {dec(delta, 4)} | {dec(delta ** d, 2)} | "
                      f"{dec(statistics.mean(tempos[beta]), 1)} s |")
        print(f"delta {nome(beta)}: {delta:.4f}", flush=True)

    corpo = [
        "# Resultados: BKZ contra LLL no LWE de brinquedo",
        "",
        f"Gerado por `experimentos/bkz.py` (versão {__version__}, Python {sys.version_info[0]}.{sys.version_info[1]}).",
        f"n = m = {n} (dimensão {d}), q = {Q}, {SEMENTES} sorteios por η, as mesmas instâncias de `experimentos/lwe.py`.",
        "O BKZ é o de `mlkem/reticulado.py`: enumeração completa em cada bloco, sem poda, até 20 voltas.",
        "Nesta rodada, outro processo (as assinaturas do SLH-DSA) usava um dos 4 núcleos: os tempos são indicativos.",
        "",
        "## 1. Segredo achado",
        "",
        *linhas,
        "",
        "## 2. Quão curto cada um chega: fator δ",
        "",
        "Num reticulado do mesmo tipo, sem segredo plantado. δ menor = vetores mais curtos.",
        "",
        *deltas,
        "",
    ]
    (RAIZ / "docs" / "resultados-bkz.md").write_text("\n".join(corpo), encoding="utf-8", newline="\n")
    print("gravado docs/resultados-bkz.md")


if __name__ == "__main__":
    main()
