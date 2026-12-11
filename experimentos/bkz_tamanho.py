"""Gera docs/resultados-bkz-tamanho.md. Rode da raiz:  python -m experimentos.bkz_tamanho

A fronteira por TAMANHO do capítulo 8 (η = 2, n crescendo), agora com BKZ: nas mesmas instâncias de
`experimentos/lwe.py`, roda o LLL e, onde ele falha, o BKZ com blocos crescentes até achar o segredo.
"""

from __future__ import annotations

import random
import sys
import time
from pathlib import Path

from mlkem import __version__
from mlkem import reticulado as R

from experimentos.lwe import ETA, Q, SEMENTES

RAIZ = Path(__file__).resolve().parent.parent
NS = (75, 80)  # 85 e 90 ficaram de fora: cada BKZ-10 nessa faixa leva meia hora ou mais
BETAS = (10, 20)


def rodar() -> list[tuple[int, int, list[str]]]:
    linhas = []
    for n in NS:
        for semente in range(SEMENTES):
            A, b, s, _ = R.gerar_lwe(n, n, Q, ETA, random.Random(1000 * n + semente))
            celulas = []
            achou = False
            for beta in (None, *BETAS):
                if achou:
                    celulas.append("—")
                    continue
                t0 = time.perf_counter()
                achou = R.atacar(A, b, Q, ETA, beta) == s
                celulas.append(f"{'acha' if achou else 'não acha'} ({time.perf_counter() - t0:.0f} s)")
                print(f"n={n} sorteio={semente} {'LLL' if beta is None else f'BKZ-{beta}'}: {celulas[-1]}", flush=True)
            linhas.append((n, semente, celulas))
    return linhas


def do_log(caminho: str) -> list[tuple[int, int, list[str]]]:
    """Remonta as linhas a partir do que `rodar` imprimiu (para uma rodada interrompida)."""
    import re
    por_instancia: dict[tuple[int, int], dict[str, str]] = {}
    for linha in Path(caminho).read_text(encoding="utf-8", errors="replace").splitlines():
        m = re.match(r"n=(\d+) sorteio=(\d+) (LLL|BKZ-\d+): (.*)$", linha)
        if m:
            resultado = m.group(4).replace("n\ufffdo", "não")
            n = int(m.group(1))
            if n in NS:  # o log pode ter n que não estão mais na grade
                por_instancia.setdefault((n, int(m.group(2))), {})[m.group(3)] = resultado
    linhas = []
    for (n, semente), feitos in sorted(por_instancia.items()):
        celulas, achou, parou = [], False, False
        for nome in ("LLL", *(f"BKZ-{beta}" for beta in BETAS)):
            if achou:
                celulas.append("—")
            elif nome in feitos:
                celulas.append(feitos[nome])
                achou = feitos[nome].startswith("acha")
            elif not parou:
                celulas.append("interrompido")  # estava rodando quando a rodada parou
                parou = True
            else:
                celulas.append("não rodou")
        linhas.append((n, semente, celulas))
    return linhas


def gravar(linhas: list[tuple[int, int, list[str]]], nota: str = "") -> None:
    tabela = ["| n = m | dimensão | sorteio | LLL | BKZ-10 | BKZ-20 |", "|---:|---:|---:|---|---|---|"]
    tabela += [f"| {n} | {2 * n + 1} | {semente} | " + " | ".join(c) + " |" for n, semente, c in linhas]
    corpo = [
        "# Resultados: BKZ na fronteira por tamanho",
        "",
        f"Gerado por `experimentos/bkz_tamanho.py` (versão {__version__}, Python {sys.version_info[0]}.{sys.version_info[1]}).",
        f"q = {Q}, η = {ETA}, m = n, as mesmas instâncias de `experimentos/lwe.py`. O BKZ só roda onde o "
        "algoritmo anterior falhou (\"—\" = não precisou).",
        "",
        *tabela,
        "",
    ]
    if nota:
        corpo += [nota, ""]
    (RAIZ / "docs" / "resultados-bkz-tamanho.md").write_text("\n".join(corpo), encoding="utf-8", newline="\n")
    print("gravado docs/resultados-bkz-tamanho.md")


def main() -> None:
    gravar(rodar())


if __name__ == "__main__":
    main()
