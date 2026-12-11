"""Gera docs/resultados-tempo.md. Rode da raiz:  python -m experimentos.tempo

Mede (1) o "==" do Python contra hmac.compare_digest quando a diferença está no primeiro
ou no último byte e (2) o decapsulamento inteiro com texto válido e adulterado.
Tempos dependem da máquina e do momento; o que importa é a forma dos números.
"""

from __future__ import annotations

import hmac
import statistics
import sys
import time
import timeit
from pathlib import Path

from mlkem import __version__
from mlkem import nucleo as M

RAIZ = Path(__file__).resolve().parent.parent


def dec(x: float, casas: int = 1) -> str:
    s = f"{x:,.{casas}f}"
    return s.replace(",", "X").replace(".", ",").replace("X", ".")


def ns_por_chamada(f, n: int) -> float:
    """Menor de 5 rodadas (o mínimo tira o ruído de outros programas), em nanossegundos."""
    return min(timeit.repeat(f, number=n, repeat=5)) / n * 1e9


def tabela_comparacao() -> list[str]:
    linhas = [
        "| Tamanho | `==`, diferença no 1º byte | `==`, no último byte | `compare_digest`, 1º byte | `compare_digest`, último |",
        "|---|---:|---:|---:|---:|",
    ]
    for tam, rotulo, n in ((1088, "1.088 B (texto cifrado do ML-KEM-768)", 200_000), (65_536, "64 KiB", 20_000), (1 << 20, "1 MiB", 500)):
        a = bytes(tam)
        ini = b"\x01" + bytes(tam - 1)
        fim = bytes(tam - 1) + b"\x01"
        v = [
            ns_por_chamada(lambda: a == ini, n),
            ns_por_chamada(lambda: a == fim, n),
            ns_por_chamada(lambda: hmac.compare_digest(a, ini), n),
            ns_por_chamada(lambda: hmac.compare_digest(a, fim), n),
        ]
        linhas.append(f"| {rotulo} | " + " | ".join(f"{dec(x)} ns" for x in v) + " |")
    return linhas


def tabela_decaps(rodadas: int = 300) -> list[str]:
    p = M.ML_KEM_768
    ek, dk = M.keygen_internal(p, bytes(32), bytes(range(32)))
    _, c = M.encaps_internal(p, ek, bytes(32))
    ruim = bytes([c[0] ^ 1]) + c[1:]
    tempos: dict[str, list[int]] = {"válido": [], "adulterado (1º byte)": []}
    for _ in range(rodadas):  # alterna os dois para o ruído da máquina cair igual nos dois
        for rotulo, cc in (("válido", c), ("adulterado (1º byte)", ruim)):
            t0 = time.perf_counter_ns()
            M.decaps_internal(p, dk, cc)
            tempos[rotulo].append(time.perf_counter_ns() - t0)
    linhas = [
        "| Texto cifrado | mediana | desvio padrão |",
        "|---|---:|---:|",
    ]
    for rotulo, t in tempos.items():
        linhas.append(f"| {rotulo} | {dec(statistics.median(t) / 1e6, 2)} ms | {dec(statistics.pstdev(t) / 1e6, 2)} ms |")
    return linhas


def main() -> None:
    corpo = [
        "# Resultados: tempo",
        "",
        f"Gerado por `experimentos/tempo.py` (versão {__version__}, Python {sys.version_info[0]}.{sys.version_info[1]}).",
        "Os tempos mudam de máquina para máquina e de uma execução para outra.",
        "",
        "## 1. Comparar dois vetores de bytes do mesmo tamanho",
        "",
        *tabela_comparacao(),
        "",
        "O `==` para no primeiro byte diferente: o tempo revela **onde** está a diferença.",
        "O `compare_digest` olha todos os bytes sempre (é mais lento, mas não muda com a posição).",
        "",
        f"## 2. Decapsulamento inteiro (ML-KEM-768, {300} rodadas de cada)",
        "",
        *tabela_decaps(),
        "",
        "O decapsulamento medido já usa `compare_digest` (v0.3.0). Mesmo com o `==` antigo, uma",
        "diferença de dezenas de nanossegundos sumiria no meio de milissegundos de cálculo e de um",
        "desvio padrão de milissegundos: em Python puro essa medição não enxerga o vazamento.",
        "Isso não torna o vazamento inofensivo em código rápido: o KyberSlash (capítulo 5) explorou",
        "a variação de tempo de uma divisão, em código C, e recuperou a chave inteira.",
        "",
    ]
    (RAIZ / "docs" / "resultados-tempo.md").write_text("\n".join(corpo), encoding="utf-8", newline="\n")
    print("gravado docs/resultados-tempo.md")


if __name__ == "__main__":
    main()
