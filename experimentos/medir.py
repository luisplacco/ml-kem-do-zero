"""Gera docs/resultados.md. Rode da raiz:  python -m experimentos.medir

Sementes fixas para os sorteios; os tempos variam de máquina para máquina.
"""

from __future__ import annotations

import random
import sys
import time
from pathlib import Path

from mlkem import __version__
from mlkem import nucleo as M
from mlkem.complexidade import contar_multiplicacoes_ntt, multiplicar_escola, multiplicar_ntt

RAIZ = Path(__file__).resolve().parent.parent


def mil(x: int) -> str:
    return f"{x:,}".replace(",", ".")


def dec(x: float, casas: int = 1) -> str:
    return f"{x:.{casas}f}".replace(".", ",")


def tabela_tamanhos() -> list[str]:
    linhas = [
        "| Conjunto | k | chave pública (ek) | chave privada (dk) | texto cifrado (c) | segredo (K) |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for p in M.PARAMETROS.values():
        ek, dk = M.keygen_internal(p, bytes(32), bytes(32))
        K, c = M.encaps_internal(p, ek, bytes(32))
        linhas.append(f"| {p.nome} | {p.k} | {mil(len(ek))} B | {mil(len(dk))} B | {mil(len(c))} B | {len(K)} B |")
    return linhas


def tabela_multiplicacao() -> list[str]:
    rnd = random.Random(1)
    a = [rnd.randrange(M.Q) for _ in range(M.N)]
    b = [rnd.randrange(M.Q) for _ in range(M.N)]
    cont = [0]
    t0 = time.perf_counter()
    r1 = multiplicar_escola(a, b, cont)
    t_escola = time.perf_counter() - t0
    t0 = time.perf_counter()
    for _ in range(10):
        r2 = multiplicar_ntt(a, b)
    t_ntt = (time.perf_counter() - t0) / 10
    assert r1 == r2
    ntt = contar_multiplicacoes_ntt()
    linhas = [
        "| Método | multiplicações mod q | tempo em Python puro |",
        "|---|---:|---:|",
        f"| Conta da escola, O(n²) | {mil(cont[0])} | {dec(t_escola * 1000)} ms |",
        f"| NTT, O(n log n) | {mil(sum(ntt.values()))} | {dec(t_ntt * 1000)} ms |",
        "",
        "Detalhe da NTT: " + "; ".join(f"{k}: {mil(v)}" for k, v in ntt.items()) + ".",
        "",
        f"A NTT faz **{dec(cont[0] / sum(ntt.values()))} vezes menos** multiplicações "
        f"(e, aqui, ficou {dec(t_escola / t_ntt)} vezes mais rápida).",
    ]
    return linhas


def ruido_na_decifragem(p: M.Parametros, tentativas: int, rnd: random.Random) -> tuple[int, int]:
    """Maior |w - μ| visto (o "ruído" que sobra na decifragem) e quantas decifragens deram certo."""
    maior, certas = 0, 0
    for _ in range(tentativas):
        d, z, m = (bytes(rnd.randrange(256) for _ in range(32)) for _ in range(3))
        ek, dk = M.keygen_internal(p, d, z)
        K, c = M.encaps_internal(p, ek, m)
        certas += M.decaps_internal(p, dk, c) == K
        # Refaz o miolo do Alg. 15 para olhar o polinômio w antes de arredondar.
        _, r = M.G(m + M.H(ek))
        mu = [M.decompress(1, bit) for bit in M.byte_decode(1, m)]
        tam_u = 32 * p.du
        u = [[M.decompress(p.du, x) for x in M.byte_decode(p.du, c[tam_u * i:tam_u * (i + 1)])] for i in range(p.k)]
        v = [M.decompress(p.dv, x) for x in M.byte_decode(p.dv, c[tam_u * p.k:])]
        s_hat = [M.byte_decode(12, dk[384 * i:384 * (i + 1)]) for i in range(p.k)]
        w = M.subtrair(v, M.ntt_inv(M.produto_escalar(s_hat, [M.ntt(x) for x in u])))
        for wi, mi in zip(w, mu):
            e = (wi - mi) % M.Q
            e = e - M.Q if e > M.Q // 2 else e
            maior = max(maior, abs(e))
    return maior, certas


def tabela_ruido() -> list[str]:
    rnd = random.Random(2026)
    limite = M.Q // 4  # acima disso o bit sai trocado
    linhas = [
        "| Conjunto | encapsulamentos | decifragens certas | maior ruído visto | margem (q/4) | uso da margem |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for p in M.PARAMETROS.values():
        n = 100
        maior, certas = ruido_na_decifragem(p, n, rnd)
        linhas.append(
            f"| {p.nome} | {n} | {certas} | {maior} | {limite} | {dec(100 * maior / limite)} % |"
        )
    return linhas


def main() -> None:
    corpo = [
        "# Resultados",
        "",
        f"Gerado por `experimentos/medir.py` (versão {__version__}, Python {sys.version_info[0]}.{sys.version_info[1]}).",
        "Os tempos são de um notebook comum e mudam de máquina para máquina; as contagens não.",
        "",
        "## 1. Tamanhos",
        "",
        *tabela_tamanhos(),
        "",
        "## 2. Multiplicar dois polinômios de grau 255",
        "",
        *tabela_multiplicacao(),
        "",
        "## 3. Quanto da margem de erro o ruído usa",
        "",
        "Na decifragem sobra w = μ + ruído. Cada bit da mensagem vira 0 ou ⌈q/2⌋; enquanto o",
        "ruído ficar abaixo de q/4 = 832, o arredondamento devolve o bit certo.",
        "",
        *tabela_ruido(),
        "",
        "A Tabela 1 do FIPS 203 dá a chance de falha: 2^-138,8 (ML-KEM-512), 2^-164,8 (768) e",
        "2^-174,8 (1024). Por isso nenhuma falha aparece aqui. O que a tabela mostra é a folga: o",
        "ruído real fica bem longe do limite.",
        "",
    ]
    (RAIZ / "docs" / "resultados.md").write_text("\n".join(corpo), encoding="utf-8", newline="\n")
    print("gravado docs/resultados.md")


if __name__ == "__main__":
    main()
