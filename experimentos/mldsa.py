"""Gera docs/resultados-mldsa.md. Rode da raiz:  python -m experimentos.mldsa

Tamanhos, voltas do laço de rejeição (contra a Tabela 1 do FIPS 204) e tempos em Python puro.
"""

from __future__ import annotations

import os
import random
import statistics
import sys
import time
from pathlib import Path

from mlkem import __version__
from mlkem import mldsa as D

RAIZ = Path(__file__).resolve().parent.parent
REPETICOES_DA_TABELA_1 = {"ML-DSA-44": 4.25, "ML-DSA-65": 5.1, "ML-DSA-87": 3.85}
ASSINATURAS = 300
CANDIDATOS = 2000


def dec(x: float, casas: int = 2) -> str:
    return f"{x:,.{casas}f}".replace(",", "X").replace(".", ",").replace("X", ".")


def mil(x: int) -> str:
    return f"{x:,}".replace(",", ".")


def vazamento_sem_rejeicao(p: D.Parametros, tentativas: int, rnd: random.Random) -> dict[str, dict[str, float]]:
    """Monta candidatos z = y + c·s1 SEM o laço de rejeição e compara o sinal de cada coeficiente
    de z com o sinal do coeficiente b de c·s1 (que depende da chave), em três faixas: dentro (o que
    a assinatura publica), borda (gamma1 - beta <= |z| <= gamma1) e além (z fora do alcance de y).

    Para cada b, y é uniforme em [-gamma1+1, gamma1], então a chance exata de o sinal bater, dado
    que z caiu na faixa, sai de contar os y: dentro, 1/2; na borda, (beta+1)/(2·beta+1-|b|);
    além, 1. A previsão da faixa é a média dessa chance nos coeficientes que caíram nela."""
    _, sk = D.keygen_internal(rnd.randbytes(32), p)
    s1 = D.sk_decode(sk, p)[3]
    s1_hat = [D.ntt(x) for x in s1]
    faixas = {f: {"n": 0, "bate": 0, "soma_b": 0, "previsto": 0.0} for f in ("dentro", "borda", "alem")}
    for _ in range(tentativas):
        y = D.expand_mask(rnd.randbytes(64), 0, p)
        c_hat = D.ntt(D.sample_in_ball(rnd.randbytes(p.lam // 4), p))
        for yi, si in zip(y, s1_hat):
            cs1 = [D.mod_pm(x, D.Q) for x in D.ntt_inv([a * b % D.Q for a, b in zip(c_hat, si)])]
            for a, b in zip(yi, cs1):
                z = a + b
                if b == 0 or z == 0:
                    continue
                if z > p.gamma1 or z < -p.gamma1 + 1:
                    f, chance = "alem", 1.0
                elif abs(z) >= p.gamma1 - p.beta:
                    f, chance = "borda", (p.beta + 1) / (2 * p.beta + 1 - abs(b))
                else:
                    f, chance = "dentro", 0.5
                faixas[f]["n"] += 1
                faixas[f]["bate"] += (z > 0) == (b > 0)
                faixas[f]["soma_b"] += abs(b)
                faixas[f]["previsto"] += chance
    return faixas

def main() -> None:
    rnd = random.Random(2026)
    linhas_tam = ["| Conjunto | chave pública | chave privada | assinatura |", "|---|---:|---:|---:|"]
    linhas_rep = [
        f"| Conjunto | assinaturas | média de voltas medida | desvio padrão | Tabela 1 do FIPS 204 | maior número de voltas |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    linhas_t = ["| Conjunto | gerar chaves | assinar (média) | verificar (média) |", "|---|---:|---:|---:|"]
    for p in D.PARAMETROS.values():
        t0 = time.perf_counter()
        pk, sk = D.keygen_internal(rnd.randbytes(32), p)
        t_kg = time.perf_counter() - t0
        linhas_tam.append(f"| {p.nome} | {mil(len(pk))} B | {mil(len(sk))} B | {mil(D.tamanho_assinatura(p))} B |")
        voltas: list[int] = []
        t_sign = t_ver = 0.0
        for i in range(ASSINATURAS):
            msg = rnd.randbytes(32)
            t0 = time.perf_counter()
            sig = D.sign_internal(sk, D.mensagem_formatada(msg, b""), rnd.randbytes(32), p, contador=voltas)
            t_sign += time.perf_counter() - t0
            if i < 30:
                t0 = time.perf_counter()
                assert D.verify(pk, msg, sig, b"", p)
                t_ver += time.perf_counter() - t0
        linhas_rep.append(
            f"| {p.nome} | {ASSINATURAS} | {dec(statistics.mean(voltas))} | {dec(statistics.stdev(voltas))} | "
            f"{dec(REPETICOES_DA_TABELA_1[p.nome])} | {max(voltas)} |"
        )
        linhas_t.append(f"| {p.nome} | {dec(t_kg * 1000, 0)} ms | {dec(t_sign / ASSINATURAS * 1000, 0)} ms | "
                        f"{dec(t_ver / 30 * 1000, 0)} ms |")
    vaz = vazamento_sem_rejeicao(D.ML_DSA_44, CANDIDATOS, rnd)

    def linha(f: str, rotulo: str, acao: str) -> str:
        v = vaz[f]
        if not v["n"]:
            return f"| {rotulo} | {acao} | 0 | — | — | — |"
        return (f"| {rotulo} | {acao} | {mil(v['n'])} | {dec(v['soma_b'] / v['n'], 1)} | "
                f"{dec(100 * v['bate'] / v['n'], 1)} % | {dec(100 * v['previsto'] / v['n'], 1)} % |")

    linhas_vaz = [
        "| Coeficientes de z = y + c·s1 | a assinatura | quantos | \\|b\\| médio | sinal igual: medido | previsto |",
        "|---|---|---:|---:|---:|---:|",
        linha("dentro", "dentro: \\|z\\| < γ1 − β", "publica"),
        linha("borda", "borda: γ1 − β ≤ \\|z\\| ≤ γ1", "rejeita"),
        linha("alem", "além: y sozinho não chega", "rejeita"),
    ]
    corpo = [
        "# Resultados: ML-DSA",
        "",
        f"Gerado por `experimentos/mldsa.py` (versão {__version__}, Python {sys.version_info[0]}.{sys.version_info[1]}).",
        "",
        "## 1. Tamanhos",
        "",
        *linhas_tam,
        "",
        "## 2. O laço de rejeição da assinatura",
        "",
        "A assinatura sorteia uma máscara y, calcula a resposta z = y + c·s1 e **joga fora** o",
        "resultado se z (ou o resto r0) sair grande demais, porque aí ele contaria algo sobre a chave",
        "s1. Então sorteia de novo. A Tabela 1 do FIPS 204 dá o número esperado de voltas.",
        "",
        *linhas_rep,
        "",
        "O número de voltas segue (aproximadamente) uma distribuição geométrica: na maioria das vezes",
        "poucas, às vezes muitas. Por isso o tempo de assinar varia de uma mensagem para outra (e não",
        "revela a chave: depende só de y, que é novo a cada volta).",
        "",
        "## 3. O que vazaria sem a rejeição",
        "",
        f"ML-DSA-44, {mil(CANDIDATOS)} candidatos montados **sem** o laço (só coeficientes em que b, o coeficiente de c·s1, ≠ 0). Como c",
        "sai na própria assinatura, quem soubesse o sinal de c·s1 ganharia equações sobre a chave s1.",
        "",
        *linhas_vaz,
        "",
        "A previsão sai de contar os y possíveis para cada b (y é uniforme em [−γ1 + 1, γ1]). Com b > 0:",
        "",
        "- **dentro**, cada valor de z vem de exatamente um y, dos dois lados: chance 1/2, qualquer que",
        "  seja b. O que a assinatura publica não diz nada sobre c·s1;",
        "- **na borda**, há β + 1 valores de y que caem do lado de cima e só β − b do lado de baixo:",
        "  chance (β + 1)/(2β + 1 − b), um viés pequeno por coeficiente, mas que soma de assinatura em",
        "  assinatura;",
        "- **além de γ1** só se chega com b do mesmo sinal: o sinal sai com certeza.",
        "",
        "Borda e além juntas dão (β + 1 + b)/(2β + 1) ≈ 0,5 + b/(2β). A rejeição corta as duas",
        "(Lyubashevsky, 2009, \"Fiat-Shamir with aborts\").",
        "",
        "## 4. Tempos em Python puro",
        "",
        *linhas_t,
        "",
        "Tempos de um notebook comum; mudam de máquina para máquina.",
        "",
    ]
    (RAIZ / "docs" / "resultados-mldsa.md").write_text("\n".join(corpo), encoding="utf-8", newline="\n")
    print("gravado docs/resultados-mldsa.md")


if __name__ == "__main__":
    main()
