"""Gera docs/resultados-boosting.md. Rode da raiz:  python -m experimentos.boosting

1. Quanto a chance de falha varia de uma cifragem para outra, nos três conjuntos do ML-KEM.
2. O que a escolha da cifragem rende, e o que ela custa.
3. A conta condicionada posta à prova: a mesma cifragem contra muitas chaves, no K-PKE de brinquedo.
"""

from __future__ import annotations

import math
import os
import statistics
import sys
import time
from pathlib import Path

from mlkem import __version__
from mlkem import boosting as B
from mlkem import falhas as F
from mlkem import nucleo as M

RAIZ = Path(__file__).resolve().parent.parent
CANDIDATOS = 400          # cifragens sorteadas por conjunto
NS = (10, 50)             # quantas sortear para escolher uma (bem abaixo de CANDIDATOS)
# Brinquedo da seção 3: d_u e d_v como no ML-KEM de verdade (c_u pequeno, ≤ 2) e ruído grande o
# bastante para as falhas aparecerem. Com c_u pequeno, quem manda na chance é o ruído da cifragem, e
# a escolha da cifragem tem efeito — ao contrário de um brinquedo com d_u = 6, em que c_u (que vem da
# chave, não da cifragem) domina e a escolha quase não muda nada.
BRINQUEDO = M.Parametros("brinquedo", 1, 18, 18, 10, 4)
CHAVES_PREVISAO = 100     # chaves para a média da chance prevista
CHAVES_MEDIDA = 10_000    # chaves para medir


def dec(x: float, casas: int = 2) -> str:
    return f"{x:,.{casas}f}".replace(",", "_").replace(".", ",").replace("_", ".").replace("-", "−")


def cientifico(x: float) -> str:
    return f"{x:.2e}".replace(".", ",").replace("-", "−")


def bits(x: float) -> str:
    return f"2^{dec(math.log2(x), 1)}"


def amostrar(p: M.Parametros, quantos: int) -> list[float]:
    """Chance condicionada de `quantos` cifragens sorteadas, com uma chave pública fixa."""
    ek, _ = M.kpke_keygen(p, os.urandom(32))
    chances = []
    for i in range(quantos):
        chances.append(B.falha_condicionada(p, *B.ruido_da_cifragem(p, ek, os.urandom(32))))
        if (i + 1) % 100 == 0:
            print(f"  {p.nome}: {i + 1}/{quantos}", flush=True)
    return chances


def quantil(ordenadas: list[float], q: float) -> float:
    return ordenadas[min(len(ordenadas) - 1, int(q * len(ordenadas)))]


def secao_1() -> tuple[list[str], dict[str, tuple[float, float]]]:
    linhas = ["| Conjunto | a conta do capítulo 12 | média de log₂ | σ de log₂ | 1% mais fracas | mediana "
              "| 1% mais fortes " + "".join(f"| pior de {n} " for n in NS) + "| todos os pesos no máximo |",
              "|---|---:|---:|---:|---:|---:|---:|" + "---:|" * (len(NS) + 1)]
    resumo = {}
    for p in (M.ML_KEM_512, M.ML_KEM_768, M.ML_KEM_1024):
        chances = amostrar(p, CANDIDATOS)
        ordenadas = sorted(chances)
        logs = [math.log2(q) for q in chances]
        media, sigma = statistics.fmean(logs), statistics.stdev(logs)
        ext = B.extremo(p)
        assert max(chances) < ext, (p.nome, max(chances), ext)
        resumo[p.nome] = (media, sigma)
        linhas.append(f"| {p.nome} | {bits(F.falha_por_coeficiente(p))} | 2^{dec(media, 1)} | {dec(sigma, 2)} "
                      f"| {bits(quantil(ordenadas, 0.01))} | {bits(statistics.median(chances))} "
                      f"| {bits(quantil(ordenadas, 0.99))} "
                      + "".join(f"| {bits(B.ganho_da_escolha(chances, n))} " for n in NS)
                      + f"| {bits(ext)} |")
        print(p.nome, "média", round(media, 1), "σ", round(sigma, 2), "extremo", bits(ext), flush=True)
    return linhas, resumo


ORCAMENTO = 64  # consultas que se concede ao atacante, em bits (2^64 decapsulamentos)


def secao_2(resumo: dict[str, tuple[float, float]]) -> list[str]:
    """A troca da escolha: trabalho local em troca de consultas ao dono da chave.

    Uma coisa que a escolha **não** faz é diminuir o trabalho total. Mandando só as cifragens com
    chance acima de um corte θ, cada cifragem mandada custa 1/α candidatas (α = fração que passa do
    corte) e falha com chance E[q | q ≥ θ]; o total de candidatas por falha é

        (1/α) · 1/E[q | q ≥ θ] = 1/E[q · 1{q ≥ θ}] ≥ 1/E[q]

    isto é, nunca menos do que sem corte nenhum: as candidatas descartadas levam embora a chance que
    tinham. O que a escolha muda é **quem** paga: as candidatas são hasheadas na máquina de quem
    ataca, enquanto cada cifragem mandada é um decapsulamento pedido ao dono da chave. Com um
    orçamento de 2^ORCAMENTO consultas, a pergunta é quanta busca local é preciso para caber nele.

    Com log₂ da chance normal (média μ, desvio σ), a melhor de 2^w cifragens fica perto de
    μ + 1,177·σ·√w, então chegar a uma chance alvo pede w = ((alvo − μ)/(1,177·σ))²."""
    linhas = [f"| Conjunto | mensagens sem busca | chance por mensagem que caberia em 2^{ORCAMENTO} consultas "
              "| busca local por cifragem | trabalho total | o extremo, por mensagem "
              "| a normal daria, de média | a conta do capítulo 12 |",
              "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for nome, (media, sigma) in resumo.items():
        p_ = M.PARAMETROS[nome]
        sem_busca = -math.log2(F.falha_por_mensagem(p_))
        alvo = -ORCAMENTO - math.log2(M.N)  # por coeficiente
        w = ((alvo - media) / (1.177 * sigma)) ** 2
        # aferição da hipótese: numa lognormal, log2 da média é μ + σ²·ln2/2. Se isso der MAIS que a
        # conta do capítulo 12 (que é a média de verdade), a cauda de cima da normal é mais gorda que
        # a real, e então o w da coluna anterior está subestimado — a busca seria ainda mais cara.
        media_pela_normal = media + sigma ** 2 * math.log(2) / 2
        linhas.append(f"| {nome} | 2^{dec(sem_busca, 1)} | 2^−{ORCAMENTO} | 2^{dec(w, 0)} "
                      f"| 2^{dec(ORCAMENTO + w, 0)} | {bits(M.N * B.extremo(p_))} "
                      f"| 2^{dec(media_pela_normal, 1)} | {bits(F.falha_por_coeficiente(p_))} |")
    return linhas


def secao_3() -> list[str]:
    """Três cifragens (fraca, típica, forte) medidas contra muitas chaves.

    A chance condicionada depende da chave pública (c_u vem de u), então ela é recalculada para
    várias chaves e entra na média; é essa média que a medida tem de bater."""
    ek, _ = M.kpke_keygen(BRINQUEDO, os.urandom(32))
    com_chance = sorted((B.falha_condicionada(BRINQUEDO, *B.ruido_da_cifragem(BRINQUEDO, ek, s)), s)
                        for s in (os.urandom(32) for _ in range(30)))
    escolhidas = [("mais fraca", com_chance[0][1]), ("típica", com_chance[len(com_chance) // 2][1]),
                  ("mais forte", com_chance[-1][1])]
    linhas = ["| Cifragem | prevista (média sobre as chaves) | erro da média | bits decifrados "
              "| bits trocados | medida | desvio em σ |",
              "|---|---:|---:|---:|---:|---:|---:|"]
    for nome, semente in escolhidas:
        previstas = []
        for _ in range(CHAVES_PREVISAO):
            eki, _ = M.kpke_keygen(BRINQUEDO, os.urandom(32))
            previstas.append(B.falha_condicionada(BRINQUEDO, *B.ruido_da_cifragem(BRINQUEDO, eki, semente)))
        prevista = statistics.fmean(previstas)
        erro_previsao = statistics.stdev(previstas) / math.sqrt(CHAVES_PREVISAO)
        trocados = 0
        for _ in range(CHAVES_MEDIDA):
            eki, dki = M.kpke_keygen(BRINQUEDO, os.urandom(32))
            m = os.urandom(32)
            m2 = M.kpke_decrypt(BRINQUEDO, dki, M.kpke_encrypt(BRINQUEDO, eki, m, semente))
            trocados += sum(bin(a ^ b).count("1") for a, b in zip(m, m2))
        total = CHAVES_MEDIDA * M.N
        medida = trocados / total
        # σ da comparação: a contagem (Poisson) e a média prevista, as duas
        sigma = math.hypot(math.sqrt(max(trocados, 1)) / total, erro_previsao)
        linhas.append(f"| {nome} | {cientifico(prevista)} | ± {dec(100 * erro_previsao / prevista, 1)}% "
                      f"| {dec(total, 0)} | {trocados} | {cientifico(medida)} "
                      f"| {dec((medida - prevista) / sigma, 1)} |")
        print(nome, prevista, trocados, total, flush=True)
    return linhas


def main() -> None:
    t0 = time.perf_counter()
    tabela_1, resumo = secao_1()
    tabela_2 = secao_2(resumo)
    tabela_3 = secao_3()
    corpo = [
        "# Resultados: escolher a cifragem que falha mais",
        "",
        f"Gerado por `experimentos/boosting.py` (versão {__version__}, "
        f"Python {sys.version_info[0]}.{sys.version_info[1]}).",
        "",
        "## 1. Quanto varia de uma cifragem para outra",
        "",
        f"Chance de **um coeficiente** decifrar errado, condicionada ao ruído da cifragem: "
        f"{CANDIDATOS} cifragens sorteadas por conjunto, uma chave pública por conjunto. \"Pior de n\" "
        "é o valor esperado quando se sorteiam n cifragens e se manda a de maior chance (a amostra "
        f"tem {CANDIDATOS} cifragens, então n muito maior que isso não dá para estimar assim).",
        "",
        *tabela_1,
        "",
        "A conta do capítulo 12 é a **média das chances**, e ela cai perto do 1% mais forte da amostra: "
        "a cifragem típica fica muito abaixo. Quase toda a chance de falha do ML-KEM vem de uma fração "
        "minúscula das cifragens — é disso que a escolha tenta se aproveitar.",
        "",
        "## 2. O que a escolha rende e o que custa",
        "",
        "A escolha **não** diminui o trabalho total: as candidatas descartadas levam embora a chance "
        "que tinham, e o número de candidatas por falha, 1/E[q·1{q ≥ θ}], nunca fica abaixo de 1/E[q]. "
        "O que ela muda é quem paga. As candidatas são hasheadas na máquina de quem ataca; cada "
        "cifragem mandada é um decapsulamento pedido ao dono da chave, e é esse o recurso escasso. "
        f"Então a pergunta é: para caber em 2^{ORCAMENTO} consultas, quanta busca local é preciso?",
        "",
        "Extrapolação, não medida: supondo log₂ da chance normal (a amostra não desmente, mas "
        f"{CANDIDATOS} cifragens não enxergam a cauda), a melhor de 2^w cifragens fica perto de "
        "μ + 1,177·σ·√w.",
        "",
        *tabela_2,
        "",
        "As duas últimas colunas aferem a hipótese da normal. Numa lognormal, log₂ da média é "
        "μ + σ²·ln2/2; essa coluna dá **mais** que a conta do capítulo 12, que é a média de verdade, "
        "então a cauda de cima da normal é mais gorda que a real e a busca da coluna anterior está "
        "subestimada: na prática ela custaria ainda mais.",
        "",
        "Mesmo a referência extrema — todos os 2·k·n pesos no máximo, que nenhuma cifragem de verdade "
        "alcança — ainda precisaria de milhões de consultas no ML-KEM-768. A fronteira da falha de "
        "decifração não é a escolha da cifragem: é a distância entre o ruído e q/4.",
        "",
        "## 3. A conta condicionada posta à prova",
        "",
        f"A mesma cifragem (a mesma semente de ruído) contra {dec(CHAVES_MEDIDA, 0)} chaves novas, no "
        f"K-PKE de brinquedo k = {BRINQUEDO.k}, η = {BRINQUEDO.eta1}, d_u = {BRINQUEDO.du}, "
        f"d_v = {BRINQUEDO.dv} — d_u e d_v como no ML-KEM de verdade, para c_u ficar pequeno, e ruído "
        "grande para as falhas aparecerem. Três cifragens de 30 sorteadas: a de menor chance, a do "
        "meio e a de maior. A chance condicionada é uma probabilidade sobre o ruído da **chave**, "
        "então medi-la é repetir a mesma cifragem em muitas chaves.",
        "",
        *tabela_3,
        "",
        f"(Rodada de {time.perf_counter() - t0:.0f} s, com outros processos usando a CPU; os números "
        "não dependem disso.)",
        "",
    ]
    (RAIZ / "docs" / "resultados-boosting.md").write_text("\n".join(corpo), encoding="utf-8", newline="\n")
    print("gravado docs/resultados-boosting.md")


if __name__ == "__main__":
    main()
