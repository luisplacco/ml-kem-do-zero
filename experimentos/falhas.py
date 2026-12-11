"""Gera docs/resultados-falhas.md. Rode da raiz:  python -m experimentos.falhas

1. A taxa de falha do ML-KEM pela distribuição exata do erro, com as três regras de fronteira, contra
   a Tabela 1 do FIPS 203.
2. A conta posta à prova: K-PKE de verdade (o de mlkem/nucleo.py) com parâmetros de brinquedo em que
   as falhas aparecem, contando bits que voltam trocados.
"""

from __future__ import annotations

import math
import os
import random
import statistics
import sys
import time
from pathlib import Path

from mlkem import __version__
from mlkem import falhas as F
from mlkem import nucleo as M

RAIZ = Path(__file__).resolve().parent.parent
TABELA_1 = {"ML-KEM-512": -138.8, "ML-KEM-768": -164.8, "ML-KEM-1024": -174.8}
# (k, η1, η2, d_u, d_v, cifragens)
BRINQUEDOS = ((1, 1, 1, 5, 3, 2000), (1, 2, 2, 6, 4, 20000), (1, 1, 1, 6, 3, 80000))
VOLTAS_SIMULACAO = {(1, 1, 1, 5, 3): 3000, (1, 2, 2, 6, 4): 3000, (1, 1, 1, 6, 3): 32000}  # 200+ falhas em cada
MEDIDAS: dict[tuple, str] = {}  # preenchido pela seção 2


def dec(x: float, casas: int = 2) -> str:
    return f"{x:,.{casas}f}".replace(",", "_").replace(".", ",").replace("_", ".").replace("-", "−")


def cientifico(x: float) -> str:
    return f"{x:.2e}".replace(".", ",")


def tabela_ml_kem() -> list[str]:
    linhas = ["| Conjunto | \\|e\\| ≥ 833 (script do Kyber) | exata (média dos dois bits) | \\|e\\| ≥ 832 | Tabela 1 do FIPS 203 |",
              "|---|---:|---:|---:|---:|"]
    for p in (M.ML_KEM_512, M.ML_KEM_768, M.ML_KEM_1024):
        d = F.distribuicao_do_erro(p)
        bits = [dec(math.log2(F.falha_por_mensagem(p, r, d))) for r in ("script", "exata", "fips")]
        linhas.append(f"| {p.nome} | 2^{bits[0]} | 2^{bits[1]} | 2^{bits[2]} | 2^{dec(TABELA_1[p.nome], 1)} |")
        print(p.nome, bits, flush=True)
    return linhas


def contar_falhas(p: M.Parametros, cifragens: int) -> list[int]:
    """Bits trocados em cada uma de `cifragens` cifragens, cada uma com chave e mensagem novas."""
    contagens = []
    for _ in range(cifragens):
        ek, dk = M.kpke_keygen(p, os.urandom(32))
        m = os.urandom(32)
        m2 = M.kpke_decrypt(p, dk, M.kpke_encrypt(p, ek, m, os.urandom(32)))
        contagens.append(sum(bin(a ^ b).count("1") for a, b in zip(m, m2)))
    return contagens


def tabela_brinquedos() -> list[str]:
    linhas = ["| k | η1 | η2 | d_u | d_v | prevista por coeficiente | bits decifrados | bits trocados | medida "
              "| σ binomial | σ medido | desvio em σ medido |",
              "|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for k, e1, e2, du, dv, cifragens in BRINQUEDOS:
        p = M.Parametros("brinquedo", k, e1, e2, du, dv)
        prevista = F.falha_por_coeficiente(p)
        t0 = time.perf_counter()
        contagens = contar_falhas(p, cifragens)
        trocados, total = sum(contagens), cifragens * M.N
        medida = trocados / total
        sigma_bin = math.sqrt(prevista * (1 - prevista) / total)
        # σ da média a partir da dispersão real das contagens por cifragem (que não são binomiais:
        # os 256 bits de uma cifragem dividem s, e e r)
        sigma = statistics.stdev(contagens) / math.sqrt(cifragens) / M.N
        linhas.append(f"| {k} | {e1} | {e2} | {du} | {dv} | {cientifico(prevista)} | {dec(total, 0)} | {trocados} "
                      f"| {cientifico(medida)} | {cientifico(sigma_bin)} | {cientifico(sigma)} "
                      f"| {dec((medida - prevista) / sigma, 1)} |")
        MEDIDAS[(k, e1, e2, du, dv)] = cientifico(medida)
        print(k, e1, e2, du, dv, prevista, trocados, total, round(time.perf_counter() - t0), "s", flush=True)
    return linhas


def _cbd(rnd: random.Random, eta: int) -> list[int]:
    return [sum(rnd.getrandbits(1) for _ in range(eta)) - sum(rnd.getrandbits(1) for _ in range(eta)) for _ in range(M.N)]


def _mul(a: list[int], b: list[int]) -> list[int]:
    return M.ntt_inv(M.multiply_ntts(M.ntt([x % M.Q for x in a]), M.ntt([x % M.Q for x in b])))


def _centrado(x: int) -> int:
    x %= M.Q
    return x - M.Q if x > M.Q // 2 else x


def _arredondamento(d: int, x: int) -> int:
    return _centrado(M.decompress(d, M.compress(d, x % M.Q)) - x)


def _errou(erro: int, bit: int) -> bool:
    return abs(erro) >= F.LIMITE + 1 or (bit == 1 and erro == F.LIMITE)


def simular(p: M.Parametros, voltas: int, semente: int) -> tuple[float, float]:
    """O erro montado termo a termo, com k = 1 e u uniforme (Aᵀ·r + e1 é uniforme). Duas versões
    do arredondamento de v: sorteado à parte (a hipótese da conta) e o de verdade, de
    v = s·u − s·e1 + e·r + e2 + ⌈q/2⌋·m, que é o que o K-PKE manda quando t = A·s + e."""
    rnd = random.Random(semente)
    independente = real = 0
    for _ in range(voltas):
        s, e, y = (_cbd(rnd, p.eta1) for _ in range(3))
        e1, e2 = _cbd(rnd, p.eta2), _cbd(rnd, p.eta2)
        u = [rnd.randrange(M.Q) for _ in range(M.N)]
        cu = [_arredondamento(p.du, x) for x in u]
        m = [rnd.getrandbits(1) for _ in range(M.N)]
        ey = _mul(e, y)
        base = [_centrado(a - b + c) for a, b, c in zip(ey, _mul(s, [x + c for x, c in zip(e1, cu)]), e2)]
        v = [a + b + 1665 * bit + c for a, b, bit, c in zip(_mul(s, [x - z for x, z in zip(u, e1)]), ey, m, e2)]
        for b0, bit, x in zip(base, m, v):
            independente += _errou(b0 + _arredondamento(p.dv, rnd.randrange(M.Q)), bit)
            real += _errou(b0 + _arredondamento(p.dv, x), bit)
    return independente / (voltas * M.N), real / (voltas * M.N)


def posicao_na_grade(p: M.Parametros, cifragens: int) -> list[float]:
    """Onde o erro final cai dentro de um passo q/2^d_u (10 faixas, em %), no K-PKE de verdade."""
    passo = M.Q / 2 ** p.du
    faixas = [0] * 10
    for _ in range(cifragens):
        ek, dk = M.kpke_keygen(p, os.urandom(32))
        m = os.urandom(32)
        c = M.kpke_encrypt(p, ek, m, os.urandom(32))
        tam_u = 32 * p.du
        u = [[M.decompress(p.du, x) for x in M.byte_decode(p.du, c[tam_u * i:tam_u * (i + 1)])] for i in range(p.k)]
        v = [M.decompress(p.dv, x) for x in M.byte_decode(p.dv, c[tam_u * p.k:])]
        s_hat = [M.byte_decode(12, dk[384 * i:384 * (i + 1)]) for i in range(p.k)]
        w = M.subtrair(v, M.ntt_inv(M.produto_escalar(s_hat, [M.ntt(x) for x in u])))
        for a, b in zip(w, (M.decompress(1, bit) for bit in M.byte_decode(1, m))):
            faixas[min(int(((_centrado(a - b) / passo) % 1) * 10), 9)] += 1
    total = sum(faixas)
    return [100 * f / total for f in faixas]


def tabela_independencia() -> list[str]:
    linhas = ["| k | η | d_u | d_v | coeficientes simulados | conta | arredondamento de v sorteado à parte "
              "| arredondamento de v de verdade | K-PKE medido (seção 2) |",
              "|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for k, e1, e2, du, dv, _ in BRINQUEDOS:
        p = M.Parametros("brinquedo", k, e1, e2, du, dv)
        voltas = VOLTAS_SIMULACAO[(k, e1, e2, du, dv)]
        ind, real = simular(p, voltas, 100 * e1 + du)
        total = voltas * M.N

        def com_contagem(taxa: float) -> str:
            n = round(taxa * total)  # contagem de falhas e σ de Poisson (√n)
            return f"{cientifico(taxa)} ({n} ± {math.sqrt(n):.0f})"

        linhas.append(f"| {k} | {e1} | {du} | {dv} | {dec(total, 0)} | {cientifico(F.falha_por_coeficiente(p))} "
                      f"| {com_contagem(ind)} | {com_contagem(real)} | {MEDIDAS.get((k, e1, e2, du, dv), '—')} |")
        print("simulação", k, e1, du, dv, ind, real, flush=True)
    return linhas


def _faixas_do_modelo(p: M.Parametros) -> list[float]:
    """O mesmo histograma, mas para a distribuição da conta (erro sem acúmulo na grade)."""
    passo = M.Q / 2 ** p.du
    faixas = [0.0] * 10
    for e, prob in F.distribuicao_do_erro(p).items():
        faixas[min(int(((e / passo) % 1) * 10), 9)] += prob
    return [100 * f for f in faixas]


def tabela_grade() -> list[str]:
    linhas = ["| Parâmetros | | passo q/2^d_u | 0–10% | 10–20% | 20–30% | 30–40% | 40–50% | 50–60% | 60–70% "
              "| 70–80% | 80–90% | 90–100% |",
              "|---|---|---:|" + "---:|" * 10]
    for nome, p, cifragens in (("brinquedo k = 1, η = 1, d_u = 5, d_v = 3", M.Parametros("b", 1, 1, 1, 5, 3), 300),
                               ("ML-KEM-768 (d_u = 10, d_v = 4)", M.ML_KEM_768, 60)):
        for origem, faixas in (("K-PKE medido", posicao_na_grade(p, cifragens)), ("conta", _faixas_do_modelo(p))):
            linhas.append(f"| {nome} | {origem} | {dec(M.Q / 2 ** p.du)} | " + " | ".join(dec(f, 1) for f in faixas) + " |")
    return linhas


def main() -> None:
    corpo = [
        "# Resultados: taxa de falha de decifração",
        "",
        f"Gerado por `experimentos/falhas.py` (versão {__version__}, Python {sys.version_info[0]}.{sys.version_info[1]}).",
        "",
        "## 1. ML-KEM",
        "",
        "Chance de uma mensagem decifrar errado: 256 vezes a chance de um coeficiente (cota da união). As "
        "colunas mudam só onde a fronteira fica: o bit 0 decifra certo com erro de −832 a 832, o bit 1, "
        "de −832 a 831.",
        "",
        *tabela_ml_kem(),
        "",
        "## 2. A conta posta à prova",
        "",
        "K-PKE de verdade (`mlkem/nucleo.py`) com parâmetros de brinquedo, chave e mensagem novas a cada "
        "cifragem. O σ binomial supõe os 256 bits de uma cifragem independentes; não são (dividem s, e e r), "
        "e o σ medido, tirado da dispersão das contagens por cifragem, é a régua certa.",
        "",
        *tabela_brinquedos(),
        "",
        "## 3. Onde a conta erra",
        "",
        "A conta supõe o arredondamento de v independente do resto do erro. Não é: v contém s·u, e u' só "
        "assume valores numa grade de passo q/2^d_u. Simulando o erro termo a termo, com as duas versões "
        "do arredondamento de v (entre parênteses, a contagem de falhas e o σ de Poisson):",
        "",
        *tabela_independencia(),
        "",
        "Onde o erro final cai dentro de um passo da grade q/2^d_u, no K-PKE de verdade (em %):",
        "",
        *tabela_grade(),
        "",
    ]
    (RAIZ / "docs" / "resultados-falhas.md").write_text("\n".join(corpo), encoding="utf-8", newline="\n")
    print("gravado docs/resultados-falhas.md")


if __name__ == "__main__":
    main()
