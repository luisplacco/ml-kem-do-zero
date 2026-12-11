"""Gera docs/resultados-slhdsa.md. Rode da raiz:  python -m experimentos.slhdsa

1. Tamanho, tempo e número de chamadas de hash de cada conjunto de parâmetros.
2. Por que WOTS+ é de uma vez só: com r mensagens assinadas pela mesma chave, que fração de
   mensagens novas dá para assinar sem a chave (e uma assinatura forjada de fato, conferida).
3. Por que o FORS aguenta reuso: a conta da chance de falsificar quando a mesma chave FORS assinou
   r resumos, e a média sobre as folhas com 2^64 assinaturas por chave (o limite do FIPS 205).
"""

from __future__ import annotations

import math
import random
import sys
import time
from pathlib import Path

from mlkem import __version__
from mlkem import slhdsa as S

RAIZ = Path(__file__).resolve().parent.parent
TENTATIVAS_WOTS = 100_000
ASSINATURAS_POR_CHAVE = 64  # log2: o FIPS 205 dimensiona para até 2^64 assinaturas por chave


def dec(x: float, casas: int = 1) -> str:
    return f"{x:,.{casas}f}".replace(",", "_").replace(".", ",").replace("_", ".")


class _Contador:
    """Conta as chamadas de F, H/T e PRF (as que andam na árvore) durante um bloco de código."""

    def __enter__(self):
        self.total = 0
        self._originais = {nome: getattr(S._Funcoes, nome) for nome in ("F", "H", "T", "PRF")}
        for nome, funcao in self._originais.items():
            def contada(eu, *args, _f=funcao):
                self.total += 1
                return _f(eu, *args)
            setattr(S._Funcoes, nome, contada)
        return self

    def __exit__(self, *_):
        for nome, funcao in self._originais.items():
            setattr(S._Funcoes, nome, funcao)


def tabela_custos() -> list[str]:
    linhas = ["| Conjunto | categoria | chave pública | assinatura | hashes ao assinar | hashes ao verificar "
              "| gerar chaves | assinar | verificar |",
              "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    rnd = random.Random(205)
    for nome, p in S.PARAMETROS.items():
        sementes = [rnd.randbytes(p.n) for _ in range(3)]
        t0 = time.perf_counter()
        sk, pk = S.keygen_internal(*sementes, p)
        t1 = time.perf_counter()
        with _Contador() as c_ass:
            sig = S.sign_internal(b"mensagem", sk, None, p)
        t2 = time.perf_counter()
        with _Contador() as c_ver:
            ok = S.verify_internal(b"mensagem", sig, pk, p)
        t3 = time.perf_counter()
        assert ok and len(sig) == p.tamanho_assinatura
        # tempos medidos fora do contador seriam iguais; os de dentro incluem o custo de contar
        t_ass = _tempo(lambda: S.sign_internal(b"mensagem", sk, None, p))
        t_ver = _tempo(lambda: S.verify_internal(b"mensagem", sig, pk, p))
        linhas.append(f"| {nome} | {p.categoria} | {p.tamanho_pk} B | {dec(p.tamanho_assinatura, 0)} B "
                      f"| {dec(c_ass.total, 0)} | {dec(c_ver.total, 0)} | {dec(t1 - t0, 2)} s "
                      f"| {dec(t_ass, 2)} s | {dec(t_ver * 1000, 0)} ms |")
        print(nome, round(t_ass, 2), "s", flush=True)
    return linhas


def _tempo(funcao) -> float:
    t = time.perf_counter()
    funcao()
    return time.perf_counter() - t


def forjar_wots() -> list[str]:
    p = S.PARAMETROS["SLH-DSA-SHAKE-128f"]
    linhas = ["| mensagens já assinadas com a mesma chave | mensagens novas que dá para assinar sem a chave "
              "| fração | uma forjada confere? |",
              "|---:|---:|---:|---|"]
    # Uma chave só, que vai assinando mais mensagens; os alvos sorteados são os mesmos para todo r,
    # então a contagem só cresce (cada assinatura nova só pode baixar o mínimo de alguma cadeia).
    rnd = random.Random(1000)
    f = S._Funcoes(p, rnd.randbytes(p.n))
    sk_seed = rnd.randbytes(p.n)
    adrs = bytearray(32)
    pk = S.wots_pkgen(f, sk_seed, bytearray(adrs))
    todas = [rnd.randbytes(p.n) for _ in range(6)]
    alvos = [rnd.randbytes(p.n) for _ in range(TENTATIVAS_WOTS)]
    for r in range(1, 7):
        vistos = todas[:r]
        assinaturas = [S.wots_sign(f, m, sk_seed, bytearray(adrs)) for m in vistos]
        digitos_vistos = [S.digitos_wots(p, m) for m in vistos]
        menor = []
        for i in range(p.len):
            d, j = min((dv[i], j) for j, dv in enumerate(digitos_vistos))
            menor.append((d, assinaturas[j][i * p.n:(i + 1) * p.n]))
        acertos, exemplo = 0, None
        for alvo in alvos:
            dig = S.digitos_wots(p, alvo)
            if all(d >= m for d, (m, _) in zip(dig, menor)) and alvo not in vistos:
                acertos += 1
                exemplo = exemplo or (alvo, dig)
        conferida = "—"
        if exemplo:
            alvo, dig = exemplo
            forjada = bytearray()
            for i, (d, (m, valor)) in enumerate(zip(dig, menor)):
                a = bytearray(adrs)
                S.set_chain(a, i)
                forjada += S.chain(f, valor, m, d - m, a)
            conferida = "sim" if S.wots_pk_from_sig(f, bytes(forjada), alvo, bytearray(adrs)) == pk else "NÃO"
        linhas.append(f"| {r} | {acertos} de {dec(TENTATIVAS_WOTS, 0)} | {f"{acertos / TENTATIVAS_WOTS:.1e}".replace(".", ",")} | {conferida} |")
        print("wots", r, acertos, conferida, flush=True)
    return linhas


def _log2_chance_fors(p: S.Parametros, r: int) -> float:
    """log2 da chance de um resumo sorteado cair, em todas as k árvores, numa folha já revelada,
    quando a mesma chave FORS assinou r resumos aleatórios: (1 − (1 − 1/t)^r)^k, t = 2^a.
    Média exata: as k árvores são independentes."""
    t = 1 << p.a
    return p.k * math.log2(-math.expm1(r * math.log1p(-1 / t)))


def _log2_media_sobre_folhas(p: S.Parametros) -> float:
    """Com 2^64 assinaturas espalhadas por 2^h folhas, quantas caem na mesma folha segue
    aproximadamente uma Poisson de média λ = 2^(64−h). Soma a chance acima ponderada por isso."""
    lam = 2.0 ** (ASSINATURAS_POR_CHAVE - p.h)
    termos = []
    for r in range(1, 200):
        log2_poisson = (-lam + r * math.log(lam) - math.lgamma(r + 1)) / math.log(2)
        termos.append(log2_poisson + _log2_chance_fors(p, r))
    maior = max(termos)
    return maior + math.log2(sum(2.0 ** (x - maior) for x in termos))


def tabela_fors() -> list[str]:
    linhas = ["| Conjunto | t = 2^a | k | r = 1 | r = 2 | r = 4 | r = 8 | média de assinaturas por folha "
              "| bits, média sobre as folhas | alvo da categoria (bits) |",
              "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"]
    alvo = {1: 128, 3: 192, 5: 256}
    for nome, p in S.PARAMETROS.items():
        if not nome.startswith("SLH-DSA-SHAKE"):
            continue  # a conta só depende de a, k e h, iguais nas duas famílias
        bits = [f"{dec(-_log2_chance_fors(p, r), 0)}" for r in (1, 2, 4, 8)]
        linhas.append(f"| {nome[-4:]} | {1 << p.a} | {p.k} | " + " | ".join(bits)
                      + f" | {dec(2.0 ** (ASSINATURAS_POR_CHAVE - p.h), 2)} | {dec(-_log2_media_sobre_folhas(p), 1)} "
                      f"| {alvo[p.categoria]} |")
    return linhas


def main() -> None:
    corpo = [
        "# Resultados: SLH-DSA",
        "",
        f"Gerado por `experimentos/slhdsa.py` (versão {__version__}, Python {sys.version_info[0]}.{sys.version_info[1]}).",
        "",
        "## 1. Tamanho e custo",
        "",
        "Uma rodada de cada; o tempo é Python puro e varia de uma máquina para outra. \"Hashes\" conta as "
        "chamadas de F, H, T e PRF (as que andam nas árvores e cadeias), não o hash da mensagem.",
        "",
        *tabela_custos(),
        "",
        "## 2. WOTS+ reaproveitado",
        "",
        f"SLH-DSA-SHAKE-128f (n = 16, 35 cadeias). Uma chave só, assinando uma mensagem a mais a cada linha; os mesmos {dec(TENTATIVAS_WOTS, 0)} alvos sorteados em todas as linhas.",
        "",
        *forjar_wots(),
        "",
        "## 3. FORS reaproveitado (conta, não medida)",
        "",
        "Bits = −log2 da chance de um resumo sorteado cair só em folhas já reveladas, com a mesma chave "
        "FORS tendo assinado r resumos. A coluna \"média sobre as folhas\" pondera pela quantidade de "
        "assinaturas que cai em cada folha quando a chave assina 2^64 mensagens.",
        "",
        *tabela_fors(),
        "",
    ]
    (RAIZ / "docs" / "resultados-slhdsa.md").write_text("\n".join(corpo), encoding="utf-8", newline="\n")
    print("gravado docs/resultados-slhdsa.md")


if __name__ == "__main__":
    main()
