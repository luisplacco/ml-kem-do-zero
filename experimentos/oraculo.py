"""Gera docs/resultados-oraculo.md. Rode da raiz:  python -m experimentos.oraculo

1. Quantas consultas o K-PKE sozinho precisa para entregar a chave secreta, nos três conjuntos.
2. O que o ML-KEM faz com os mesmos textos cifrados.
"""

from __future__ import annotations

import math
import os
import sys
import time
from pathlib import Path

from mlkem import __version__
from mlkem import nucleo as M
from mlkem import oraculo as O

RAIZ = Path(__file__).resolve().parent.parent
CONJUNTOS = (M.ML_KEM_512, M.ML_KEM_768, M.ML_KEM_1024)


def dec(x: float, casas: int = 2) -> str:
    return f"{x:,.{casas}f}".replace(",", "_").replace(".", ",").replace("_", ".").replace("-", "−")


def tabela_ataque() -> list[str]:
    linhas = ["| Conjunto | η1 | valores por coeficiente | assinaturas úteis | consultas por polinômio "
              "| mínimo teórico | consultas no total | bits do segredo por consulta | s recuperado |",
              "|---|---:|---:|---:|---:|---:|---:|---:|---|"]
    for p in CONJUNTOS:
        consultas = O.escolher_consultas(p)
        valores = 2 * p.eta1 + 1
        ek, dk = M.kpke_keygen(p, os.urandom(32))
        orc = O.Oraculo(p, dk)
        recuperado = O.recuperar_s(p, orc, consultas)
        certo = recuperado == O.s_da_chave(p, dk)
        por_consulta = p.k * M.N * math.log2(valores) / orc.consultas
        linhas.append(f"| {p.nome} | {p.eta1} | {valores} | {len(O.assinaturas_possiveis(p))} "
                      f"| {len(consultas)} | {math.ceil(math.log2(valores))} | **{orc.consultas}** "
                      f"| {dec(por_consulta, 0)} | {'igual ao da chave' if certo else 'ERRADO'} |")
        print(p.nome, orc.consultas, "consultas", certo, flush=True)
        assert certo
    return linhas


def tabela_reencriptacao() -> list[str]:
    """Os mesmos textos cifrados, agora contra o ML-KEM inteiro."""
    linhas = ["| Conjunto | textos cifrados do ataque | aceitos pelo ML-KEM | devolveram J(z‖c), o segredo falso "
              "| o K-PKE de dentro da mesma chave |",
              "|---|---:|---:|---:|---|"]
    for p in CONJUNTOS:
        consultas = O.escolher_consultas(p)
        ek, dk = M.keygen(p)
        z = dk[768 * p.k + 64:768 * p.k + 96]
        aceitos = falsos = 0
        textos = [O.montar_texto_cifrado(p, i, x, t) for i in range(p.k) for x, t in consultas]
        for c in textos:
            K, aceitou = M.decaps_internal(p, dk, c, detalhe=True)
            aceitos += aceitou
            falsos += K == M.J(z + c)
        # a parte frágil continua lá dentro: quem expuser o kpke_decrypt desta mesma chave entrega s
        orc = O.Oraculo(p, dk[:384 * p.k])
        certo = O.recuperar_s(p, orc, consultas) == O.s_da_chave(p, dk[:384 * p.k])
        linhas.append(f"| {p.nome} | {len(textos)} | **{aceitos}** | {falsos} "
                      f"| entrega s em {orc.consultas} consultas |")
        print(p.nome, "aceitos", aceitos, "falsos", falsos, "kpke entrega", certo, flush=True)
        assert aceitos == 0 and falsos == len(textos) and certo
    return linhas


def main() -> None:
    t0 = time.perf_counter()
    ataque = tabela_ataque()
    reencriptacao = tabela_reencriptacao()
    corpo = [
        "# Resultados: o K-PKE sozinho entrega a chave",
        "",
        f"Gerado por `experimentos/oraculo.py` (versão {__version__}, "
        f"Python {sys.version_info[0]}.{sys.version_info[1]}).",
        "",
        "## 1. O ataque ao K-PKE",
        "",
        "Cada consulta manda um texto cifrado montado à mão e lê os 256 bits que voltam — um por "
        "coeficiente. Como a conta é a mesma em cada posição, uma consulta separa os valores "
        "possíveis de **todos** os 256 coeficientes de um polinômio de uma vez; ⌈log₂(2η+1)⌉ "
        "consultas bem escolhidas dão o polinômio inteiro.",
        "",
        *ataque,
        "",
        "As \"assinaturas úteis\" são quantos comportamentos diferentes uma consulta pode ter, de "
        "2^d_u · 2^d_v pares (x, t) possíveis: 70 no ML-KEM-512. É entre elas que a busca procura o "
        "conjunto mínimo, e nos três conjuntos o mínimo teórico é alcançado.",
        "",
        "## 2. O que o ML-KEM faz com os mesmos textos cifrados",
        "",
        "Nenhum deles é cifragem de mensagem nenhuma, então a recifragem do decapsulamento não "
        "fecha:",
        "",
        *reencriptacao,
        "",
        "A última coluna é o ponto: a peça frágil continua dentro do ML-KEM, intacta. O que protege a "
        "chave não é o K-PKE ter mudado, é a comparação no fim do decapsulamento — e o fato de a "
        "resposta da comparação nunca sair, nem como erro, nem como tempo.",
        "",
        f"(Rodada de {time.perf_counter() - t0:.0f} s.)",
        "",
    ]
    (RAIZ / "docs" / "resultados-oraculo.md").write_text("\n".join(corpo), encoding="utf-8", newline="\n")
    print("gravado docs/resultados-oraculo.md")


if __name__ == "__main__":
    main()
