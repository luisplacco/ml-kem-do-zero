# Resultados: BKZ contra LLL no LWE de brinquedo

Gerado por `experimentos/bkz.py` (versão 0.8.0, Python 3.14).
n = m = 30 (dimensão 61), q = 3329, 3 sorteios por η, as mesmas instâncias de `experimentos/lwe.py`.
O BKZ é o de `mlkem/reticulado.py`: enumeração completa em cada bloco, sem poda, até 20 voltas.
Nesta rodada, outro processo (as assinaturas do SLH-DSA) usava um dos 4 núcleos: os tempos são indicativos.

## 1. Segredo achado

| η | razão (esperado ÷ segredo) | LLL | BKZ-10 | BKZ-15 | BKZ-20 |
|---:|---:|---:|---:|---:|---:|
| 96 | 2,02 | 2 de 3 | 3 de 3 | 3 de 3 | 3 de 3 |
| 128 | 1,73 | 1 de 3 | 3 de 3 | 3 de 3 | 3 de 3 |
| 192 | 1,23 | 0 de 3 | 1 de 3 | 1 de 3 | 3 de 3 |
| 224 | 1,27 | 0 de 3 | 0 de 3 | 1 de 3 | 2 de 3 |
| 256 | 1,17 | 0 de 3 | 0 de 3 | 1 de 3 | 1 de 3 |

## 2. Quão curto cada um chega: fator δ

Num reticulado do mesmo tipo, sem segredo plantado. δ menor = vetores mais curtos.

| Algoritmo | \|b1\| achado | δ | δ^d | tempo médio por ataque (tabela de cima) |
|---|---:|---:|---:|---:|
| LLL | 144,9 | 1,0163 | 2,68 | 3,3 s |
| BKZ-10 | 119,3 | 1,0131 | 2,21 | 22,0 s |
| BKZ-15 | 123,9 | 1,0137 | 2,29 | 29,0 s |
| BKZ-20 | 112,5 | 1,0121 | 2,08 | 35,3 s |
