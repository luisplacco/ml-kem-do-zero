# Resultados: BKZ na fronteira por tamanho

Gerado por `experimentos/bkz_tamanho.py` (versão 0.10.0, Python 3.14).
q = 3329, η = 2, m = n, as mesmas instâncias de `experimentos/lwe.py`. O BKZ só roda onde o algoritmo anterior falhou ("—" = não precisou).

| n = m | dimensão | sorteio | LLL | BKZ-10 | BKZ-20 |
|---:|---:|---:|---|---|---|
| 75 | 151 | 0 | não acha (91 s) | acha (1691 s) | — |
| 75 | 151 | 1 | acha (118 s) | — | — |
| 75 | 151 | 2 | acha (112 s) | — | — |
| 80 | 161 | 0 | não acha (131 s) | acha (2593 s) | — |
| 80 | 161 | 1 | acha (121 s) | — | — |
| 80 | 161 | 2 | não acha (102 s) | acha (3352 s) | — |

n = 85 e n = 90 ficaram de fora: cada BKZ-10 nessa faixa passa de meia hora, e a rodada já levou mais de 3 h. Os tempos foram medidos com outros processos usando a CPU (os experimentos das falhas e da escolha da cifragem), então servem de ordem de grandeza, não de comparação fina; o que o algoritmo acha ou não acha não depende disso.
