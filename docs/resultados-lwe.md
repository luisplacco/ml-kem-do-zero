# Resultados: LWE de brinquedo contra o LLL

Gerado por `experimentos/lwe.py` (versão 0.5.0, Python 3.14).
q = 3329, η = 2 (binomial centrada, como no ML-KEM), m = n equações, 3 sorteios por n.

Comando desta rodada: `python -m experimentos.lwe --n 5 10 15 20 25 30 35 40 45 50 55 60 65 70 75 80`

## 1. O ataque

O segredo vira o vetor (e, s, 1) de um reticulado de dimensão 2n + 1 e determinante q^n. A
coluna "esperado" é a heurística gaussiana √(d/(2πe))·det^(1/d): o tamanho típico do menor
vetor de um reticulado aleatório com essa dimensão e esse determinante. A razão diz quantas
vezes o vetor do segredo é menor que isso; quanto maior, mais fácil para o LLL.

| n = m | dimensão | segredo achado | tempo médio do LLL | \|(e, s, 1)\| | esperado num reticulado aleatório | razão |
|---:|---:|---:|---:|---:|---:|---:|
| 5 | 11 | 3 de 3 | 0,0 s | 2,9 | 32,0 | 11,0 |
| 10 | 21 | 3 de 3 | 0,0 s | 4,8 | 52,7 | 10,9 |
| 15 | 31 | 3 de 3 | 0,2 s | 5,6 | 68,2 | 12,2 |
| 20 | 41 | 3 de 3 | 0,5 s | 6,4 | 81,0 | 12,7 |
| 25 | 51 | 3 de 3 | 1,3 s | 6,6 | 92,1 | 13,9 |
| 30 | 61 | 3 de 3 | 3,0 s | 7,3 | 102,0 | 14,0 |
| 35 | 71 | 3 de 3 | 8,2 s | 8,8 | 111,1 | 12,7 |
| 40 | 81 | 3 de 3 | 10,1 s | 8,8 | 119,5 | 13,6 |
| 45 | 91 | 3 de 3 | 16,6 s | 9,8 | 127,4 | 13,0 |
| 50 | 101 | 3 de 3 | 24,8 s | 10,1 | 134,8 | 13,3 |
| 55 | 111 | 3 de 3 | 46,1 s | 10,4 | 141,8 | 13,6 |
| 60 | 121 | 3 de 3 | 54,6 s | 11,3 | 148,5 | 13,2 |
| 65 | 131 | 3 de 3 | 90,0 s | 11,1 | 154,9 | 13,9 |
| 70 | 141 | 3 de 3 | 109,5 s | 12,0 | 161,1 | 13,4 |
| 75 | 151 | 2 de 3 | 91,0 s | 11,9 | 167,0 | 14,0 |
| 80 | 161 | 1 de 3 | 106,8 s | 13,1 | 172,7 | 13,2 |

## 2. Quão bom é o LLL: fator de Hermite

O mesmo tipo de reticulado, mas com b sorteado ao acaso (não existe vetor curto plantado). O
fator de Hermite compara o menor vetor que o LLL devolve com det^(1/d); a raiz d-ésima dele
(δ) é a medida usada desde Gama e Nguyen (2008) para comparar algoritmos de redução.

| n = m | dimensão d | \|b1\| achado | det^(1/d) | fator de Hermite \|b1\|/det^(1/d) | raiz d-ésima (δ) |
|---:|---:|---:|---:|---:|---:|
| 10 | 21 | 61,4 | 47,6 | 1,291 | 1,0122 |
| 20 | 41 | 110,4 | 52,3 | 2,112 | 1,0184 |
| 30 | 61 | 144,9 | 54,0 | 2,683 | 1,0163 |
| 40 | 81 | 213,1 | 54,9 | 3,882 | 1,0169 |
| 50 | 101 | 377,5 | 55,4 | 6,811 | 1,0192 |

Valores pequenos de d são ruidosos; δ é o número que se compara entre dimensões.

## 3. Onde o LLL para: mais ruído

n = m = 30 fixo (dimensão 61) e o ruído η crescendo. O reticulado é o mesmo; só o
vetor do segredo fica mais comprido, e a razão cai.

| η | \|(e, s, 1)\| médio | razão (esperado ÷ segredo) | segredo achado |
|---:|---:|---:|---:|
| 2 | 7,5 | 13,57 | 3 de 3 |
| 8 | 15,1 | 6,76 | 3 de 3 |
| 16 | 23,1 | 4,42 | 3 de 3 |
| 32 | 29,9 | 3,41 | 3 de 3 |
| 48 | 39,4 | 2,59 | 3 de 3 |
| 64 | 44,4 | 2,30 | 3 de 3 |
| 96 | 50,5 | 2,02 | 2 de 3 |
| 128 | 58,8 | 1,73 | 1 de 3 |
| 192 | 82,7 | 1,23 | 0 de 3 |
