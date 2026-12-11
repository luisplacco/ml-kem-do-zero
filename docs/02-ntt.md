# 2. NTT: multiplicar polinômios em O(n log n)

Quase todo o tempo do ML-KEM vai em multiplicar polinômios de grau < 256 no anel
Z_q[X]/(X²⁵⁶ + 1), em que X²⁵⁶ "vale" −1. Pela conta da escola são n² = 65.536
multiplicações.

## A ideia da transformada

É a mesma ideia da FFT, que multiplica polinômios (e números enormes) rápido:

1. **avaliar** os dois polinômios em pontos especiais (as raízes da unidade);
2. multiplicar os valores **ponto a ponto** (barato);
3. **interpolar** de volta.

Os passos 1 e 3 custam O(n log n) com o truque de dividir ao meio (as "borboletas"). A
NTT (*Number-Theoretic Transform*) é a FFT com números inteiros módulo q em vez de números
complexos: tudo é exato, sem arredondamento.

## Por que q = 3.329 e ζ = 17

Para a NTT existir é preciso uma raiz da unidade de ordem certa módulo q. Em q = 3.329,
17 é raiz 256-ésima primitiva: 17²⁵⁶ ≡ 1 e 17¹²⁸ ≡ −1 (teste `test_zeta_eh_raiz_256_primitiva`).
Como 17¹²⁸ ≡ −1, o polinômio X²⁵⁶ + 1 se quebra em fatores menores.

Mas para quebrar X²⁵⁶ + 1 em 256 fatores de grau 1 seria preciso uma raiz de ordem 512,
e 512 não divide q − 1 = 3.328 = 2⁸ · 13. Então a NTT do ML-KEM é **incompleta**: para
em 128 fatores de **grau 2**, X² − γᵢ. Por isso:

- a NTT tem 7 camadas (len = 128, 64, …, 2), não 8: 7 × 128 = **896** multiplicações;
- o produto "ponto a ponto" é na verdade 128 produtos de polinômios de grau 1 módulo
  X² − γᵢ (`BaseCaseMultiply`, Algoritmo 12), com 5 multiplicações cada.

## A conta

| Etapa | Multiplicações |
|---|---:|
| NTT de a | 896 |
| NTT de b | 896 |
| 128 produtos de grau 1 | 640 |
| NTT inversa (+ 256 da escala final por 128⁻¹ = 3.303) | 1.152 |
| **Total** | **3.584** |

Contra 65.536 da conta da escola: **18 vezes menos**. Em Python puro a NTT ficou entre
14 e 15 vezes mais rápida, conforme a execução ([resultados](resultados.md)). E, no ML-KEM de verdade, a vantagem é
maior: a matriz pública `A` já é sorteada direto no "domínio da NTT" (`SampleNTT`), e as
chaves ficam guardadas lá, então muitas transformadas nem precisam ser feitas.

## Como saber que está certo

`tests/test_ntt.py` multiplica polinômios aleatórios das duas formas (NTT e a definição, com
X²⁵⁶ = −1) e exige resultados iguais. É a mesma estratégia do projeto anterior: comparar o
algoritmo rápido com a definição lenta e óbvia.

## O "BitRev7"

Os ζ aparecem na ordem de **bits invertidos** (ζ^BitRev7(i)): o índice i = 1 = 0000001₂ usa
ζ^64 (1000000₂). É a ordem em que a NTT "de dentro para fora" consome as raízes sem precisar
reordenar o vetor. A tabela pronta está no Apêndice A do FIPS 203.
