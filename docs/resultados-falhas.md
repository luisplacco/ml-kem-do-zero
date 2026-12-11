# Resultados: taxa de falha de decifração

Gerado por `experimentos/falhas.py` (versão 0.10.0, Python 3.14).

## 1. ML-KEM

Chance de uma mensagem decifrar errado: 256 vezes a chance de um coeficiente (cota da união). As colunas mudam só onde a fronteira fica: o bit 0 decifra certo com erro de −832 a 832, o bit 1, de −832 a 831.

| Conjunto | \|e\| ≥ 833 (script do Kyber) | exata (média dos dois bits) | \|e\| ≥ 832 | Tabela 1 do FIPS 203 |
|---|---:|---:|---:|---:|
| ML-KEM-512 | 2^−139,14 | 2^−139,04 | 2^−138,77 | 2^−138,8 |
| ML-KEM-768 | 2^−165,24 | 2^−165,12 | 2^−164,81 | 2^−164,8 |
| ML-KEM-1024 | 2^−175,20 | 2^−175,07 | 2^−174,76 | 2^−174,8 |

## 2. A conta posta à prova

K-PKE de verdade (`mlkem/nucleo.py`) com parâmetros de brinquedo, chave e mensagem novas a cada cifragem. O σ binomial supõe os 256 bits de uma cifragem independentes; não são (dividem s, e e r), e o σ medido, tirado da dispersão das contagens por cifragem, é a régua certa.

| k | η1 | η2 | d_u | d_v | prevista por coeficiente | bits decifrados | bits trocados | medida | σ binomial | σ medido | desvio em σ medido |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 1 | 5 | 3 | 2,08e-02 | 512.000 | 11227 | 2,19e-02 | 2,00e-04 | 2,29e-04 | 4,8 |
| 1 | 2 | 2 | 6 | 4 | 8,26e-04 | 5.120.000 | 4370 | 8,54e-04 | 1,27e-05 | 1,33e-05 | 2,1 |
| 1 | 1 | 1 | 6 | 3 | 2,50e-05 | 20.480.000 | 587 | 2,87e-05 | 1,11e-06 | 1,18e-06 | 3,1 |

## 3. Onde a conta erra

A conta supõe o arredondamento de v independente do resto do erro. Não é: v contém s·u, e u' só assume valores numa grade de passo q/2^d_u. Simulando o erro termo a termo, com as duas versões do arredondamento de v (entre parênteses, a contagem de falhas e o σ de Poisson):

| k | η | d_u | d_v | coeficientes simulados | conta | arredondamento de v sorteado à parte | arredondamento de v de verdade | K-PKE medido (seção 2) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 5 | 3 | 768.000 | 2,08e-02 | 2,10e-02 (16157 ± 127) | 2,21e-02 (16976 ± 130) | 2,19e-02 |
| 1 | 2 | 6 | 4 | 768.000 | 8,26e-04 | 8,50e-04 (653 ± 26) | 9,01e-04 (692 ± 26) | 8,54e-04 |
| 1 | 1 | 6 | 3 | 8.192.000 | 2,50e-05 | 2,36e-05 (193 ± 14) | 3,25e-05 (266 ± 16) | 2,87e-05 |

Onde o erro final cai dentro de um passo da grade q/2^d_u, no K-PKE de verdade (em %):

| Parâmetros | | passo q/2^d_u | 0–10% | 10–20% | 20–30% | 30–40% | 40–50% | 50–60% | 60–70% | 70–80% | 80–90% | 90–100% |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| brinquedo k = 1, η = 1, d_u = 5, d_v = 3 | K-PKE medido | 104,03 | 48,3 | 0,1 | 0,0 | 0,0 | 0,0 | 0,0 | 0,0 | 0,0 | 0,1 | 51,6 |
| brinquedo k = 1, η = 1, d_u = 5, d_v = 3 | conta | 104,03 | 10,2 | 9,6 | 10,5 | 9,7 | 10,1 | 10,1 | 9,7 | 10,5 | 9,6 | 10,0 |
| ML-KEM-768 (d_u = 10, d_v = 4) | K-PKE medido | 3,25 | 11,9 | 7,5 | 8,9 | 14,2 | 7,7 | 7,5 | 14,4 | 8,6 | 7,7 | 11,4 |
| ML-KEM-768 (d_u = 10, d_v = 4) | conta | 3,25 | 11,8 | 7,7 | 8,8 | 14,2 | 7,8 | 7,8 | 14,2 | 8,8 | 7,7 | 11,3 |
