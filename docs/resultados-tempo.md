# Resultados: tempo

Gerado por `experimentos/tempo.py` (versão 0.4.0, Python 3.14).
Os tempos mudam de máquina para máquina e de uma execução para outra.

## 1. Comparar dois vetores de bytes do mesmo tamanho

| Tamanho | `==`, diferença no 1º byte | `==`, no último byte | `compare_digest`, 1º byte | `compare_digest`, último |
|---|---:|---:|---:|---:|
| 1.088 B (texto cifrado do ML-KEM-768) | 46,1 ns | 84,5 ns | 660,7 ns | 663,4 ns |
| 64 KiB | 47,4 ns | 2.433,3 ns | 35.664,1 ns | 35.801,5 ns |
| 1 MiB | 46,0 ns | 53.310,6 ns | 572.523,0 ns | 568.658,6 ns |

O `==` para no primeiro byte diferente: o tempo revela **onde** está a diferença.
O `compare_digest` olha todos os bytes sempre (é mais lento, mas não muda com a posição).

## 2. Decapsulamento inteiro (ML-KEM-768, 300 rodadas de cada)

| Texto cifrado | mediana | desvio padrão |
|---|---:|---:|
| válido | 12,17 ms | 11,54 ms |
| adulterado (1º byte) | 12,12 ms | 13,80 ms |

O decapsulamento medido já usa `compare_digest` (v0.3.0). Mesmo com o `==` antigo, uma
diferença de dezenas de nanossegundos sumiria no meio de milissegundos de cálculo e de um
desvio padrão de milissegundos: em Python puro essa medição não enxerga o vazamento.
Isso não torna o vazamento inofensivo em código rápido: o KyberSlash (capítulo 5) explorou
a variação de tempo de uma divisão, em código C, e recuperou a chave inteira.
