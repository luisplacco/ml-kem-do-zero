# Resultados: tempo

Gerado por `experimentos/tempo.py` (versão 0.3.0, Python 3.14).
Os tempos mudam de máquina para máquina e de uma execução para outra.

## 1. Comparar dois vetores de bytes do mesmo tamanho

| Tamanho | `==`, diferença no 1º byte | `==`, no último byte | `compare_digest`, 1º byte | `compare_digest`, último |
|---|---:|---:|---:|---:|
| 1.088 B (texto cifrado do ML-KEM-768) | 43,7 ns | 83,0 ns | 671,3 ns | 674,1 ns |
| 64 KiB | 43,8 ns | 2.443,7 ns | 36.308,4 ns | 36.072,9 ns |
| 1 MiB | 43,2 ns | 53.407,4 ns | 567.280,0 ns | 567.229,6 ns |

O `==` para no primeiro byte diferente: o tempo revela **onde** está a diferença.
O `compare_digest` olha todos os bytes sempre (é mais lento, mas não muda com a posição).

## 2. Decapsulamento inteiro (ML-KEM-768, 300 rodadas de cada)

| Texto cifrado | mediana | desvio padrão |
|---|---:|---:|
| válido | 12,32 ms | 6,83 ms |
| adulterado (1º byte) | 12,29 ms | 5,92 ms |

O decapsulamento medido já usa `compare_digest` (v0.3.0). Mesmo com o `==` antigo, uma
diferença de dezenas de nanossegundos sumiria no meio de milissegundos de cálculo e de um
desvio padrão de milissegundos: em Python puro essa medição não enxerga o vazamento.
Isso não torna o vazamento inofensivo em código rápido: o KyberSlash (capítulo 5) explorou
a variação de tempo de uma divisão, em código C, e recuperou a chave inteira.
