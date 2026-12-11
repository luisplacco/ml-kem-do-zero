# Resultados

Gerado por `experimentos/medir.py` (versão 0.3.0, Python 3.14).
Os tempos são de um notebook comum e mudam de máquina para máquina; as contagens não.

## 1. Tamanhos

| Conjunto | k | chave pública (ek) | chave privada (dk) | texto cifrado (c) | segredo (K) |
|---|---:|---:|---:|---:|---:|
| ML-KEM-512 | 2 | 800 B | 1.632 B | 768 B | 32 B |
| ML-KEM-768 | 3 | 1.184 B | 2.400 B | 1.088 B | 32 B |
| ML-KEM-1024 | 4 | 1.568 B | 3.168 B | 1.568 B | 32 B |

## 2. Multiplicar dois polinômios de grau 255

| Método | multiplicações mod q | tempo em Python puro |
|---|---:|---:|
| Conta da escola, O(n²) | 65.536 | 9,0 ms |
| NTT, O(n log n) | 3.584 | 0,7 ms |

Detalhe da NTT: NTT de a: 896; NTT de b: 896; 128 produtos de grau 1: 640; NTT inversa: 1.152.

A NTT faz **18,3 vezes menos** multiplicações (e, aqui, ficou 12,5 vezes mais rápida).

## 3. Quanto da margem de erro o ruído usa

Na decifragem sobra w = μ + ruído. Cada bit da mensagem vira 0 ou ⌈q/2⌋; enquanto o
ruído ficar abaixo de q/4 = 832, o arredondamento devolve o bit certo.

| Conjunto | encapsulamentos | decifragens certas | maior ruído visto | margem (q/4) | uso da margem |
|---|---:|---:|---:|---:|---:|
| ML-KEM-512 | 100 | 100 | 290 | 832 | 34,9 % |
| ML-KEM-768 | 100 | 100 | 291 | 832 | 35,0 % |
| ML-KEM-1024 | 100 | 100 | 243 | 832 | 29,2 % |

A Tabela 1 do FIPS 203 dá a chance de falha: 2^-138,8 (ML-KEM-512), 2^-164,8 (768) e
2^-174,8 (1024). Por isso nenhuma falha aparece aqui. O que a tabela mostra é a folga: o
ruído real fica bem longe do limite.
