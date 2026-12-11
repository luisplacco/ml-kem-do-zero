# Resultados: ML-DSA

Gerado por `experimentos/mldsa.py` (versão 0.4.0, Python 3.14).

## 1. Tamanhos

| Conjunto | chave pública | chave privada | assinatura |
|---|---:|---:|---:|
| ML-DSA-44 | 1.312 B | 2.560 B | 2.420 B |
| ML-DSA-65 | 1.952 B | 4.032 B | 3.309 B |
| ML-DSA-87 | 2.592 B | 4.896 B | 4.627 B |

## 2. O laço de rejeição da assinatura

A assinatura sorteia uma máscara y, calcula a resposta z = y + c·s1 e **joga fora** o
resultado se z (ou o resto r0) sair grande demais, porque aí ele contaria algo sobre a chave
s1. Então sorteia de novo. A Tabela 1 do FIPS 204 dá o número esperado de voltas.

| Conjunto | assinaturas | média de voltas medida | desvio padrão | Tabela 1 do FIPS 204 | maior número de voltas |
|---|---:|---:|---:|---:|---:|
| ML-DSA-44 | 300 | 4,31 | 3,52 | 4,25 | 20 |
| ML-DSA-65 | 300 | 5,10 | 4,73 | 5,10 | 33 |
| ML-DSA-87 | 300 | 3,88 | 3,36 | 3,85 | 20 |

O número de voltas segue (aproximadamente) uma distribuição geométrica: na maioria das vezes
poucas, às vezes muitas. Por isso o tempo de assinar varia de uma mensagem para outra (e não
revela a chave: depende só de y, que é novo a cada volta).

## 3. O que vazaria sem a rejeição

ML-DSA-44, 400 candidatos montados **sem** o laço (só coeficientes em que c·s1 ≠ 0). Como c
sai na própria assinatura, quem soubesse o sinal de c·s1 ganharia equações sobre a chave s1.

| Coeficientes de z = y + c·s1 | o que a assinatura faz | quantos | sinal de z igual ao de c·s1 |
|---|---|---:|---:|
| dentro: \|z\| < γ1 − β | publica | 391.192 | 50,0 % |
| borda, ainda alcançável só por y | rejeita | 259 | 54,1 % |
| além de γ1: y sozinho não chega | rejeita | 13 | 100,0 % |

Dentro da faixa, o sinal de z é cara ou coroa: para qualquer c·s1 possível, cada valor de z
vem de exatamente um y, então z não diz nada sobre a chave. Na borda o viés é pequeno por
coeficiente (cerca de 0,5 + b/(2β), onde b é o coeficiente de c·s1), mas soma: milhares de
assinaturas viram estatística sobre s1. E além de γ1 o sinal sai com certeza. A rejeição corta
as duas coisas (Lyubashevsky, 2009, "Fiat-Shamir with aborts").

## 4. Tempos em Python puro

| Conjunto | gerar chaves | assinar (média) | verificar (média) |
|---|---:|---:|---:|
| ML-DSA-44 | 7 ms | 56 ms | 10 ms |
| ML-DSA-65 | 11 ms | 111 ms | 27 ms |
| ML-DSA-87 | 20 ms | 117 ms | 23 ms |

Tempos de um notebook comum; mudam de máquina para máquina.
