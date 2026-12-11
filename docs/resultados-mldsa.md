# Resultados: ML-DSA

Gerado por `experimentos/mldsa.py` (versão 0.5.0, Python 3.14).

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

ML-DSA-44, 2.000 candidatos montados **sem** o laço (só coeficientes em que b, o coeficiente de c·s1, ≠ 0). Como c
sai na própria assinatura, quem soubesse o sinal de c·s1 ganharia equações sobre a chave s1.

| Coeficientes de z = y + c·s1 | a assinatura | quantos | \|b\| médio | sinal igual: medido | previsto |
|---|---|---:|---:|---:|---:|
| dentro: \|z\| < γ1 − β | publica | 1.955.849 | 7,5 | 50,0 % | 50,0 % |
| borda: γ1 − β ≤ \|z\| ≤ γ1 | rejeita | 1.188 | 7,2 | 51,9 % | 52,8 % |
| além: y sozinho não chega | rejeita | 66 | 11,2 | 100,0 % | 100,0 % |

A previsão sai de contar os y possíveis para cada b (y é uniforme em [−γ1 + 1, γ1]). Com b > 0:

- **dentro**, cada valor de z vem de exatamente um y, dos dois lados: chance 1/2, qualquer que
  seja b. O que a assinatura publica não diz nada sobre c·s1;
- **na borda**, há β + 1 valores de y que caem do lado de cima e só β − b do lado de baixo:
  chance (β + 1)/(2β + 1 − b), um viés pequeno por coeficiente, mas que soma de assinatura em
  assinatura;
- **além de γ1** só se chega com b do mesmo sinal: o sinal sai com certeza.

Borda e além juntas dão (β + 1 + b)/(2β + 1) ≈ 0,5 + b/(2β). A rejeição corta as duas
(Lyubashevsky, 2009, "Fiat-Shamir with aborts").

## 4. Tempos em Python puro

| Conjunto | gerar chaves | assinar (média) | verificar (média) |
|---|---:|---:|---:|
| ML-DSA-44 | 8 ms | 116 ms | 10 ms |
| ML-DSA-65 | 26 ms | 86 ms | 33 ms |
| ML-DSA-87 | 15 ms | 109 ms | 30 ms |

Tempos de um notebook comum; mudam de máquina para máquina.
