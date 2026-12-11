# 7. ML-DSA: a assinatura da mesma família

O ML-KEM resolve **um** problema: dois lados combinarem um segredo. Falta o outro: provar
**quem** está do outro lado. No handshake do capítulo 6 essa parte ficou de fora (não conferimos
o certificado), e hoje ela é feita com RSA ou curva elíptica, que um computador quântico grande
quebraria. O substituto que o NIST padronizou junto com o ML-KEM é o **ML-DSA** (FIPS 204,
agosto de 2024).

Este capítulo implementa o ML-DSA do zero em [`mlkem/mldsa.py`](../mlkem/mldsa.py), um algoritmo do
FIPS 204 por função, e confere com **615 vetores oficiais do NIST**.

## O que é igual ao ML-KEM e o que muda

| | ML-KEM (FIPS 203) | ML-DSA (FIPS 204) |
|---|---|---|
| Problema difícil | Module-LWE | Module-LWE e SelfTargetMSIS, uma variante "não padrão" (palavras do FIPS 204) do Module-SIS |
| Polinômios | grau < 256 | grau < 256 |
| Módulo q | 3.329 | 8.380.417 = 2²³ − 2¹³ + 1 |
| NTT | para no grau 1 (ζ = 17 só tem ordem 256) | vai até o grau 0 (ζ = 1753 tem ordem 512) |
| Hash | SHA-3 e SHAKE | SHAKE128 e SHAKE256 |

O `test_zeta_eh_raiz_512_primitiva` confere que 1753⁵¹² ≡ 1 e 1753²⁵⁶ ≡ −1 (mod q). Com uma raiz
de ordem 512, X²⁵⁶ + 1 se quebra em 256 fatores de grau 1, e a multiplicação no "lado NTT" vira
256 multiplicações de números, sem o `BaseCaseMultiply` do ML-KEM.

## A ideia: compromisso, desafio, resposta

O FIPS 204 diz que o ML-DSA segue a construção *Fiat-Shamir with aborts* (Lyubashevsky, 2009) e
lembra assinaturas de Schnorr, como a EdDSA. Em três passos:

1. **Compromisso.** Sorteia uma máscara y (coeficientes até γ1) e calcula w = A·y. Guarda só os
   bits altos, w1.
2. **Desafio.** Faz o hash de (mensagem, w1) e transforma o resultado em c, um polinômio com
   exatamente τ coeficientes ±1 e o resto zero (`SampleInBall`, um embaralhamento de
   Fisher-Yates).
3. **Resposta.** z = y + c·s1, onde s1 é a chave privada.

Quem verifica recalcula A·z − c·t (t é a chave pública) e confere que dá o mesmo w1, e portanto o
mesmo c. Só quem conhece s1 consegue montar um z curto que feche essa conta.

## O "aborts": jogar resultado fora

z = y + c·s1 tem um problema: se z sair perto da borda da faixa, ele conta algo sobre c·s1, e c
vai junto na assinatura. Por isso o algoritmo **descarta** o z quando algum coeficiente passa de
γ1 − β e sorteia outro y. Medimos o que vazaria sem esse descarte
([resultados](resultados-mldsa.md#3-o-que-vazaria-sem-a-rejeição)):

| Coeficientes de z (ML-DSA-44, 2.000 candidatos) | a assinatura | sinal de z igual ao de c·s1: medido | previsto |
|---|---|---:|---:|
| dentro da faixa | publica | 50,0 % | 50 % |
| na borda (γ1 − β ≤ \|z\| ≤ γ1) | rejeita | 51,9 % | 52,8 % |
| além de γ1 | rejeita | 100 % | 100 % |

A previsão sai de contar os y possíveis. Chame de b o coeficiente de c·s1 (b > 0, digamos):

- **dentro da faixa**, cada valor de z vem de exatamente um y, dos dois lados: o sinal é cara ou
  coroa, seja qual for b;
- **na borda**, β + 1 valores de y levam z para a borda de cima e só β − b para a de baixo. A chance
  de o sinal bater é (β + 1)/(2β + 1 − b): com o |b| médio medido (perto de 7) e β = 78, uns 52 a 53 %.
  É pouco por coeficiente, mas soma de assinatura em assinatura;
- **além de γ1** só se chega com b do mesmo sinal: o sinal sai com certeza.

Na borda, 51,9 % medido contra 52,8 % previsto: com 1.188 coeficientes o desvio padrão do sorteio é
de uns 1,5 ponto, então a diferença está dentro do esperado.

> **Uma correção no caminho.** Antes de medir, eu esperava que na borda o sinal batesse "quase
> sempre". Depois, a primeira explicação que escrevi usava a fórmula 0,5 + b/(2β), que vale para
> borda **e** além juntas, não para a borda sozinha (uma revisão apontou). A tabela acima tem
> as duas faixas separadas, cada uma com a sua conta, e o experimento calcula a previsão exata
> coeficiente por coeficiente.

O preço é repetir. A Tabela 1 do FIPS 204 dá o número esperado de voltas, e a medição bate:

| Conjunto | voltas medidas (300 assinaturas) | Tabela 1 |
|---|---:|---:|
| ML-DSA-44 | 4,31 | 4,25 |
| ML-DSA-65 | 5,10 | 5,1 |
| ML-DSA-87 | 3,88 | 3,85 |

Por isso o tempo de assinar varia de mensagem para mensagem (no ML-DSA-65 uma das 300 precisou
de 33 voltas). O teste de z, pelo menos, não diz nada com isso: pelo mesmo argumento de "um y para
cada z", a chance de aceitar é a mesma qualquer que seja c·s1. As outras checagens (r0, c·t0 e o
número de dicas) também entram na conta das voltas, e não fiz essa análise aqui.

## A dica: como a chave pública ficou menor

A chave pública seria t = A·s1 + s2 inteiro: 23 bits por coeficiente. O ML-DSA publica só os 10
bits altos (t1) e esconde os 13 baixos (t0, d = 13) na chave privada. Para o ML-DSA-44 isso leva
a chave pública de 2.976 para **1.312 bytes**.

Sem t0, quem verifica erra um pouco a conta de A·z − c·t, e às vezes esse erro muda os bits altos
de w. A assinatura leva então uma **dica** h (`MakeHint`): um bit por coeficiente dizendo "aqui o
bit alto mudou, corrija para cima ou para baixo". Quem verifica aplica a dica (`UseHint`) e chega
ao mesmo w1. No máximo ω coeficientes podem ter dica (80 no ML-DSA-44); se passar disso, a
assinatura também é rejeitada e refeita.

## Assinatura "hedged" e determinística

O y nunca pode se repetir entre duas mensagens, nem ser adivinhável. O FIPS 204 (seção 3.4) tira
a aleatoriedade de duas fontes ao mesmo tempo, no modo padrão chamado *hedged*: um valor fixo
guardado na chave privada (K) e 32 bytes novos a cada assinatura (rnd). Segundo o padrão, os bytes
novos ajudam contra ataques de canal lateral e o K protege se o gerador de aleatórios estiver com
defeito. O modo **determinístico** (rnd = 32 zeros) é permitido para quem não tem gerador na hora
de assinar, mas o padrão diz que ele não deve ser usado onde ataques de canal lateral, em especial
de injeção de falha, são uma preocupação **e** não podem ser mitigados de outro jeito. Os vetores do NIST trazem os dois modos, e os dois
passam aqui.

## Os vetores do NIST

| Arquivo do ACVP | O que testa | Casos | Resultado |
|---|---|---:|---|
| keyGen | semente ξ → chaves | 75 | 75 de 75 |
| sigGen | assinatura, nos 3 conjuntos, hedged e determinística, interface interna e externa, mensagem pura e **pré-hash com 12 funções de hash** (SHA-2, SHA-3, SHAKE), e μ já calculado (*externalMu*) | 360 | 360 de 360 |
| sigVer | assinatura válida e quatro adulterações: mensagem, z, dica e compromisso | 180 | 180 de 180 |

A amostra no repositório ([`vetores/acvp-mldsa-amostra.json`](../vetores/acvp-mldsa-amostra.json))
tem 38 desses casos, com a origem fixada (commit do ACVP-Server). O conjunto inteiro roda com
`ACVP_MLDSA_DIR` apontando para a pasta dos JSON.

## Três armadilhas do texto do padrão

- **A ordem dos bytes no `ExpandA`.** A semente de cada entrada da matriz é ρ ‖ s ‖ r: primeiro
  a coluna, depois a linha. Trocar os dois gera uma matriz transposta e chaves erradas, sem
  nenhum erro de execução.
- **A dica tem uma codificação só.** O `HintBitUnpack` (Alg. 21) recusa posições fora de ordem e
  bytes de sobra diferentes de zero. Sem isso, a mesma assinatura teria mais de um jeito válido de
  ser escrita em bytes. O FIPS 204 diz que o ML-DSA foi projetado para ser *fortemente*
  infalsificável (SUF-CMA): nem uma versão diferente de uma assinatura já vista deveria passar.
  Os 36 casos "modified signature - hint" do NIST caem **todos** no `HintBitUnpack`, antes de
  qualquer conta: 16 por posições fora de ordem (linha 9 do Alg. 21) e 20 por sobra diferente de
  zero (linha 17), conferido no conjunto completo.
- **O tamanho conta.** O padrão manda recusar chave pública ou assinatura com tamanho diferente
  do da Tabela 1. O `verify_internal` confere os dois antes de qualquer conta.

## Tamanhos e tempos

| | chave pública | assinatura |
|---|---:|---:|
| ML-DSA-44 | 1.312 B | 2.420 B |
| ML-DSA-65 | 1.952 B | 3.309 B |
| ML-DSA-87 | 2.592 B | 4.627 B |

Em Python puro, neste notebook, assinar levou de 50 a 120 ms e verificar de 10 a 35 ms, conforme
o conjunto e a rodada (o tempo de assinar ainda varia com o número de voltas). Os números de cada
rodada ficam nos [resultados](resultados-mldsa.md).

Para comparar: uma assinatura Ed25519 tem 64 bytes (RFC 8032). A segurança pós-quântica sai cara
em bytes, e é por isso que levar o ML-DSA para os certificados do TLS (que carregam várias
assinaturas) é uma discussão à parte da troca de chaves, que já está em uso.

Os conjuntos são declarados nas categorias de segurança 2, 3 e 5 do NIST (seção 4 do FIPS 204).
O padrão não dá "bits de segurança": cada categoria diz que quebrar o ML-DSA custa pelo menos o
mesmo que quebrar uma cifra de bloco ou uma função de hash de referência.

```python
import os
from mlkem import mldsa as D

p = D.ML_DSA_44
pk, sk = D.keygen_internal(os.urandom(32), p)
sig = D.sign(sk, b"mensagem", b"", os.urandom(32), p)   # ctx vazio, modo hedged
assert D.verify(pk, b"mensagem", sig, b"", p)
assert not D.verify(pk, b"mensagen", sig, b"", p)
```
