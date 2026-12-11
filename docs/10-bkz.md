# 10. BKZ: o LLL com blocos

O [capítulo 8](08-lwe-de-brinquedo.md) atacou um LWE de brinquedo com o LLL e achou a fronteira:
com n = 30 fixo, o LLL deixa de achar o segredo quando o ruído passa de η ≈ 96. Os ataques que
contam de verdade usam o **BKZ**. Este capítulo mede quanto ele empurra essa fronteira, **nas
mesmas instâncias**.

O código está em [`mlkem/reticulado.py`](../mlkem/reticulado.py) (função `bkz`); os números, em
[`docs/resultados-bkz.md`](resultados-bkz.md) (gerado por `python -m experimentos.bkz`).

## O que o BKZ faz a mais

O LLL olha só **pares** de vetores vizinhos: se trocar a ordem dos dois deixa a base melhor, troca.
É barato, mas míope. O BKZ (Schnorr e Euchner, 1994) olha **blocos** de β vetores seguidos e, em
cada bloco, acha o vetor **mais curto de verdade** do pedaço de reticulado que eles geram, por busca
exaustiva (enumeração). Se esse vetor for melhor que o primeiro do bloco, ele entra na base, e o
LLL arruma o resto. Uma "volta" passa por todos os blocos; o algoritmo para quando uma volta
inteira não muda nada.

Com β = 2, o BKZ é praticamente o LLL. Com β = d, a dimensão inteira, é a busca exaustiva completa,
que acha o menor vetor do reticulado e custa uma exponencial em d. Entre os dois extremos, β é o
botão que troca tempo por qualidade. O teste `test_bkz_com_bloco_cheio_acha_o_menor_vetor` confere
o extremo β = d em bases pequenas, contra uma busca por força bruta.

Três detalhes da implementação:

- **Enumeração de Schnorr–Euchner.** A busca percorre as coordenadas do candidato da última para a
  primeira, em ziguezague em volta do centro, e corta um ramo assim que a parte já somada passa do
  raio. É a mesma árvore de busca do artigo de 1994, sem as podas modernas.
- **Inserção unimodular.** O vetor curto achado é uma combinação inteira x dos vetores do bloco. Para
  pô-lo na base sem mudar o reticulado, o código monta uma matriz inteira de determinante ±1 cuja
  primeira linha é x, por operações de coluna do algoritmo de Euclides estendido, e troca o bloco
  pelo produto. O teste confere a construção em 100 vetores sorteados (primeira linha igual a x, determinante ±1).
- **Gram–Schmidt em ponto flutuante** dentro dos blocos (exato seria lento demais), com o LLL exato
  no fim de cada inserção e no fim de tudo, para a base devolvida ser LLL-reduzida de verdade.

## A fronteira do ruído, de novo

As mesmas instâncias de `experimentos/lwe.py` (n = m = 30, dimensão 61, q = 3.329, três sorteios
por η), agora com BKZ de blocos 10, 15 e 20:

| η | razão (esperado ÷ segredo) | LLL | BKZ-10 | BKZ-15 | BKZ-20 |
|---:|---:|---:|---:|---:|---:|
| 96 | 2,02 | 2 de 3 | 3 de 3 | 3 de 3 | 3 de 3 |
| 128 | 1,73 | 1 de 3 | 3 de 3 | 3 de 3 | 3 de 3 |
| 192 | 1,23 | 0 de 3 | 1 de 3 | 1 de 3 | 3 de 3 |
| 224 | 1,27 | 0 de 3 | 0 de 3 | 1 de 3 | 2 de 3 |
| 256 | 1,17 | 0 de 3 | 0 de 3 | 1 de 3 | 1 de 3 |

O LLL acha 2 de 3 com η = 96 e nenhum com η = 192. O BKZ com bloco 10 já acha todos os de 96 e 128;
com bloco 20 acha todos os de 192, onde o segredo é só **1,23 vez** mais curto que o vetor
"típico" do reticulado.

Com η = 224 e 256 a razão fica em 1,27 e 1,17 (com três sorteios ela não cai de forma monótona,
porque depende do segredo sorteado). Aí até o BKZ-20 começa a falhar: 2 de 3 e 1 de 3. O bloco 15
ainda acha um de cada, e o bloco 10, nenhum. A fronteira andou de uma razão perto de 2 (LLL) para uma
perto de 1,2 (BKZ-20). Abaixo de 1 o segredo deixaria de ser o vetor excepcionalmente curto do
reticulado, e esse ataque perderia o sentido, seja qual for o bloco.

## Quão curto cada um chega: δ

O fator δ do capítulo 8 (raiz d-ésima de |b1|/det^(1/d)), num reticulado do mesmo tipo sem segredo
plantado:

| Algoritmo | \|b1\| achado | δ | δ^d | tempo médio por ataque (tabela de cima) |
|---|---:|---:|---:|---:|
| LLL | 144,9 | 1,0163 | 2,68 | 3,3 s |
| BKZ-10 | 119,3 | 1,0131 | 2,21 | 22,0 s |
| BKZ-15 | 123,9 | 1,0137 | 2,29 | 29,0 s |
| BKZ-20 | 112,5 | 1,0121 | 2,08 | 35,3 s |

O BKZ baixa δ de 1,016 para 1,012 a 1,014. Parece pouco, mas o que importa é δ^d: com d = 61, cai de
2,7 para 2,1. A regra aproximada do capítulo 8 (o ataque funciona enquanto a razão passa de algo da
ordem de δ^d) acerta a **direção**: δ^d menor, fronteira mais baixa. O tamanho do deslocamento ela
não acerta: δ^d caiu uns 20%, e a fronteira, de uma razão entre 1,7 e 2 para uma perto de 1,2, uns
35%. Com três sorteios por ponto e um reticulado só para δ, não dá para dizer se é o ruído da medida
ou a regra que é grosseira demais (provavelmente as duas coisas).

O BKZ-15 saiu um pouco **pior** que o BKZ-10 neste reticulado. Não é contradição: é um reticulado só,
e cada um para num ponto diferente (sem mudança numa volta inteira, ou 20 voltas). Com mais
sorteios, a média deveria ordenar os três; com um, a diferença entre 1,0131 e 1,0137 é ruído.

## A outra fronteira: pelo tamanho

O capítulo 8 tem duas fronteiras. A do ruído, que é a da tabela acima, e a do **tamanho**: com o
ruído fixo em η = 2, como no ML-KEM, o LLL acha o segredo até n = 70, acerta 2 de 3 em n = 75 e 1 de
3 em n = 80. Nas mesmas instâncias (`experimentos/bkz_tamanho.py`, resultados em
[`docs/resultados-bkz-tamanho.md`](resultados-bkz-tamanho.md)):

| n = m | dimensão | LLL | BKZ-10 onde o LLL falhou |
|---:|---:|---|---|
| 75 | 151 | acha 2 de 3 | acha a que faltava |
| 80 | 161 | acha 1 de 3 | acha as 2 que faltavam |

O BKZ-10 fecha as três lacunas: nas duas dimensões, as instâncias que o LLL não resolveu ele
resolveu, e o BKZ-20 nem precisou entrar. O preço é tempo: cada uma dessas reduções levou de 28 a 56
minutos, contra uns 2 minutos do LLL — de 13 a 33 vezes mais, numa dimensão (161) que ainda é 6 vezes
menor que a do ataque ao ML-KEM-512 (1.025).

n = 85 e n = 90 ficaram de fora por isso mesmo: a rodada já tinha passado de 3 horas. A fronteira do
BKZ-10 por tamanho, portanto, está **acima de 80** e não foi localizada — este capítulo mostra que
ela se move, não onde ela para.

## E o ML-KEM, de novo

No capítulo 8, extrapolando o δ do LLL para a dimensão 1.537 do ML-KEM-768, δ^d dava entre 4·10¹⁰ e
4·10¹². Com o δ = 1,012 do BKZ-20, daria cerca de 10⁸. A razão do ML-KEM continua uns 14. Melhorar δ
é exatamente o que os ataques fazem: blocos maiores, podas e peneiras (*sieving*) no lugar da
enumeração. As estimativas de segurança perguntam **qual bloco** β seria preciso para chegar ao δ
que acha o segredo, e quanto custa um bloco desses. Este brinquedo mostra o mecanismo, mas não
refaz essa estimativa: ela precisa de modelos de custo da peneira que não estão aqui, e o número não
foi conferido nas fontes neste repositório.

## Referências deste capítulo

- C. P. Schnorr, M. Euchner. **Lattice basis reduction: improved practical algorithms and solving
  subset sum problems.** Mathematical Programming 66 (1994), 181–199.
- Nicolas Gama, Phong Q. Nguyen. **Predicting lattice reduction.** EUROCRYPT 2008. (O fator δ como
  medida de qualidade.)
