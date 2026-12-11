# 8. Quebrando um LWE de brinquedo com LLL

O ML-KEM e o ML-DSA apostam que, dado A e b = A·s + e (mod q), achar o segredo s é difícil. Este
capítulo ataca essa aposta **de frente**, com o ataque clássico mais conhecido, num LWE pequeno o
bastante para cair. A ideia é ver com os próprios olhos o que significa "o LWE é difícil", e por
que o tamanho importa.

O código está em [`mlkem/reticulado.py`](../mlkem/reticulado.py); os números, em
[`docs/resultados-lwe.md`](resultados-lwe.md) (gerado por `python -m experimentos.lwe`).

## O truque: transformar o segredo num vetor curto

Um **reticulado** é o conjunto de todas as combinações inteiras de alguns vetores (a "base"). O
ataque monta uma base em que um vetor específico, (e, s, 1), é **muito curto**:

| Linhas da base | Quantas | Para quê |
|---|---:|---|
| q·eᵢ | m | permite somar múltiplos de q em cada equação (é o "mod q") |
| (−A[:, j], eⱼ, 0) | n | uma por coordenada do segredo |
| (b, 0, 1) | 1 | o lado direito das equações (embutimento de Kannan) |

A combinação 1·(b, 0, 1) + Σ sⱼ·(−Aⱼ, eⱼ, 0) + Σ kᵢ·q·eᵢ dá (b − A·s + k·q, s, 1) = (e, s, 1).
Como s e e têm coordenadas entre −η e η, esse vetor é curto, enquanto um vetor "típico" do
reticulado é bem maior. Achar vetores curtos é achar o segredo.

## O LLL

O LLL (Lenstra, Lenstra e Lovász, 1982) recebe uma base e devolve outra base do **mesmo**
reticulado, com vetores mais curtos e quase perpendiculares, em tempo polinomial. Ele não acha o
menor vetor de todos: o artigo original garante um vetor no máximo 2^((d−1)/2) vezes maior que o
menor (com o parâmetro δ = 3/4), e na prática ele vai bem melhor que essa garantia.

Escolhi a versão **inteira** do LLL (Cohen, *A Course in Computational Algebraic Number Theory*,
Algoritmo 2.6.7). Ela guarda determinantes de Gram e todas as divisões são exatas: nada de ponto
flutuante, então nenhum erro de arredondamento pode estragar o resultado. Os testes conferem, com
frações exatas, as duas condições que definem uma base LLL-reduzida (tamanho e Lovász) em 25
bases aleatórias.

> **Uma armadilha que caiu aqui.** A primeira versão do ataque "conferia" a resposta testando se
> b − A·s − e ≡ 0 (mod q). Essa conta vale para **qualquer** vetor do reticulado com última
> coordenada ±1, porque todos são da forma (b − A·s′ + k·q, s′, 1): ela não prova nada. O que
> separa o segredo dos outros é ser **curto**. A versão atual exige todas as coordenadas entre −η
> e η, e há um teste mostrando um s′ falso que passa na conta e não é curto.

## Até onde vai: o tamanho

q = 3.329 e η = 2, como no ML-KEM; m = n equações; 3 sorteios por tamanho.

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

O LLL acerta tudo até n = 70 (dimensão 141). Em n = 75 acerta 2 de 3 e em n = 80, 1 de 3: a
fronteira, com estes parâmetros, fica na dimensão 150 a 160. Repare que a **razão** quase não muda
com n (fica entre 13 e 14): o segredo não fica "menos escondido" com n maior. O que muda é a
dimensão, e com ela o quanto o LLL enxerga (seção do fator δ, abaixo).

Os tempos são de um notebook comum e oscilam de n = 55 em diante porque em parte da rodada o
processador estava dividido com outras tarefas. Servem para a ordem de grandeza: de frações de
segundo em n = 15 a perto de dois minutos por ataque em n = 70 a 80.

> **Outra correção no caminho.** Uma rodada anterior, feita com a primeira versão do ataque (a que
> não exigia vetor curto e parava no primeiro vetor com última coordenada ±1), tinha dado 0 de 3 em
> n = 80. Com a correção, 1 de 3: o segredo estava na base reduzida, mas a versão antiga parava
> antes, num vetor errado, e não chegava a ele.

## Até onde vai: o ruído

Então fixei n = 30 e aumentei o ruído η. O reticulado tem a mesma dimensão; o vetor do segredo é
que fica mais comprido.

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

A **razão** é o tamanho esperado do menor vetor de um reticulado aleatório com essa dimensão e esse
determinante (a heurística gaussiana, √(d/(2πe))·det^(1/d)) dividido pelo tamanho do vetor do
segredo. Enquanto o segredo é bem mais curto que o "normal", o LLL o separa dos outros. Com n = 30,
ele começa a falhar quando a razão cai para perto de 2.

## Quão bom é o LLL: o fator δ

Num reticulado do mesmo tipo, mas com b sorteado ao acaso (sem segredo plantado), o LLL devolve um
vetor um pouco maior que det^(1/d). A medida usual dessa qualidade, desde Gama e Nguyen (2008), é a
raiz d-ésima desse excesso, δ:

| n = m | dimensão d | \|b1\| achado | det^(1/d) | fator de Hermite \|b1\|/det^(1/d) | raiz d-ésima (δ) |
|---:|---:|---:|---:|---:|---:|
| 10 | 21 | 61,4 | 47,6 | 1,291 | 1,0122 |
| 20 | 41 | 110,4 | 52,3 | 2,112 | 1,0184 |
| 30 | 61 | 144,9 | 54,0 | 2,683 | 1,0163 |
| 40 | 81 | 213,1 | 54,9 | 3,882 | 1,0169 |
| 50 | 101 | 377,5 | 55,4 | 6,811 | 1,0192 |

Tirando a dimensão 21 (pequena demais, ruidosa), δ fica entre 1,016 e 1,019. A mesma regra, de
forma aproximada, explica as duas fronteiras: **o LLL acha o segredo enquanto a razão passa de algo
da ordem de δ^d**.

| Onde | dimensão d | δ^d (δ = 1,016 a 1,019) | razão onde começa a falhar |
|---|---:|---:|---:|
| ruído crescente, n = 30 | 61 | 2,6 a 3,2 | entre 2,0 e 1,7 |
| tamanho crescente, η = 2 | 151 a 161 | 11 a 21 | 13 a 14 |

Não é uma lei exata (com 3 sorteios por ponto nem daria para afirmar isso), mas mostra o mecanismo:
δ^d cresce exponencialmente com a dimensão, e a razão, não.

## E o ML-KEM?

O ML-KEM-768 não é este brinquedo:

- é **Module-LWE**: o segredo tem 3 polinômios de 256 coeficientes, 768 números. Com a mesma
  construção (m = n = 768), o reticulado teria dimensão 1.537;
- a razão, pela mesma conta da heurística gaussiana, seria uns 14: igual à do brinquedo com η = 2;
- se o δ medido aqui valesse nessa dimensão (é uma extrapolação), δ^1537 daria entre 4·10¹⁰ e
  4·10¹². O LLL só acharia um segredo bilhões de vezes mais curto que o normal, e o do ML-KEM é 14
  vezes.

Os ataques sérios usam o **BKZ**, que generaliza o LLL resolvendo blocos pequenos exatamente (é o assunto do
[capítulo 10](10-bkz.md)), e as estimativas de segurança do padrão vêm desse tipo de análise. O FIPS 203 declara o ML-KEM-512, o 768
e o 1024 nas categorias de segurança 1, 3 e 5 do NIST.

## E a notícia de dezembro?

O [capítulo 4](04-a-noticia-de-dezembro.md) trata de outra coisa: um algoritmo **quântico** para
reticulados em anéis, que segundo as próprias fontes não é prático para os parâmetros do ML-KEM.
Este capítulo é o ataque **clássico** de base. O que ele ajuda a entender é a palavra que a Trail of
Bits usou, **margem**: a segurança não vem de o ataque ser impossível, vem de a dimensão ser grande
o bastante para que o melhor ataque conhecido custe demais. Um resultado novo que melhore os ataques
come parte dessa margem; foi por isso que se falou em reavaliá-la.

## Referências deste capítulo

- A. K. Lenstra, H. W. Lenstra Jr., L. Lovász. **Factoring polynomials with rational
  coefficients.** Mathematische Annalen 261 (1982), 515–534.
- Henri Cohen. **A Course in Computational Algebraic Number Theory.** Springer, 1993, Algoritmo
  2.6.7 (LLL inteiro).
- Ravi Kannan. **Minkowski's convex body theorem and integer programming.** Mathematics of
  Operations Research 12(3), 1987. (O embutimento.)
- Nicolas Gama, Phong Q. Nguyen. **Predicting lattice reduction.** EUROCRYPT 2008, LNCS 4965,
  31–51.
