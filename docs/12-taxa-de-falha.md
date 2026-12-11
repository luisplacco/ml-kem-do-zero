# 12. A taxa de falha: refazendo a Tabela 1 do FIPS 203

O ML-KEM pode errar. O encapsulamento e o decapsulamento podem chegar a segredos diferentes, sem
ninguém ter atacado nada, só porque o ruído somou para o lado errado. O FIPS 203 diz quanto, na
seção 3.2, Tabela 1:

| Conjunto | taxa de falha de decapsulamento |
|---|---:|
| ML-KEM-512 | 2^−138,8 |
| ML-KEM-768 | 2^−164,8 |
| ML-KEM-1024 | 2^−174,8 |

O texto não mostra a conta. Este capítulo a refaz do zero, chega aos mesmos números e explica um
detalhe que separa o número do padrão do script dos autores do Kyber.

O código está em [`mlkem/falhas.py`](../mlkem/falhas.py); os números, em
[`docs/resultados-falhas.md`](resultados-falhas.md) (gerado por `python -m experimentos.falhas`).

## De onde vem o erro

No K-PKE, a chave pública é t = A·s + e. Para cifrar, sorteia-se r, e1 e e2 e manda-se
u = Aᵀ·r + e1 e v = t·r + e2 + ⌈q/2⌋·m, os dois **comprimidos** (u com d_u bits por coeficiente,
v com d_v). Comprimir é arredondar: u chega como u + c_u e v como v + c_v. Quem tem s calcula
v − s·u, e o A·s·r se cancela:

    v − s·u = ⌈q/2⌋·m + e·r − s·(e1 + c_u) + e2 + c_v

Tudo depois de ⌈q/2⌋·m é ruído. Se um coeficiente desse ruído passa de q/4 ≈ 832, o bit da mensagem
naquela posição sai trocado, e o segredo do KEM também.

## A conta

Cada coeficiente de e·r é a soma de k·256 produtos de dois números binomiais centrados; o de
s·(e1 + c_u), outros k·256 produtos. Para um coeficiente, esses produtos são de fato independentes:
cada um usa um coeficiente diferente de s (ou de e) e um parceiro diferente. A hipótese da conta,
a mesma do script dos autores do Kyber, é outra: tratar os arredondamentos c_u e c_v como uniformes
e **independentes do resto do erro** (a [seção "Onde a conta erra"](#onde-a-conta-erra) mostra
quando isso falha). Com ela, a distribuição exata da soma sai por convolução:

1. a binomial centrada de parâmetro η: P(x) = C(2η, η + x) / 4^η;
2. o erro de compressão: enumerar os 3.329 valores de x e ver quanto Decompress(Compress(x)) se
   afasta de x (com 10 bits: −2, −1, 0, 1 e 2, nas proporções 128, 1.024, 1.024, 1.024 e 129);
3. a distribuição de um produto, depois a soma de k·256 cópias (por quadrados sucessivos, como
   uma exponenciação), e no fim os termos soltos e2 e c_v;
4. a cauda: a chance de |erro| passar do limite, vezes 256 coeficientes. Essa multiplicação é uma
   segunda aproximação, à parte: a cota da união, que só pode superestimar a chance de a mensagem
   inteira falhar.

Em Python puro cada conjunto leva uns 2 s, com as convoluções feitas por `math.sumprod`.

## O mesmo número dos autores, e não o do padrão

O repositório [pq-crystals/security-estimates](https://github.com/pq-crystals/security-estimates)
tem o script dos autores do Kyber (`Kyber_failure.py`, sem mudança desde 2020). Ele monta exatamente
essa soma. Rodando-o com os parâmetros do ML-KEM, ele dá **2^−139,14, 2^−165,24 e 2^−175,20**, os
mesmos números desta implementação até a segunda casa. Mas o FIPS diz 2^−138,8, 2^−164,8 e
2^−174,8, de 0,34 a 0,44 bit pior. Quem está certo?

A primeira hipótese foi um arredondamento a mais: com a chave pública t arredondada para 11 bits,
o erro cresce. Não é isso: a conta dá 2^−125,6, 2^−146,9 e 2^−151,3, longe demais.

A resposta está **na fronteira**. Decifrar é Compress₁, que arredonda 2x/q. Testando todos os
valores:

| bit da mensagem | decifra certo com erro de | erra a partir de |
|---|---|---|
| 0 | −832 a 832 | \|e\| ≥ 833 |
| 1 | −832 a 831 | e ≥ 832 ou e ≤ −833 |

O erro +832 decifra certo se o bit é 0 e errado se é 1. O script dos autores conta como falha
|e| ≥ 833, e por isso subestima um pouco a falha do bit 1. Contando |e| ≥ 832, o que superestima um
pouco a do bit 0, a conta dá **2^−138,77, 2^−164,81 e 2^−174,76**: os três números da Tabela 1. O
valor exato, na média dos dois bits, fica no meio:

| Conjunto | \|e\| ≥ 833 (script) | exata | \|e\| ≥ 832 | FIPS 203 |
|---|---:|---:|---:|---:|
| ML-KEM-512 | 2^−139,14 | 2^−139,04 | 2^−138,77 | 2^−138,8 |
| ML-KEM-768 | 2^−165,24 | 2^−165,12 | 2^−164,81 | 2^−164,8 |
| ML-KEM-1024 | 2^−175,20 | 2^−175,07 | 2^−174,76 | 2^−174,8 |

Um único valor de erro mexe com 0,4 bit porque a cauda cai depressa: em volta de 832, cada unidade
a mais divide a probabilidade por um fator perto de 1,35. Para a segurança, a diferença não importa
(nos três casos a chance é menor que 2^−138). Mas mostra que o número do padrão é o lado
**conservador dentro da conta**, e que reproduzir um número publicado exige saber até onde vai a
desigualdade. "Dentro da conta" porque a própria conta é uma aproximação, que nos brinquedos abaixo
sai um pouco baixa.

## A conta posta à prova

Probabilidades de 2^−165 não se medem. Para conferir se a **conta** está certa (e não só se bate
com outra conta), o experimento roda o K-PKE de verdade, o mesmo de `mlkem/nucleo.py`, com
parâmetros de brinquedo em que as falhas aparecem: k = 1, η pequeno e compressão forte (d_u = 5 ou
6). Chave e mensagem novas a cada cifragem, contando os bits que voltam trocados:

| k | η1 | η2 | d_u | d_v | prevista por coeficiente | bits decifrados | bits trocados | medida | σ binomial | σ medido | desvio em σ medido |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 1 | 5 | 3 | 2,08e-02 | 512.000 | 11227 | 2,19e-02 | 2,00e-04 | 2,29e-04 | 4,8 |
| 1 | 2 | 2 | 6 | 4 | 8,26e-04 | 5.120.000 | 4370 | 8,54e-04 | 1,27e-05 | 1,33e-05 | 2,1 |
| 1 | 1 | 1 | 6 | 3 | 2,50e-05 | 20.480.000 | 587 | 2,87e-05 | 1,11e-06 | 1,18e-06 | 3,1 |

A ordem de grandeza bate nas três linhas, mas a medida fica **acima** da conta nas três: em torno de
+5%, +3% e +15%, de 2,1 a 4,8 σ (o σ medido sai da dispersão das contagens por cifragem, porque os
256 bits de uma cifragem dividem s, e e r e não são independentes). As cifragens usam `os.urandom`,
então esses números mudam de uma rodada para outra; numa rodada anterior, o excesso ficou entre 1,4 e
3,6 σ, também nas três linhas e também para cima. Um excesso sempre do mesmo lado não é sorteio.

## Onde a conta erra

O suspeito é o arredondamento de v. A conta o trata como um número sorteado à parte, mas
v = s·u − s·e1 + e·r + e2 + ⌈q/2⌋·m contém s·u, e s·u entra também no resto do erro (por c_u). Para
separar as duas coisas, o experimento monta o erro termo a termo (k = 1, u uniforme, que é como
Aᵀ·r + e1 se comporta), uma vez com o arredondamento de v sorteado à parte e outra com o de
verdade:

| k | η | d_u | d_v | coeficientes simulados | conta | arredondamento de v sorteado à parte | arredondamento de v de verdade | K-PKE medido (seção 2) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 5 | 3 | 768.000 | 2,08e-02 | 2,10e-02 (16157 ± 127) | 2,21e-02 (16976 ± 130) | 2,19e-02 |
| 1 | 2 | 6 | 4 | 768.000 | 8,26e-04 | 8,50e-04 (653 ± 26) | 9,01e-04 (692 ± 26) | 8,54e-04 |
| 1 | 1 | 6 | 3 | 8.192.000 | 2,50e-05 | 2,36e-05 (193 ± 14) | 3,25e-05 (266 ± 16) | 2,87e-05 |

Com o arredondamento sorteado à parte, a simulação volta para a conta (as três contagens ficam a
menos de 1,5 σ do que a conta prevê). Com o de verdade, ela sai acima da conta, como o K-PKE: +6%,
+9% e +30%. Não chega a reproduzir o K-PKE número por número, porque a simulação simplifica (u
sorteado uniforme, sem a matriz A), mas o excesso aparece só quando o arredondamento de v é o de
verdade. A dependência não é linear: a correlação entre c_v e o resto do erro
fica perto de zero nos dois casos. Ela vem da **grade**: u' = Decompress(Compress(u)) só assume
valores de q/2^d_u em q/2^d_u, e com d_u = 5 esse passo é de 104. O erro final se acumula perto dos
pontos dessa grade. Onde ele cai dentro de um passo, em % (o K-PKE de verdade contra a distribuição
da conta):

| Parâmetros | | passo q/2^d_u | 0–10% | 10–20% | 20–30% | 30–40% | 40–50% | 50–60% | 60–70% | 70–80% | 80–90% | 90–100% |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| brinquedo k = 1, η = 1, d_u = 5, d_v = 3 | K-PKE medido | 104,03 | 48,3 | 0,1 | 0,0 | 0,0 | 0,0 | 0,0 | 0,0 | 0,0 | 0,1 | 51,6 |
| brinquedo k = 1, η = 1, d_u = 5, d_v = 3 | conta | 104,03 | 10,2 | 9,6 | 10,5 | 9,7 | 10,1 | 10,1 | 9,7 | 10,5 | 9,6 | 10,0 |
| ML-KEM-768 (d_u = 10, d_v = 4) | K-PKE medido | 3,25 | 11,9 | 7,5 | 8,9 | 14,2 | 7,7 | 7,5 | 14,4 | 8,6 | 7,7 | 11,4 |
| ML-KEM-768 (d_u = 10, d_v = 4) | conta | 3,25 | 11,8 | 7,7 | 8,8 | 14,2 | 7,8 | 7,8 | 14,2 | 8,8 | 7,7 | 11,3 |

No brinquedo, quase todo o erro cai a menos de 10% de um ponto da grade, onde a conta espera uns 10%
em cada faixa. E o limite q/4 é ele mesmo um ponto da grade (832 ≈ 8 · 104,03). Contando os erros
grandes de 400 cifragens, eles formam montes estreitos em volta de 728, 832, 936 e 1.040; o de 832
fica cortado ao meio pela fronteira, e metade dele decifra errado. Com a densidade lisa e decrescente
da conta, a fatia da célula que passa do limite é menor que a metade. Por isso a medida sai acima. No ML-KEM-768 (passo de 3,25) a medida coincide com a conta faixa a faixa; o desenho
irregular das duas vem só de o erro ser inteiro e 1024/3329 ser quase 4/13. O acúmulo que vicia o
brinquedo **não aparece** no ML-KEM-768. Isso não mede a cauda em 2^−165, que nenhum experimento
alcança, mas tira do caminho o mecanismo que fazia a conta errar nos brinquedos.

## Por que isso importa

Uma falha de decifração, sozinha, só faz uma conexão cair. Mas quem consegue **provocar** falhas e
observar quando elas acontecem aprende algo sobre a chave secreta, e existem ataques que exploram
isso. Por isso os parâmetros deixam a falha muito abaixo do nível de segurança de cada conjunto: o
padrão não promete "nunca falha", promete "falha tão raramente que não serve para atacar".
