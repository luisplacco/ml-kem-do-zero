# 14. Por que a reencriptação existe

O decapsulamento do ML-KEM faz uma coisa que parece desperdício. Depois de decifrar a mensagem, ele a
**cifra de novo** e compara o resultado com o texto cifrado que chegou. Se não bater, não devolve
erro: devolve um segredo falso, J(z‖c), e segue como se nada tivesse acontecido. É quase metade do
custo do decapsulamento gasto em conferir algo que, numa conexão honesta, sempre fecha.

Este capítulo mostra o que essa conferência impede. O jeito de mostrar é tirá-la e atacar o que
sobra: o K-PKE, que o próprio FIPS 203 diz (seção 1.3) que não é seguro contra cifragens escolhidas e
não deve ser usado sozinho. O código está em [`mlkem/oraculo.py`](../mlkem/oraculo.py); os números,
em [`docs/resultados-oraculo.md`](resultados-oraculo.md).

## O K-PKE é maleável

Quem decifra no K-PKE recebe (c1, c2), lê u' = Decompress(c1) e v' = Decompress(c2), calcula

    w = v' − s·u'

e devolve Compress₁(w), um bit por coeficiente. Em nenhum momento ele pergunta se (u', v') veio de
uma cifragem de verdade. E u' e v' são lidos **direto** do texto cifrado: quem manda escolhe os dois.

Escolha, então, o texto cifrado mais simples possível: u' com um único coeficiente não nulo, o valor
x na posição 0 do i-ésimo polinômio, e v' com o mesmo valor t em todas as 256 posições. O produto
s·u' fica sendo x·s_i, coeficiente a coeficiente, sem nenhuma volta negacíclica, e

    w_j = t − x·s_i[j]

O bit que volta na posição j é 1 exatamente quando (t − x·s_i[j]) mod q cai na metade de cima do
círculo. A conta é **a mesma em todas as 256 posições**, com o mesmo x e o mesmo t: uma consulta
divide os 2η+1 valores possíveis de um coeficiente em dois grupos, e divide os 256 coeficientes de
uma vez. É essa a alavanca.

Com η1 = 2 há 5 valores possíveis por coeficiente, então 3 consultas bem escolhidas bastam
(⌈log₂5⌉ = 3) para um polinômio inteiro. Com k polinômios, o segredo todo sai em 3k consultas.

## A parte que não é óbvia: escolher as consultas

Quem ataca não escolhe x e t livremente. O texto cifrado guarda d_u e d_v bits por coeficiente, então
x e t só podem ser os valores que a descompressão produz — múltiplos de q/2^d_u e q/2^d_v,
arredondados. E a conta é módulo q, então o grupo de valores que uma consulta marca com 1 **não é um
intervalo**: dá voltas. Com x = 1.248 e t = 832 no ML-KEM-768, por exemplo, os valores marcados são
−1 e +2, e não um pedaço contíguo.

Por isso as consultas são escolhidas por busca, não por fórmula. Para cada par (x, t) possível, a
"assinatura" é o vetor de bits que ele devolve para cada valor do segredo; pares com a mesma
assinatura são a mesma consulta, na prática. Sobram poucas assinaturas distintas — 70 no ML-KEM-512,
26 no 768 — e aí dá para testar todas as combinações e achar o conjunto **mínimo**:

| Conjunto | η1 | valores por coeficiente | assinaturas úteis | consultas por polinômio | mínimo teórico | consultas no total | bits do segredo por consulta | s recuperado |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| ML-KEM-512 | 3 | 7 | 70 | 3 | 3 | **6** | 240 | igual ao da chave |
| ML-KEM-768 | 2 | 5 | 26 | 3 | 3 | **9** | 198 | igual ao da chave |
| ML-KEM-1024 | 2 | 5 | 26 | 3 | 3 | **12** | 198 | igual ao da chave |

Seis consultas de decifração entregam a chave secreta do K-PKE do ML-KEM-512. O segredo recuperado é
igual ao da chave, coeficiente por coeficiente (comparando no domínio normal, porque a chave guarda
ŝ, a versão da NTT).

Vale ver o que cada consulta rende: 240 bits de segredo no ML-KEM-512. Uma busca que perguntasse um
coeficiente por vez gastaria 3 consultas em cada um dos 512 coeficientes, 1.536 no total; lendo os
256 de uma vez, são 6. Duzentas e cinquenta e seis vezes menos, que é exatamente o tamanho do
polinômio — a estrutura que faz o ML-KEM ser rápido é a mesma que faz o ataque ser barato.

## O que o ML-KEM faz com os mesmos textos cifrados

| Conjunto | textos cifrados do ataque | aceitos pelo ML-KEM | devolveram J(z‖c), o segredo falso | o K-PKE de dentro da mesma chave |
|---|---:|---:|---:|---|
| ML-KEM-512 | 6 | **0** | 6 | entrega s em 6 consultas |
| ML-KEM-768 | 9 | **0** | 9 | entrega s em 9 consultas |
| ML-KEM-1024 | 12 | **0** | 12 | entrega s em 12 consultas |

Nenhum passa. Nenhum deles é cifragem de mensagem alguma, então a mensagem que o K-PKE devolve, ao
ser cifrada de novo, dá um texto cifrado diferente, e o decapsulamento devolve J(z‖c) — um valor que
depende só de c e de um segredo z que nunca é usado para mais nada. Quem mandou o texto cifrado
recebe 32 bytes que parecem um segredo legítimo e não aprende **nada**: nem o valor de nenhum
coeficiente, nem se a tentativa "funcionou".

A última coluna dos resultados é o ponto que vale guardar: a peça frágil continua ali dentro,
intacta. A mesma chave de ML-KEM, se alguém expuser o `kpke_decrypt` dela, entrega o segredo nas
mesmas 6, 9 ou 12 consultas. O que protege não é o K-PKE ter mudado — ele não mudou. É a comparação
no fim.

## Por que o resultado da comparação não pode sair

Daí vem uma exigência que, lida fora de contexto, parece exagero. O FIPS 203 diz que o resultado da
comparação é dado intermediário secreto e não pode sair do algoritmo "em forma nenhuma". O capítulo 5
tratou disso pelo lado do tempo; aqui dá para ver o porquê pelo lado do ataque.

Se quem manda o texto cifrado conseguisse saber se a comparação fechou — por um erro devolvido, por
uma mensagem diferente, ou só porque a resposta demorou mais quando bate —, o oráculo voltaria. Não
seria o oráculo deste capítulo (que lê bits da mensagem), mas um que responde "este texto cifrado
decifra para a mensagem que eu esperava?". Essa pergunta também vaza informação sobre s, e os ataques
que a exploram são justamente os que o capítulo 13 estudou pelo lado da falha de decifração. É por
isso que, no código deste repositório, a comparação usa `hmac.compare_digest` e a escolha entre o
segredo verdadeiro e o falso é feita sem desvio de fluxo
([`escolher_sem_desvio`](../mlkem/nucleo.py)).

## O que isso diz sobre o padrão

O ML-KEM é feito de duas camadas com papéis bem diferentes. O K-PKE é a camada que esconde a
mensagem de quem só escuta — e faz isso bem, apoiado no problema de reticulados dos capítulos 8 e 10.
A transformação de Fujisaki–Okamoto é a camada que impede quem **fala** de usar o K-PKE como
instrumento de medição. Sem ela, a dificuldade do reticulado é irrelevante: ninguém precisa resolver
LWE se pode simplesmente perguntar.
