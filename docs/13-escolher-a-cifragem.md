# 13. Escolher a cifragem que falha mais

O [capítulo 12](12-taxa-de-falha.md) mediu a chance de o ML-KEM errar **por acaso**: uma em 2^164,8
no ML-KEM-768. Essa conta sorteia tudo. Mas quem cifra não é a natureza: ele escolhe a mensagem, e
com ela o ruído.

Este capítulo calcula a chance de falha de **uma cifragem específica** e mede quanto essa escolha
pode render. É o começo da técnica que D'Anvers, Guo, Johansson, Nilsson, Vercauteren e Verbauwhede
descreveram em 2019 (PKC 2019, *Decryption failure attacks on IND-CCA secure lattice-based schemes*),
o *failure boosting*. O código está em [`mlkem/boosting.py`](../mlkem/boosting.py); os números, em
[`docs/resultados-boosting.md`](resultados-boosting.md).

## O que quem cifra já sabe

No ML-KEM, o ruído da cifragem não é sorteado na hora: r, e1 e e2 saem de um hash da mensagem (é a
transformação de Fujisaki–Okamoto, que é o que torna o esquema seguro contra cifragens escolhidas).
Quem cifra, então, **conhece** o ruído que usou. Conhece também a chave pública, logo pode calcular u
e o arredondamento c_u. Do erro de decifração

    e·r − s·(e1 + c_u) + e2 + c_v

só duas coisas ele não conhece: s e e, o ruído da **chave**. Fixando o que ele conhece, cada
coeficiente do erro vira

    Σ_i e_i·a_i  −  Σ_i s_i·b_i  +  e2_j + c_v

com **pesos conhecidos** a (os coeficientes de r) e b (os de e1 + c_u). É a mesma soma do capítulo
12, mas agora cada termo tem um peso fixo em vez de todos serem iguais. A distribuição sai pela mesma
convolução, agrupando os pesos iguais:

```python
from mlkem import boosting as B, nucleo as M

r, e1_mais_cu, e2 = B.ruido_da_cifragem(M.ML_KEM_768, ek, semente)
B.falha_condicionada(M.ML_KEM_768, r, e1_mais_cu, e2)   # a chance daquela cifragem
```

Três observações sobre a conta. A primeira: c_v continua entrando como uniforme e independente, a
mesma aproximação do capítulo 12 — e com os mesmos limites, que lá foram medidos. A segunda: uma
mesma cifragem tem chances diferentes contra chaves diferentes, porque c_u depende de u, que depende
da chave pública. Por isso a prova da seção 3 compara a medida com a **média** da chance sobre as
chaves.

A terceira é mais sutil. Na tabela abaixo, a chave pública fica fixa e as cifragens variam: a conta
usa o c_u daquela chave, mas continua tratando s e e como sorteados — e eles já estão determinados
por ela, porque t = A·s + e. É a aproximação do capítulo 12 (c_u independente de s) vista de outro
ângulo, e lá ela foi medida: pesa de 3% a 15% nos brinquedos de d_u pequeno e não aparece no
ML-KEM-768.

## O quanto varia

Com 400 cifragens sorteadas por conjunto:

| Conjunto | a conta do capítulo 12 | média de log₂ | σ de log₂ | 1% mais fracas | mediana | 1% mais fortes | pior de 10 | pior de 50 | todos os pesos no máximo |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ML-KEM-512 | 2^−147,0 | 2^−158,1 | 6,17 | 2^−176,3 | 2^−157,9 | 2^−144,3 | 2^−146,0 | 2^−144,0 | 2^−25,8 |
| ML-KEM-768 | 2^−173,1 | 2^−184,3 | 5,69 | 2^−196,9 | 2^−184,3 | 2^−171,4 | 2^−173,3 | 2^−171,5 | 2^−31,2 |
| ML-KEM-1024 | 2^−183,1 | 2^−192,2 | 5,47 | 2^−207,2 | 2^−191,9 | 2^−180,7 | 2^−180,4 | 2^−178,3 | 2^−38,8 |

O que chama atenção não é a média, é a distância entre a média e a mediana. A conta do capítulo 12 é
a **média das chances**, e ela cai perto do 1% mais forte da amostra: a cifragem típica falha muito
menos que a média. Quase toda a chance de falha do ML-KEM vem de uma fração minúscula das cifragens.

Faz sentido: a chance depende da variância do erro, ou seja da soma dos quadrados dos 2·k·n pesos, e
ela cresce ou diminui pouco de uma cifragem para outra (é uma média de 1.536 termos no ML-KEM-768).
Mas a chance de falha é **exponencial** nessa variância, então um desvio pequeno na soma dos
quadrados vira muitos bits de chance. Daí o σ entre 5,5 e 6,2 bits que a tabela mostra.

E quem manda nos pesos é o arredondamento, não o ruído sorteado. Os coeficientes de r valem no máximo
η1 (2 no ML-KEM-768) e os de e1, no máximo η2 (2); c_u chega a q/2^(d_u+1), que é 2 com d_u = 10 e
**26** num brinquedo com d_u = 6. Com os pesos todos no tamanho do ruído sorteado e nenhum
arredondamento, a chance de falha é **exatamente zero**: 512 termos de ±1 não alcançam q/4
(é o `test_chance_cresce_com_o_peso`). A compressão é que abre a porta.

A última coluna é a referência extrema: todos os pesos no máximo possível (|r_i| = η1 e
|e1_i + c_u,i| = η2 + max|c_u|). Nenhuma cifragem de verdade chega perto — seriam 1.536 coeficientes
saindo todos no extremo —, mas ela diz onde fica o fim da escala. Não é um limite provado: que a
cauda só cresça quando um peso cresce é o que se espera, mas as distribuições com peso têm buracos no
suporte e a demonstração usual não vale direto. O que se sabe é empírico: nenhuma das 1.200 cifragens
sorteadas passou dela.

## A escolha não diminui o trabalho: ela muda quem paga

Aqui vale parar antes de concluir qualquer coisa. Suponha que quem cifra sorteie candidatas e mande
só as que passam de um corte θ. Se α é a fração que passa, cada cifragem mandada custa 1/α candidatas
e falha com chance E[q | q ≥ θ]. O total de candidatas por falha é

    (1/α) · 1/E[q | q ≥ θ] = 1/E[q · 1{q ≥ θ}] ≥ 1/E[q]

**nunca menos** do que sem corte nenhum. As candidatas descartadas levam embora a chance que tinham.
Então a escolha não economiza trabalho: ela troca um recurso por outro. As candidatas são hasheadas
na máquina de quem ataca, de graça; cada cifragem mandada é um decapsulamento pedido ao dono da
chave, e é esse o recurso escasso, porque é observável e limitável.

A pergunta útil, então, não é "quanto a busca rende" e sim: **para caber num orçamento de consultas,
quanta busca local é preciso?**

| Conjunto | mensagens sem busca | chance por mensagem que caberia em 2^64 consultas | busca local por cifragem | trabalho total | o extremo, por mensagem | a normal daria, de média | a conta do capítulo 12 |
|---|---:|---:|---:|---:|---:|---:|---:|
| ML-KEM-512 | 2^139,0 | 2^−64 | 2^141 | 2^205 | 2^−17,8 | 2^−144,9 | 2^−147,0 |
| ML-KEM-768 | 2^165,1 | 2^−64 | 2^281 | 2^345 | 2^−23,2 | 2^−173,0 | 2^−173,1 |
| ML-KEM-1024 | 2^175,1 | 2^−64 | 2^348 | 2^412 | 2^−30,8 | 2^−181,8 | 2^−183,1 |

A coluna da busca local é extrapolação, não medida: supondo log₂ da chance normal (a amostra não
desmente, mas 400 cifragens não enxergam a cauda), a melhor de 2^w cifragens fica perto de
μ + 1,177·σ·√w. O crescimento é em √w, e é isso que mata a técnica aqui: dobrar os bits de busca
multiplica o ganho só por √2.

As duas últimas colunas aferem a hipótese. Numa lognormal, log₂ da média é μ + σ²·ln2/2; comparando
com a conta do capítulo 12, que é a média de verdade, a normal erra para cima por 2,1 bits no 512,
**0,1** no 768 e 1,3 no 1024. Quer dizer: a cauda de cima da normal é um pouco mais gorda que a real,
então as buscas da coluna anterior estão subestimadas. Na prática custariam mais.

## A conta posta à prova

A conta condicionada é testável sem nenhuma extrapolação: basta mandar a **mesma** cifragem para
muitas chaves diferentes e contar os bits que voltam trocados. Mas é preciso o brinquedo certo, e a primeira tentativa foi pelo caminho errado. Num brinquedo com
d_u = 6, o arredondamento c_u chega a 26 e domina os pesos — e c_u vem da **chave**, não da cifragem.
Numa rodada com esse brinquedo (que não ficou no repositório), as chances das cifragens contra uma
chave fixa iam de 6,8·10⁻⁶ a 5,4·10⁻⁵, um fator 8; mas a mais fraca, a do meio e a mais forte,
medidas na média sobre 200 chaves, deram 2,4·10⁻⁵, 2,4·10⁻⁵ e 2,6·10⁻⁵. A escolha não sobrevive à
troca de chave: o que ela escolhia era o c_u daquela chave. Por isso a prova usa d_u = 10 e d_v = 4, como no
ML-KEM de verdade, com η = 18 para as falhas aparecerem — aí os pesos são o ruído da cifragem e a
escolha pesa. Três cifragens de 30 sorteadas, cada uma contra 10.000 chaves novas:

| Cifragem | prevista (média sobre as chaves) | erro da média | bits decifrados | bits trocados | medida | desvio em σ |
|---|---:|---:|---:|---:|---:|---:|
| mais fraca | 4,55e−05 | ± 1,7% | 2.560.000 | 117 | 4,57e−05 | 0,1 |
| típica | 1,37e−04 | ± 1,4% | 2.560.000 | 335 | 1,31e−04 | −0,8 |
| mais forte | 2,23e−04 | ± 1,2% | 2.560.000 | 587 | 2,29e−04 | 0,7 |

A previsão acompanha um espalhamento de 5 vezes entre as cifragens, e as três ficam dentro de 1σ.
Vale notar o contraste com o capítulo 12: lá, nos brinquedos de d_u pequeno, a conta saía de 3% a 15%
**baixa**, porque o erro se acumulava na grade de passo q/2^d_u. Aqui, com d_u = 10, a grade é fina e
esse desvio desaparece — o mesmo que o capítulo 12 já tinha medido no ML-KEM-768.

## O que isso diz sobre o padrão

A taxa de falha do ML-KEM não está pequena por acaso nem por elegância. Ela está pequena porque a
segurança contra cifragens escolhidas depende disso: se falhas fossem acessíveis, cada uma vazaria
informação sobre a chave secreta. O que este capítulo mostra é que a escolha da cifragem, que é a
alavanca natural de quem ataca, não chega nem perto de tornar as falhas acessíveis nos parâmetros
padronizados — e que a margem não vem de a busca ser difícil, mas de a distância entre o ruído e q/4
ser grande.
