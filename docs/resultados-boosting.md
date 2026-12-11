# Resultados: escolher a cifragem que falha mais

Gerado por `experimentos/boosting.py` (versão 0.10.0, Python 3.14).

## 1. Quanto varia de uma cifragem para outra

Chance de **um coeficiente** decifrar errado, condicionada ao ruído da cifragem: 400 cifragens sorteadas por conjunto, uma chave pública por conjunto. "Pior de n" é o valor esperado quando se sorteiam n cifragens e se manda a de maior chance (a amostra tem 400 cifragens, então n muito maior que isso não dá para estimar assim).

| Conjunto | a conta do capítulo 12 | média de log₂ | σ de log₂ | 1% mais fracas | mediana | 1% mais fortes | pior de 10 | pior de 50 | todos os pesos no máximo |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ML-KEM-512 | 2^−147,0 | 2^−158,1 | 6,17 | 2^−176,3 | 2^−157,9 | 2^−144,3 | 2^−146,0 | 2^−144,0 | 2^−25,8 |
| ML-KEM-768 | 2^−173,1 | 2^−184,3 | 5,69 | 2^−196,9 | 2^−184,3 | 2^−171,4 | 2^−173,3 | 2^−171,5 | 2^−31,2 |
| ML-KEM-1024 | 2^−183,1 | 2^−192,2 | 5,47 | 2^−207,2 | 2^−191,9 | 2^−180,7 | 2^−180,4 | 2^−178,3 | 2^−38,8 |

A conta do capítulo 12 é a **média das chances**, e ela cai perto do 1% mais forte da amostra: a cifragem típica fica muito abaixo. Quase toda a chance de falha do ML-KEM vem de uma fração minúscula das cifragens — é disso que a escolha tenta se aproveitar.

## 2. O que a escolha rende e o que custa

A escolha **não** diminui o trabalho total: as candidatas descartadas levam embora a chance que tinham, e o número de candidatas por falha, 1/E[q·1{q ≥ θ}], nunca fica abaixo de 1/E[q]. O que ela muda é quem paga. As candidatas são hasheadas na máquina de quem ataca; cada cifragem mandada é um decapsulamento pedido ao dono da chave, e é esse o recurso escasso. Então a pergunta é: para caber em 2^64 consultas, quanta busca local é preciso?

Extrapolação, não medida: supondo log₂ da chance normal (a amostra não desmente, mas 400 cifragens não enxergam a cauda), a melhor de 2^w cifragens fica perto de μ + 1,177·σ·√w.

| Conjunto | mensagens sem busca | chance por mensagem que caberia em 2^64 consultas | busca local por cifragem | trabalho total | o extremo, por mensagem | a normal daria, de média | a conta do capítulo 12 |
|---|---:|---:|---:|---:|---:|---:|---:|
| ML-KEM-512 | 2^139,0 | 2^−64 | 2^141 | 2^205 | 2^−17,8 | 2^−144,9 | 2^−147,0 |
| ML-KEM-768 | 2^165,1 | 2^−64 | 2^281 | 2^345 | 2^−23,2 | 2^−173,0 | 2^−173,1 |
| ML-KEM-1024 | 2^175,1 | 2^−64 | 2^348 | 2^412 | 2^−30,8 | 2^−181,8 | 2^−183,1 |

As duas últimas colunas aferem a hipótese da normal. Numa lognormal, log₂ da média é μ + σ²·ln2/2; essa coluna dá **mais** que a conta do capítulo 12, que é a média de verdade, então a cauda de cima da normal é mais gorda que a real e a busca da coluna anterior está subestimada: na prática ela custaria ainda mais.

Mesmo a referência extrema — todos os 2·k·n pesos no máximo, que nenhuma cifragem de verdade alcança — ainda precisaria de milhões de consultas no ML-KEM-768. A fronteira da falha de decifração não é a escolha da cifragem: é a distância entre o ruído e q/4.

## 3. A conta condicionada posta à prova

A mesma cifragem (a mesma semente de ruído) contra 10.000 chaves novas, no K-PKE de brinquedo k = 1, η = 18, d_u = 10, d_v = 4 — d_u e d_v como no ML-KEM de verdade, para c_u ficar pequeno, e ruído grande para as falhas aparecerem. Três cifragens de 30 sorteadas: a de menor chance, a do meio e a de maior. A chance condicionada é uma probabilidade sobre o ruído da **chave**, então medi-la é repetir a mesma cifragem em muitas chaves.

| Cifragem | prevista (média sobre as chaves) | erro da média | bits decifrados | bits trocados | medida | desvio em σ |
|---|---:|---:|---:|---:|---:|---:|
| mais fraca | 4,55e−05 | ± 1,7% | 2.560.000 | 117 | 4,57e−05 | 0,1 |
| típica | 1,37e−04 | ± 1,4% | 2.560.000 | 335 | 1,31e−04 | −0,8 |
| mais forte | 2,23e−04 | ± 1,2% | 2.560.000 | 587 | 2,29e−04 | 0,7 |

(Rodada de 1287 s, com outros processos usando a CPU; os números não dependem disso.)
