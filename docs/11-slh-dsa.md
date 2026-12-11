# 11. SLH-DSA: assinatura só com hash

O ML-KEM e o ML-DSA apostam em reticulados. Se um dia aparecer um ataque melhor contra o LWE (o
[capítulo 8](08-lwe-de-brinquedo.md) mostra que essa aposta é de tamanho, não de impossibilidade),
as duas caem juntas. O FIPS 205 padroniza um plano B que não depende de nenhuma estrutura
algébrica: o **SLH-DSA** (o antigo SPHINCS+). A única suposição é sobre a função de hash, a mesma
que qualquer assinatura já precisa fazer.

O código está em [`mlkem/slhdsa.py`](../mlkem/slhdsa.py); os números, em
[`docs/resultados-slhdsa.md`](resultados-slhdsa.md) (gerado por `python -m experimentos.slhdsa`).

## A peça de baixo: WOTS+, assinatura de uma vez só

Pegue um segredo x e aplique o hash 15 vezes: x → F(x) → F(F(x)) → … A ponta da cadeia é pública.
Para assinar um dígito d (de 0 a 15), entregue o valor depois de d passos. Quem verifica anda os
15 − d passos que faltam e confere se chegou à ponta. Quem só viu a assinatura consegue andar para
a **frente** (assinar um dígito maior), mas não para trás, porque isso seria inverter o hash.

Andar para a frente já é um problema: com a assinatura do dígito 3, qualquer um assina o 7. O
WOTS+ resolve com um **checksum**: além dos 2n dígitos da mensagem, assina 3 dígitos de
Σ(15 − dígito). Aumentar um dígito da mensagem diminui o checksum, e então alguma cadeia do checksum
precisaria andar para trás. O teste `test_checksum_impede_forjar_com_uma_assinatura` confere isso
em 5.000 mensagens sorteadas: em todas, pelo menos um dígito fica abaixo do da mensagem assinada.

Com **duas** mensagens assinadas pela mesma chave, isso muda. Para cada cadeia, quem ataca conhece
o valor a partir do menor dígito que viu, e qualquer mensagem com todos os dígitos acima desses
mínimos se assina sem a chave. A seção 2 dos resultados mede isso no SLH-DSA-SHAKE-128f, com uma
chave que vai assinando uma mensagem a mais e os mesmos 100.000 alvos sorteados:

| mensagens assinadas com a mesma chave | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---:|---:|---:|---:|---:|---:|
| alvos que dá para assinar sem a chave | 0 | 0 | 0 | 21 | 73 | 115 |

Com uma só, é impossível (o checksum). Com duas ou três, esta chave não deu nenhum alvo forjável;
quanto aparece depende muito de quais mensagens foram assinadas (numa rodada anterior, com outra
chave, três mensagens já deram 8 alvos). A partir de quatro, aparecem alvos forjáveis, e a assinatura
forjada de um deles **passa na verificação**. O atacante não precisa de nenhum segredo, só de andar cadeias para a frente. Esse ataque de duas mensagens é estudado em
Groot Bruinderink e Hülsing (2018), citado pelo próprio FIPS 205.

## Árvores de Merkle: muitas chaves de uma vez, uma chave pública

Uma chave WOTS+ só serve uma vez. O XMSS gera 2^h' delas e as pendura nas folhas de uma árvore de
Merkle: cada nó é o hash dos dois filhos, e a raiz vira a chave pública. A assinatura leva a
assinatura WOTS+ e o **caminho de autenticação**, os h' irmãos de quem verifica precisa para subir
da folha até a raiz.

Uma árvore com 2^64 folhas seria impossível de gerar (a raiz depende de todas). Por isso o SLH-DSA
empilha **d camadas** de árvores menores, a hiperárvore: as WOTS+ de cada camada assinam a raiz de
uma árvore da camada de baixo. Só a árvore do topo entra na chave pública; as outras são
recalculadas a cada assinatura, a partir de uma semente secreta. Nos conjuntos "s" são 7 ou 8
camadas de altura 8 ou 9; nos "f", 17 a 22 camadas de altura 3 ou 4.

## FORS e a escolha da folha: por que não há estado

Assinaturas com árvore de Merkle "com estado" (XMSS, LMS) obrigam a guardar qual folha já foi
usada: repetir uma folha com mensagens diferentes é o ataque acima. O SLH-DSA tira esse estado
com duas ideias.

1. **Quem escolhe a folha é o hash da mensagem.** H_msg(R, chave, M) dá o resumo md e o índice da
   folha. Ninguém precisa lembrar de nada.
2. **A folha não assina a mensagem; assina uma chave FORS.** FORS é uma assinatura de *poucas*
   vezes: k árvores de t = 2^a segredos, e cada pedaço de a bits do resumo revela um segredo de uma
   árvore. A chave pública FORS de uma folha é sempre a mesma, seja qual for a mensagem
   (`test_chave_fors_nao_depende_da_mensagem`). Então cada WOTS+ da hiperárvore assina **sempre a
   mesma coisa** e nunca sofre o ataque de duas mensagens. Quem aguenta reuso é o FORS.

Com 2^64 assinaturas e 2^63 folhas (128s), cada folha é usada em média 2 vezes, e algumas bem mais.
O FORS piora devagar: com r resumos assinados na mesma chave, falsificar exige um resumo que caia,
nas k árvores, só em segredos já revelados. A seção 3 dos resultados faz essa conta para cada
conjunto e tira a média sobre as folhas. O resultado fica **no alvo ou pouco acima** de cada
categoria: 133,7 e 131,4 bits para o alvo de 128; 193,9 e 195,2 para 192; 256,0 e 255,9 para 256.
Os parâmetros da Tabela 2 ficam no limite dessa conta. Essa conta
ignora, de propósito, ataques à hiperárvore e qualquer fraqueza do hash. Ela mostra **por que** o
reuso é tolerável, mas não é a análise de segurança completa, que está na especificação do SPHINCS+.

## "s" e "f": tamanho contra tempo

Cada conjunto vem em duas versões. Os "s" (*small*) têm poucas camadas de árvores altas: a
assinatura é menor, mas assinar recalcula árvores de 256 a 512 folhas, cada uma com 35 a 67
cadeias de 15 hashes. Os "f" (*fast*) têm muitas camadas baixas: assinar fica de 10 a 25 vezes
mais rápido e a assinatura, cerca de duas vezes maior. Verificar é barato nos dois, porque só
sobe um caminho por camada. A seção 1 dos resultados conta as chamadas de hash:

| | hashes ao assinar | hashes ao verificar | assinar (Python puro) | verificar |
|---|---:|---:|---:|---:|
| SHAKE-128s | 2.185.940 | 2.173 | 3,8 s | 4 ms |
| SHAKE-128f | 104.950 | 6.125 | 0,18 s | 11 ms |
| SHAKE-256s | 3.280.378 | 4.423 | 6,2 s | 8 ms |
| SHAKE-256f | 345.262 | 9.181 | 0,68 s | 16 ms |

Assinar no "s" custa mil vezes mais hashes do que verificar. É a assimetria que o SLH-DSA aceita
para ter uma chave pública de 32 a 64 bytes.

Comparando com o capítulo 7: na categoria 1, o ML-DSA-44 tem chave pública de 1.312 bytes e
assinatura de 2.420; o SLH-DSA-128s tem chave de 32 bytes e assinatura de 7.856, e o 128f, de
17.088. A chave minúscula é o atrativo; a assinatura grande e lenta é o preço de depender só do hash.

## SHA2 e SHAKE

Cada tamanho existe com SHAKE256 ou com SHA-2. A versão SHA-2 tem três detalhes que só aparecem
lendo a seção 11 do padrão:

- **Endereço comprimido.** O ADRS de 32 bytes vira 22 (camada e tipo com 1 byte, árvore com 8),
  para que PK.seed completado com zeros até 64 bytes, mais o endereço e a mensagem, caiba em poucos
  blocos do SHA-256.
- **Prefixo de um bloco inteiro.** PK.seed vai completado com zeros até o tamanho do bloco (64
  bytes no SHA-256, 128 no SHA-512). Assim esse bloco se comprime uma vez só e o estado pode ser
  reaproveitado. O código faz isso: calcula o estado no início e só o copia a cada chamada.
- Nas categorias 3 e 5, F e PRF continuam com SHA-256, e H, T, H_msg e PRF_msg passam para SHA-512.

## Os vetores do NIST

Do ACVP-Server (commit `c719d09`), pasta `SLH-DSA-*-FIPS205`:

| Teste | Casos | Resultado |
|---|---:|---|
| keyGen | 120 (10 por conjunto) | todos iguais |
| sigVer | 504 (válidas, R/FORS/hiperárvore adulterados, mensagem trocada, tamanho errado) | todos corretos |
| sigGen | 624 (72 grupos: interna, pura e pré-hash com 12 funções de hash, determinística e com aleatoriedade) | todas iguais, byte a byte (45 min em Python puro) |

A assinatura determinística (PK.seed no lugar da aleatoriedade) e a com aleatoriedade conferem byte
a byte, nas interfaces interna, pura e com pré-hash. A amostra em
`vetores/acvp-slhdsa-amostra.json` guarda o SHA-256 das assinaturas esperadas, em vez das
assinaturas, para o arquivo ficar pequeno.

## Referências deste capítulo

- NIST. **FIPS 205: Stateless Hash-Based Digital Signature Standard.** Agosto de 2024.
- Aumasson et al. **SPHINCS+: Submission to the NIST post-quantum project, v.3.1.** 2022.
- Hülsing et al. **XMSS: eXtended Merkle Signature Scheme.** RFC 8391, 2018.
- Groot Bruinderink, Hülsing. **"Oops, I did it again": security of one-time signatures under
  two-message attacks.** SAC 2017.
- Merkle. **Secrecy, Authentication, and Public Key Systems.** Tese, Stanford, 1979.
