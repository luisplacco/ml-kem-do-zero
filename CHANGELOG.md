# Histórico

## 0.12.0 (11/12/2026)

- Capítulo 14: por que o decapsulamento recifra a mensagem. O K-PKE sem a transformação de
  Fujisaki–Okamoto é atacado em `mlkem/oraculo.py`. Fecha a issue #11.
  - **6 consultas** de decifração entregam a chave secreta do K-PKE do ML-KEM-512 (9 no 768, 12 no
    1024), e o s recuperado é igual ao da chave, coeficiente por coeficiente;
  - a alavanca: um texto cifrado com u' = x numa única posição e v' = t em todas faz
    w_j = t − x·s_i[j], a mesma conta nas 256 posições, então **uma** consulta separa os valores de
    256 coeficientes de uma vez;
  - x e t só podem ser valores da grade de descompressão, e a conta é mod q (o grupo que uma consulta
    marca não é um intervalo), então as consultas são escolhidas por busca exaustiva entre as poucas
    assinaturas distintas — 70 no 512, 26 no 768 — e o mínimo teórico ⌈log₂(2η+1)⌉ é alcançado;
  - o ML-KEM recusa os 27 textos cifrados do ataque e devolve J(z‖c) em todos; a peça frágil continua
    dentro da chave, intacta, e quem expuser o `kpke_decrypt` dela entrega s nas mesmas consultas.
- `experimentos/oraculo.py` gera `docs/resultados-oraculo.md`.

## 0.11.0 (11/12/2026)

- Capítulo 10, seção nova: a fronteira por **tamanho** do capítulo 8, agora com BKZ
  (`experimentos/bkz_tamanho.py`). Fecha a issue #8.
  - o BKZ-10 acha as 3 instâncias que o LLL não resolveu (uma em n = 75, duas em n = 80); o BKZ-20
    não precisou entrar;
  - o preço: de 28 a 56 min por redução, de 13 a 33 vezes o LLL, na dimensão 161;
  - n = 85 e n = 90 ficaram de fora (a rodada passou de 3 h), então a fronteira do BKZ-10 por tamanho
    está acima de 80 e não foi localizada.
- Capítulo 13: a chance de falha **de uma cifragem específica** (`mlkem/boosting.py`). Quem cifra
  conhece r, e1, e2 e a chave pública, logo conhece os pesos que multiplicam o ruído da chave; a
  distribuição do erro sai pela mesma convolução do capítulo 12, com pesos. Fecha a issue #10.
  - a cifragem típica falha muito menos que a média: quase toda a chance de falha do ML-KEM vem de
    uma fração minúscula das cifragens, e é disso que o *failure boosting* (D'Anvers et al., PKC
    2019) tenta se aproveitar;
  - escolher cifragens **não** diminui o trabalho total (1/E[q·1{q ≥ θ}] ≥ 1/E[q]): troca trabalho
    local por consultas ao dono da chave, que é o recurso escasso;
  - com os pesos todos no máximo — caso que nenhuma cifragem alcança — a chance ainda exige milhões
    de consultas no ML-KEM-768;
  - sem compressão a chance é **exatamente zero** nos brinquedos: é c_u que abre a porta.
- `experimentos/boosting.py` gera `docs/resultados-boosting.md`, com a conta condicionada posta à
  prova: a mesma cifragem contra 10.000 chaves novas, num brinquedo com o d_u do ML-KEM de verdade.

## 0.10.0 (11/12/2026)

- Capítulo 12: a taxa de falha de decifração do ML-KEM refeita do zero (`mlkem/falhas.py`), pela
  distribuição exata do erro. Fecha a issue #9.
  - dá os mesmos números do script dos autores do Kyber (2^−139,14, 2^−165,24, 2^−175,20);
  - a Tabela 1 do FIPS 203 (2^−138,8, 2^−164,8, 2^−174,8) sai contando como falha também o erro
    +832, que decifra certo o bit 0 e errado o bit 1; o valor exato, na média dos dois bits, fica no
    meio;
  - a chave pública arredondada para 11 bits não explica a diferença (daria 2^−125,6 no 512).
- `experimentos/falhas.py`: o K-PKE de verdade com parâmetros de brinquedo erra um pouco **mais** que
  a conta prevê. A causa: o arredondamento de v depende do resto do erro (por s·u), e com d_u pequeno
  o erro se acumula na grade de passo q/2^d_u. No ML-KEM-768 esse acúmulo não aparece: o histograma
  medido coincide com o da conta.
- A convolução usa `math.sumprod`: cada conjunto do ML-KEM leva uns 2 s.

## 0.9.0 (11/12/2026)

- **SLH-DSA** (FIPS 205) em `mlkem/slhdsa.py`: WOTS+, XMSS, hiperárvore e FORS, os 12 conjuntos de
  parâmetros (SHA2 e SHAKE, "s" e "f"), interfaces interna, pura e pré-hash, assinatura
  determinística e com aleatoriedade. Conferido com os **1.248 vetores do NIST** (120 de chaves, 624
  de assinatura, 504 de verificação). Fecha a issue #7.
- `experimentos/slhdsa.py` e capítulo 11:
  - custo em chamadas de hash (128s: 2,2 milhões para assinar, 2,2 mil para verificar);
  - WOTS+ reaproveitado: com 4 a 6 mensagens na mesma chave, alvos forjáveis aparecem, e a assinatura
    forjada passa;
  - a conta do FORS: com 2^64 assinaturas, a média sobre as folhas fica no alvo de cada categoria ou
    pouco acima (de 255,9 a 256,0 bits na categoria 5; 131 a 134 na 1).
- Amostra de 35 vetores em `vetores/acvp-slhdsa-amostra.json`; nas assinaturas guarda o SHA-256 da
  esperada, para o arquivo ficar pequeno.

## 0.8.0 (11/12/2026)

- Capítulo 10: o BKZ de `mlkem/reticulado.py` contra o LLL, nas **mesmas** instâncias da varredura de
  ruído do capítulo 8 (n = 30, dimensão 61). Fecha a issue #6.
  - o LLL acha 0 de 3 com η = 192; o BKZ-20 acha 3 de 3, com o segredo só 1,23 vez mais curto que o
    vetor típico do reticulado; com η = 256 (razão 1,17), 1 de 3;
  - δ medido num reticulado sem segredo: LLL 1,0163, BKZ-10 1,0131, BKZ-15 1,0137, BKZ-20 1,0121.
- `experimentos/bkz.py` gera `docs/resultados-bkz.md`.
- O capítulo 10 diz o que a regra "razão ≈ δ^d" acerta (a direção do deslocamento) e o que não
  acerta (o tamanho).

## 0.7.0 (11/12/2026)

- O handshake real vai até o Finished do servidor e confere as peças da identidade: o **Finished** (HMAC
  sobre a conversa inteira, conferido com a RFC 8448), o **CertificateVerify** (ECDSA P-256 escrito
  do zero, 10 de 10 vetores da RFC 6979), o **nome** no certificado (regra do curinga da RFC 6125)
  e a assinatura do intermediário sobre o certificado do site. Fecha a issue #5.
- Sessões da Cloudflare e do Google regravadas até o Finished, com testes de sabotagem (outro nome,
  texto de contexto trocado, um bit no ClientHello).
- Capítulo 9. A cadeia até uma autoridade raiz continua **sem** validação: contra um intermediário
  ativo, que apresentaria o próprio certificado com o nome certo, as peças ainda não provam nada.
- A transcrição do CertificateVerify e do Finished é montada por posição (tudo até a mensagem), não
  por tipo, para não quebrar se o servidor mandar outra mensagem antes do certificado.

## 0.6.0 (11/12/2026)

- Capítulo 8: ataque primal (embutimento de Kannan + LLL exato) a LWE de brinquedo com q = 3.329 e
  η = 2. O LLL acha o segredo em todos os sorteios até n = 70, em 2 de 3 com n = 75 e em 1 de 3 com
  n = 80. Com n = 30 fixo, falha a partir de η ≈ 96. Fecha a issue #4.
- `experimentos/lwe.py`: as duas fronteiras, a razão entre o segredo e o vetor "típico" (heurística
  gaussiana) e o fator δ medido do LLL (1,016 a 1,019).
- Correção: o ataque só aceita um vetor **curto**. A "conferência" b − A·s − e ≡ 0 (mod q) vale para
  qualquer vetor com última coordenada ±1 e não provava nada. A versão antiga contava como falha um
  caso em que o segredo estava na base.
- Entra também um BKZ simples em `mlkem/reticulado.py` (enumeração de Schnorr–Euchner e inserção por
  matriz unimodular), já testado, ainda sem capítulo: issue #6.

## 0.5.0 (11/12/2026)

- ML-DSA (FIPS 204) do zero em `mlkem/mldsa.py`: os 615 vetores do NIST passam (75 de geração
  de chaves, 360 de assinatura e 180 de verificação), com assinatura determinística e *hedged*,
  pré-hash com 12 funções de hash e μ externo. Fecha a issue #2.
- `experimentos/mldsa.py`: as voltas do laço de rejeição batem com a Tabela 1 do FIPS 204, e a
  medição do que vazaria sem a rejeição (sinal de z contra o de c·s1, por faixa).
- Capítulo 7.
- Entra também `mlkem/reticulado.py` (LLL em inteiros exatos e um ataque a LWE de brinquedo),
  ainda sem capítulo: ele vem na próxima versão, com a issue #4.

## 0.4.0 (11/12/2026)

- X25519MLKEM768, o híbrido do TLS 1.3 (draft-ietf-tls-ecdhe-mlkem-05), com X25519, HKDF,
  ChaCha20-Poly1305 e a agenda de chaves do TLS 1.3 escritos do zero e conferidos com as RFCs
  7748, 5869, 8439 e 8448 (vetores extraídos do texto das RFCs por script).
- Handshake real com `cloudflare.com` e `google.com`: o 1º registro cifrado decifra, então o
  segredo híbrido é o mesmo dos servidores. Sessões gravadas e refeitas offline nos testes, com
  sabotagem de um bit em cada metade do segredo. Fecha a issue #3.
- Capítulo 6.

## 0.3.0 (11/12/2026)

- Decapsulamento compara com `hmac.compare_digest` (o `==` vazava onde c e c' diferem) e escolhe
  o segredo com máscara de bits, como o `cmov` do C. Fecha a issue #1.
- `verify`, `cmov` e as fórmulas sem divisão do KyberSlash (código C) portadas e testadas em
  todas as entradas.
- Capítulo 5 e `experimentos/tempo.py` (medição do `==` contra `compare_digest`).
- Correção: o FIPS 203 não fala de "tempo constante"; o que ele proíbe é a marca de rejeição
  sair do algoritmo em qualquer forma.

## 0.2.0 (10/12/2026)

- Revisão "tr1" dos vetores do NIST: mais 261 casos, todos passando (total: 501). Tabela dos
  casos difíceis de rejeição implícita no capítulo 1.
- Amostra no repositório passa de 60 para 87 casos (um de cada motivo da tr1).
- README: número de adoção atualizado com a fonte primária (Cloudflare, 73 % em 01/12/2026).

## 0.1.0 (10/12/2026)

- ML-KEM completo (FIPS 203, Alg. 3 a 18 e checagens da seção 7) em Python puro.
- Conferido com os 240 vetores oficiais do NIST (ACVP); amostra de 60 no repositório.
- Testes de sabotagem: sem o byte de domínio ou com um ζ errado, nenhum vetor passa.
- NTT conferida contra a conta da escola; contagem 65.536 × 3.584 multiplicações.
- Código C de referência (pq-crystals/kyber) decifrado: tabela de ζ, Montgomery, Barrett, limite de 16 bits.
- Capítulos 1 a 4 em português, incluindo a notícia de dezembro de 2026.
