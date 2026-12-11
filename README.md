# ML-KEM do zero: a criptografia pós-quântica que todo mundo está discutindo

Estudo, em português, do **ML-KEM** (padrão FIPS 203 do NIST, agosto de 2024): o algoritmo
"resistente a computador quântico" que já protege a maior parte das conexões HTTPS dos
navegadores modernos. Ele foi escrito aqui **do zero, em Python puro, direto do texto do
padrão**, e conferido contra os vetores de teste oficiais do NIST.

Desde a v0.5.0 o repositório também tem o **ML-DSA** (FIPS 204), a assinatura digital da mesma
família, conferida com outros 615 vetores do NIST ([capítulo 7](docs/07-ml-dsa.md)). Desde a v0.9.0,
também o **SLH-DSA** (FIPS 205), a assinatura que depende só de hash, com 1.248 vetores
([capítulo 11](docs/11-slh-dsa.md)).

> ⚠️ **Código de estudo.** Não é de tempo constante: a comparação do decapsulamento usa
> `hmac.compare_digest` desde a v0.3.0, mas o Python em si não é
> ([capítulo 5](docs/05-vazamento-de-tempo.md)). Também não foi auditado. Não use para proteger nada de
> verdade. Para isso existem bibliotecas mantidas (OpenSSL 3.5+, BoringSSL, liboqs, Go 1.24+).

## Por que agora

- Em **1º/12/2026** saíram quatro artigos sobre algoritmos quânticos contra problemas de
  reticulados (*lattices*), a base do ML-KEM. A comunidade se dividiu entre "não quebra
  nada" e "acelerem a migração". O [capítulo 4](docs/04-a-noticia-de-dezembro.md) resume o
  que as fontes primárias dizem.
- Segundo a própria Cloudflare (blog, 01/12/2026), **73 %** do tráfego de pessoas que chega à
  rede dela já usa criptografia pós-quântica (em março de 2026 eram mais de 60 %).

Muita gente está discutindo o ML-KEM; pouca gente viu o que tem dentro dele. É isso que este
repositório mostra.

## O que foi conferido

| O quê | Como | Resultado |
|---|---|---|
| Geração de chaves, encapsulamento, decapsulamento e checagens de chave | **240 vetores oficiais do NIST** (ACVP), nos três conjuntos de parâmetros | 240 de 240 |
| Casos difíceis da revisão "tr1" do NIST | **261 vetores** a mais, 126 deles de decapsulamento com nomes como *m' mismatch - off by one term* | 261 de 261 |
| Rejeição implícita | textos cifrados adulterados: o segredo devolvido tem de ser o pseudoaleatório J(z‖c) | 81 de 81 |
| O teste não passa por acaso | tirar o byte de domínio do FIPS 203 (voltar ao Kyber da rodada 3) ou errar **um** ζ | 0 de 25 |
| NTT = multiplicação de verdade | comparação com a conta da escola em Z_q[X]/(X²⁵⁶+1) | igual |
| Código C de referência decifrado | tabela de ζ do `pq-crystals/kyber` recalculada pela fórmula; reduções de Montgomery e Barrett reproduzidas em 16 bits | igual, número a número |
| Correção do KyberSlash (dez/2023) | as fórmulas sem divisão do código C contra a divisão, em todas as 3.329 entradas | iguais |
| **ML-DSA (FIPS 204): chaves, assinatura e verificação** | **615 vetores do NIST**: 3 conjuntos, assinatura determinística e *hedged*, mensagem pura e pré-hash com 12 funções de hash, μ externo, 4 tipos de adulteração | 615 de 615 |
| **SLH-DSA (FIPS 205): chaves, assinatura e verificação** | **1.248 vetores do NIST**: os 12 conjuntos (SHA2 e SHAKE, "s" e "f"), assinatura determinística e com aleatoriedade, pura e pré-hash, 6 tipos de assinatura inválida (R, FORS ou hiperárvore adulterados, mensagem trocada, curta ou longa demais) | 1.248 de 1.248 |
| Por que WOTS+ é de uma vez só | uma chave WOTS+ assinando 1 a 6 mensagens; 100.000 alvos sorteados | com 1 a 3, nenhum forjável (nesta chave); com 4, 21; com 6, 115, e a forjada passa na verificação ([capítulo 11](docs/11-slh-dsa.md)) |
| Atacar um LWE de brinquedo | LLL em inteiros exatos (bases conferidas com frações) e ataque primal, com q = 3.329 e η = 2 como no ML-KEM | acha o segredo até n = 70; começa a falhar em n = 75 (2 de 3) e 1 de 3 em n = 80 ([capítulo 8](docs/08-lwe-de-brinquedo.md)) |
| O BKZ na fronteira por tamanho | as 3 instâncias que o LLL não resolveu em n = 75 e n = 80, agora com BKZ-10 | o BKZ-10 acha as três; levou de 28 a 56 min cada, de 13 a 33 vezes o LLL ([capítulo 10](docs/10-bkz.md)) |
| **Taxa de falha: a Tabela 1 do FIPS 203** | distribuição exata do erro de decifração, por convolução, contra o script dos autores do Kyber e contra o K-PKE com parâmetros de brinquedo | 2^−138,77, 2^−164,81 e 2^−174,76, os números do padrão, contando como falha o erro +832 (que só derruba o bit 1); o script dos autores não conta e dá 0,4 bit a menos ([capítulo 12](docs/12-taxa-de-falha.md)) |
| **O K-PKE sozinho entrega a chave** | ataque de cifragem escolhida ao K-PKE sem a transformação de Fujisaki–Okamoto, nos três conjuntos | **6 consultas** de decifração dão a chave secreta do ML-KEM-512 (9 no 768, 12 no 1024); os mesmos textos cifrados, no ML-KEM inteiro, são recusados nos 27 casos ([capítulo 14](docs/14-por-que-a-reencriptacao.md)) |
| **Escolher a cifragem que falha mais** | chance de falha condicionada ao ruído de cada cifragem, em 1.200 cifragens sorteadas; e a mesma cifragem contra 40.000 chaves, no K-PKE de brinquedo | a cifragem típica falha muito menos que a média, e quase toda a chance vem de uma fração minúscula delas; a escolha não diminui o trabalho total, só troca trabalho local por consultas ([capítulo 13](docs/13-escolher-a-cifragem.md)) |
| BKZ contra LLL nas mesmas instâncias | BKZ com enumeração de Schnorr–Euchner, blocos 10, 15 e 20; n = 30 e ruído crescente | o LLL para numa razão (vetor típico ÷ segredo) perto de 2; o BKZ-20 acha 3 de 3 com razão 1,23 ([capítulo 10](docs/10-bkz.md)) |
| **Handshake TLS 1.3 real com X25519MLKEM768** | ClientHello em Python puro para `cloudflare.com` e `google.com`; decifrar a 1ª resposta cifrada prova que o segredo híbrido é o mesmo dos servidores | os dois conferem |
| **Peças da identidade do servidor** | Finished (RFC 8448 e os dois servidores), CertificateVerify com ECDSA P-256 do zero (10 vetores da RFC 6979), nome no certificado e assinatura do intermediário | as peças conferem; **sem** raiz confiável, ainda não seguram um intermediário ativo ([capítulo 9](docs/09-quem-e-o-servidor.md)) |

E o lado do tempo: comparar 1.088 bytes com `==` leva cerca de 45 ns se a diferença está no 1º byte e
quase o dobro (80 a 85 ns) se está no último; o `hmac.compare_digest` não muda com a posição
([resultados de tempo](docs/resultados-tempo.md)).

E o tema de sempre, complexidade: multiplicar dois polinômios de grau 255 custa **65.536**
multiplicações pela conta da escola (O(n²)) e **3.584** pela NTT (O(n log n)), 18 vezes menos
([resultados](docs/resultados.md)).

## Leitura guiada

1. [O que é o ML-KEM, sem matemática pesada](docs/01-o-que-e-ml-kem.md)
2. [NTT: multiplicar polinômios em O(n log n)](docs/02-ntt.md)
3. [Decifrando o código C de referência (pq-crystals/kyber)](docs/03-decifrando-pq-crystals.md)
4. [A notícia de dezembro de 2026, pelas fontes primárias](docs/04-a-noticia-de-dezembro.md)
5. [Vazamento de tempo: a comparação c == c' e o KyberSlash](docs/05-vazamento-de-tempo.md)
6. [O híbrido de verdade: X25519MLKEM768 num handshake real](docs/06-hibrido-no-tls.md)
7. [ML-DSA: a assinatura da mesma família](docs/07-ml-dsa.md)
8. [Quebrando um LWE de brinquedo com LLL](docs/08-lwe-de-brinquedo.md)
9. [Quem é o servidor? Finished, CertificateVerify e o certificado](docs/09-quem-e-o-servidor.md)
10. [BKZ: o LLL com blocos](docs/10-bkz.md)
11. [SLH-DSA: assinatura só com hash](docs/11-slh-dsa.md)
12. [A taxa de falha: refazendo a Tabela 1 do FIPS 203](docs/12-taxa-de-falha.md)
13. [Escolher a cifragem que falha mais](docs/13-escolher-a-cifragem.md)
14. [Por que a reencriptação existe](docs/14-por-que-a-reencriptacao.md)
12. [Resultados](docs/resultados.md) · [Resultados de tempo](docs/resultados-tempo.md) · [Resultados do ML-DSA](docs/resultados-mldsa.md) · [Resultados do LWE](docs/resultados-lwe.md) · [Resultados do BKZ](docs/resultados-bkz.md) · [Resultados do SLH-DSA](docs/resultados-slhdsa.md) · [Referências](docs/referencias.md)

## Código

| Arquivo | O que tem |
|---|---|
| [`mlkem/nucleo.py`](mlkem/nucleo.py) | o padrão inteiro, um algoritmo por função (Alg. 3 a 18 e seção 7), com o número do algoritmo em cada uma |
| [`mlkem/referencia_c.py`](mlkem/referencia_c.py) | a NTT do código C de referência, com aritmética de 16 bits imitando o C |
| [`mlkem/complexidade.py`](mlkem/complexidade.py) | conta da escola contra NTT, com contagem de multiplicações |
| [`experimentos/tempo.py`](experimentos/tempo.py) | gera `docs/resultados-tempo.md` |
| [`mlkem/x25519.py`](mlkem/x25519.py) | X25519 (RFC 7748), a metade clássica do híbrido |
| [`mlkem/simetricos.py`](mlkem/simetricos.py) | HKDF, ChaCha20 e Poly1305 (RFC 5869 e 8439) |
| [`mlkem/hibrido.py`](mlkem/hibrido.py), [`mlkem/tls13.py`](mlkem/tls13.py) | X25519MLKEM768 e o começo de um handshake TLS 1.3 |
| [`mlkem/ecdsa.py`](mlkem/ecdsa.py), [`mlkem/x509.py`](mlkem/x509.py) | ECDSA P-256 (com o k determinístico da RFC 6979) e o mínimo de X.509 para ler o certificado |
| [`experimentos/handshake.py`](experimentos/handshake.py) | handshake real até o Finished do servidor, conferindo as peças da identidade: `python -m experimentos.handshake cloudflare.com` |
| [`mlkem/mldsa.py`](mlkem/mldsa.py) | ML-DSA (FIPS 204), com o número do algoritmo do padrão em cada função |
| [`experimentos/mldsa.py`](experimentos/mldsa.py) | gera `docs/resultados-mldsa.md` (tamanhos, voltas do laço de rejeição, o que vazaria sem ele) |
| [`mlkem/slhdsa.py`](mlkem/slhdsa.py) | SLH-DSA (FIPS 205): WOTS+, XMSS, hiperárvore e FORS, um algoritmo do padrão por função |
| [`experimentos/slhdsa.py`](experimentos/slhdsa.py) | gera `docs/resultados-slhdsa.md` (custo em hashes, WOTS+ reaproveitado, conta do FORS) |
| [`mlkem/reticulado.py`](mlkem/reticulado.py) | LLL em inteiros exatos, o ataque primal a LWE de brinquedo e um BKZ simples |
| [`experimentos/lwe.py`](experimentos/lwe.py) | gera `docs/resultados-lwe.md` (fronteira do ataque por tamanho e por ruído, fator δ) |
| [`experimentos/bkz.py`](experimentos/bkz.py) | gera `docs/resultados-bkz.md` (LLL contra BKZ-10/15/20 nas mesmas instâncias, δ de cada um) |
| [`experimentos/bkz_tamanho.py`](experimentos/bkz_tamanho.py) | gera `docs/resultados-bkz-tamanho.md` (o BKZ onde o LLL falha por tamanho; remonta a tabela do log se a rodada for interrompida) |
| [`mlkem/falhas.py`](mlkem/falhas.py) | distribuição exata do erro de decifração e a taxa de falha, com as três regras de fronteira |
| [`experimentos/falhas.py`](experimentos/falhas.py) | gera `docs/resultados-falhas.md` (Tabela 1, K-PKE de brinquedo, onde a conta erra) |
| [`mlkem/boosting.py`](mlkem/boosting.py) | a chance de falha condicionada ao ruído de uma cifragem, e a referência extrema |
| [`experimentos/boosting.py`](experimentos/boosting.py) | gera `docs/resultados-boosting.md` (variação entre cifragens, orçamento de consultas, prova no K-PKE) |
| [`mlkem/oraculo.py`](mlkem/oraculo.py) | o ataque de cifragem escolhida ao K-PKE: escolha das consultas e recuperação de s |
| [`experimentos/oraculo.py`](experimentos/oraculo.py) | gera `docs/resultados-oraculo.md` (consultas por conjunto, e o ML-KEM recusando os mesmos textos) |
| [`vetores/acvp-amostra.json`](vetores/acvp-amostra.json) | 87 dos 501 vetores do NIST, com a origem fixada |
| [`experimentos/medir.py`](experimentos/medir.py) | gera `docs/resultados.md` |

```python
from mlkem import nucleo as M

ek, dk = M.keygen(M.ML_KEM_768)     # Ana gera o par de chaves e publica ek
K1, c = M.encaps(M.ML_KEM_768, ek)  # Beto usa ek: ganha o segredo K1 e manda c
K2 = M.decaps(M.ML_KEM_768, dk, c)  # Ana abre c com dk
assert K1 == K2                     # os dois têm o mesmo segredo de 32 bytes
```

## Como rodar

```bash
python -m venv .venv
.venv/bin/pip install pytest        # no Windows: .venv\Scripts\pip install pytest
.venv/bin/python -m pytest          # testes (amostras: 87 vetores do ML-KEM, 38 do ML-DSA e 35 do SLH-DSA)
.venv/bin/python -m experimentos.medir
.venv/bin/python -m experimentos.mldsa
.venv/bin/python -m experimentos.slhdsa
```

Para rodar os 501 vetores, baixe os `internalProjection.json` das pastas `ML-KEM-keyGen-FIPS203`,
`ML-KEM-encapDecap-FIPS203` e `ML-KEM-encapDecap-FIPS203-tr1` do
[ACVP-Server](https://github.com/usnistgov/ACVP-Server), renomeie cada um com o nome da pasta
(`ML-KEM-keyGen-FIPS203.json` etc.) e aponte `ACVP_DIR` para onde estão. Para os 615 do ML-DSA,
faça o mesmo com `ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204` e `ML-DSA-sigVer-FIPS204` e
aponte `ACVP_MLDSA_DIR`. Para os 1.248 do SLH-DSA, `SLH-DSA-keyGen-FIPS205`, `SLH-DSA-sigGen-FIPS205`
e `SLH-DSA-sigVer-FIPS205` com `ACVP_SLHDSA_DIR`; as assinaturas levam dezenas de minutos e só rodam
com `SLHDSA_LENTO=1`.

Só a biblioteca padrão do Python (o `hashlib` já tem SHA3 e SHAKE). Python 3.10 ou mais novo.

## Outros projetos

Há outras implementações em Python puro do ML-KEM, por exemplo
[GiacomoPope/kyber-py](https://github.com/GiacomoPope/kyber-py), e do ML-DSA, por exemplo
[GiacomoPope/dilithium-py](https://github.com/GiacomoPope/dilithium-py). Nada foi copiado delas:
este repositório foi escrito a partir dos PDFs do FIPS 203, 204 e 205, e o foco é a explicação
em português.

## Licença

MIT. Os vetores em `vetores/` são do NIST (sem proteção de direito autoral nos EUA, conforme o
README do ACVP-Server). A tabela de ζ citada nos testes vem do `pq-crystals/kyber`
(domínio público CC0 ou Apache 2.0).
