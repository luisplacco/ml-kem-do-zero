# 6. O híbrido de verdade: X25519MLKEM768 num handshake real

Quando o seu navegador abre um site da Cloudflare ou do Google hoje, a troca de chaves
provavelmente não é só ML-KEM nem só curva elíptica: é as duas juntas, no grupo
**X25519MLKEM768**. Este capítulo monta esse híbrido com o ML-KEM daqui e um X25519 escrito do
zero, e termina com um **handshake TLS 1.3 de verdade** contra `cloudflare.com` e `google.com`,
em Python puro.

## Por que híbrido

São duas apostas diferentes:

- **X25519** (curva elíptica) tem décadas de análise, mas cai diante de um computador quântico
  grande (algoritmo de Shor);
- **ML-KEM** resiste ao quântico até onde se sabe, mas é bem mais novo; o capítulo 5 mostrou
  como até o código oficial dele já vazou.

Juntando as duas, a conexão só fica exposta se **as duas** caírem.

## A construção (draft-ietf-tls-ecdhe-mlkem-05, 26/05/2026)

| Mensagem | Conteúdo | Tamanho |
|---|---|---:|
| cliente → servidor (`key_share` do ClientHello) | ek do ML-KEM-768 ‖ chave pública X25519 | 1.184 + 32 = **1.216 B** |
| servidor → cliente (`key_share` do ServerHello) | texto cifrado do ML-KEM ‖ chave pública X25519 | 1.088 + 32 = **1.120 B** |
| segredo que entra na agenda de chaves do TLS | segredo do ML-KEM ‖ segredo do X25519 | 32 + 32 = **64 B** |

Dois detalhes do rascunho:

- **A ordem é ao contrário do nome.** O grupo se chama "X25519MLKEM768", mas o ML-KEM vem
  primeiro. O motivo é regulatório (seção 5 do rascunho): a norma do NIST (SP 800-56C) aceita
  juntar dois segredos desde que o **primeiro** venha de um esquema aprovado pelo FIPS, numa
  implementação certificada. O rascunho põe a curva primeiro nos grupos com P-256 e P-384,
  porque implementações certificadas dessas curvas vão continuar mais comuns nos próximos anos;
  no X25519MLKEM768 quem vai na frente, e precisa de certificação, é o ML-KEM.
- **Checagem de "tudo zero" obrigatória.** Se a chave X25519 recebida for um ponto de ordem
  pequena, o segredo sai zero para qualquer chave privada. O cliente tem de abortar
  (`x25519.segredo_compartilhado`).

Código: `mlkem/hibrido.py`. Número do grupo no TLS: 4588 (0x11EC).

## As camadas, cada uma conferida antes de ir para a rede

Um handshake que falha não diz onde está o erro. Por isso cada peça foi conferida contra a sua
RFC antes da primeira conexão:

| Peça | Arquivo | Conferida com |
|---|---|---|
| X25519 (escada de Montgomery) | `mlkem/x25519.py` | RFC 7748: vetores das seções 5.2 e 6.1, 1 e 1.000 iterações; o par de chaves da RFC 8448 |
| HKDF-SHA256 | `mlkem/simetricos.py` | RFC 5869, casos 1 a 3 |
| ChaCha20, Poly1305 e o AEAD | `mlkem/simetricos.py` | RFC 8439, seções 2.3.2, 2.5.2 e 2.8.2 |
| Agenda de chaves do TLS 1.3 | `mlkem/tls13.py` | RFC 8448 (exemplo "Simple 1-RTT"): early secret, derived, handshake secret, c/s hs traffic, chave e IV |
| ML-KEM-768 | `mlkem/nucleo.py` | os 501 vetores do NIST (capítulos 1 a 5) |

Os vetores das RFCs foram **extraídos do texto das RFCs por script** (em `vetores/`), não
copiados à mão.

## O handshake

`python -m experimentos.handshake cloudflare.com` faz isto:

1. sorteia as chaves do ML-KEM-768 e do X25519 e monta um ClientHello que oferece **só**
   X25519MLKEM768 e **só** TLS_CHACHA20_POLY1305_SHA256;
2. lê o ServerHello: o servidor devolve o texto cifrado do ML-KEM e a chave X25519 dele
   (1.120 bytes);
3. decapsula, faz o X25519, junta os 64 bytes e roda a agenda de chaves do TLS 1.3;
4. decifra o primeiro registro cifrado do servidor.

O passo 4 é a prova. O registro é cifrado e **autenticado** com ChaCha20-Poly1305; a tag de 16
bytes só confere se a chave estiver certa, e a chave só está certa se os 64 bytes do segredo
forem idênticos aos do servidor. Resultado, em 11/12/2026:

| Servidor | share recebido | 1º registro cifrado |
|---|---:|---|
| `cloudflare.com` | 1.120 B | tag confere; 1ª mensagem: EncryptedExtensions |
| `google.com` | 1.120 B | tag confere; 1ª mensagem: EncryptedExtensions |

As duas sessões estão gravadas em `vetores/handshake-*.json` (só chaves descartáveis e o começo
do handshake; nenhum dado trafegou). O teste `tests/test_handshake_gravado.py` refaz tudo
offline e mostra a sabotagem: **trocar um único bit** da metade ML-KEM ou da metade X25519 do
segredo faz a tag falhar.

## O que isso prova, e o que não prova

- **Prova** que o ML-KEM-768 e o X25519 daqui conversam com os servidores de duas empresas
  diferentes e chegam ao mesmo segredo que eles. (Qual biblioteca TLS cada um roda não é
  público aqui; podem até ter código em comum.)
- **Não prova** que o servidor é quem diz ser: este capítulo não confere o certificado. Isso
  ficou para o [capítulo 9](09-quem-e-o-servidor.md) (v0.7.0), que confere as peças (o Finished, o
  CertificateVerify com um ECDSA escrito do zero e o nome no certificado) e mostra o que ainda falta. Também não é um cliente
  TLS completo: ele para no Finished do servidor e fecha a conexão.
- O rascunho avisa que a análise de segurança depende da transcrição do TLS 1.3; juntar
  segredos assim **não é automaticamente seguro em outros protocolos**.

## Fontes

- draft-ietf-tls-ecdhe-mlkem-05 (26/05/2026): <https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/>
- RFC 7748 (X25519): <https://www.rfc-editor.org/rfc/rfc7748>
- RFC 5869 (HKDF): <https://www.rfc-editor.org/rfc/rfc5869>
- RFC 8439 (ChaCha20-Poly1305): <https://www.rfc-editor.org/rfc/rfc8439>
- RFC 8446 (TLS 1.3): <https://www.rfc-editor.org/rfc/rfc8446>
- RFC 8448 (exemplos de TLS 1.3): <https://www.rfc-editor.org/rfc/rfc8448>
