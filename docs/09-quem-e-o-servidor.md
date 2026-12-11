# 9. Quem é o servidor? Finished, CertificateVerify e o certificado

O [capítulo 6](06-hibrido-no-tls.md) terminou com uma prova pela metade: o 1º registro cifrado
decifrou, então o segredo híbrido era o mesmo dos servidores. Mas segredo combinado com **quem**?
Um intermediário ativo poderia ter feito o ML-KEM e o X25519 conosco no lugar do site. Este
capítulo fecha o handshake do lado do servidor e confere, em Python puro, as **peças** com que o
TLS prova a identidade. A conclusão, já adiantada: as peças conferem, mas sem a última delas (uma
autoridade raiz confiável) elas ainda não seguram um intermediário ativo.

Rode `python -m experimentos.handshake cloudflare.com` (ou `google.com`).

## O que o servidor manda depois do ServerHello

Tudo isto vem cifrado com a chave de handshake. Nas duas sessões gravadas (11/12/2026), veio num
único registro:

| Mensagem | cloudflare.com | google.com | Para quê |
|---|---:|---:|---|
| EncryptedExtensions | 10 B | 6 B | opções da conexão (era o que o capítulo 6 decifrava) |
| Certificate | 2.581 B | 3.561 B | a cadeia de certificados: o do site e o do intermediário (e mais um) |
| CertificateVerify | 79 B | 79 B | uma assinatura ECDSA feita **agora**, com a chave do certificado |
| Finished | 36 B | 36 B | um HMAC sobre toda a conversa |

## As três conferências

**1. CertificateVerify: o servidor tem a chave privada do certificado.** Ele assina

    64 espaços ‖ "TLS 1.3, server CertificateVerify" ‖ 0x00 ‖ SHA-256(transcrição até o Certificate)

com a chave privada correspondente ao certificado. A transcrição inclui o ClientHello **com o
nosso key_share híbrido** e o ServerHello com o dele. Então a assinatura amarra o certificado
à troca de chaves desta conexão: quem trocasse os key_shares teria de refazer essa assinatura **com
a chave daquele certificado**. Isso só segura um intermediário se o certificado for confiável, e é
aí que entra a cadeia (abaixo): o intermediário pode simplesmente apresentar um certificado dele. O
texto de contexto impede reaproveitar a assinatura em outro papel: um teste mostra que, com
"client" no lugar de "server", ela deixa de valer.

O esquema escolhido pelos dois servidores foi `ecdsa_secp256r1_sha256` (0x0403). O ECDSA P-256 foi
escrito do zero em [`mlkem/ecdsa.py`](../mlkem/ecdsa.py) e conferido com os 10 vetores P-256 da
RFC 6979 (a chave pública, o k determinístico, r e s de cada um).

**2. O nome do site está no certificado.** O certificado lista os nomes em que vale (extensão
*subjectAltName*). A regra do curinga (RFC 6125) é mais estrita do que parece: `*.google.com`
vale para `www.google.com`, mas **não** para `google.com` nem para `a.b.google.com`. O certificado
do Google traz `google.com` à parte por isso.

**3. Finished: o servidor viu a mesma conversa e conhece o segredo.** O Finished é um HMAC, com uma
chave tirada do segredo de handshake, sobre o hash de **todas** as mensagens até o CertificateVerify
(RFC 8446 §4.4.4). Ele foi conferido contra o exemplo da RFC 8448 e contra os dois servidores. Se
uma única mensagem tivesse sido alterada no caminho, ele não bateria.

## E a cadeia?

O certificado do site é assinado por um **intermediário** (WE1 na Cloudflare, WE2 no Google, os
dois do Google Trust Services). O código confere essa assinatura também (ECDSA P-256 com SHA-256)
e ela passa nos dois. Mas o intermediário também chega pelo próprio servidor: essa conferência
mostra que a cadeia está **bem montada**, não que ela é **confiável**.

O passo seguinte não está feito:

| Certificado | Chave | Assinado por | Como |
|---|---|---|---|
| cloudflare.com / *.google.com | P-256 | WE1 / WE2 | ECDSA com SHA-256: **conferido** |
| WE1 / WE2 | P-256 | GTS Root R4 | ECDSA com SHA-384, mas a chave da GTS Root R4 é **P-384**: não implementado |
| GTS Root R4 (cópia cruzada) | P-384 | GlobalSign Root CA | RSA com SHA-256: não implementado |

E mesmo com as curvas todas, faltaria o essencial de uma validação de verdade: comparar a raiz com
uma lista de autoridades confiáveis, conferir datas e revogação. **Do jeito que está, um
intermediário ativo passaria em todas as conferências deste capítulo**: geraria a própria chave
P-256, um certificado com o nome certo, um "intermediário" que o assine, assinaria o
CertificateVerify e calcularia o Finished com o segredo que combinou conosco. Contra quem só escuta
a conexão, a troca de chaves híbrida já protege; contra quem se mete no meio, falta a âncora de
confiança. Este código é para ver as peças, não para confiar nele.

## Um detalhe pós-quântico

A troca de chaves destas conexões já é pós-quântica (X25519MLKEM768), mas a **assinatura** ainda é
ECDSA, que um computador quântico grande quebraria. A diferença de urgência vem do tempo:

- uma troca de chaves gravada hoje pode ser decifrada **depois**, quando existir o computador
  quântico ("guarde agora, decifre depois");
- uma assinatura só precisa resistir **durante** o handshake: forjar a identidade de um servidor
  daqui a dez anos não abre uma conexão de hoje.

Por isso a troca de chaves migrou primeiro. Trocar o ECDSA pelo ML-DSA também custa bytes: o
CertificateVerify de hoje tem 79 bytes, e uma única assinatura ML-DSA-44 tem 2.420
([capítulo 7](07-ml-dsa.md)). Uma cadeia tem várias assinaturas e chaves públicas.

## O que foi conferido

| O quê | Como | Resultado |
|---|---|---|
| ECDSA P-256 | 10 vetores da RFC 6979 (A.2.5), extraídos do texto por script | 10 de 10 |
| Finished | exemplo da RFC 8448 (seção 3) e as duas sessões reais | confere |
| CertificateVerify | as duas sessões reais | confere; com o texto de contexto trocado, não |
| Nome no certificado | as duas sessões reais e 6 casos de curinga | confere; com outro host, não |
| Certificado do site assinado pelo intermediário | as duas sessões reais | confere |
| A cadeia termina numa raiz confiável | — | **não feito**: sem isso, nada acima segura um intermediário ativo |
