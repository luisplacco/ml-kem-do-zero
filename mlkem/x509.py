"""O mínimo de X.509 (RFC 5280) em DER para o TLS: chave pública, nomes e validade do certificado.

DER é "tipo, tamanho, valor" (TLV), com estruturas dentro de estruturas. Este leitor só anda pela
árvore; não confere a cadeia até uma autoridade raiz, nem revogação.
"""

from __future__ import annotations

from dataclasses import dataclass

OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
OID_P256 = "1.2.840.10045.3.1.7"
OID_SAN = "2.5.29.17"
OID_CN = "2.5.4.3"
OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2"
OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3"


def ler_tlv(dados: bytes, p: int = 0) -> tuple[int, bytes, int]:
    """Lê um TLV a partir de p. Devolve (tag, valor, posição logo depois)."""
    tag = dados[p]
    tam = dados[p + 1]
    p += 2
    if tam & 0x80:
        n = tam & 0x7F
        tam = int.from_bytes(dados[p:p + n], "big")
        p += n
    return tag, dados[p:p + tam], p + tam


def filhos(valor: bytes) -> list[tuple[int, bytes]]:
    saida, p = [], 0
    while p < len(valor):
        tag, v, p = ler_tlv(valor, p)
        saida.append((tag, v))
    return saida


def oid(valor: bytes) -> str:
    partes = [valor[0] // 40, valor[0] % 40]
    n = 0
    for b in valor[1:]:
        n = (n << 7) | (b & 0x7F)
        if not b & 0x80:
            partes.append(n)
            n = 0
    return ".".join(map(str, partes))


@dataclass
class Certificado:
    tbs: bytes  # a parte assinada (TBSCertificate), com o próprio TLV
    algoritmo_da_chave: str
    curva: str | None
    chave_publica: bytes  # conteúdo do BIT STRING, sem o byte de "bits não usados"
    nao_antes: str
    nao_depois: str
    cn_do_sujeito: str | None
    cn_do_emissor: str | None
    nomes_dns: list[str]
    algoritmo_da_assinatura: str  # como o EMISSOR assinou este certificado
    assinatura: bytes


def _cn(nome: bytes) -> str | None:
    for _, rdn in filhos(nome):  # SET
        for _, atributo in filhos(rdn):  # SEQUENCE { OID, valor }
            (_, o), (_, v) = filhos(atributo)
            if oid(o) == OID_CN:
                return v.decode("utf-8", "replace")
    return None


def ler_certificado(der: bytes) -> Certificado:
    _, cert, _ = ler_tlv(der)
    _, tbs, fim_tbs = ler_tlv(cert)
    tbs_tlv = cert[:fim_tbs]
    (_, alg_assinatura), (_, bits_assinatura) = filhos(cert[fim_tbs:])
    campos = filhos(tbs)
    i = 1 if campos[0][0] == 0xA0 else 0  # [0] versão é opcional
    _serial, _alg, emissor, validade, sujeito, spki = campos[i:i + 6]
    extensoes = [v for t, v in campos[i + 6:] if t == 0xA3]

    # SubjectPublicKeyInfo ::= SEQUENCE { AlgorithmIdentifier { OID, parâmetros }, BIT STRING }
    id_alg, bits = (v for _, v in filhos(spki[1]))
    partes = filhos(id_alg)
    alg_oid = oid(partes[0][1])
    curva = oid(partes[1][1]) if len(partes) > 1 and partes[1][0] == 0x06 else None  # RSA traz NULL
    (_, ini), (_, fim) = filhos(validade[1])[:2]

    nomes: list[str] = []
    for ext in extensoes:
        for _, e in filhos(filhos(ext)[0][1]):
            partes = filhos(e)
            if oid(partes[0][1]) == OID_SAN:
                for tag, v in filhos(ler_tlv(partes[-1][1])[1]):
                    if tag == 0x82:  # [2] dNSName
                        nomes.append(v.decode("ascii"))
    return Certificado(tbs_tlv, alg_oid, curva, bits[1:], ini.decode(), fim.decode(),
                       _cn(sujeito[1]), _cn(emissor[1]), nomes,
                       oid(filhos(alg_assinatura)[0][1]), bits_assinatura[1:])


def nome_confere(host: str, nomes: list[str]) -> bool:
    """RFC 6125: '*' só no rótulo mais à esquerda e casa exatamente um rótulo."""
    host = host.lower().rstrip(".")
    for nome in (n.lower() for n in nomes):
        if nome == host:
            return True
        if nome.startswith("*.") and "." in host:
            if host.split(".", 1)[1] == nome[2:]:
                return True
    return False
