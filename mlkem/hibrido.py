"""X25519MLKEM768: a troca de chaves híbrida do TLS 1.3 (draft-ietf-tls-ecdhe-mlkem-05, seção 4).

- cliente → servidor: ek do ML-KEM-768 (1.184 B) ‖ chave pública X25519 (32 B) = 1.216 B
- servidor → cliente: texto cifrado do ML-KEM (1.088 B) ‖ chave pública X25519 (32 B) = 1.120 B
- segredo: segredo do ML-KEM (32 B) ‖ segredo do X25519 (32 B) = 64 B

A ideia do híbrido: a conexão só cai se as DUAS partes caírem. Se um computador quântico
quebrar o X25519, sobra o ML-KEM; se alguém achar um furo no ML-KEM (ou num código dele),
sobra o X25519. Note a ordem: aqui o ML-KEM vem primeiro (ao contrário do nome do grupo),
por causa das regras de certificação FIPS (seção 5 do rascunho).
"""

from __future__ import annotations

from dataclasses import dataclass

from . import nucleo as M
from . import x25519 as X

P = M.ML_KEM_768
TAM_EK, TAM_C = 384 * P.k + 32, 32 * (P.du * P.k + P.dv)  # 1.184 e 1.088


@dataclass
class Cliente:
    ek: bytes
    dk: bytes
    x_priv: bytes
    x_pub: bytes

    @classmethod
    def novo(cls, d: bytes, z: bytes, x_priv: bytes) -> "Cliente":
        ek, dk = M.keygen_internal(P, d, z)
        return cls(ek, dk, x_priv, X.chave_publica(x_priv))

    @property
    def compartilhamento(self) -> bytes:
        return self.ek + self.x_pub

    def finalizar(self, share_servidor: bytes) -> bytes:
        if len(share_servidor) != TAM_C + 32:
            raise ValueError(f"share do servidor com {len(share_servidor)} bytes; esperado {TAM_C + 32}")
        c, x_pub_servidor = share_servidor[:TAM_C], share_servidor[TAM_C:]
        return M.decaps_internal(P, self.dk, c) + X.segredo_compartilhado(self.x_priv, x_pub_servidor)


def servidor_responde(share_cliente: bytes, m: bytes, x_priv: bytes) -> tuple[bytes, bytes]:
    """O lado do servidor: devolve (share do servidor, segredo de 64 bytes)."""
    if len(share_cliente) != TAM_EK + 32:
        raise ValueError(f"share do cliente com {len(share_cliente)} bytes; esperado {TAM_EK + 32}")
    ek, x_pub_cliente = share_cliente[:TAM_EK], share_cliente[TAM_EK:]
    if not M.checar_chave_encapsulamento(P, ek):
        raise ValueError("chave de encapsulamento inválida")
    K, c = M.encaps_internal(P, ek, m)
    return c + X.chave_publica(x_priv), K + X.segredo_compartilhado(x_priv, x_pub_cliente)
