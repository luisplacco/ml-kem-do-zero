"""Handshake TLS 1.3 de verdade com X25519MLKEM768, em Python puro. Rode da raiz:

    python -m experimentos.handshake [host]

Manda só o ClientHello, lê o voo do servidor até o Finished e fecha (sem mandar o Finished do
cliente: nenhum dado de aplicação trafega). Confere o Finished, o CertificateVerify e o nome do
site, e grava a sessão em vetores/handshake-<host>.json para os testes refazerem tudo offline.
Não liga o certificado a uma autoridade raiz: contra um intermediário ativo, não prova identidade.
"""

from __future__ import annotations

import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from mlkem import tls13 as T

RAIZ = Path(__file__).resolve().parent.parent


def main() -> None:
    host = sys.argv[1] if len(sys.argv) > 1 else "cloudflare.com"
    t0 = time.perf_counter()
    s = T.handshake(host)
    t_rede = time.perf_counter() - t0
    r = T.provar(s)
    tipos = {8: "EncryptedExtensions"}
    print(f"host {host} ({s.ip}), {len(s.registros)} registros recebidos em {t_rede:.2f} s")
    print(f"share do servidor: {r['tamanho_share_servidor']} bytes; segredo combinado: {len(r['segredo_compartilhado'])} bytes")
    print(f"1º registro cifrado decifrado: tipo de conteúdo {r['tipo_conteudo']} (22 = handshake), "
          f"1ª mensagem tipo {r['primeira_mensagem']} ({tipos.get(r['primeira_mensagem'], '?')})")
    v = T.verificar_servidor(s)
    nomes = {8: "EncryptedExtensions", 11: "Certificate", 15: "CertificateVerify", 20: "Finished"}
    print("mensagens cifradas do servidor:", ", ".join(nomes.get(t, str(t)) for t in v["mensagens"]))
    print(f"certificado: {v['sujeito']} (emitido por {v['emissor']}, válido de {v['validade'][0]} a {v['validade'][1]})")
    print(f"nome {host} no certificado: {v['nome_ok']}; CertificateVerify (0x{v['esquema']:04x}): {v['certificate_verify_ok']}; "
          f"Finished: {v['finished_ok']}; certificado assinado pelo intermediário: {v['folha_assinada_pelo_intermediario']}")
    gravar = {
        "host": host, "ip": s.ip, "quando_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"),
        "aviso": "sessão de teste: o voo do servidor até o Finished, nenhum dado de aplicação; chaves descartáveis",
        "d": s.d.hex(), "z": s.z.hex(), "x25519_privada": s.x25519_privada.hex(),
        "client_hello": s.client_hello.hex(), "server_hello": s.server_hello.hex(),
        "registros": [[c.hex(), b.hex()] for c, b in s.registros],
    }
    destino = RAIZ / "vetores" / f"handshake-{host}.json"
    destino.write_text(json.dumps(gravar, indent=1), encoding="utf-8")
    print("gravado", destino.relative_to(RAIZ))


if __name__ == "__main__":
    main()
