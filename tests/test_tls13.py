"""Agenda de chaves do TLS 1.3 contra o exemplo da RFC 8448 (seção 3) e o combinador híbrido."""

import hashlib
import json
from pathlib import Path

from mlkem import hibrido
from mlkem import tls13 as T
from mlkem import x25519 as X

V = json.loads((Path(__file__).parent.parent / "vetores" / "rfc8448-1rtt.json").read_text())
h = bytes.fromhex


def test_x25519_do_exemplo_da_rfc_8448():
    assert X.chave_publica(h(V["cliente_x25519_privada"])) == h(V["cliente_x25519_publica"])
    assert X.chave_publica(h(V["servidor_x25519_privada"])) == h(V["servidor_x25519_publica"])
    assert X.segredo_compartilhado(h(V["cliente_x25519_privada"]), h(V["servidor_x25519_publica"])) == h(V["segredo_ecdhe"])


def test_agenda_de_chaves_da_rfc_8448():
    ch, sh = h(V["client_hello"]), h(V["server_hello"])
    assert hashlib.sha256(ch + sh).digest() == h(V["hash_ch_sh"])
    k = T.agenda_handshake(h(V["segredo_ecdhe"]), ch, sh)
    assert k.early_secret == h(V["early_secret"])
    assert k.derived == h(V["derived"])
    assert k.handshake_secret == h(V["handshake_secret"])
    assert k.c_hs_traffic == h(V["c_hs_traffic"])
    assert k.s_hs_traffic == h(V["s_hs_traffic"])
    chave, iv = T.chave_e_iv(k.s_hs_traffic, tamanho_chave=16)  # o exemplo usa AES-128-GCM
    assert chave == h(V["s_hs_chave_aes128"]) and iv == h(V["s_hs_iv"])


def test_le_o_server_hello_da_rfc_8448_e_recusa_hrr():
    # O ServerHello do exemplo é de X25519 puro (0x001d): o leitor tem de reclamar do grupo.
    try:
        T.ler_server_hello(h(V["server_hello"]))
    except AssertionError as e:
        assert "0x001d" in str(e)
    else:
        raise AssertionError("aceitou grupo errado")
    hrr = bytearray(h(V["server_hello"]))
    hrr[6:38] = T.RANDOM_HRR
    try:
        T.ler_server_hello(bytes(hrr))
    except ValueError as e:
        assert "HelloRetryRequest" in str(e)
    else:
        raise AssertionError("não detectou HelloRetryRequest")


def test_hibrido_ida_e_volta_e_tamanhos():
    cliente = hibrido.Cliente.novo(bytes(32), bytes(range(32)), bytes([7]) * 32)
    assert len(cliente.compartilhamento) == 1216
    share_servidor, segredo_servidor = hibrido.servidor_responde(cliente.compartilhamento, bytes([1]) * 32, bytes([9]) * 32)
    assert len(share_servidor) == 1120 and len(segredo_servidor) == 64
    assert cliente.finalizar(share_servidor) == segredo_servidor


def test_client_hello_bem_formado():
    cliente = hibrido.Cliente.novo(bytes(32), bytes(32), bytes([5]) * 32)
    ch = T.montar_client_hello("exemplo.test", cliente.compartilhamento, bytes(32), bytes(32))
    assert ch[0] == 1 and int.from_bytes(ch[1:4], "big") == len(ch) - 4
    assert cliente.compartilhamento in ch


def test_finished_do_servidor_rfc8448():
    """RFC 8448 §3: o Finished do servidor cobre CH, SH, EE, Certificate e CertificateVerify."""
    import json
    from pathlib import Path
    v = json.loads((Path(__file__).parent.parent / "vetores" / "rfc8448-1rtt.json").read_text(encoding="utf-8"))
    h = bytes.fromhex
    assert T.expand_label(h(v["s_hs_traffic"]), "finished", b"", 32) == h(v["chave_finished_servidor"])
    transcricao = b"".join(h(v[k]) for k in ("client_hello", "server_hello", "encrypted_extensions",
                                              "certificate", "certificate_verify"))
    assert T.finished_esperado(h(v["s_hs_traffic"]), transcricao) == h(v["finished_servidor"])
    # Sem o CertificateVerify na transcrição, não bate: o Finished amarra a conversa inteira.
    assert T.finished_esperado(h(v["s_hs_traffic"]), transcricao[:-136]) != h(v["finished_servidor"])
