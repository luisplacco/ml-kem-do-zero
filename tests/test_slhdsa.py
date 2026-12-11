"""SLH-DSA (FIPS 205) contra os vetores do NIST. Amostra em vetores/acvp-slhdsa-amostra.json.

O conjunto completo passou em 11/12/2026. Para rodá-lo de novo, aponte ACVP_SLHDSA_DIR para a pasta com
SLH-DSA-keyGen-FIPS205.json, SLH-DSA-sigGen-FIPS205.json e SLH-DSA-sigVer-FIPS205.json (o
internalProjection.json de cada pasta do ACVP-Server). Chaves e verificação levam segundos; as
assinaturas levam dezenas de minutos e só rodam com SLHDSA_LENTO=1.
"""

import hashlib
import json
import os
import random
from pathlib import Path

import pytest

from mlkem import slhdsa as S

AMOSTRA = json.loads((Path(__file__).parent.parent / "vetores" / "acvp-slhdsa-amostra.json").read_text())
LENTO = os.environ.get("SLHDSA_LENTO") == "1"
h = bytes.fromhex


def assinar(g, c, p):
    addrnd = None if g["deterministic"] else h(c["additionalRandomness"])
    if g["signatureInterface"] == "internal":
        return S.sign_internal(h(c["message"]), h(c["sk"]), addrnd, p)
    return S.sign(h(c["sk"]), h(c["message"]), h(c["context"]), p,
                  None if g["preHash"] == "pure" else c["hashAlg"], g["deterministic"], addrnd)


def verificar(g, c, p):
    if g["signatureInterface"] == "internal":
        return S.verify_internal(h(c["message"]), h(c["signature"]), h(c["pk"]), p)
    return S.verify(h(c["pk"]), h(c["message"]), h(c["signature"]), h(c["context"]), p,
                    None if g["preHash"] == "pure" else c["hashAlg"])


# ------------------------------------------------------------------ amostra

def test_tamanhos_da_tabela_2():
    esperado = {"128s": 7856, "128f": 17088, "192s": 16224, "192f": 35664, "256s": 29792, "256f": 49856}
    assert len(S.PARAMETROS) == 12
    for nome, p in S.PARAMETROS.items():
        assert p.tamanho_assinatura == esperado[nome[-4:]]
        assert p.tamanho_pk == {16: 32, 24: 48, 32: 64}[p.n]
        assert p.h == p.d * p.hp


@pytest.mark.parametrize("c", AMOSTRA["keyGen"], ids=lambda c: c["parameterSet"])
def test_keygen_amostra(c):
    p = S.PARAMETROS[c["parameterSet"]]
    assert S.keygen_internal(h(c["skSeed"]), h(c["skPrf"]), h(c["pkSeed"]), p) == (h(c["sk"]), h(c["pk"]))


def _id_sig(c):
    return f'{c["parameterSet"]}-{c["interface"]}-{c["preHash"]}-{"det" if c["deterministic"] else "alea"}'


@pytest.mark.parametrize("c", AMOSTRA["sigGen"], ids=_id_sig)
def test_assinatura_amostra(c):
    if c["parameterSet"].endswith("s") and not LENTO:
        pytest.skip("conjunto 's': de 5 a 9 s por assinatura; rode com SLHDSA_LENTO=1")
    p = S.PARAMETROS[c["parameterSet"]]
    g = {"deterministic": c["deterministic"], "signatureInterface": c["interface"], "preHash": c["preHash"]}
    sig = assinar(g, c, p)
    assert hashlib.sha256(sig).hexdigest() == c["sha256_signature"]


@pytest.mark.parametrize("c", AMOSTRA["sigVer"], ids=lambda c: c["reason"])
def test_verificacao_amostra(c):
    p = S.PARAMETROS[c["parameterSet"]]
    g = {"signatureInterface": "external", "preHash": "pure"}
    assert verificar(g, c, p) == c["testPassed"]


# ------------------------------------------------------------------ conjunto completo

def _grupos(nome):
    base = Path(os.environ["ACVP_SLHDSA_DIR"])
    return json.loads((base / f"SLH-DSA-{nome}-FIPS205.json").read_text())["testGroups"]


@pytest.mark.skipif("ACVP_SLHDSA_DIR" not in os.environ, reason="conjunto completo fora do repositório")
def test_conjunto_completo_chaves_e_verificacao():
    total = 0
    for g in _grupos("keyGen"):
        p = S.PARAMETROS[g["parameterSet"]]
        for c in g["tests"]:
            assert S.keygen_internal(h(c["skSeed"]), h(c["skPrf"]), h(c["pkSeed"]), p) == (h(c["sk"]), h(c["pk"]))
            total += 1
    for g in _grupos("sigVer"):
        p = S.PARAMETROS[g["parameterSet"]]
        for c in g["tests"]:
            assert verificar(g, c, p) == c["testPassed"], (g["tgId"], c["tcId"], c["reason"])
            total += 1
    assert total == 120 + 504


@pytest.mark.skipif("ACVP_SLHDSA_DIR" not in os.environ or not LENTO, reason="leva dezenas de minutos")
def test_conjunto_completo_assinaturas():
    total = 0
    for g in _grupos("sigGen"):
        p = S.PARAMETROS[g["parameterSet"]]
        for c in g["tests"]:
            assert assinar(g, c, p) == h(c["signature"]), (g["tgId"], c["tcId"])
            total += 1
    assert total == 624


# ------------------------------------------------------------------ propriedades

P = S.PARAMETROS["SLH-DSA-SHAKE-128f"]


def test_assinar_e_verificar_com_contexto_e_pre_hash():
    sk, pk = S.keygen(P)
    for pre in (None, "SHA2-256", "SHAKE-128"):
        sig = S.sign(sk, b"mensagem", b"ctx", P, pre)
        assert S.verify(pk, b"mensagem", sig, b"ctx", P, pre)
        assert not S.verify(pk, b"mensagen", sig, b"ctx", P, pre)
        assert not S.verify(pk, b"mensagem", sig, b"ctz", P, pre)
    assert not S.verify(pk, b"mensagem", sig, bytes(256), P)


def test_aleatoria_muda_a_assinatura_deterministica_nao():
    sk, _ = S.keygen(P)
    assert S.sign(sk, b"m", b"", P, deterministica=True) == S.sign(sk, b"m", b"", P, deterministica=True)
    assert S.sign(sk, b"m", b"", P) != S.sign(sk, b"m", b"", P)


def _wots(semente=0):
    rnd = random.Random(semente)
    f = S._Funcoes(P, rnd.randbytes(P.n))
    sk_seed = rnd.randbytes(P.n)
    adrs = bytearray(32)
    S.set_key_pair(adrs, 5)
    return f, sk_seed, adrs, S.wots_pkgen(f, sk_seed, bytearray(adrs)), rnd


def test_wots_assinatura_reconstroi_a_chave():
    f, sk_seed, adrs, pk, rnd = _wots()
    m = rnd.randbytes(P.n)
    sig = S.wots_sign(f, m, sk_seed, bytearray(adrs))
    assert S.wots_pk_from_sig(f, sig, m, bytearray(adrs)) == pk
    assert S.wots_pk_from_sig(f, sig, rnd.randbytes(P.n), bytearray(adrs)) != pk


def test_checksum_impede_forjar_com_uma_assinatura():
    """Andar para a frente na cadeia aumenta um dígito da mensagem e diminui o checksum: alguma
    cadeia sempre precisaria andar para TRÁS, o que exige inverter o hash."""
    rnd = random.Random(1)
    m = rnd.randbytes(P.n)
    conhecido = S.digitos_wots(P, m)
    for _ in range(5000):
        outra = rnd.randbytes(P.n)
        assert any(d < c for d, c in zip(S.digitos_wots(P, outra), conhecido))


def test_wots_reaproveitado_permite_forjar():
    """Com quatro mensagens assinadas pela mesma chave WOTS+, cada cadeia fica conhecida a partir do
    menor dígito visto; uma mensagem nova com todos os dígitos acima disso se assina sem a chave."""
    f, sk_seed, adrs, pk, rnd = _wots(2)
    vistos = [rnd.randbytes(P.n) for _ in range(4)]
    assinaturas = [S.wots_sign(f, m, sk_seed, bytearray(adrs)) for m in vistos]
    n = P.n
    menor = []  # (dígito, valor da cadeia nesse dígito) mais baixo de cada cadeia
    for i in range(P.len):
        d, j = min((S.digitos_wots(P, m)[i], j) for j, m in enumerate(vistos))
        menor.append((d, assinaturas[j][i * n:(i + 1) * n]))
    for _ in range(20000):
        alvo = rnd.randbytes(P.n)
        digitos = S.digitos_wots(P, alvo)
        if all(d >= m for d, (m, _) in zip(digitos, menor)):
            break
    else:
        pytest.fail("nenhuma mensagem forjável em 20000 tentativas")
    forjada = bytearray()
    for i, (d, (m, valor)) in enumerate(zip(digitos, menor)):
        a = bytearray(adrs)
        S.set_chain(a, i)
        forjada += S.chain(f, valor, m, d - m, a)
    assert alvo not in vistos
    assert S.wots_pk_from_sig(f, bytes(forjada), alvo, bytearray(adrs)) == pk


def test_chave_fors_nao_depende_da_mensagem():
    """A chave pública FORS de uma folha é fixa: assinaturas de resumos diferentes na mesma folha
    levam à mesma chave, e é ela (sempre a mesma) que a WOTS+ da hiperárvore assina."""
    rnd = random.Random(3)
    f = S._Funcoes(P, rnd.randbytes(P.n))
    sk_seed = rnd.randbytes(P.n)
    chaves = set()
    for _ in range(3):
        md = rnd.randbytes((P.k * P.a + 7) // 8)
        adrs = S._adrs_fors(7, 2)
        sig = S.fors_sign(f, md, sk_seed, adrs)
        chaves.add(S.fors_pk_from_sig(f, sig, md, S._adrs_fors(7, 2)))
    assert len(chaves) == 1


def test_endereco_comprimido_do_sha2():
    adrs = bytearray(32)
    S.set_layer(adrs, 3)
    S.set_tree(adrs, 0x0102030405060708)
    S.set_type_and_clear(adrs, S.FORS_TREE)
    S.set_key_pair(adrs, 9)
    S.set_tree_height(adrs, 4)
    S.set_tree_index(adrs, 77)
    c = adrs[3:4] + adrs[8:16] + adrs[19:20] + adrs[20:32]
    assert len(c) == 22 and c[0] == 3 and c[1:9] == bytes.fromhex("0102030405060708") and c[9] == S.FORS_TREE
