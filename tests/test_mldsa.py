"""ML-DSA (FIPS 204) contra os vetores do NIST. Amostra em vetores/acvp-mldsa-amostra.json.

O conjunto completo (615 casos) passou em 11/12/2026. Para rodá-lo de novo, aponte ACVP_MLDSA_DIR
para a pasta com ML-DSA-keyGen-FIPS204.json, ML-DSA-sigGen-FIPS204.json e ML-DSA-sigVer-FIPS204.json.
"""

import json
import os
from pathlib import Path

import pytest

from mlkem import mldsa as D

AMOSTRA = json.loads((Path(__file__).parent.parent / "vetores" / "acvp-mldsa-amostra.json").read_text())
h = bytes.fromhex


def assinar(g, c, p):
    rnd = bytes(32) if g["deterministic"] else h(c["rnd"])
    if g["signatureInterface"] == "internal":
        if g["externalMu"]:
            return D.sign_internal(h(c["sk"]), b"", rnd, p, mu=h(c["mu"]))
        return D.sign_internal(h(c["sk"]), h(c["message"]), rnd, p)
    return D.sign(h(c["sk"]), h(c["message"]), h(c["context"]), rnd, p, None if g["preHash"] == "pure" else c["hashAlg"])


def verificar(g, c, p):
    if g["signatureInterface"] == "internal":
        if g["externalMu"]:
            return D.verify_internal(h(c["pk"]), b"", h(c["signature"]), p, mu=h(c["mu"]))
        return D.verify_internal(h(c["pk"]), h(c["message"]), h(c["signature"]), p)
    return D.verify(h(c["pk"]), h(c["message"]), h(c["signature"]), h(c["context"]), p,
                    None if g["preHash"] == "pure" else c["hashAlg"])


def conferir(funcao, g, c):
    p = D.PARAMETROS[g["parameterSet"]]
    if funcao == "keyGen":
        return D.keygen_internal(h(c["seed"]), p) == (h(c["pk"]), h(c["sk"]))
    if funcao == "sigGen":
        return assinar(g, c, p) == h(c["signature"])
    return verificar(g, c, p) == c["testPassed"]


def casos():
    for g in AMOSTRA["grupos"]:
        for c in g["casos"]:
            yield pytest.param(g["funcao"], g, c, id=f'{g["funcao"]}-{g["parameterSet"]}-{c["tcId"]}')


@pytest.mark.parametrize("funcao,g,c", list(casos()))
def test_amostra(funcao, g, c):
    assert conferir(funcao, g, c)


@pytest.mark.skipif("ACVP_MLDSA_DIR" not in os.environ, reason="conjunto completo fora do repositório")
def test_conjunto_completo():
    base = Path(os.environ["ACVP_MLDSA_DIR"])
    total = 0
    for nome, funcao in (("keyGen", "keyGen"), ("sigGen", "sigGen"), ("sigVer", "sigVer")):
        for g in json.loads((base / f"ML-DSA-{nome}-FIPS204.json").read_text())["testGroups"]:
            for c in g["tests"]:
                assert conferir(funcao, g, c), (nome, c["tcId"])
                total += 1
    assert total == 615


def test_zeta_eh_raiz_512_primitiva():
    assert pow(D.ZETA, 512, D.Q) == 1 and pow(D.ZETA, 256, D.Q) == D.Q - 1


def test_ntt_completa_multiplica_igual_a_escola():
    import random

    rnd = random.Random(1)
    a = [rnd.randrange(D.Q) for _ in range(256)]
    b = [rnd.randrange(D.Q) for _ in range(256)]
    escola = [0] * 256
    for i in range(256):
        for j in range(256):
            if i + j < 256:
                escola[i + j] += a[i] * b[j]
            else:
                escola[i + j - 256] -= a[i] * b[j]
    assert D.ntt_inv([x * y % D.Q for x, y in zip(D.ntt(a), D.ntt(b))]) == [x % D.Q for x in escola]


def test_assina_e_verifica_e_recusa_mensagem_trocada():
    p = D.ML_DSA_44
    pk, sk = D.keygen_internal(bytes(32), p)
    sig = D.sign(sk, b"ola", b"", bytes(32), p)
    assert len(sig) == D.tamanho_assinatura(p) == 2420 and len(pk) == D.tamanho_pk(p) == 1312
    assert D.verify(pk, b"ola", sig, b"", p)
    assert not D.verify(pk, b"olb", sig, b"", p)
    assert not D.verify(pk, b"ola", sig, b"outro contexto", p)


def test_decompose_reconstroi():
    for gamma2 in (D.ML_DSA_44.gamma2, D.ML_DSA_65.gamma2):
        for r in list(range(0, 3000)) + list(range(D.Q - 3000, D.Q)):
            r1, r0 = D.decompose(r, gamma2)
            assert (r1 * 2 * gamma2 + r0) % D.Q == r


def test_dica_adulterada_cai_na_decodificacao():
    """O caso "modified signature - hint" da amostra já é recusado no HintBitUnpack (Alg. 21 devolve ⊥)."""
    vistos = 0
    for g in AMOSTRA["grupos"]:
        for c in g["casos"]:
            if g["funcao"] == "sigVer" and "hint" in c.get("reason", ""):
                p = D.PARAMETROS[g["parameterSet"]]
                assert D.sig_decode(h(c["signature"]), p)[2] is None
                vistos += 1
    assert vistos >= 1
