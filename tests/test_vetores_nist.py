"""Vetores oficiais do NIST (ACVP) para ML-KEM. Amostra de 60 casos em vetores/acvp-amostra.json.

O conjunto completo (240 casos) passou em 10/12/2026; para rodá-lo de novo, aponte a
variável de ambiente ACVP_DIR para a pasta com os internalProjection.json originais.
"""

import json
import os
from pathlib import Path

import pytest

from mlkem import nucleo as M

AMOSTRA = json.loads((Path(__file__).parent.parent / "vetores" / "acvp-amostra.json").read_text())


def casos():
    for g in AMOSTRA["grupos"]:
        for t in g["casos"]:
            yield pytest.param(g["funcao"], g["parametros"], t, id=f'{g["funcao"]}-{g["parametros"]}-{t["tcId"]}')


def conferir(funcao, nome, t):
    p = M.PARAMETROS[nome]
    b = lambda campo: bytes.fromhex(t[campo])
    if funcao == "keyGen":
        ek, dk = M.keygen_internal(p, b("d"), b("z"))
        return ek == b("ek") and dk == b("dk")
    if funcao == "encapsulation":
        K, c = M.encaps_internal(p, b("ek"), b("m"))
        return K == b("k") and c == b("c")
    if funcao == "decapsulation":
        # Com texto cifrado adulterado (testPassed = False) o NIST espera o K da rejeição implícita.
        K, aceitou = M.decaps_internal(p, b("dk"), b("c"), detalhe=True)
        return K == b("k") and aceitou == t["testPassed"]
    if funcao == "decapsulationKeyCheck":
        return M.checar_chave_decapsulamento(p, b("dk")) == t["testPassed"]
    if funcao == "encapsulationKeyCheck":
        return M.checar_chave_encapsulamento(p, b("ek")) == t["testPassed"]
    raise AssertionError(funcao)


@pytest.mark.parametrize("funcao,nome,t", list(casos()))
def test_amostra_acvp(funcao, nome, t):
    assert conferir(funcao, nome, t)


@pytest.mark.skipif("ACVP_DIR" not in os.environ, reason="conjunto completo fora do repositório")
def test_conjunto_completo():
    base = Path(os.environ["ACVP_DIR"])
    total = 0
    for arquivo, func_fixa in (("ML-KEM-keyGen-FIPS203.json", "keyGen"), ("ML-KEM-encapDecap-FIPS203.json", None)):
        for g in json.loads((base / arquivo).read_text())["testGroups"]:
            for t in g["tests"]:
                assert conferir(func_fixa or g["function"], g["parameterSet"], t), t["tcId"]
                total += 1
    assert total == 240


def test_sabotagem_byte_de_dominio(monkeypatch):
    # Sem o byte k em G(d || k) (o Kyber da rodada 3), nenhum vetor de keyGen pode passar.
    original = M.G
    monkeypatch.setattr(M, "G", lambda c: original(c[:32]) if len(c) == 33 else original(c))
    kg = [(g["parametros"], t) for g in AMOSTRA["grupos"] if g["funcao"] == "keyGen" for t in g["casos"]]
    assert kg and not any(conferir("keyGen", nome, t) for nome, t in kg)


def test_sabotagem_um_zeta(monkeypatch):
    zetas = list(M.ZETAS)
    zetas[5] = (zetas[5] + 1) % M.Q
    monkeypatch.setattr(M, "ZETAS", zetas)
    kg = [(g["parametros"], t) for g in AMOSTRA["grupos"] if g["funcao"] == "keyGen" for t in g["casos"]]
    assert not any(conferir("keyGen", nome, t) for nome, t in kg)
