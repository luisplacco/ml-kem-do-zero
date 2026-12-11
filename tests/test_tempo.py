"""Capítulo 5: vazamento de tempo. Os testes conferem a lógica; as medições ficam em experimentos/tempo.py."""

import hmac

from mlkem import nucleo as M
from mlkem import referencia_c as C


def test_divisao_trocada_por_multiplicacao_da_o_mesmo_resultado():
    # KyberSlash: as fórmulas sem DIV têm de bater com a divisão em TODAS as entradas.
    for x in range(M.Q):
        assert C.tomsg_sem_divisao(x) == M.compress(1, x) == (((x << 1) + M.Q // 2) // M.Q) & 1
        assert C.compress4_sem_divisao(x) == M.compress(4, x)
        assert C.compress5_sem_divisao(x) == M.compress(5, x)


def test_verify_e_cmov_do_c():
    a = bytes(range(64))
    assert C.verify_c(a, a) == 0
    for i in (0, 31, 63):
        b = bytearray(a)
        b[i] ^= 0x80
        assert C.verify_c(a, bytes(b)) == 1
    x = bytes([0xAA]) * 32
    r = bytes(32)
    assert C.cmov_c(r, x, 1) == x and C.cmov_c(r, x, 0) == r


def test_escolher_sem_desvio():
    s, n = bytes([1]) * 32, bytes([2]) * 32
    assert M.escolher_sem_desvio(True, s, n) == s
    assert M.escolher_sem_desvio(False, s, n) == n


def test_decaps_compara_com_compare_digest(monkeypatch):
    chamadas = []
    original = hmac.compare_digest

    def espiao(a, b):
        chamadas.append((len(a), len(b)))
        return original(a, b)

    monkeypatch.setattr(M.hmac, "compare_digest", espiao)
    p = M.ML_KEM_512
    ek, dk = M.keygen_internal(p, bytes(32), bytes(32))
    K, c = M.encaps_internal(p, ek, bytes(32))
    assert M.decaps_internal(p, dk, c) == K
    assert chamadas == [(len(c), len(c))]
