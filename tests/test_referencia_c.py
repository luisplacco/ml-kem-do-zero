"""Decifrando pq-crystals/kyber (ref/, commit 3edd5af): tabela, reduções e a NTT em 16 bits."""

import random

from mlkem import nucleo as M
from mlkem import referencia_c as C
from mlkem.complexidade import multiplicar_escola

# Copiada de ref/ntt.c (commit 3edd5af5991927164edd4aacebfcbee00b8064e7). Domínio público (CC0).
ZETAS_DO_NTT_C = [
    -1044, -758, -359, -1517, 1493, 1422, 287, 202, -171, 622, 1577, 182, 962, -1202, -1474, 1468,
    573, -1325, 264, 383, -829, 1458, -1602, -130, -681, 1017, 732, 608, -1542, 411, -205, -1571,
    1223, 652, -552, 1015, -1293, 1491, -282, -1544, 516, -8, -320, -666, -1618, -1162, 126, 1469,
    -853, -90, -271, 830, 107, -1421, -247, -951, -398, 961, -1508, -725, 448, -1065, 677, -1275,
    -1103, 430, 555, 843, -1251, 871, 1550, 105, 422, 587, 177, -235, -291, -460, 1574, 1653,
    -246, 778, 1159, -147, -777, 1483, -602, 1119, -1590, 644, -872, 349, 418, 329, -156, -75,
    817, 1097, 603, 610, 1322, -1285, -1465, 384, -1215, -136, 1218, -1335, -874, 220, -1187, -1659,
    -1185, -1530, -1278, 794, -1510, -854, -870, 478, -108, -308, 996, 991, 958, -1460, 1522, 1628,
]


def test_tabela_de_zetas_do_c_sai_da_formula():
    assert C.zetas_como_no_c() == ZETAS_DO_NTT_C


def test_constantes_do_reduce_h():
    assert C.MONT % M.Q == pow(2, 16, M.Q)  # 2^16 mod q
    assert (M.Q * C.QINV) % (1 << 16) == 1  # q^-1 mod 2^16
    assert ((1 << 26) + M.Q // 2) // M.Q == 20159
    assert 1441 == (C.MONT * C.MONT * pow(128, -1, M.Q)) % M.Q  # f = mont^2/128 do invntt


def test_montgomery_reduce():
    rnd = random.Random(1)
    for _ in range(20000):
        a = rnd.randrange(-M.Q * (1 << 15), M.Q * (1 << 15))
        t = C.montgomery_reduce(a)
        assert -M.Q < t < M.Q
        assert (t * (1 << 16) - a) % M.Q == 0


def test_barrett_reduce():
    for a in range(-(1 << 15), 1 << 15):
        t = C.barrett_reduce(a)
        assert -(M.Q // 2) <= t <= M.Q // 2 and (t - a) % M.Q == 0


def test_multiplicacao_do_c_igual_a_escola():
    rnd = random.Random(2)
    for _ in range(5):
        a = [rnd.randrange(-(M.Q // 2), M.Q // 2 + 1) for _ in range(M.N)]
        b = [rnd.randrange(-(M.Q // 2), M.Q // 2 + 1) for _ in range(M.N)]
        assert C.multiplicar_como_no_c(a, b) == multiplicar_escola([x % M.Q for x in a], [x % M.Q for x in b])


def test_ntt_do_c_nunca_estoura_16_bits():
    # A redução "preguiçosa" só funciona porque o maior valor intermediário cabe num int16_t.
    rnd = random.Random(3)
    maior = 0
    for _ in range(50):
        vigia = []
        C.ntt_c([rnd.randrange(-(M.Q - 1), M.Q) for _ in range(M.N)], vigia)
        maior = max(maior, max(vigia))
    assert maior < 1 << 15
