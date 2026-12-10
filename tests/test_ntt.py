import random

from mlkem import nucleo as M
from mlkem.complexidade import contar_multiplicacoes_ntt, multiplicar_escola, multiplicar_ntt


def poly(rnd):
    return [rnd.randrange(M.Q) for _ in range(M.N)]


def test_zeta_eh_raiz_256_primitiva():
    assert pow(M.ZETA, 256, M.Q) == 1
    assert pow(M.ZETA, 128, M.Q) == M.Q - 1  # 17^128 = -1: por isso X^256 + 1 se fatora


def test_ntt_e_inversa_se_desfazem():
    rnd = random.Random(1)
    for _ in range(20):
        a = poly(rnd)
        assert M.ntt_inv(M.ntt(a)) == a


def test_ntt_multiplica_igual_a_escola():
    # A definição: produto em Z_q[X]/(X^256 + 1).
    rnd = random.Random(2)
    for _ in range(5):
        a, b = poly(rnd), poly(rnd)
        assert multiplicar_ntt(a, b) == multiplicar_escola(a, b)


def test_contagem_de_multiplicacoes():
    cont = [0]
    rnd = random.Random(3)
    multiplicar_escola(poly(rnd), poly(rnd), cont)
    assert cont[0] == 65_536
    assert sum(contar_multiplicacoes_ntt().values()) == 3 * 896 + 640 + 256


def test_compress_decompress_ida_e_volta():
    # FIPS 203, seção 4.2.1: Compress_d(Decompress_d(y)) = y para d < 12.
    for d in range(1, 12):
        for y in range(1 << d):
            assert M.compress(d, M.decompress(d, y)) == y


def test_sample_ntt_continua_quando_o_fluxo_acaba():
    # Força o caminho em que os 504 primeiros bytes não bastam: com rejeição,
    # alguns seeds pedem mais. Procuramos um e conferimos contra a leitura "longa".
    import hashlib

    for i in range(3000):
        B = i.to_bytes(34, "little")
        fluxo = hashlib.shake_128(B).digest(4096)
        a, pos = [], 0
        while len(a) < 256:
            C = fluxo[pos:pos + 3]
            pos += 3
            d1, d2 = C[0] + 256 * (C[1] % 16), C[1] // 16 + 16 * C[2]
            if d1 < M.Q:
                a.append(d1)
            if d2 < M.Q and len(a) < 256:
                a.append(d2)
        assert M.sample_ntt(B) == a
        if pos > 504:
            return  # achou e conferiu um caso que passa dos 504 bytes
    raise AssertionError("nenhum seed passou de 504 bytes; aumente a busca")


def test_gammas_vizinhos_sao_opostos():
    # Por isso o C guarda só zetas[64 + i] e usa +zeta e -zeta (capítulo 3, seção 6).
    for i in range(64):
        assert (M.GAMMAS[2 * i] + M.GAMMAS[2 * i + 1]) % M.Q == 0
