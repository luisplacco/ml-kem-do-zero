"""Multiplicar polinômios: O(n²) pela escola contra O(n log n) pela NTT.

No ML-KEM tudo acontece no anel Z_q[X]/(X^256 + 1): polinômios de grau < 256 em que
X^256 "vale" -1. Multiplicar dois deles pela conta da escola custa n² = 65.536
multiplicações. Pela NTT: 2 transformadas (2 × 896), 128 produtos de grau 1
(5 multiplicações cada) e 1 transformada inversa (896 + 256 da escala final).
"""

from __future__ import annotations

from .nucleo import GAMMAS, N, Q, ZETAS, multiply_ntts, ntt, ntt_inv


def multiplicar_escola(a: list[int], b: list[int], contador: list[int] | None = None) -> list[int]:
    """Produto em Z_q[X]/(X^n + 1) pela definição: X^n = -1 (convolução "negacíclica")."""
    c = [0] * N
    for i in range(N):
        for j in range(N):
            if contador is not None:
                contador[0] += 1
            if i + j < N:
                c[i + j] += a[i] * b[j]
            else:
                c[i + j - N] -= a[i] * b[j]
    return [x % Q for x in c]


def multiplicar_ntt(a: list[int], b: list[int]) -> list[int]:
    return ntt_inv(multiply_ntts(ntt(a), ntt(b)))


def contar_multiplicacoes_ntt(n: int = N) -> dict[str, int]:
    """Conta as multiplicações modulares de cada etapa (para n = 256, como no padrão)."""
    camadas = (n // 2).bit_length() - 1  # 7 camadas para n = 256 (len = 128 ... 2)
    borboletas = camadas * (n // 2)
    return {
        "NTT de a": borboletas,
        "NTT de b": borboletas,
        "128 produtos de grau 1": (n // 2) * 5,
        "NTT inversa": borboletas + n,
    }


assert len(ZETAS) == 128 and len(GAMMAS) == 128
