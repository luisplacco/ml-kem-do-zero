"""Por que a reencriptação existe: o K-PKE sozinho entrega a chave secreta.

O FIPS 203 diz, na seção 1.3, que o K-PKE **não** é seguro contra cifragens escolhidas e que não deve
ser usado sozinho. O ML-KEM o embrulha na transformação de Fujisaki–Okamoto: ao decapsular, ele
recifra a mensagem e compara com o texto cifrado que chegou; se não bater, devolve um segredo falso.
Este módulo mostra o que a comparação impede, atacando o K-PKE **sem** ela.

O K-PKE é maleável: quem decifra calcula w = v' − s·u' e devolve Compress₁(w), sem checar se (u', v')
veio de uma cifragem de verdade. E u' e v' são lidos direto do texto cifrado. Então dá para escolher

    u' = x no coeficiente 0 do i-ésimo polinômio, 0 em todo o resto;  v' = t em todos os coeficientes

e aí w_j = t − x·s_i[j], coeficiente a coeficiente. O bit que volta na posição j é 1 exatamente
quando (t − x·s_i[j]) mod q cai na metade de cima do círculo. Variando (x, t), cada consulta divide
os 2η+1 valores possíveis de um coeficiente em dois grupos — e divide **todos os 256 de uma vez**,
porque a conta é a mesma em cada posição. Com ⌈log₂(2η+1)⌉ consultas bem escolhidas por polinômio, o
segredo inteiro sai.

Duas restrições de quem ataca: x e t não podem ser qualquer número, só os valores que a descompressão
produz (múltiplos de q/2^d_u e q/2^d_v, arredondados), porque o texto cifrado guarda d bits por
coeficiente. E a conta é mod q, então o grupo de valores que uma consulta marca com 1 não é um
intervalo: dá voltas. Por isso as consultas são **escolhidas** por busca, e não por fórmula.

Nada disso funciona contra o ML-KEM: os textos cifrados montados aqui não são cifragens de nenhuma
mensagem, então a recifragem do decapsulamento não fecha e o segredo devolvido é o falso. É o que o
capítulo 14 mede.
"""

from __future__ import annotations

import itertools
import math

from mlkem import nucleo as M


class Oraculo:
    """Decifra o que mandarem, com o `kpke_decrypt` de verdade, e conta as consultas.

    É o oráculo que o ML-KEM nega a quem ataca. Aqui ele existe porque o K-PKE, sozinho, é isso."""

    def __init__(self, p: M.Parametros, dk_pke: bytes) -> None:
        self.p = p
        self.dk = dk_pke
        self.consultas = 0

    def __call__(self, c: bytes) -> bytes:
        self.consultas += 1
        return M.kpke_decrypt(self.p, self.dk, c)


def valores_da_grade(d: int) -> list[int]:
    """Os valores que Decompress_d produz: o que dá para pôr num texto cifrado de d bits."""
    return [M.decompress(d, y) for y in range(2 ** d)]


def bit_de(w: int) -> int:
    """O bit que o K-PKE devolve para um coeficiente w do resultado."""
    return M.compress(1, w % M.Q)


def assinatura(eta: int, x: int, t: int) -> tuple[int, ...]:
    """Que bits a consulta (x, t) devolve, para cada valor possível de um coeficiente do segredo."""
    return tuple(bit_de(t - x * s) for s in range(-eta, eta + 1))


def assinaturas_possiveis(p: M.Parametros) -> dict[tuple[int, ...], tuple[int, int]]:
    """Cada assinatura útil que uma consulta pode ter, com um (x, t) que a produz.

    São poucas: 70 no ML-KEM-512 e 26 no 768, de 2^d_u · 2^d_v pares possíveis. Consultas com
    assinatura repetida não acrescentam nada, e as de assinatura constante não separam nada."""
    tabela: dict[tuple[int, ...], tuple[int, int]] = {}
    for x in valores_da_grade(p.du):
        for t in valores_da_grade(p.dv):
            a = assinatura(p.eta1, x, t)
            if len(set(a)) > 1:
                tabela.setdefault(a, (x, t))
    return tabela


def escolher_consultas(p: M.Parametros, maximo: int = 6) -> list[tuple[int, int]]:
    """O menor conjunto de consultas (x, t) que distingue os 2η+1 valores de um coeficiente.

    Busca exaustiva, começando no mínimo teórico ⌈log₂(2η+1)⌉: com tão poucas assinaturas
    distintas, dá para testar todas as combinações. Nos três conjuntos do ML-KEM o mínimo teórico
    é alcançado — 3 consultas por polinômio."""
    tabela = assinaturas_possiveis(p)
    quantos = 2 * p.eta1 + 1
    minimo = math.ceil(math.log2(quantos))
    for r in range(minimo, maximo + 1):
        for combo in itertools.combinations(tabela, r):
            if len(_grupos(list(combo), quantos)) == quantos:
                return [tabela[a] for a in combo]
    raise ValueError(f"não achei até {maximo} consultas que separem os {quantos} valores")


def _grupos(assinaturas: list[tuple[int, ...]], quantos: int) -> set[tuple[int, ...]]:
    """Os valores do segredo agrupados pelo que as consultas devolvem para cada um."""
    return {tuple(a[i] for a in assinaturas) for i in range(quantos)}


def montar_texto_cifrado(p: M.Parametros, i: int, x: int, t: int) -> bytes:
    """Texto cifrado com u' = x no coeficiente 0 do polinômio i, e v' = t em todos.

    Não é cifragem de nada: é só o que o K-PKE aceita ler."""
    u = [[0] * M.N for _ in range(p.k)]
    u[i][0] = x
    c1 = b"".join(M.byte_encode(p.du, [M.compress(p.du, y) for y in poly]) for poly in u)
    c2 = M.byte_encode(p.dv, [M.compress(p.dv, t % M.Q)] * M.N)
    return c1 + c2


def recuperar_s(p: M.Parametros, oraculo: Oraculo,
                consultas: list[tuple[int, int]] | None = None) -> list[list[int]]:
    """O segredo s, no domínio normal, lido do oráculo.

    k·len(consultas) consultas no total: cada uma devolve 256 bits, um por coeficiente."""
    consultas = escolher_consultas(p) if consultas is None else consultas
    por_assinatura = {}
    for valor, s in enumerate(range(-p.eta1, p.eta1 + 1)):
        chave = tuple(assinatura(p.eta1, x, t)[valor] for x, t in consultas)
        if chave in por_assinatura:
            raise ValueError("as consultas não separam todos os valores")
        por_assinatura[chave] = s
    s_recuperado = []
    for i in range(p.k):
        respostas = [M.byte_decode(1, oraculo(montar_texto_cifrado(p, i, x, t))) for x, t in consultas]
        s_recuperado.append([por_assinatura[tuple(r[j] for r in respostas)] for j in range(M.N)])
    return s_recuperado


def s_da_chave(p: M.Parametros, dk_pke: bytes) -> list[list[int]]:
    """O s de verdade, para comparar: a chave guarda ŝ (no domínio da NTT), não s."""
    s_hat = [M.byte_decode(12, dk_pke[384 * i:384 * (i + 1)]) for i in range(p.k)]
    return [[c - M.Q if c > M.Q // 2 else c for c in M.ntt_inv(h)] for h in s_hat]
