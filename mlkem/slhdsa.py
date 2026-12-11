"""SLH-DSA (FIPS 205): assinatura que só depende de uma função de hash.

Não há reticulado nem problema algébrico: a segurança vem de o hash ser difícil de inverter e de achar
segundas pré-imagens. O preço é tamanho e tempo. As peças, de baixo para cima:

- WOTS+ (seção 5): assinatura de UMA vez só. Cada dígito hexadecimal da mensagem diz quantos passos
  andar numa cadeia de hashes; um checksum impede andar para a frente a partir de uma assinatura.
- XMSS (seção 6): árvore de Merkle com 2^h' chaves WOTS+; a raiz é a chave pública.
- Hiperárvore (seção 7): d camadas de XMSS, cada uma assinando a raiz da camada de baixo.
- FORS (seção 8): assinatura de POUCAS vezes, que assina o resumo da mensagem; quem a assina é uma
  folha da hiperárvore escolhida pelo próprio resumo. Por isso o esquema não guarda estado.

Os números dos algoritmos nos comentários são os do FIPS 205. A formatação da mensagem (contexto,
pré-hash e OIDs) é a mesma do FIPS 204 e vem de `mldsa.mensagem_formatada`.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass

from mlkem.mldsa import mensagem_formatada

# Tipos de endereço (seção 4.2)
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)
LGW, W, LEN2 = 4, 16, 3  # iguais em todos os conjuntos do padrão


@dataclass(frozen=True)
class Parametros:
    nome: str
    n: int
    h: int
    d: int
    hp: int  # h' = altura de cada árvore XMSS
    a: int
    k: int
    m: int
    categoria: int

    @property
    def sha2(self) -> bool:
        return "-SHA2-" in self.nome

    @property
    def len1(self) -> int:
        return 2 * self.n

    @property
    def len(self) -> int:
        return 2 * self.n + LEN2

    @property
    def tamanho_pk(self) -> int:
        return 2 * self.n

    @property
    def tamanho_assinatura(self) -> int:
        return (1 + self.k * (1 + self.a) + self.h + self.d * self.len) * self.n


# Tabela 2 do FIPS 205: n, h, d, h', a, k, m, categoria
_TABELA = {
    "128s": (16, 63, 7, 9, 12, 14, 30, 1),
    "128f": (16, 66, 22, 3, 6, 33, 34, 1),
    "192s": (24, 63, 7, 9, 14, 17, 39, 3),
    "192f": (24, 66, 22, 3, 8, 33, 42, 3),
    "256s": (32, 64, 8, 8, 14, 22, 47, 5),
    "256f": (32, 68, 17, 4, 9, 35, 49, 5),
}
PARAMETROS = {
    f"SLH-DSA-{familia}-{sufixo}": Parametros(f"SLH-DSA-{familia}-{sufixo}", *valores)
    for familia in ("SHA2", "SHAKE")
    for sufixo, valores in _TABELA.items()
}


# ------------------------------------------------------------------ endereços (seção 4.2, Tabela 1)
# ADRS é um bytearray de 32 bytes: camada [0:4], árvore [4:16], tipo [16:20] e três palavras [20:32]
# cujo sentido depende do tipo (par de chaves, cadeia/altura, hash/índice).

def _por(adrs: bytearray, ini: int, fim: int, valor: int) -> None:
    adrs[ini:fim] = valor.to_bytes(fim - ini, "big")


def set_layer(adrs, v):        _por(adrs, 0, 4, v)
def set_tree(adrs, v):         _por(adrs, 4, 16, v)
def set_key_pair(adrs, v):     _por(adrs, 20, 24, v)
def set_chain(adrs, v):        _por(adrs, 24, 28, v)
def set_tree_height(adrs, v):  _por(adrs, 24, 28, v)
def set_hash(adrs, v):         _por(adrs, 28, 32, v)
def set_tree_index(adrs, v):   _por(adrs, 28, 32, v)
def get_tree_index(adrs) -> int: return int.from_bytes(adrs[28:32], "big")


def set_type_and_clear(adrs: bytearray, tipo: int) -> None:
    adrs[16:20] = tipo.to_bytes(4, "big")
    adrs[20:32] = bytes(12)


def _copia_par(adrs: bytearray, tipo: int) -> bytearray:
    """Cópia do endereço com outro tipo, mantendo o par de chaves (padrão que o FIPS 205 repete)."""
    novo = bytearray(adrs)
    set_type_and_clear(novo, tipo)
    novo[20:24] = adrs[20:24]
    return novo


# ------------------------------------------------------------------ funções de hash (seção 11)

def _mgf1(semente: bytes, tamanho: int, hash_) -> bytes:  # RFC 8017, B.2.1
    saida = b""
    contador = 0
    while len(saida) < tamanho:
        saida += hash_(semente + contador.to_bytes(4, "big")).digest()
        contador += 1
    return saida[:tamanho]


class _Funcoes:
    """F, H, T, PRF, PRF_msg e H_msg de um conjunto de parâmetros, já com o PK.seed absorvido.

    PK.seed entra no começo de quase todo hash. Na variante SHA2 ele é completado com zeros até um
    bloco inteiro (64 ou 128 bytes) exatamente para que esse bloco seja comprimido uma vez só: aqui o
    estado é calculado no construtor e copiado a cada chamada."""

    def __init__(self, p: Parametros, pk_seed: bytes):
        self.p, self.pk_seed = p, pk_seed
        if p.sha2:
            self._f = hashlib.sha256(pk_seed + bytes(64 - p.n))
            # Categoria 1 usa SHA-256 em tudo; 3 e 5 trocam H, T, H_msg e PRF_msg para SHA-512.
            self._h = self._f if p.categoria == 1 else hashlib.sha512(pk_seed + bytes(128 - p.n))
            self._grande = hashlib.sha256 if p.categoria == 1 else hashlib.sha512
        else:
            self._f = self._h = hashlib.shake_256(pk_seed)

    def _resumo(self, base, adrs: bytes, dados: bytes) -> bytes:
        estado = base.copy()
        if self.p.sha2:  # ADRS comprimido, 22 bytes (Figura 18)
            estado.update(adrs[3:4] + adrs[8:16] + adrs[19:20] + adrs[20:32] + dados)
            return estado.digest()[: self.p.n]
        estado.update(bytes(adrs) + dados)
        return estado.digest(self.p.n)

    def F(self, adrs, m: bytes) -> bytes:
        return self._resumo(self._f, adrs, m)

    def H(self, adrs, m: bytes) -> bytes:
        return self._resumo(self._h, adrs, m)

    T = H

    def PRF(self, adrs, sk_seed: bytes) -> bytes:
        return self._resumo(self._f, adrs, sk_seed)  # mesma forma de F, com SK.seed no lugar de M

    def PRF_msg(self, sk_prf: bytes, opt_rand: bytes, m: bytes) -> bytes:
        if self.p.sha2:
            return hmac.new(sk_prf, opt_rand + m, self._grande).digest()[: self.p.n]
        return hashlib.shake_256(sk_prf + opt_rand + m).digest(self.p.n)

    def H_msg(self, r: bytes, pk_root: bytes, m: bytes) -> bytes:
        if self.p.sha2:
            interno = self._grande(r + self.pk_seed + pk_root + m).digest()
            return _mgf1(r + self.pk_seed + interno, self.p.m, self._grande)
        return hashlib.shake_256(r + self.pk_seed + pk_root + m).digest(self.p.m)


# ------------------------------------------------------------------ utilitários (seção 4.4)

def base_2b(x: bytes, b: int, out_len: int) -> list[int]:  # Alg. 4
    entrada, bits, total, saida = 0, 0, 0, []
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) + x[entrada]
            entrada += 1
            bits += 8
        bits -= b
        saida.append((total >> bits) % (1 << b))
    return saida


# ------------------------------------------------------------------ WOTS+ (seção 5)

def chain(f: _Funcoes, x: bytes, i: int, s: int, adrs: bytearray) -> bytes:  # Alg. 5
    for j in range(i, i + s):
        set_hash(adrs, j)
        x = f.F(adrs, x)
    return x


def digitos_wots(p: Parametros, m: bytes) -> list[int]:
    """Os len1 dígitos base 16 da mensagem e os 3 do checksum (Alg. 7 e 8, linhas 1–7)."""
    msg = base_2b(m, LGW, p.len1)
    csum = sum(W - 1 - x for x in msg) << 4  # (8 − (len2·lgw mod 8)) mod 8 = 4
    return msg + base_2b(csum.to_bytes(2, "big"), LGW, LEN2)


def wots_pkgen(f: _Funcoes, sk_seed: bytes, adrs: bytearray) -> bytes:  # Alg. 6
    sk_adrs = _copia_par(adrs, WOTS_PRF)
    pontas = []
    for i in range(f.p.len):
        set_chain(sk_adrs, i)
        set_chain(adrs, i)
        pontas.append(chain(f, f.PRF(sk_adrs, sk_seed), 0, W - 1, adrs))
    return f.T(_copia_par(adrs, WOTS_PK), b"".join(pontas))


def wots_sign(f: _Funcoes, m: bytes, sk_seed: bytes, adrs: bytearray) -> bytes:  # Alg. 7
    sk_adrs = _copia_par(adrs, WOTS_PRF)
    sig = []
    for i, passos in enumerate(digitos_wots(f.p, m)):
        set_chain(sk_adrs, i)
        set_chain(adrs, i)
        sig.append(chain(f, f.PRF(sk_adrs, sk_seed), 0, passos, adrs))
    return b"".join(sig)


def wots_pk_from_sig(f: _Funcoes, sig: bytes, m: bytes, adrs: bytearray) -> bytes:  # Alg. 8
    n = f.p.n
    pontas = []
    for i, passos in enumerate(digitos_wots(f.p, m)):
        set_chain(adrs, i)
        pontas.append(chain(f, sig[i * n:(i + 1) * n], passos, W - 1 - passos, adrs))
    return f.T(_copia_par(adrs, WOTS_PK), b"".join(pontas))


# ------------------------------------------------------------------ XMSS (seção 6)

def xmss_node(f: _Funcoes, sk_seed: bytes, i: int, z: int, adrs: bytearray) -> bytes:  # Alg. 9
    if z == 0:
        set_type_and_clear(adrs, WOTS_HASH)
        set_key_pair(adrs, i)
        return wots_pkgen(f, sk_seed, adrs)
    esquerda = xmss_node(f, sk_seed, 2 * i, z - 1, adrs)
    direita = xmss_node(f, sk_seed, 2 * i + 1, z - 1, adrs)
    set_type_and_clear(adrs, TREE)
    set_tree_height(adrs, z)
    set_tree_index(adrs, i)
    return f.H(adrs, esquerda + direita)


def xmss_sign(f: _Funcoes, m: bytes, sk_seed: bytes, idx: int, adrs: bytearray) -> bytes:  # Alg. 10
    auth = [xmss_node(f, sk_seed, (idx >> j) ^ 1, j, adrs) for j in range(f.p.hp)]
    set_type_and_clear(adrs, WOTS_HASH)
    set_key_pair(adrs, idx)
    return wots_sign(f, m, sk_seed, adrs) + b"".join(auth)


def _subir(f: _Funcoes, no: bytes, auth: bytes, idx: int, altura: int, adrs: bytearray) -> bytes:
    """Da folha à raiz com o caminho de autenticação (Alg. 11 linhas 6–18; Alg. 17 linhas 8–18)."""
    n = f.p.n
    for k in range(altura):
        set_tree_height(adrs, k + 1)
        irmao = auth[k * n:(k + 1) * n]
        if (idx >> k) % 2 == 0:
            set_tree_index(adrs, get_tree_index(adrs) // 2)
            no = f.H(adrs, no + irmao)
        else:
            set_tree_index(adrs, (get_tree_index(adrs) - 1) // 2)
            no = f.H(adrs, irmao + no)
    return no


def xmss_pk_from_sig(f: _Funcoes, idx: int, sig: bytes, m: bytes, adrs: bytearray) -> bytes:  # Alg. 11
    p = f.p
    set_type_and_clear(adrs, WOTS_HASH)
    set_key_pair(adrs, idx)
    folha = wots_pk_from_sig(f, sig[: p.len * p.n], m, adrs)
    set_type_and_clear(adrs, TREE)
    set_tree_index(adrs, idx)
    return _subir(f, folha, sig[p.len * p.n:], idx, p.hp, adrs)


# ------------------------------------------------------------------ hiperárvore (seção 7)

def ht_sign(f: _Funcoes, m: bytes, sk_seed: bytes, idx_tree: int, idx_leaf: int) -> bytes:  # Alg. 12
    p = f.p
    adrs = bytearray(32)
    set_tree(adrs, idx_tree)
    sig = xmss_sign(f, m, sk_seed, idx_leaf, adrs)
    partes = [sig]
    raiz = xmss_pk_from_sig(f, idx_leaf, sig, m, adrs)
    for j in range(1, p.d):
        idx_leaf, idx_tree = idx_tree % (1 << p.hp), idx_tree >> p.hp
        set_layer(adrs, j)
        set_tree(adrs, idx_tree)
        sig = xmss_sign(f, raiz, sk_seed, idx_leaf, adrs)
        partes.append(sig)
        if j < p.d - 1:
            raiz = xmss_pk_from_sig(f, idx_leaf, sig, raiz, adrs)
    return b"".join(partes)


def ht_verify(f: _Funcoes, m: bytes, sig: bytes, idx_tree: int, idx_leaf: int, pk_root: bytes) -> bool:  # Alg. 13
    p = f.p
    tam = (p.hp + p.len) * p.n
    adrs = bytearray(32)
    set_tree(adrs, idx_tree)
    no = xmss_pk_from_sig(f, idx_leaf, sig[:tam], m, adrs)
    for j in range(1, p.d):
        idx_leaf, idx_tree = idx_tree % (1 << p.hp), idx_tree >> p.hp
        set_layer(adrs, j)
        set_tree(adrs, idx_tree)
        no = xmss_pk_from_sig(f, idx_leaf, sig[j * tam:(j + 1) * tam], no, adrs)
    return hmac.compare_digest(no, pk_root)


# ------------------------------------------------------------------ FORS (seção 8)

def fors_skgen(f: _Funcoes, sk_seed: bytes, adrs: bytearray, idx: int) -> bytes:  # Alg. 14
    sk_adrs = _copia_par(adrs, FORS_PRF)
    set_tree_index(sk_adrs, idx)
    return f.PRF(sk_adrs, sk_seed)


def fors_node(f: _Funcoes, sk_seed: bytes, i: int, z: int, adrs: bytearray) -> bytes:  # Alg. 15
    if z == 0:
        sk = fors_skgen(f, sk_seed, adrs, i)
        set_tree_height(adrs, 0)
        set_tree_index(adrs, i)
        return f.F(adrs, sk)
    esquerda = fors_node(f, sk_seed, 2 * i, z - 1, adrs)
    direita = fors_node(f, sk_seed, 2 * i + 1, z - 1, adrs)
    set_tree_height(adrs, z)
    set_tree_index(adrs, i)
    return f.H(adrs, esquerda + direita)


def fors_sign(f: _Funcoes, md: bytes, sk_seed: bytes, adrs: bytearray) -> bytes:  # Alg. 16
    p = f.p
    partes = []
    for i, indice in enumerate(base_2b(md, p.a, p.k)):
        partes.append(fors_skgen(f, sk_seed, adrs, (i << p.a) + indice))
        for j in range(p.a):
            irmao = (indice >> j) ^ 1
            partes.append(fors_node(f, sk_seed, (i << (p.a - j)) + irmao, j, adrs))
    return b"".join(partes)


def fors_pk_from_sig(f: _Funcoes, sig: bytes, md: bytes, adrs: bytearray) -> bytes:  # Alg. 17
    p, n = f.p, f.p.n
    raizes = []
    for i, indice in enumerate(base_2b(md, p.a, p.k)):
        ini = i * (p.a + 1) * n
        sk, auth = sig[ini:ini + n], sig[ini + n:ini + (p.a + 1) * n]
        set_tree_height(adrs, 0)
        set_tree_index(adrs, (i << p.a) + indice)
        raizes.append(_subir(f, f.F(adrs, sk), auth, indice, p.a, adrs))
    return f.T(_copia_par(adrs, FORS_ROOTS), b"".join(raizes))


# ------------------------------------------------------------------ SLH-DSA (seção 9)

def keygen_internal(sk_seed: bytes, sk_prf: bytes, pk_seed: bytes, p: Parametros) -> tuple[bytes, bytes]:  # Alg. 18
    adrs = bytearray(32)
    set_layer(adrs, p.d - 1)
    pk_root = xmss_node(_Funcoes(p, pk_seed), sk_seed, 0, p.hp, adrs)
    return sk_seed + sk_prf + pk_seed + pk_root, pk_seed + pk_root


def _indices(p: Parametros, digest: bytes) -> tuple[bytes, int, int]:
    """md, idx_tree e idx_leaf a partir do resumo da mensagem (Alg. 19 linhas 6–10)."""
    ka = (p.k * p.a + 7) // 8
    kt = (p.h - p.hp + 7) // 8
    kl = (p.hp + 7) // 8
    md = digest[:ka]
    idx_tree = int.from_bytes(digest[ka:ka + kt], "big") % (1 << (p.h - p.hp))
    idx_leaf = int.from_bytes(digest[ka + kt:ka + kt + kl], "big") % (1 << p.hp)
    return md, idx_tree, idx_leaf


def _adrs_fors(idx_tree: int, idx_leaf: int) -> bytearray:
    adrs = bytearray(32)
    set_tree(adrs, idx_tree)
    set_type_and_clear(adrs, FORS_TREE)
    set_key_pair(adrs, idx_leaf)
    return adrs


def sign_internal(m: bytes, sk: bytes, addrnd: bytes | None, p: Parametros) -> bytes:  # Alg. 19
    n = p.n
    sk_seed, sk_prf, pk_seed, pk_root = (sk[i * n:(i + 1) * n] for i in range(4))
    f = _Funcoes(p, pk_seed)
    r = f.PRF_msg(sk_prf, pk_seed if addrnd is None else addrnd, m)  # sem addrnd = determinística
    md, idx_tree, idx_leaf = _indices(p, f.H_msg(r, pk_root, m))
    adrs = _adrs_fors(idx_tree, idx_leaf)
    sig_fors = fors_sign(f, md, sk_seed, adrs)
    pk_fors = fors_pk_from_sig(f, sig_fors, md, adrs)
    return r + sig_fors + ht_sign(f, pk_fors, sk_seed, idx_tree, idx_leaf)


def verify_internal(m: bytes, sig: bytes, pk: bytes, p: Parametros) -> bool:  # Alg. 20
    n = p.n
    if len(sig) != p.tamanho_assinatura or len(pk) != p.tamanho_pk:
        return False
    pk_seed, pk_root = pk[:n], pk[n:]
    f = _Funcoes(p, pk_seed)
    fim_fors = (1 + p.k * (1 + p.a)) * n
    r, sig_fors, sig_ht = sig[:n], sig[n:fim_fors], sig[fim_fors:]
    md, idx_tree, idx_leaf = _indices(p, f.H_msg(r, pk_root, m))
    pk_fors = fors_pk_from_sig(f, sig_fors, md, _adrs_fors(idx_tree, idx_leaf))
    return ht_verify(f, pk_fors, sig_ht, idx_tree, idx_leaf, pk_root)


# ------------------------------------------------------------------ interfaces externas (Alg. 21–25)

def keygen(p: Parametros) -> tuple[bytes, bytes]:  # Alg. 21
    return keygen_internal(os.urandom(p.n), os.urandom(p.n), os.urandom(p.n), p)


def sign(sk: bytes, m: bytes, ctx: bytes, p: Parametros, pre_hash: str | None = None,
         deterministica: bool = False, addrnd: bytes | None = None) -> bytes:  # Alg. 22 e 23
    """Por padrão a variante com aleatoriedade (addrnd sorteado); `deterministica=True` usa PK.seed."""
    if not deterministica and addrnd is None:
        addrnd = os.urandom(p.n)
    return sign_internal(mensagem_formatada(m, ctx, pre_hash), sk, None if deterministica else addrnd, p)


def verify(pk: bytes, m: bytes, sig: bytes, ctx: bytes, p: Parametros, pre_hash: str | None = None) -> bool:  # Alg. 24 e 25
    if len(ctx) > 255:
        return False
    return verify_internal(mensagem_formatada(m, ctx, pre_hash), sig, pk, p)
