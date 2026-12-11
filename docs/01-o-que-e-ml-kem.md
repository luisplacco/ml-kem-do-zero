# 1. O que é o ML-KEM, sem matemática pesada

## O problema que ele resolve

Duas pessoas, Ana e Beto, querem combinar um **segredo de 32 bytes** por um canal que todo
mundo escuta (a internet). Com esse segredo elas depois cifram a conversa com um algoritmo
rápido (AES, ChaCha20). Hoje isso é feito com Diffie-Hellman em curvas elípticas (X25519).

O problema: um computador quântico grande o bastante, rodando o algoritmo de Shor, quebraria
as curvas elípticas. Ninguém tem esse computador hoje, mas quem grava o tráfego agora pode
decifrar depois ("colha agora, decifre depois"). Por isso a troca já começou.

## KEM: encapsular uma chave

O ML-KEM é um **KEM** (*Key Encapsulation Mechanism*). São três passos:

1. **KeyGen**: Ana gera `ek` (chave de encapsulamento, pública) e `dk` (privada).
2. **Encaps(ek)**: Beto sorteia um segredo `K` e o "embrulha" num texto cifrado `c`.
3. **Decaps(dk, c)**: Ana desembrulha `c` e obtém o mesmo `K`.

## A ideia por trás: equações "com erro"

Resolver um sistema de equações lineares é fácil (escalonamento, que se aprende no ensino
médio). Agora some a cada equação um **errinho aleatório**:

```
3·s₁ + 7·s₂ ≈ 12      (mod 17)
5·s₁ + 2·s₂ ≈  9      (mod 17)
...
```

Com muitas incógnitas, achar `s` vira um problema que nem computador quântico sabe resolver
de forma eficiente (até onde se sabe). É o **LWE** (*Learning With Errors*, Regev, 2005).

No ML-KEM:

- cada "número" é um **polinômio** de grau < 256 com coeficientes módulo q = 3.329 (é o
  "anel" Z_q[X]/(X²⁵⁶ + 1));
- a matriz tem k × k desses polinômios (k = 2, 3 ou 4): por isso o nome **Module**-LWE;
- os erros vêm de uma distribuição binomial centrada: coeficientes entre −2 e 2 (ou −3 e 3).

A chave pública é `t = A·s + e`. Sem `s`, `t` parece aleatório. Com `s`, dá para "tirar" a
parte grande e sobrar só ruído pequeno.

## Como um bit atravessa

Para mandar o bit 1, Beto soma ⌈q/2⌋ ≈ 1.665 ao polinômio; para o bit 0, soma 0. Ana, com
`s`, calcula `w = μ + ruído`. Se o ruído for menor que q/4 = 832, basta ver se cada
coeficiente está mais perto de 0 ou de 1.665. Nos experimentos o maior ruído visto foi
cerca de 290: um terço da margem ([resultados](resultados.md)).

## Rejeição implícita (a transformação de Fujisaki–Okamoto)

O esquema com ruído (K-PKE) sozinho é frágil: quem manda textos cifrados adulterados e
observa as respostas pode aprender a chave privada. A defesa do ML-KEM:

1. Ana decifra `c`, obtém `m'` e **cifra de novo** com a mesma aleatoriedade derivada de `m'`;
2. se o resultado não for exatamente `c`, ela devolve `J(z ‖ c)`: um valor pseudoaleatório
   que depende de um segredo `z` dela, em vez de um erro.

Quem atacou não sabe se "deu certo": recebe sempre 32 bytes de aparência aleatória. Os
vetores do NIST testam isso com textos cifrados adulterados (`decaps_internal`, Algoritmo 18).

### Os casos difíceis da revisão "tr1"

O NIST mantém uma segunda pasta de vetores, `ML-KEM-encapDecap-FIPS203-tr1`, com 126 casos
de decapsulamento a mais. Os motivos vêm escritos em cada caso:

| Motivo (como o NIST escreve) | Casos | O que o código daqui fez |
|---|---:|---|
| `valid decapsulation` | 30 | aceitou; K bate |
| `modified ciphertext` | 30 | rejeitou (devolveu J(z‖c)); K bate |
| `decrypt pass decapsulation fail` | 30 | aceitou; K bate |
| `m' mismatch - off by one term` | 15 | rejeitou; K bate |
| `m' mismatch - off by many terms` | 15 | rejeitou; K bate |
| `m' mismatch - off by one value in one term` | 6 | rejeitou; K bate |

"Off by one term" quer dizer que a recifragem difere do texto recebido por **um único
coeficiente**: a comparação `c == c'` tem de olhar o texto cifrado inteiro, byte a byte.
Uma implementação que comparasse só um pedaço (ou só o hash) aceitaria esse caso.

Uma curiosidade dos dados: nos 36 casos `m' mismatch`, o `dk` usado não é o que sai da
semente `(d, z)` gravada no mesmo caso (nos outros 90, é). O teste daqui usa o `dk` dado,
como manda o vetor.

## O byte que mudou do Kyber para o ML-KEM

O FIPS 203 é o "CRYSTALS-Kyber" da competição do NIST com alguns ajustes. Um deles: na
geração de chaves, o hash recebe `d ‖ k` em vez de só `d` (separação de domínio). Tirando
esse byte do código daqui, **nenhum** vetor oficial passa: é o teste de sabotagem.
