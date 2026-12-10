# 3. Decifrando o código C de referência (pq-crystals/kyber)

O repositório [pq-crystals/kyber](https://github.com/pq-crystals/kyber) é a implementação de
referência dos autores do Kyber, de onde saiu o ML-KEM. Lido no commit `3edd5af`, pasta `ref/`.
O código em Python daqui segue o PDF do padrão; este capítulo lê o C e reproduz os truques
dele em `mlkem/referencia_c.py`, imitando inteiros de 16 e 32 bits com sinal.

## 1. Ele segue o FIPS 203 final?

Sim. Em `indcpa.c`, a geração de chaves faz `buf[KYBER_SYMBYTES] = KYBER_K;` antes do
`hash_g`: é o byte `k` de separação de domínio que o FIPS 203 acrescentou ao Kyber da
rodada 3.

## 2. Por que o C não usa `% q`

Divisão é das instruções mais lentas de um processador, e o ML-KEM faz milhares de reduções
módulo q. O C troca a divisão por dois truques.

**Redução de Montgomery** (`reduce.c`, `montgomery_reduce`). Os números são guardados
multiplicados por R = 2¹⁶ ("forma de Montgomery"). Para reduzir um produto a:

```c
t = (int16_t)a * QINV;          // QINV = q⁻¹ mod 2¹⁶ = -3327
t = (a - (int32_t)t * KYBER_Q) >> 16;
```

`a − t·q` é divisível por 2¹⁶ por construção, então o deslocamento de 16 bits é uma divisão
exata, e o resultado é a · 2⁻¹⁶ mod q, entre −q e q. Uma multiplicação, uma subtração e um
deslocamento, sem dividir por q.

**Redução de Barrett** (`barrett_reduce`). Aproxima a / q por (a · v) >> 26, com
v = round(2²⁶ / q) = 20.159, e subtrai o múltiplo de q. O resultado fica centrado em 0.

Os testes conferem as duas: Montgomery em 20.000 valores sorteados de todo o intervalo
permitido e Barrett em **todos** os 65.536 valores de 16 bits.

## 3. A tabela de ζ que parecia mágica

O `ntt.c` traz uma tabela fixa de 128 números, começando em −1044, −758, −359… De onde vêm?

```
zetas[i] = MONT · 17^BitRev7(i) mod q, centrado em [−1664, 1664]
```

MONT = 2¹⁶ mod q = −1.044 (centrado). O primeiro, i = 0, é só MONT · 17⁰ = −1.044. O teste
`test_tabela_de_zetas_do_c_sai_da_formula` recalcula os 128 e compara com a tabela do C:
**iguais, número a número**. Os ζ já vêm multiplicados por 2¹⁶ porque o `fqmul` (Montgomery)
tira um 2¹⁶: ζ·2¹⁶ · x · 2⁻¹⁶ = ζ·x.

## 4. Redução "preguiçosa" e o limite de 16 bits

Dentro da `ntt()` do C, as somas `r[j] + t` **não são reduzidas**. Os coeficientes crescem a
cada camada, e o código aposta que nunca passam de 32.767 (o maior int16_t). O teste
`test_ntt_do_c_nunca_estoura_16_bits` mede o maior valor **antes** de ele virar int16_t: o
maior visto foi 11.282, com folga. O limite teórico, para entradas menores que q em módulo,
é 8q = 26.632 (uma soma de até q por camada, 7 camadas).

## 5. O fator 1441 da inversa

A `invntt()` termina multiplicando tudo por f = 1.441. Por quê? `f = MONT² / 128 mod q`:

- o 1/128 desfaz o fator de escala da transformada (o 3.303 do padrão);
- um MONT compensa o 2⁻¹⁶ que o `fqmul` tira nessa mesma multiplicação;
- o outro MONT compensa o 2⁻¹⁶ que o `basemul` já tinha tirado antes.

Resultado: `ntt → basemul → invntt` devolve o produto em forma normal. O teste
`test_multiplicacao_do_c_igual_a_escola` confere isso contra a conta da escola.

## 6. O `basemul` com ±ζ

O padrão usa γᵢ = ζ^(2·BitRev7(i)+1) para os 128 fatores X² − γᵢ. O C percorre os fatores de
dois em dois e usa `zetas[64 + i]` e `−zetas[64 + i]`: os pares de fatores vizinhos têm γ
opostos (X² − γ e X² + γ), então basta guardar metade.
