# 5. Vazamento de tempo: quando o relógio entrega a chave

O ML-KEM pode estar matematicamente certo e mesmo assim vazar a chave. Basta que o
**tempo** que o código leva dependa de um segredo. Quem ataca não precisa ler a memória:
manda muitas mensagens, mede quanto cada resposta demora e faz estatística. É um *ataque
de canal lateral de tempo* (*timing side channel*).

O FIPS 203 não usa a palavra "tempo" para isso, mas diz o essencial no texto do Algoritmo 18:
o resultado da comparação `c == c'` (a marca de "rejeição implícita") é um dado intermediário
secreto, e **devolvê-lo como saída, em qualquer forma, não é permitido**. Um tempo de resposta
que muda conforme essa marca é uma forma de devolvê-la. (O `decaps_internal(..., detalhe=True)`
deste repositório devolve a marca de propósito, só para os testes: é o que o padrão proíbe
fora deles.)

Este capítulo mostra dois lugares onde o ML-KEM pode vazar: um que este repositório tinha (e corrigiu na v0.3.0) e um
que o código C oficial tinha até dezembro de 2023.

## 1. A comparação `c == c'`

No decapsulamento (Algoritmo 18), Ana decifra o texto recebido, cifra de novo e compara com o
que recebeu. Até a v0.2.0 a comparação era o `==` do Python, que **para no primeiro byte
diferente**. A medição ([resultados-tempo](resultados-tempo.md)) mostra a forma do problema:

| Vetor de 1.088 bytes | `==` | `hmac.compare_digest` |
|---|---:|---:|
| diferença no 1º byte | ~45 ns | ~660 ns |
| diferença no último byte | 80 a 85 ns | ~660 ns |

Com vetores maiores a diferença do `==` cresce (de ~45 ns para ~53.000 ns com 1 MiB), e a do
`compare_digest` continua plana. O tempo do `==` conta **até onde os dois textos são iguais**.

**A correção** (`mlkem/nucleo.py`): `hmac.compare_digest`, da biblioteca padrão, compara
todos os bytes sempre. E a escolha entre o segredo verdadeiro e o de rejeição passou a ser
feita como no C, com máscara de bits em vez de `if` (`escolher_sem_desvio`).

### Como o C faz (ref/verify.c)

```c
for(i=0;i<len;i++)
  r |= a[i] ^ b[i];           // acumula as diferenças, nunca para no meio
return (-(uint64_t)r) >> 63;  // 0 se iguais, 1 se diferentes, sem "if"
```

E o `cmov` copia o segredo com `r[i] ^= b & (r[i] ^ x[i])`, em que `b` vale 0x00 ou 0xFF.
O código tem até uma "barreira" em assembly vazia (`__asm__("" : "+r"(b))`) para o compilador
não perceber que `b` só pode ser 0 ou 1 e trocar a máscara por um desvio. Os dois estão em
`mlkem/referencia_c.py` (`verify_c`, `cmov_c`), com teste.

### Em Python dá para medir isso no decapsulamento inteiro?

Não com este código. O decapsulamento do ML-KEM-768 leva ~12 ms aqui, com desvio padrão de
vários milissegundos; uma diferença de dezenas de nanossegundos some nesse ruído. E não adianta se iludir:
**o resto do código Python também não é de tempo constante** (inteiros de tamanho variável,
`%`, listas). A correção vale como lição, não como blindagem.

## 2. KyberSlash: uma divisão no código oficial

O caso real é mais sutil. Antes de 01/12/2023, a função `poly_tomsg` do código de
referência (que transforma o polinômio decifrado de volta em bits da mensagem) fazia:

```c
t = (((t << 1) + KYBER_Q/2) / KYBER_Q) & 1;
```

Uma divisão de um valor **secreto** por q. Em vários processadores a instrução de divisão
(DIV) leva um número de ciclos que depende dos números divididos. Isso basta.

O histórico do `ref/poly.c` no GitHub conta a correção:

| Data | Commit | O que mudou |
|---|---|---|
| 01/12/2023 | `bc8e640`, `dda29cc` | `poly_tomsg` reescrita para não gerar DIV (aviso de pesquisadores da Cryspen) |
| 29/12/2023 | `11d00ff`, `272125f` | as divisões por q saem também de `poly_compress` e `polyvec_compress`: uma DIV "poderia virar um oráculo de texto claro" |

A divisão virou "multiplica por uma aproximação de 2^s / q e desloca s bits":

```c
t <<= 1;  t += 1665;  t *= 80635;  t >>= 28;  t &= 1;   // 80635 = floor(2^28 / q)
```

Multiplicação e deslocamento levam tempo fixo. Mas a troca só é segura se der **exatamente**
o mesmo resultado que a divisão. O teste
`test_divisao_trocada_por_multiplicacao_da_o_mesmo_resultado` confere as três fórmulas novas
(mensagem, compressão de 4 bits e de 5 bits, esta com 40318 = ⌈2²⁷/q⌉) contra o `compress` do
padrão em **todas** as 3.329 entradas possíveis: iguais.

### O artigo

O ataque ganhou nome e artigo: **"KyberSlash: Exploiting secret-dependent division timings in
Kyber implementations"**, de Bernstein, Bhargavan, Bhasin, Chattopadhyay, Chia, Kannwischer,
Kiefer, Paiva, Ravi e Tamvada (IACR TCHES 2025, número 2, prêmio de melhor artigo do CHES
2025). Segundo o resumo:

- são duas falhas, **KyberSlash1** (`poly_tomsg`) e **KyberSlash2** (as compressões);
- os autores recuperaram a **chave secreta completa** num Raspberry Pi 2 e num Arm Cortex-M4,
  em minutos (KyberSlash2) ou em poucas horas (KyberSlash1);
- várias bibliotecas além do código de referência tinham o mesmo problema e foram corrigidas.

## O que fica de lição

1. **Correto não é seguro.** As duas versões de `poly_tomsg` passam em todos os vetores do NIST:
   o vetor confere o resultado, nunca o tempo.
2. **O compilador participa.** A linha em C tinha uma divisão escrita; foi o compilador quem
   escolheu a instrução DIV. Em junho de 2024 o `poly_frommsg` precisou de outra correção porque
   versões novas do clang criaram um desvio que dependia do segredo (commit `9b8d306`).
3. **Por isso se usa biblioteca mantida.** Código como este repositório serve para entender;
   para proteger dados, OpenSSL, BoringSSL, liboqs e afins, que são testados também contra tempo.

## Fontes

- FIPS 203, texto antes do Algoritmo 18 e seção 3.3 (destruição de valores intermediários):
  <https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf>
- Histórico do `ref/poly.c`: <https://github.com/pq-crystals/kyber/commits/main/ref/poly.c>
- KyberSlash (páginas, artigo e demonstrações): <https://kyberslash.cr.yp.to/>
- Artigo: <https://doi.org/10.46586/tches.v2025.i2.209-234>
