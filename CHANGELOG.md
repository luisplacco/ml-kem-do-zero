# Histórico

## 0.3.0 (11/12/2026)

- Decapsulamento compara com `hmac.compare_digest` (o `==` vazava onde c e c' diferem) e escolhe
  o segredo com máscara de bits, como o `cmov` do C. Fecha a issue #1.
- `verify`, `cmov` e as fórmulas sem divisão do KyberSlash (código C) portadas e testadas em
  todas as entradas.
- Capítulo 5 e `experimentos/tempo.py` (medição do `==` contra `compare_digest`).
- Correção: o FIPS 203 não fala de "tempo constante"; o que ele proíbe é a marca de rejeição
  sair do algoritmo em qualquer forma.

## 0.2.0 (10/12/2026)

- Revisão "tr1" dos vetores do NIST: mais 261 casos, todos passando (total: 501). Tabela dos
  casos difíceis de rejeição implícita no capítulo 1.
- Amostra no repositório passa de 60 para 87 casos (um de cada motivo da tr1).
- README: número de adoção atualizado com a fonte primária (Cloudflare, 73 % em 01/12/2026).

## 0.1.0 (10/12/2026)

- ML-KEM completo (FIPS 203, Alg. 3 a 18 e checagens da seção 7) em Python puro.
- Conferido com os 240 vetores oficiais do NIST (ACVP); amostra de 60 no repositório.
- Testes de sabotagem: sem o byte de domínio ou com um ζ errado, nenhum vetor passa.
- NTT conferida contra a conta da escola; contagem 65.536 × 3.584 multiplicações.
- Código C de referência (pq-crystals/kyber) decifrado: tabela de ζ, Montgomery, Barrett, limite de 16 bits.
- Capítulos 1 a 4 em português, incluindo a notícia de dezembro de 2026.
