# Histórico

## 0.1.0 (10/12/2026)

- ML-KEM completo (FIPS 203, Alg. 3 a 18 e checagens da seção 7) em Python puro.
- Conferido com os 240 vetores oficiais do NIST (ACVP); amostra de 60 no repositório.
- Testes de sabotagem: sem o byte de domínio ou com um ζ errado, nenhum vetor passa.
- NTT conferida contra a conta da escola; contagem 65.536 × 3.584 multiplicações.
- Código C de referência (pq-crystals/kyber) decifrado: tabela de ζ, Montgomery, Barrett, limite de 16 bits.
- Capítulos 1 a 4 em português, incluindo a notícia de dezembro de 2026.
