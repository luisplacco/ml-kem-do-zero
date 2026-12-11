# 4. A notícia de dezembro de 2026, pelas fontes primárias

Em 1º/12/2026 foram publicados quatro artigos sobre reticulados, com um algoritmo
**quântico** para problemas de Module-LWE, a base do ML-KEM e do ML-DSA. Os resultados,
segundo o repositório dos artigos, foram descobertos por um modelo Claude interno da
Anthropic, e as provas foram formalizadas em Lean 4. Houve reação para os dois lados:
de "não muda nada" a pedidos para acelerar a migração.

Este capítulo resume só o que as fontes primárias dizem. Fontes lidas em 10/12/2026:

- Trail of Bits, *Answering your questions about Anthropic's lattice cryptography results*
  (01/12/2026): <https://blog.trailofbits.com/2026/12/01/answering-your-questions-about-anthropics-lattice-cryptography-results/>
- Repositório dos artigos: <https://github.com/anthropics/formal-math/tree/lattice-papers/lattices>
- Cloudflare, *Post-quantum cryptography is still safe* (01/12/2026, atualizado em 03/12):
  <https://blog.cloudflare.com/pq-is-still-safe/>

## O que foi afirmado

- Um algoritmo quântico ("galáctico", quase-polinomial) para problemas de reticulados em
  anéis ciclotômicos de potência de 2, como o do ML-KEM.
- O ganho é **assintótico**: só aparece para entradas de tamanho gigantesco. O ataque precisa
  de anéis de grau "extremamente grande"; os padrões usam grau 256 (é o `N = 256` de
  `mlkem/nucleo.py`) com módulos de posto 2 a 4.

## O que as fontes dizem sobre o ML-KEM

- Trail of Bits: os resultados **não quebram** os algoritmos padronizados.
- O README do repositório: os algoritmos **não são práticos** para os conjuntos de
  parâmetros do ML-KEM e do ML-DSA.
- A Trail of Bits acrescenta que a margem de segurança dessas chaves deve ser reavaliada.

## O que recomendam

- Quem já usa: por enquanto, nada; trocar chaves às pressas traz o risco de errar.
- Quem tem migração planejada: seguir como planejado.
- Longo prazo: continuar a migração pós-quântica e ter "agilidade criptográfica" (conseguir
  trocar de algoritmo sem reescrever tudo).

## Como os resultados foram conferidos

- O repositório descreve uma formalização em Lean 4, verificada por máquina (o *kernel* do
  Lean e um segundo verificador independente).
- Revisão por pares e verificação independente por pessoas: **não informadas** nas fontes
  lidas.

## E a adoção?

No mesmo dia a Cloudflare publicou que a criptografia pós-quântica continua segura e que
73 % do tráfego de pessoas que chega à rede dela já usa criptografia pós-quântica. Dois dias
depois anunciou o "Project Quantum Leap", com a meta de ficar toda pós-quântica em 2027
(<https://blog.cloudflare.com/project-quantum-leap/>).

## Também nas notícias

Reportagens (não fontes primárias) citam uma declaração da NSA de 02/12/2026 pedindo para
acelerar a migração para criptografia resistente a quântico. Não localizei o texto original.

## Por que isso combina com este repositório

O ataque mira justamente a estrutura que este código implementa: o anel
Z_q[X]/(X²⁵⁶ + 1) e o Module-LWE. Ler o `nucleo.py` ajuda a entender a discussão: o "grau"
é o 256 dos polinômios, o "posto do módulo" é o k, e o "ruído" é o que a tabela 3 dos
[resultados](resultados.md) mede.
