# Resultados: o K-PKE sozinho entrega a chave

Gerado por `experimentos/oraculo.py` (versão 0.12.0, Python 3.14).

## 1. O ataque ao K-PKE

Cada consulta manda um texto cifrado montado à mão e lê os 256 bits que voltam — um por coeficiente. Como a conta é a mesma em cada posição, uma consulta separa os valores possíveis de **todos** os 256 coeficientes de um polinômio de uma vez; ⌈log₂(2η+1)⌉ consultas bem escolhidas dão o polinômio inteiro.

| Conjunto | η1 | valores por coeficiente | assinaturas úteis | consultas por polinômio | mínimo teórico | consultas no total | bits do segredo por consulta | s recuperado |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| ML-KEM-512 | 3 | 7 | 70 | 3 | 3 | **6** | 240 | igual ao da chave |
| ML-KEM-768 | 2 | 5 | 26 | 3 | 3 | **9** | 198 | igual ao da chave |
| ML-KEM-1024 | 2 | 5 | 26 | 3 | 3 | **12** | 198 | igual ao da chave |

As "assinaturas úteis" são quantos comportamentos diferentes uma consulta pode ter, de 2^d_u · 2^d_v pares (x, t) possíveis: 70 no ML-KEM-512. É entre elas que a busca procura o conjunto mínimo, e nos três conjuntos o mínimo teórico é alcançado.

## 2. O que o ML-KEM faz com os mesmos textos cifrados

Nenhum deles é cifragem de mensagem nenhuma, então a recifragem do decapsulamento não fecha:

| Conjunto | textos cifrados do ataque | aceitos pelo ML-KEM | devolveram J(z‖c), o segredo falso | o K-PKE de dentro da mesma chave |
|---|---:|---:|---:|---|
| ML-KEM-512 | 6 | **0** | 6 | entrega s em 6 consultas |
| ML-KEM-768 | 9 | **0** | 9 | entrega s em 9 consultas |
| ML-KEM-1024 | 12 | **0** | 12 | entrega s em 12 consultas |

A última coluna é o ponto: a peça frágil continua dentro do ML-KEM, intacta. O que protege a chave não é o K-PKE ter mudado, é a comparação no fim do decapsulamento — e o fato de a resposta da comparação nunca sair, nem como erro, nem como tempo.

(Rodada de 2 s.)
