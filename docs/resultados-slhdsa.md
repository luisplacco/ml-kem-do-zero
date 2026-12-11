# Resultados: SLH-DSA

Gerado por `experimentos/slhdsa.py` (versão 0.9.0, Python 3.14).

## 1. Tamanho e custo

Uma rodada de cada; o tempo é Python puro e varia de uma máquina para outra. "Hashes" conta as chamadas de F, H, T e PRF (as que andam nas árvores e cadeias), não o hash da mensagem.

| Conjunto | categoria | chave pública | assinatura | hashes ao assinar | hashes ao verificar | gerar chaves | assinar | verificar |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| SLH-DSA-SHA2-128s | 1 | 32 B | 7.856 B | 2.185.895 | 2.218 | 0,45 s | 3,60 s | 5 ms |
| SLH-DSA-SHA2-128f | 1 | 32 B | 17.088 B | 104.935 | 6.380 | 0,01 s | 0,17 s | 11 ms |
| SLH-DSA-SHA2-192s | 3 | 48 B | 16.224 B | 3.766.858 | 3.071 | 0,67 s | 6,81 s | 6 ms |
| SLH-DSA-SHA2-192f | 3 | 48 B | 35.664 B | 168.849 | 9.071 | 0,01 s | 0,28 s | 16 ms |
| SLH-DSA-SHA2-256s | 5 | 64 B | 29.792 B | 3.280.288 | 4.288 | 0,45 s | 5,93 s | 8 ms |
| SLH-DSA-SHA2-256f | 5 | 64 B | 49.856 B | 345.367 | 8.911 | 0,03 s | 0,67 s | 16 ms |
| SLH-DSA-SHAKE-128s | 1 | 32 B | 7.856 B | 2.185.940 | 2.173 | 0,49 s | 3,77 s | 4 ms |
| SLH-DSA-SHAKE-128f | 1 | 32 B | 17.088 B | 104.950 | 6.125 | 0,01 s | 0,18 s | 11 ms |
| SLH-DSA-SHAKE-192s | 3 | 48 B | 16.224 B | 3.766.888 | 3.056 | 0,75 s | 6,96 s | 6 ms |
| SLH-DSA-SHAKE-192f | 3 | 48 B | 35.664 B | 168.894 | 9.071 | 0,01 s | 0,39 s | 16 ms |
| SLH-DSA-SHAKE-256s | 5 | 64 B | 29.792 B | 3.280.378 | 4.423 | 0,45 s | 6,19 s | 8 ms |
| SLH-DSA-SHAKE-256f | 5 | 64 B | 49.856 B | 345.262 | 9.181 | 0,03 s | 0,68 s | 16 ms |

## 2. WOTS+ reaproveitado

SLH-DSA-SHAKE-128f (n = 16, 35 cadeias). Uma chave só, assinando uma mensagem a mais a cada linha; os mesmos 100.000 alvos sorteados em todas as linhas.

| mensagens já assinadas com a mesma chave | mensagens novas que dá para assinar sem a chave | fração | uma forjada confere? |
|---:|---:|---:|---|
| 1 | 0 de 100.000 | 0,0e+00 | — |
| 2 | 0 de 100.000 | 0,0e+00 | — |
| 3 | 0 de 100.000 | 0,0e+00 | — |
| 4 | 21 de 100.000 | 2,1e-04 | sim |
| 5 | 73 de 100.000 | 7,3e-04 | sim |
| 6 | 115 de 100.000 | 1,1e-03 | sim |

## 3. FORS reaproveitado (conta, não medida)

Bits = −log2 da chance de um resumo sorteado cair só em folhas já reveladas, com a mesma chave FORS tendo assinado r resumos. A coluna "média sobre as folhas" pondera pela quantidade de assinaturas que cai em cada folha quando a chave assina 2^64 mensagens.

| Conjunto | t = 2^a | k | r = 1 | r = 2 | r = 4 | r = 8 | média de assinaturas por folha | bits, média sobre as folhas | alvo da categoria (bits) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 128s | 4096 | 14 | 168 | 154 | 140 | 126 | 2,00 | 133,7 | 128 |
| 128f | 64 | 33 | 198 | 165 | 133 | 102 | 0,25 | 131,4 | 128 |
| 192s | 16384 | 17 | 238 | 221 | 204 | 187 | 2,00 | 193,9 | 192 |
| 192f | 256 | 33 | 264 | 231 | 198 | 166 | 0,25 | 195,2 | 192 |
| 256s | 16384 | 22 | 308 | 286 | 264 | 242 | 1,00 | 256,0 | 256 |
| 256f | 512 | 35 | 315 | 280 | 245 | 210 | 0,06 | 255,9 | 256 |
