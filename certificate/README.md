# uBlock-256: no integral distinguisher based on the two-subset division property for 11 or more rounds

Supplementary material for the integral-analysis proof and certificate-data
appendix: the hub, all trails used by the proof, and a checker.


## Check

    python3 verify.py        # Python 3, standard library only, about 3 seconds

It checks that `sbox.txt` and `matrix_N.txt` give the S-box and the linear layer of uBlock-256, then every
step and end point of the 768 trails and all junctions. It ends with `ALL CHECKS PASSED`.


## Files

| file             | content                                           |
|------------------|---------------------------------------------------|
| `sbox.txt`       | the S-box                                         |
| `matrix_N.txt`   | the matrix N, with M = N (x) I_4                  |
| `hub.txt`        | the hub H                                         |
| `trails_P.jsonl` | 256 7-round trails from R_i to h'_i <= H          |
| `trails_T.jsonl` | 256 4-round trails from h_j >= H to e_j           |
| `trails_Q.jsonl` | 256 3.5-round trails from H to e_m                 |

A state is 64 hexadecimal digits, with bit 0 the leftmost bit. A trail s_0 -> s'_0 -> s_1 -> s'_1 -> ...
is stored as the lists `s` and `s_prime`: the S-box layer maps s_t to s'_t, and the linear layer maps s'_t to
s_{t+1}.
