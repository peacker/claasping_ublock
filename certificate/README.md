# uBlock-256: no integral distinguisher based on the two-subset division property for 11 or more rounds

Supplementary material for Section 3.10 and Appendix C of the paper: the hub and the trails of the proof, and
a program that checks them.


## Check

    python3 verify.py        # Python 3, standard library only, about 3 seconds

It checks that `sbox.txt` and `matrix_N.txt` give the S-box and the linear layer of uBlock-256, then every
step and end point of the 768 trails and all junctions (Appendix C.5). It ends with `ALL CHECKS PASSED`.


## Files

| file             | content                                                  | paper        |
|------------------|----------------------------------------------------------|--------------|
| `sbox.txt`       | the S-box                                                | Appendix C.1 |
| `matrix_N.txt`   | the matrix N, with M = N (x) I_4                         | Appendix C.2 |
| `hub.txt`        | the hub H                                                | Appendix C.3 |
| `trails_P.jsonl` | 256 trails P_i of 7 rounds, from R_i to h'_i <= H        | (R)          |
| `trails_T.jsonl` | 256 trails T_j of 4 rounds, from h_j >= H to e_j         | (T)          |
| `trails_Q.jsonl` | 256 trails Q_m of 3.5 rounds, from H to e_m              | (Q)          |

A state is 64 hexadecimal digits, with bit 0 the leftmost bit. A trail s_0 -> s'_0 -> s_1 -> s'_1 -> ...
is stored as the lists `s` and `s_prime`: the S-box layer maps s_t to s'_t, and the linear layer maps s'_t to
s_{t+1}.
