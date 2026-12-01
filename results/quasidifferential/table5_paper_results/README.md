# Table 5 paper results

The quasidifferential runs for the differentials of Table 5 of the recovery paper (Wang, Wang, Li
and Wang, ACISP 2024), for uBlock-128/128. One json  per row.

**16 of the 17 rows.** The eight seven-round rows were tested at weight 112 and the eight eight-round
rows at weight 128, the clustering-bucket weight of each. **All sixteen are key-dependent**: the
quasidifferential correction is nonzero, so the fixed-key probability of these differentials is not
the key-averaged one the attack assumes.

Mapping the round-key masks back through uBlock's real (nonlinear) key schedule gives a true support
of 121 to 128 master-key bits per row — the dependence holds for the deployed schedule, not just for
independent round keys. What is still missing is the *distribution* of the fixed-key probability over
master-key classes, and with it the exact probability of these differentials.

File names are round, weight and Table 5 row number. `0x<v>^(n)` is the paper's shorthand: nibble
value `v` repeated at `n` active nibble positions, every other nibble zero.

| Rounds | Row | Differential | Weight | File | 
|---|---|---|---|---|
| 7 | 1 | `0x1^(8)` → `0x1^(8)` | 112 | `r7_w112_row1` | 
| 7 | 2 | `0x1^(8)` → `0x3^(8)` | 112 | `r7_w112_row2` | 
| 7 | 3 | `0x1^(8)` → `0x4^(8)` | 112 | `r7_w112_row3` | 
| 7 | 4 | `0x2^(8)` → `0x2^(8)` | 112 | `r7_w112_row4` | 
| 7 | 5 | `0x2^(8)` → `0x6^(8)` | 112 | `r7_w112_row5` | 
| 7 | 6 | `0x2^(8)` → `0x8^(8)` | 112 | `r7_w112_row6` | 
| 7 | 7 | `0x8^(8)` → `0x8^(8)` | 112 | `r7_w112_row7` | 
| 7 | 8 | `0x9^(8)` → `0x8^(8)` | 112 | `r7_w112_row8` | 
| 8 | 1 | `0x1^(8)` → `0x1^(8)` | 128 | `r8_w128_row1` | 
| 8 | 2 | `0x1^(8)` → `0x3^(8)` | 128 | `r8_w128_row2` | 
| 8 | 3 | `0x1^(8)` → `0x4^(8)` | 128 | `r8_w128_row3` | 
| 8 | 4 | `0x2^(8)` → `0x2^(8)` | 128 | `r8_w128_row4` | 
| 8 | 5 | `0x2^(8)` → `0x6^(8)` | 128 | `r8_w128_row5` | 
| 8 | 6 | `0x2^(8)` → `0x8^(8)` | 128 | `r8_w128_row6` | 
| 8 | 7 | `0x8^(8)` → `0x8^(8)` | 128 | `r8_w128_row7` | 
| 8 | 8 | `0x9^(8)` → `0x8^(8)` | 128 | `r8_w128_row8` | 


