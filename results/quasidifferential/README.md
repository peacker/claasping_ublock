# Cases analyzed on uBlock

- `128/` — 164 runs with a 128-bit block, rounds 1 to 8 (164 json + 164 log)
- `256/` — 95 runs with a 256-bit block, rounds 1 to 8 (95 json + 95 log)
- `table5_paper_results/` — the 16 confirmed Table 5 rows of the recovery paper, indexed by paper
  row; a view of runs that are also in `128/`, not a separate set of results. Has its own README.




**259 finished runs**:

| Rounds | Bits | Runs | Key-dependent | No dependence found | 
|---|---|---|---|---|
| 1 | 128 | 1 | 0 | 1 | 
| 2 | 128 | 2 | 1 | 1 | 
| 3 | 128 | 1 | 0 | 1 | 
| 4 | 128 | 1 | 0 | 1 | 
| 5 | 128 | 1 | 0 | 1 |
| 6 | 128 | 16 | 15 | 1 | 
| 7 | 128 | 45 | 45 | 0 | 
| 8 | 128 | 97 | 97 | 0 | 
| 1 | 256 | 1 | 0 | 1 |
| 2 | 256 | 1 | 0 | 1 | 
| 3 | 256 | 1 | 0 | 1 | 
| 4 | 256 | 1 | 0 | 1 | 
| 5 | 256 | 1 | 0 | 1 | 
| 6 | 256 | 2 | 1 | 1 | 
| 7 | 256 | 62 | 62 | 0 | 
| 8 | 256 | 26 | 26 | 0 | 
| **Total** | | **259** | **247** |  12 | 


The column says "no dependence found", not "key-independent", because that is what the records say:
*no trail with a key mask within the enumerated weights*. It is a bounded-search result, not an
all-weight theorem — the same qualification the paper states for the zero entries of its own table.
The ten at one to five rounds should be read that way in particular: their windows are narrow and
they are single runs, not a batch.


