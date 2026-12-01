# Saved clustering buckets

`claasp-buckets-3-to-5.tar.gz` contains the CLAASP bucket summaries and trail lists
used for the six three- to five-round rows of the manuscript's clustering
table. It preserves the files from the repository's pre-cleanup archive branch.
The compressed file is 2.4 MB; its SHA-256 digest is
`57d5eea2257e33dfabf4c7188ef91828eb57b8880df357c900eec5a766577ab2`.

From the repository root, recompute the bounded sums with standard Python:

```sh
mkdir -p /tmp/ublock-cluster-buckets
tar -xzf results/clustering/claasp-buckets-3-to-5.tar.gz \
  -C /tmp/ublock-cluster-buckets
python3 scripts/fse/recompute_cluster_table.py /tmp/ublock-cluster-buckets
```

The six values, in order, round to 25.708, 48.245, 69.904 for uBlock-128
and 24.313, 65.857, 111.927 for uBlock-256. The checker verifies each
weight window and recomputes the sum from the saved trail weights. Some
four-round filenames say `ballet`; their trail records identify the cipher as
uBlock, which the checker verifies.

These are sums over the recorded weight windows, not complete endpoint
probabilities. The summaries are not KISSAT proof transcripts and do not by
themselves certify that the solver exhaustively enumerated each bucket. The
bundle contains no round-6 to round-8 results. The archived
round-6 and round-7 logs elsewhere in the older repository do not reproduce
the manuscript's round-6 cluster entries, so they are excluded here.
