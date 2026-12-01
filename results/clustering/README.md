# Saved clustering buckets

`claasp-buckets-3-to-5.tar.gz` contains the CLAASP bucket summaries and trail lists
used for the six three- to five-round rows of the manuscript's clustering
table. It preserves the files from the repository's pre-cleanup archive branch.
The compressed file is 2.4 MB; its SHA-256 digest is
`57d5eea2257e33dfabf4c7188ef91828eb57b8880df357c900eec5a766577ab2`.

`claasp-buckets-6.tar.gz` contains the updated six-round uBlock-128 and
uBlock-256 records from archive commit `f9c5e53`. All 104 files match that
commit's Git blobs. Its SHA-256 digest is
`d2009d0a342d23d4505e81b98e63c0467c61655b549a74b5b7dd8ad8c675d533`.

From the repository root, recompute the bounded sums with standard Python:

```sh
mkdir -p /tmp/ublock-cluster-buckets
tar -xzf results/clustering/claasp-buckets-3-to-5.tar.gz \
  -C /tmp/ublock-cluster-buckets
tar -xzf results/clustering/claasp-buckets-6.tar.gz \
  -C /tmp/ublock-cluster-buckets
python3 scripts/fse/recompute_cluster_table.py /tmp/ublock-cluster-buckets \
  --include-round6
```

The six values, in order, round to 25.708, 48.245, 69.904 for uBlock-128
and 24.313, 65.857, 111.927 for uBlock-256. The checker verifies each
weight window and recomputes the sum from the saved trail weights. Some
four-round filenames say `ballet`; their trail records identify the cipher as
uBlock, which the checker verifies.

The new six-round records cover weights 96--118 for uBlock-128 and 170--198
for uBlock-256. They contain 1,494 and 1,890 trails, respectively. Their
effective weights are **92.980570291** and **167.401474861**. Rounded to
three decimals, these are **92.981** and **167.401**; the manuscript currently
lists 92.985 and 167.402. The minimum trail weights in these records are 96
and 170; the manuscript currently lists 96 and 171. Reconcile those table
entries before submission. The saved endpoints and full weight ranges are in
the bundle filenames.

These are sums over the recorded weight windows, not complete endpoint
probabilities. The summaries are not KISSAT proof transcripts and do not by
themselves certify that the solver exhaustively enumerated each bucket. These
bundles contain no seven- or eight-round results. Those values should be
attributed to Wang et al. if cited in the manuscript.
