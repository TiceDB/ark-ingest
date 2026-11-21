# Large-scale differential test

`diff.py` runs upstream Arkime `capture --tests` and `ark-ingest --tests` on the same input and
compares every session, at a scale the 198-pcap corpus (`scripts/parity.sh`) cannot reach.

How it works:

- Each side's stderr is parsed one `{"header":..,"body":..}` record at a time and tee'd to
  `--workdir` (default `/home/ubuntu/large-diff-tmp`). The whole output is never loaded.
- Each session is normalised exactly like `oracle/compare.py`: it uses the same `sort_obj`, and
  `rootId` and `@timestamp` become `"SET"`. The session is then reduced to a 16-byte blake2b hash of
  its canonical JSON (`_index` included).
- Sessions are keyed by `(ipProtocol, firstPacket, src ip/port, dst ip/port, packetPos[0])`.
  Sessions that share a key are compared as multisets of hashes. Only key + hash is held in memory
  (about 175 MB peak RSS for 2 x 500k sessions).
- For mismatched keys (capped by `--max-rescan`), the tee'd outputs are re-scanned and field-level
  diffs are printed and written to `--json`.

```sh
cargo build --release -j1
# upstream vs ours (default sides)
python3 oracle/large/diff.py compare -c oracle/compare.ini -r /home/ubuntu/bench-data/mixed.pcap --json out.json
# extra config for both sides
python3 oracle/large/diff.py compare -r X.pcap -o maxStreams=1500000
# same binary twice (determinism), or split vs unsplit (positions legitimately change)
python3 oracle/large/diff.py compare --left upstream --right upstream -r X.pcap
python3 oracle/large/diff.py compare --left ours --right ours --left-r X.pcap \
    --right-r part1.pcap ... --right-r part7.pcap --ignore packetPos,fileId
# inputs
python3 oracle/large/diff.py mash mash.pcap /home/ubuntu/arkime/tests/pcap/*.pcap   # Ethernet only, time-shifted, 60 s gap
python3 oracle/large/diff.py split mixed.pcap parts/mixed-part --chunks 7 --seed 7
```

- `--ignore` drops the named (dotted) fields before hashing. It also drops `packetPos[0]` from the key.
- The exit status is 0 only when both sides are identical.
- Raw outputs can be hundreds of MB, so delete the workdir afterwards.

See `RESULTS.md` for the latest run.
