# Parser porting brief (for parallel porting agents)

You port a group of Arkime protocol parsers from C to Rust in ark-ingest, matching upstream output exactly.

## Where you work
- Your own git worktree `/home/ubuntu/ark-wt-<group>` on branch `parsers-<group>` (already created).
  Work and commit ONLY there. Never touch `/home/ubuntu/ark-ingest` (main tree) or other worktrees.
- Upstream spec (read only): `/home/ubuntu/arkime/capture/parsers/<name>.c` plus helpers in
  `capture/parsers.c` (asn.1, ntlm, magic), `capture/field.c`, `capture/arkime.h`.
- Read first: `ARCHITECTURE.md` (parser API, worked example), `PROGRESS.md`, `DEVIATIONS.md`, and look at
  `src/parsers/bgp.rs`, `dhcp.rs`, `misc.rs` as examples.

## Rules
- One file per parser: `src/parsers/<name>.rs` with `pub fn init(ctx: &mut ParserInit)`; add ONE line per
  parser to the `register_parsers!` list in `src/parsers/mod.rs` (keep alphabetical). Shared helpers your
  parsers need (e.g. ASN.1 BER, NTLM, libmagic-lite) go in `src/parsers/util/<helper>.rs` — announce new
  shared helpers in your final message, because other groups may need the same one.
- If a parser needs a small framework change (new Session method, hook, callback type), make it minimal,
  keep backwards compatibility, and describe it in your final message + commit message (merges must be easy).
- Match Arkime exactly: field names/expressions/dbFields/kinds/flags (they go to the `fields` index), value
  formats, protocol names, tags, classifier patterns and ordering, field-length truncation, Cnt companions.
  If Arkime has a bug, match it and log it in `DEVIATIONS.md` as an improvement candidate.
- Parsers handle hostile input: no panics, no unbounded allocation; bounds-check everything.
  All per-session parser state must be plain data (later we serialise it for spill-to-disk) — avoid
  references/Rc in parser structs; derive `Clone` where possible.
- Build: 2-core machine shared by several agents → always `cargo build -j1` (debug is fine for iteration;
  `scripts/parity.sh` may use release — use whichever the script uses, with `-j1`). Keep RAM in mind.
- Commit small and often on your branch (`git commit`, message ends with a blank line +
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`).

## Verification (definition of done)
1. `scripts/parity.sh` → `python3 oracle/compare.py oracle/goldens out/parity` — every field group owned by
   your parsers is 100% on the 198-pcap corpus; `protocol`, `protocolCnt`, `tags` mismatches that belong to
   your parsers are gone; no new extra fields; no regression elsewhere (compare the overall score before vs after).
2. For every parser: a unit test with a crafted packet from the corpus + a robustness test feeding truncated
   and random bytes (no panic).
3. Fields registered identically: compare your field definitions (expression, dbField, kind, friendly, help,
   category, flags) against the C `arkime_field_define` calls.
4. `cargo test -j1` green; `cargo clippy -j1` (clippy at `PATH=/usr/lib/rust-1.93/bin:$PATH`) without errors.

Final message (≤25 lines): parsers ported, parity numbers for your groups (before → after), shared helpers
added, framework changes, deviations, anything not finished.
