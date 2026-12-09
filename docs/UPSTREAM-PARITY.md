# Upstream parity review — Arkime vs ark-ingest

Status: 2026-12-09. Produced while bringing the Python host to API **609** and hardening the
parser buffer (Arkime PR #4547).

## Pins

| | main | dev7 |
|---|---|---|
| our pin | `da152a668` (6.9.3-dev, API 608) | `b4ebe088a` (API 702) |
| upstream tip | `ff692729c` (API **609**) | `0beec7a64` (API **703**) |
| commits behind | **+19** | **+102** |

`dev7` = current `main` + ~83 commits (merge-base is the `main` tip), so its branch-only work is
on top of everything `main` has.

## This branch (steps 1–3, Arkime #4547)

- **ParserBuf hardening.** `ParserBuf` now mirrors the post-#4547 `ArkimeParserBuf_t`: an allocation
  (`mem`) plus a parse cursor (`head`) into it, with `memSize` (was `bufSize`). `del`/`skip` advance
  the cursor in O(1); `compact` slides the window back and `add` calls it. Fixes the "crafted traffic
  uses excessive CPU" case (repeated drains were O(n²)).
- **API 608 → 609** (`src/python`, `arkime.API_VERSION`, `arkime.VERSION` stays `6.9.3-GIT`). Python
  `parser_buf_del`/`parser_buf_skip` now compact so the callback window stays at the allocation start.
- **`packetLen` clamp.** `shard.rs` now writes `min(16 + pktlen, 0xffff)` (was `wrapping_add`), matching
  #4511's `MIN(16 + packet->pktlen, 0xffff)`.
- **TLS `tls_merge_records`.** Ported #4547: a Client Hello spanning several records is joined once all
  records arrived (cap 2048, tag `tls:too-many-records`), replacing `tls_merge_next_record`.

Output is unchanged for the existing goldens; the tests + `scripts/all-oracles.sh` guard that.

## Remaining drift

### New parsers on dev7 (not on main, not in ark-ingest)

| Parser | Commit | C file (LOC) |
|---|---|---|
| BSAP-IP (UDP 1234) | #4541 | `parsers/bsap.c` (~330) |
| IEC 60870-5-104 (TCP 2404) | #4541 | `parsers/iec104.c` (~554) |
| PROFINET (DCP / IO-CM) | #4541 | `parsers/profinet.c` (~494) |
| COTP (ISO-on-TCP) | #4541 | in `s7comm.c`/`tds.c` + detail |
| MMS (TCP 102, IEC 61850/ICCP) | #4542 | `parsers/mms.c` (~832) |
| HART-IP (TCP/UDP 5094) | #4542 | `parsers/hartip.c` (~352) |
| iSCSI (TCP 3260) | #4544 | `parsers/iscsi.c` (~497) |
| NFS / RPC field extraction | #4544 | `parsers/nfs.c`, `parsers/rpc.c` |
| RTP/RTCP (ssrc, loss, jitter, MOS) | #4526 | `parsers/rtp.c` |

Porting these is ~3k lines of C each with their own oracle cases — a separate, multi-session effort.
Recommendation: one branch per protocol group (OT first: COTP/IEC104/PROFINET/BSAP, then MMS/HART-IP,
then storage iSCSI/NFS/RPC, then RTP).

### Fixes on dev7 / main that touch parsers we already have

- **#4541** S7comm claiming ICCP/MMS, `s7comm.opcode` for S7comm-plus; TCP reassembly stopping on a
  retransmit before the sequence-number wrap; `tds:packet-too-long` false tags.
- **#4551** NTLM missing from DCE/RPC and SMB when wrapped in SPNEGO, `smb.user`/`smb.domain`/`smb.host`
  for OEM strings; SOCKS5 IPv6 misclassified as dcerpc; DCE/RPC alter-context classification; IRC vs
  http; HTTP `Transfer-Encoding` list; DHCPv6 leased/requested addresses + `dhcp.classId`; MPLS
  pseudowire control word and `outermac` swap; tunnel outer addresses follow session direction; DNP3
  function codes.
- **#4498** `ssh.key` saved for every key exchange; `ssh.hasshServer` + negotiated algorithms when the
  server version and KEXINIT arrive in one packet; `_maxPacketsToSave`; sessions that stopped saving
  pcap losing later parts.
- **#4501 / #4459** IP fragments saved on the wire and reassembled; IPv6 fragments reassembled (was
  dropped); up to 128 fragments; overlapping fragments joined like Wireshark; `disableIp4Defrag`
  removed.
- **#4511** zstd pcap tail loss; frames > 65535 in the live readers.

Recommendation: start with the small, self-contained #4551 items (DNP3, IRC/http, SOCKS5) and the
#4498 SSH fixes; they are low-risk ports verified by the existing ssh/socks/dnp3 goldens.

## Notes

- Re-pinning the oracle: our golden oracle is built at `da152a668` (API 608). Steps 2–3 change the
  contract/behaviour, so a full re-verification needs the oracle re-pinned to a 609-era commit
  (`scripts/build-oracle.sh --deps`). Until then the corpora parity is checked against the 608 goldens,
  which is byte-identical for all existing cases.
- The dev7 Python host is API 703; `arkimeVersion=7` cases still compare against dev7 `b4ebe088a`.
