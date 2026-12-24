# Literature and prior work

What exists, what does not, and how sure we are. Every claim carries a status:

- **Read**: we read the primary source (paper PDF, commit page, tool source,
  vendor page) and the claim is in it.
- **Not read**: seen only in a search result, an abstract, or secondary
  coverage.
- **Ours**: an inference from sources marked Read, or a result of this
  project's tests.

Searches were web searches and source-tree reading on 2026-12-10 and
2026-12-11. No systematic database query (IEEE, ACM, Scopus) was run, and no
vendor feature list for a commercial tool was opened.

## 1. Verdict

No tool or paper was found that reports per-connection TCP byte or segment
counters from a Linux memory image, or that recovers them from freed socket
objects. A whole-word search of the complete source trees of Volatility 2 and
3, both community plugin repositories, drgn, drgn-tools, crash, Rekall and
MemProcFS for the kernel's member names (`bytes_acked`, `bytes_received`,
`bytes_sent`, `bytes_retrans`, `segs_in`, `segs_out`, `lsndtime`,
`tcp_mstamp` and others) found no code that reads them from a dump. *(Read.)*

Two parts of this project are not new:

- Scanning memory for socket objects by a pointer signature. Volatility 2
  `linux_netscan` and Volatility 3 `linux.sockscan` (merged 2025-12-31) both
  do it. They output addresses, ports and state. *(Read.)*
- That the counters are readable from a dump. Kernel support engineers do it
  by hand (section 2, rows 1 and 2). *(Read.)*

What we did not find anywhere: a forensic tool that outputs the counters and
times for every connection; their recovery from freed sockets; a live/freed
classification of scan results; attribution of closed connections by cgroup
and user id; arrival times from freed request sockets; any measurement of
how long freed socket objects survive under SLUB; or the opening time of a
connection read from its initial sequence number with the key taken from
memory (section 7).

## 2. Nearest prior work

| # | Work | What it does | What it does not do | Status |
|---|---|---|---|---|
| 1 | pykdump `xportshow -v` (crash extension, HPE) | For each TCP socket in a vmcore prints `rcv_tstamp=17.65 s, lsndtime=4.88 s ago` | No byte or segment counters; live sockets only; a debugging aid | Read (docs and a 2023 source mirror) |
| 2 | Red Hat Bugzilla 1737511 | An engineer types `crash> tcp_sock.segs_in,bytes_received,segs_out,rcv_tstamp <addr>` on a customer vmcore | One socket, by hand | Read |
| 3 | BCC `tcplife` | Live eBPF tool: reads `tp->bytes_received` and `tp->bytes_acked` when a connection closes, prints TX_KB / RX_KB | Must be running beforehand; not memory analysis | Read |
| 4 | drgn `contrib/tcp_sock.py` | Lists TCP sockets with their cgroup v2 path from a live kernel or vmcore | No counters or times; live sockets only | Read |
| 5 | drgn-tools `rds` | Per-connection send and receive byte totals from a vmcore | RDS connections, not TCP | Read |
| 6 | Volatility 2 `linux_sk_buff_cache -u`; Case et al. 2010 | Recovers freed packets, bound-port buckets and NAT entries from slab caches | SLAB allocator only ("SLUB is currently unsupported" in the code); no counters | Read |
| 7 | Volatility 3 `linux.sockstat`, `linux.sockscan` | Lists sockets from descriptor tables; scans for socket objects | No counters, no times, no live/freed distinction | Read |
| 8 | `memf-linux` (Rust) | Walks `tcp_hashinfo.ehash` | Fields returned not checked | Not read beyond its API page |
| 9 | Commercial tools (Volcano, AXIOM, Belkasoft) | Unknown | Searches found nothing on Linux per-connection volume | Not read |

Row 3 matters for another reason: it shows the kernel community already
treats `bytes_acked` and `bytes_received` as *the* per-connection volume
record when read live.

## 3. The Windows analogue

Windows keeps the System Resource Usage Monitor (SRUM): an on-disk database
with bytes sent and received per application, retained for about 30 days.
Responders use it to size exfiltration when network logs are missing.

- Khatri, "Forensic implications of System Resource Usage Monitor (SRUM) data
  in Windows 8", Digital Investigation 12 (2015). *(Not read: metadata only.)*
- Baggett, SANS Internet Storm Center diaries of 2017-01-12 and 2025-04-27:
  "High BytesSent values during malware.exe's execution suggest data
  exfiltration"; "There is no EDR or application logging to be found but you
  must determine what was stolen and how." *(Read.)*
- Windows *memory* tools do not give volume either. Volatility's `netscan`
  and MemProcFS show a creation time and no byte counts. *(Read.)*

Linux has no default-on equivalent that we could find. atop's project page
says so directly: "The Linux kernel does not maintain counters for the number
of network accesses issued per process or per thread." Its optional `netatop`
module and systemd's opt-in `IPAccounting=` are the nearest things.
*(Read. "No equivalent exists" is absence of evidence.)*

```mermaid
flowchart TD
    Q["How much data left the machine?"] --> F{"Were network flow<br>logs kept?"}
    F -->|yes| N["Read the volume from them"]
    F -->|no| O{"Which system?"}
    O -->|Windows| W["SRUM database on disk:<br>per application, about 30 days"]
    O -->|Linux| R["Socket counters in RAM:<br>per connection, until reused"]
    R --> M["Needs a memory image"]
```

The in-kernel `tcp_sock` counters are therefore the only per-connection
volume record on a default Linux install, and they exist only in RAM.
*(Ours.)*

## 4. Why responders need it

Published incident reports size exfiltration from network-side records
(flow logs, an upstream provider's traffic data, firewall and proxy logs).
When those are missing, they say the volume could not be determined. None
mentions kernel socket counters. One (IBM) mentions memory forensics, as a
way to identify what was taken, not how much. *(Read, all six.)*

| Source | What it says |
|---|---|
| CISA / FBI / CNMF advisory AA23-250A (2023) | "unable to determine if proprietary information was accessed, altered, or exfiltrated", due to "limited network sensor coverage" and no NAT logging |
| Australian National University breach report (2018-19 intrusion) | "it is not possible to determine how many, or precisely which, records were taken. This analysis is based on duration of exfiltration activity and known, albeit incomplete, data volumes." |
| British Library incident review (2024) | The upstream provider saw 440 GB leave; about 600 GB was copied. The host estate was destroyed |
| Blackpanda, Qilin/ESXi case study | "Limited firewall log retention ... so it was hard to prove how much data, if any, had actually left the environment." |
| IBM X-Force, "They stole... what?" (2026) | Volume is often known from network telemetry; content is the hard part; memory artifacts are time-critical |
| CISA advisory AA20-245A (2020) | "If critical log types are not collected ... key information about the incident may not be determinable." |

Only the ANU case and a ReliaQuest write-up (SSH and SCP from Linux
development servers, 2024) involve Linux hosts explicitly. We found no
report from Mandiant, CrowdStrike, Unit 42 or NCC Group that states the
problem in these words. *(Read; the absence is not proof.)*

## 5. Where the data comes from

- The counters implement RFC 4898 (TCP Extended Statistics MIB, 2007). The
  kernel commits that added them name the RFC's objects. *(Read.)*
- Introduction dates and commit ids are in `kernel-notes.md` section 2.3.
  *(Read, from the commit pages.)*
- The three tick stamps behind "last data sent", "last data received" and
  "last ack received" predate the kernel's git history; `struct tcp_info`
  already exported them in 2.6.12. *(Read.)*
- Per-process I/O accounting: `rchar`/`wchar` since 2.6.11 (Jay Lan, 2005),
  `read_bytes`/`write_bytes`/`cancelled_write_bytes` and `/proc/<pid>/io`
  since 2.6.20 (Andrew Morton, 2006). *(Read.)*
- That `send()`/`recv()` are not counted in `rchar`/`wchar` is stated in no
  source we read. It follows from the call sites and we measured it on every
  kernel tested. *(Ours.)*

## 6. Remnants of freed kernel objects

- The option that erases memory on free (`init_on_free`, kernel 5.3, commit
  6471384af2a6) exempts caches flagged `SLAB_TYPESAFE_BY_RCU`: "Those are
  never zero-initialized to preserve their semantics." TCP sockets are in
  such a cache. The same commit notes the feature "is regularly requested by
  folks where memory forensics is included in their threat models".
  *(Read: commit message and code.)*
- None of nine distributions checked enables `init_on_free` by default:
  Ubuntu 24.04, Debian, Fedora, RHEL / CentOS Stream, Amazon Linux 2023,
  Arch (2023 config), openSUSE, Android GKI, ChromeOS. Most enable
  `init_on_alloc` and freelist hardening. *(Read: each distribution's kernel
  configuration. The Debian file was read through a text-extraction reader.)*
- Prior statements about SLUB and freed objects are qualitative and old.
  Case et al. (2010, kernel 2.6.24): "SLUB has an aggressive memory
  reclamation algorithm that leaves very few inactive objects in caches."
  Case (2013): members "will be left in-tact until the host structure is
  re-used and overwritten." *(Read.)*
- Chow et al., "Shredding Your Garbage" (USENIX Security 2005), measured
  user-data lifetime in memory in general: "data can remain in memory for
  days or weeks". *(Read.)*
- We found no study measuring how long freed SLUB socket objects survive on a
  current kernel. The figures in `test-report.md` are, as far as we can
  tell, the first. *(Ours; one thesis, Donze 2022, and a 2026 kernel mailing
  list thread were not read.)*
- Kernel 7.0 (commit ed9b70040d7b) moves the allocator's free-list pointer
  inside the freed TCP socket. *(Read.)* Recovery on 7.0 and 7.3 was
  unaffected in our tests. *(Ours.)*

## 7. The initial sequence number as a clock

Implemented (`kernel-notes.md` 4.8 and 4.9; columns Opened By and Opened
Exact).

Linux builds a connection's initial sequence number as a keyed hash of the
addresses and ports plus a 64-nanosecond wall clock (`secure_tcp_seq()`,
period 274.9 s). The key is created once per boot and stays in memory.
*(Read: source at twelve tags from v3.2 to master.)* With the key from the
memory image the hash is recomputed and subtracted, leaving the wall-clock
time of the opening modulo 274.9 s. *(Ours; tested, `test-report.md`.)*

We found nothing that does this: no paper, thesis, tool, talk or list post
recomputes the hash from a known key to date a connection, in memory
forensics or in packet analysis. A second literature search (December 2026)
looked for it specifically. Published work stops at relative time, obtained
without the key:

| Work | What it does | Relation |
|---|---|---|
| Murdoch and Lewis, "Embedding Covert Channels into TCP/IP", Information Hiding 2005 | Documents the Linux 2.x number as hash plus microsecond clock (plus a rekey counter); subtracts a *known* host time from the number to expose the hash | The inverse subtraction. *(Read.)* |
| Murdoch, "Hot or Not: Revealing Hidden Services by their Clock Skew", ACM CCS 2006; Zander and Murdoch, USENIX Security 2008 | Name the sequence number as a clock source for skew measurement ("the sum of a cryptographic result and a 1 MHz clock") | Skew only. *(Read.)* |
| Tor ticket 16659, "TCP Initial Sequence Numbers Leak Host Clock" (2015), and the tor-talk thread | Discusses working back from the number to real time on kernels after 2011: only "a cyclical timer with a 274 s period and 64 ns resolution" survives, and two connections on the same address pair give a time difference. Stops at the key ("net_secret is 128 bits") | States our premise; nobody considers the key being known. *(Read, 17 mails.)* |
| Shahini, analysis of Linux sequence-number generation and the `tirdad` module (2019); netdev patch "Clock-independent TCP ISN generation"; tcpm thread "Security concerns with relative timestamp exposure through TCP ISNs" and a netdev patch for random numbers (2024) | Treat the clock part as a privacy leak of *relative* time and propose random numbers. The maintainers' reply in 2019: "Clock skew seems quite secondary" | Relative only; also the reason the clock is still there. *(Read: netdev and tcpm mails; blog through a summary.)* |
| Shahar and Klein, "Cross User/App Network Attacks", ACM CCS 2026 | Uses number = keyed hash + time (64 ns on Linux, 128 ns on XNU) to *predict* a victim's number from a reference one; notes the key "is not accessible from user space" | Same decomposition, opposite direction, no key. *(Read.)* |
| Kohno, Broido and claffy, "Remote physical device fingerprinting", IEEE S&P 2005 | Clock skew from the TCP timestamp option | Different field. *(Read.)* |
| Klein and Pinkas, USENIX Security 2019; Kol, Klein and Gilad, USENIX Security 2023 | Extract or exploit other keyed network secrets of the kernel remotely (IP ID; source-port selection) | Show such secrets last a whole boot; neither is `net_secret` used for time. *(Abstracts.)* |
| Bernstein, "SYN cookies" | A sequence number that carries a coarse time counter beside a secret function | Precedent for the holder of the secret reading time out of the number. *(Read.)* |
| Volatility's Linux network plugins (MoVP 2.5, 2012; `linux.sockstat`) | Addresses, ports, state, owner | No connection times, no sequence numbers. *(Read.)* |

The standards: RFC 1948 and RFC 6528 section 3, "ISN = M + F(localip,
localport, remoteip, remoteport, secretkey) where M is the 4 microsecond
timer"; RFC 9293 keeps the formula and adds that the clock need not be real
time. Linux chose real time: `9b42c336d064` (2007) introduced the 64 ns unit
("the rollovers occur every 274 seconds"), `6e5714eaf77d` (2011) the fixed
key with MD5 in `net/core/secure_seq.c`, `7cd23e5300c1` (2017) SipHash.
*(Read as patches.)*

Not checked: the Tor ticket's comments after July 2015, most of the 2019
netdev thread, Zalewski's sequence-number studies (page not reachable),
paywalled text, citing-paper lists.

Recognising, in a memory image, the connections that were accepted from a
SYN cookie (`kernel-notes.md` 4.10) was not searched for separately; no
claim is made about it.

## 8. Network forensics from memory in general

- Beverly, Garfinkel, Cardwell, "Forensic carving of network packets and
  associated data structures" (DFRWS 2011): residual packets and socket
  address structures persist in memory "from long-terminated network
  traffic". *(Read.)*
- Case, Marziale, Neckar, Richard, "Treasure and tragedy in kmem_cache
  mining for live forensics investigation" (DFRWS 2010): freed packets, bound
  ports and NAT entries on Linux, SLAB only. *(Read.)*
- Recovering closed connections on Windows by pool scanning is long
  established (Volatility 2 `connscan`, `netscan`). *(Read.)*

## 9. What this review did not settle

- Commercial tools were not examined.
- Khatri's SRUM paper was not read.
- The pre-git origins of the tick stamps and of `srtt_us` were not traced.
- `add_rchar`/`add_wchar` call sites outside `fs/read_write.c`,
  `net/socket.c` and `fs/splice.c` (io_uring, for example) were not checked
  in the source. The measurement in section 5 covers the ordinary system
  calls only.
- Several publishers' sites refused automated access (git.kernel.org,
  dfrws.org, ScienceDirect, SourceForge). Commit facts come from the GitHub
  mirror and papers from author-hosted copies.
- No forward-citation search was run from the 2010 and 2011 papers.
