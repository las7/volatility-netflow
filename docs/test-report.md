# Test report

Generated from the result files of the project's test lab; no figure is typed by hand. The lab (test machines,
memory images, checker) is not in this repository.

Results are for version 4.11.0 of `linux.netflow` unless a section says otherwise.

## 1. Summary

| What | Result |
|---|---|
| Kernels run end to end against ground truth | 20 (20 with every check passing) |
| Individual checks passed / failed across those runs | 7,392 / 0 |
| Kernel builds whose structure layouts were tested statically | 157 (kernels 2.6 to 7.3), 0 failing |
| Corruptions of plugin output the verifier must catch | 52 of 52 caught |
| Unit tests (pytest) | 3,487 passed, 0 failed |
| Images captured from running machines | 5 images captured with AVML from running guests: 1960 checks passed, 0 failed |
| Back-tests on images from other sources | 6 images: 44 of 44 checks agree with core Volatility plugins and, where published, the answers (section 8) |
| Handshake times (Established By) from the kernel's stamps (lab images) | 236 called exact, each within 0.3 s of when the guest saw the connection set up (open and freed sockets; a failure would be counted in the runs above) |
| Opening times from the sequence-number clock (lab images) | 2552 endpoints: 236 exact and right, 2206 right but not claimed exact, 0 whole periods late and not claimed exact, 110 not given (kernel without byte counters), 0 wrong |
| Slow captures (copy held up while connections change) | stall-centos7: copy ran on 137 s, 600 endpoints, 0 failures; stall-long-centos7: copy ran on 646 s, 600 endpoints, 0 failures; stall-noble: copy ran on 129 s, 600 endpoints, 0 failures |
| Wall clock set or machine suspended between connections | 4 runs, 0 failures |
| Connections accepted from SYN cookies | cookie-centos7: 12 of 12 recognised, 0 failures; cookie-noble: 12 of 12 recognised, 0 failures |
| A real SYN flood (default cookie setting) | 11 kernels: 277 of 277 cookie connections named; on trusty (no byte counters) none named and no opening time, as required; 1655 of 1655 queued half-open requests listed; 0 failures |
| The kernel matrix again, on a server under KVM | 21 of 21 with every check passing; 127 closed connections not recovered, 127 of them with no copy left anywhere in the image |
| Damaged memory (bytes, pointers, pages and planted patterns corrupted on purpose) | 1,710 trials: 0 crashes or time-outs, 0 invented connections, 0 unexplained changes to undamaged connections |
| A large machine (8 GB, 20,000 extra connections) | 40,276 sockets in an 8 GB image: 120,712 checks passed, 0 failed; 26 of 217 closed connections not recovered, 26 of them with no copy left anywhere in the image; `linux.netflow` 79 s |
| Memory missing from the image (one page of a capture left out) | 20 cases: 90 of 90 checks pass (the loss is named in a warning, shown as N/A, and nothing else changes) |
| Unusual programs, against what the guest reported | 5 images: 71 of 71 checks pass (section 18) |
| A process taken off the kernel's list of processes, as a rootkit hides one | 5 of 5 checks pass (section 18) |
| A staged intrusion investigated blind, findings scored against the sealed truth | 4 intrusions: 49 of 61 facts found (section 18) |
| A connection's counters started again with TCP_REPAIR, as a program run as root can | 5 runs: 4 named in a warning (section 18) |
| A connection and a listening port taken out of the kernel's tables, as a rootkit hides them | 2 images: 2 named in a warning, with their owner and bytes (section 18) |

## 2. How one run works

1. A guest is booted from the distribution's stock cloud image under QEMU, with its stock kernel.
2. A workload runs in the guest as root. It creates every kind of connection in section 3, and for each
   endpoint writes down what the kernel itself reports (`getsockopt(TCP_INFO)`), the owner, the namespace, the
   cgroup and three clock readings. It then records `ss -tin` for every socket and `/proc/<pid>/io` for every process.
3. The guest is paused and its memory dumped through the QEMU monitor (`dump-guest-memory`), so the image is
   one consistent instant. No login happens between the workload finishing and the dump.
4. `linux.netflow --scan`, `linux.netflow --all`, `linux.netflow --pid` and `linux.procio` run on the image with
   the published symbol file for that exact kernel build.
5. A verifier compares. Counters must be equal. Times must agree within 60 ms. Owner, state, namespace,
   cgroup and user id must be equal. Every connection `ss` listed is compared with it as well: counters, both
   queues (Recv-Q, Send-Q) and the round trip. Every run starts after the guest has been up for 330 s, so that all
   32-bit tick stamps are taken across the counter's designed wrap at 300 s.

A check is one comparison of one row or one property; `LOST` (a closed connection whose memory had already been
reused) is counted separately and is not a failure.

## 3. Scenarios

Derived from the plugin's code: each way of finding an object, each object type, and each way the kernel ends a
connection.

| Scenario | What it exercises | Expected |
|---|---|---|
| live-small, live-upload, live-download | Open connections with data one way, the other way, both | OPEN, exact counters, owner, times |
| live-v6 | IPv6 | OPEN, IPv6 addresses |
| live-v4mapped | IPv4 carried on an IPv6 socket | OPEN, addresses unwrapped, family IPv6 |
| live-host | Connection to another machine (not loopback) | OPEN, exact counters |
| live-shared | One connection held by two processes | OPEN, both owners listed |
| live-uid | Sockets created by an unprivileged user | OPEN, that user id |
| live-netns | Sockets inside two other network namespaces | OPEN, the socket's namespace, not the holder's |
| live-halfclosed | One side has finished sending | OPEN, FIN_WAIT2 / CLOSE_WAIT, FIN counted |
| live-unread | Data the application has not read | OPEN, unread byte count |
| live-unaccepted | Connection the server never picked up | PENDING, bytes received, no owner |
| live-intransit | Descriptor parked in an unreceived local message, own copy closed | OPEN, exact counters, owned at D<0 by the receiving socket's holder |
| live-halfopen | Handshake answered, not completed (deferred accept) | HALFOPEN request, answer time |
| live-synsent | Connection attempt that gets no answer | OPEN, SYN_SENT |
| live-disconnected | connect(AF_UNSPEC) on an open connection | OPEN, CLOSE, remote port 0, counters zeroed (5.6+) |
| live-ktls | Kernel TLS attached (protocol descriptor swapped) | OPEN, exact counters |
| live-mptcp | Multipath TCP | Subflow credited to the holder of the MPTCP socket |
| orphan-fw1 | Closed by the application with data still queued | ORPHAN, FIN_WAIT1, no owner |
| closed-active, closed-passive | Orderly close, each side first | FREED, final counters, close time; time-wait entry |
| closed-upload | Orderly close after 20 MiB | FREED, final counters |
| closed-v6 | Orderly close, IPv6 | FREED |
| closed-host | Orderly close of a connection to another machine | FREED |
| closed-killed | Owning process killed | FREED, final counters |
| closed-unread | Closed with unread data (reset sent, no disconnect) | FREED, counters intact |
| closed-linger0 | Abortive close (SO_LINGER 0) | FREED, remote port 0, address and times kept, counters zeroed (5.3+) |
| closed-fin-wait2 | Closed by this side only; the other side never closes | TIMEWAIT, FIN_WAIT2; when it was made (6.14+), else no time |
| closed-unaccepted | Listener closed with a connection still queued | FREED, remote port 0, counters zeroed (5.6+) |
| closed-burst | 40 connections open together, then all closed | FREED, each with its own byte count |
| fileio | Process with exactly known file and socket I/O | linux.procio totals exact; which calls count |
| io-parent | Child does I/O, exits, is reaped | Parent's inherited ledger exact |
| io-thread | Thread does I/O and exits | Process's inherited ledger exact |

Before 4.4 a half-open request waits in its listener's queue, not the kernel's connection table; the plugin
reads it there from 3.13 (and on Red Hat's 3.10). A freed request is recognised only from 4.4.

Not exercised by a scenario: a socket no process holds taken out of the kernel's tables, which --scan shows
as UNLINKED (covered by a unit test of the classification, and produced by the damaged-memory test when it
cuts the chain leading to an object, section 14; one a process holds is, section 1); BPF sockmap; connections idle for longer than the tick counter's range (covered by unit tests up to 400 days).

## 4. Kernel matrix

| System | Kernel | Machine | HZ | Checks passed | Failed | Closed connections recovered | Notes |
|---|---|---|---|---|---|---|---|
| CentOS Linux 7 (Core) | 3.10.0-1160.80.1.el7.x86_64 | x86_64 | 1000 | 385 | 0 | 97/97 | not available in this guest: live-ktls, live-mptcp |
| Ubuntu 14.04.6 LTS | 3.13.0-170-generic | x86_64 | 250 | 275 | 0 | 97/97 | not available in this guest: live-ktls, live-mptcp, live-netns |
| Ubuntu 16.04.7 LTS | 4.4.0-210-generic | x86_64 | 250 | 381 | 0 | 97/97 | not available in this guest: live-ktls, live-mptcp |
| Ubuntu 16.04.7 LTS | 4.4.0-210-generic | i686 | 250 | 381 | 0 | 97/97 | not available in this guest: live-ktls, live-mptcp |
| Ubuntu 18.04.6 LTS | 4.15.0-212-generic | x86_64 | 250 | 378 | 0 | 97/97 | not available in this guest: live-ktls, live-mptcp |
| Ubuntu 18.04.6 LTS | 4.15.0-212-generic | i686 | 250 | 378 | 0 | 97/97 | not available in this guest: live-ktls, live-mptcp |
| AlmaLinux 8.10 (Cerulean Leopard) | 4.18.0-553.187.1.el8_10.x86_64 | x86_64 | 1000 | 390 | 0 | 97/97 |  |
| Debian GNU/Linux 10 (buster) | 4.19.0-27-amd64 | x86_64 | 250 | 381 | 0 | 97/97 | not available in this guest: live-ktls, live-mptcp |
| Ubuntu 20.04.6 LTS | 5.4.0-216-generic | x86_64 | 250 | 386 | 0 | 97/97 | not available in this guest: live-mptcp |
| Debian GNU/Linux 11 (bullseye) | 5.10.0-46-amd64 | x86_64 | 250 | 381 | 0 | 97/97 | not available in this guest: live-ktls, live-mptcp |
| AlmaLinux 9.9 (Chartreuse Bobcat) | 5.14.0-741.27.1.el9_9.x86_64 | x86_64 | 1000 | 390 | 0 | 97/97 |  |
| Ubuntu 22.04.5 LTS | 5.15.0-203-generic | x86_64 | 250 | 340 | 0 | 71/97 |  |
| Debian GNU/Linux 12 (bookworm) | 6.1.0-58-amd64 | x86_64 | 250 | 390 | 0 | 97/97 |  |
| Ubuntu 24.04.5 LTS | 6.8.0-147-generic | x86_64 | 1000 | 390 | 0 | 97/97 |  |
| AlmaLinux 10.3 (Mauve Lion) | 6.12.0-264.24.1.el10_3.x86_64 | x86_64 | 1000 | 390 | 0 | 97/97 |  |
| Debian GNU/Linux 13 (trixie) | 6.12.121+deb13-amd64 | x86_64 | 250 | 334 | 0 | 68/97 |  |
| Ubuntu 25.10 | 6.17.0-5-generic | x86_64 | 1000 | 390 | 0 | 97/97 |  |
| Ubuntu 26.04.1 LTS | 7.0.0-44-generic | x86_64 | 1000 | 390 | 0 | 97/97 |  |
| Ubuntu 26.10 | 7.3.0-11-generic | x86_64 | 1000 | 390 | 0 | 97/97 |  |
| Ubuntu 24.04 LTS (arm64) | 6.8.0-147-generic | aarch64 | 1000 | 272 | 0 | 89/97 | AArch64 layer from the pending upstream pull request |

"Closed connections recovered" counts the closed test connections whose freed objects were found and matched
the last statistics recorded before the close. On a freshly booted, otherwise idle guest nearly all survive the
few seconds between the closes and the dump; section 6 measures what happens later.

## 5. Structure layouts

157 symbol files, kernels 2.6 to 7.3, 51 different sizes of `tcp_sock`.

| Distribution | Width | Symbol files |
|---|---|---|
| AlmaLinux | 64-bit | 7 |
| CentOS | 64-bit | 1 |
| Debian | 64-bit | 72 |
| KaliLinux | 64-bit | 25 |
| RockyLinux | 64-bit | 3 |
| Ubuntu | 32-bit | 9 |
| Ubuntu | 64-bit | 40 |

For each: every member the plugin needs resolves; members are present from the release that introduced
them; a synthetic full socket (IPv4 and IPv6), time-wait entry and request built at that kernel's offsets
decode to the values put in; each single corruption (family, state, protocol descriptor, type, protocol,
namespace pointer) is rejected; the wall-clock source is recognised.

On a sample of 13 of these kernels, 39,000 random buffers with the protocol descriptor planted at the scanned offsets are all rejected.

Which builds have which members (vendor kernels carry some earlier than the mainline release):

| Column | Earliest build with it | Builds with | Latest build without | Builds without |
|---|---|---|---|---|
| Bytes Acked, Bytes Received | 3.10 | 139 | 4.0 | 18 |
| Segs In, Segs Out | 3.10 | 138 | 4.1 | 19 |
| Data Segs In, Data Segs Out | 4.6 | 129 | 4.5 | 28 |
| UID | 4.11 | 125 | 4.9 | 32 |
| Cgroup | 4.5 | 130 | 4.4 | 27 |
| Last Activity stamp | 4.13 | 122 | 4.12 | 35 |
| Bytes Sent, Bytes Retrans | 4.18 | 107 | 4.18 | 50 |

## 6. How long closed connections stay recoverable

Guest: Ubuntu 24.04, kernel 6.8, 1 GB RAM, 2 CPUs. Before each run the TCP slab caches are shrunk and the page
cache dropped, so runs start alike. Each cell is the number of closed test connections recovered.

Run with version 1.0.0 of the plugin and not repeated since: the images were not kept.

**A few connections close while many stay open** (20 connections, 40 sockets, closed among 300 that stay open):

| Afterwards | Recovered in each run | Of |
|---|---|---|
| no new connections | 40, 40, 39 | 40 |
| 100 new connections, one at a time | 34, 34, 38 | 40 |
| 2,000 new connections, one at a time | 3, 0, 10 | 40 |
| 10,000 new connections, one at a time | 24, 0, 0 | 40 |
| 2,000 new connections, 8 at a time | 0, 0, 0 | 40 |
| 2,000 new connections, 32 at a time | 0, 0, 0 | 40 |
| 2,000 new connections, 128 at a time | 0, 0, 0 | 40 |

**Everything closes at once** (200 connections, 400 sockets, nothing else open), then 2,000 new connections:

| New connections open at a time | Recovered in each run | Of |
|---|---|---|
| 1 | 291, 123, 276 | 400 |
| 8 | 280, 361, 237 | 400 |
| 32 | 222, 124, 208 | 400 |
| 128 | 143, 130, 0 | 400 |
| 400 | 0, 0, 0 | 400 |

**Everything closes at once, then the guest is left alone** (one run; one login to fetch the ground truth between the first and second dump):

| Seconds after the closes | Recovered | Of |
|---|---|---|
| 0 | 375 | 400 |
| 66 | 335 | 400 |
| 600 | 335 | 400 |
| 1800 | 335 | 400 |
| 3600 | 179 | 400 |

**Everything closes at once, then SSH logins** (each login starts several processes):

| Afterwards | Recovered in each run | Of |
|---|---|---|
| no further login | 89, 335, 140 | 400 |
| 1 login | 119, 166, 297 | 400 |
| 5 logins | 308, 180, 126 | 400 |
| 20 logins | 311, 308, 257 | 400 |

**Everything closes at once, then caches are shrunk and 85% of free memory is filled and released:**

| Afterwards | Recovered in each run | Of |
|---|---|---|
| after the pressure | 164, 303, 47 | 400 |

Reading: a freed socket is lost in one of two ways. Its slot is given to a new connection, which happens in
proportion to the number of new connections and all at once when more connections are open together than
there are free slots. Or all 13 slots of its slab are free, the kernel returns the 32 KB block to the page
allocator (within about a second of a mass close, the TCP cache had shrunk from 800 slots to about 130), and
the block is later claimed for something else. The second path explains the large run-to-run spread after a
mass close: it depends on what the rest of the system allocates next, not on network activity.

## 7. Images captured from running machines

The guests above are paused for the dump, so those images are one instant. Here the image is taken the way a
responder takes one: AVML runs inside the running guest and writes the image to the guest's own disk.
The same workload and the same verifier are used.

| Kernel | Machine | Capture took | Gap between tick counter and clock | Copies set aside | Reported as unlinked | Checks passed | Failed | Closed connections recovered |
|---|---|---|---|---|---|---|---|---|
| 3.10.0-1160.80.1.el7.x86_64 | x86_64 | 10.5 s | 0.022 s, corrected | 0 | 0 | 402 | 0 | 82/97 |
| 4.19.0-27-amd64 | x86_64 | 9.6 s | 0.123 s, corrected | 0 | 0 | 381 | 0 | 97/97 |
| 6.1.0-58-amd64 | x86_64 | 12.6 s | 0.328 s, corrected | 428 | 0 | 390 | 0 | 97/97 |
| 6.8.0-147-generic | aarch64 | 2.3 s | 0.003 s, corrected | 1211 | 0 | 338 | 0 | 71/97 |
| 6.8.0-147-generic | x86_64 | 12.2 s | 0.071 s, corrected | 341 | 0 | 449 | 0 | 97/97 |

"Gap" is how far apart in time the kernel's tick counter and its wall clock were captured; without correction
every tick-based time would be off by that much. "Copies" are byte copies of socket records found outside the
socket caches, mostly pieces of the image file in the page cache; without the layout and duplicate rules each copy
of a live socket would be reported as a connection missing from the kernel's tables.

## 8. Back-tests on images from other sources

These images were not made by this project and have no ground truth, so each check compares the plugins with core
Volatility plugins on the same image.

**13Cubed Linux memory forensics challenge, memory.vmem**: 6.5.0-41-generic (Ubuntu 22.04); 4 GB VMware snapshot; removed from the machine after the test; captured 2024-07-03. Source: https://cdn.13cubed.com/downloads/linux_challenge.zip (sha256 ca7f3f4c4638dcbf4b667e19d4406e4a3c5ca323abb42bf0e2a803ef711e4ec2). Run 2026-12-12, version 1.0.0.

| Check | Result | Detail |
|---|---|---|
| open sockets agree with linux.sockstat | agrees | 13 descriptor-socket pairs in sockstat, 13 in netflow, 0 differ |
| a program's first connection follows the shell command that started it | agrees | `subl` typed at 2024-07-03T20:02:53; connection of 6796/plugin_host-3.3/126 to 45.55.41.223:443 established by 2024-07-03T20:02:55.635 |
| byte counters present exactly when the kernel has them | agrees | 8 established connections, counters present |
| closed connections recovered, none dated after the capture | agrees | 137 freed sockets, 129 with a time, reaching back 16 minutes before the capture; 137 carry a user id or cgroup |
| no connection reported as unlinked from the kernel's tables | agrees | 0 UNLINKED rows |
| per-process I/O totals read | agrees | 344 processes; largest inherited write total: packagekitd (pid 1286) 368350075 bytes; most TCP traffic on open connections: firefox (pid 3000), 8 sockets, 1038273 bytes out, 2707723 in |

**Art of Memory Forensics linux-sample-2.bin**: 3.2.0-4-amd64 (Debian 7); 512 MB; removed from the machine after the test; captured 2014-06-24. Source: https://downloads.volatilityfoundation.org/volatility3/images/linux-sample-2.bin.gz (sha256 4f38dab5b99ffed952a9c54fda05ea240310ff52ad98d77e0e53961fa01ce7fe); answers: https://downloads.artofmemoryforensics.com/AnswersCombined.txt (sha256 de32344f3950d13776a48b5709a0e4fe087e8993b111d020cc3f1c51a291d9b0). Run 2026-12-12, version 1.0.0.

| Check | Result | Detail |
|---|---|---|
| open sockets agree with linux.sockstat | agrees | 89 descriptor-socket pairs in sockstat, 89 in netflow, 0 differ |
| byte counters present exactly when the kernel has them | agrees | 25 established connections, counters absent |
| closed connections recovered, none dated after the capture | agrees | 76 freed sockets, 74 with a time, reaching back 198 minutes before the capture; 0 carry a user id or cgroup |
| no connection reported as unlinked from the kernel's tables | agrees | 0 UNLINKED rows |
| per-process I/O totals read for every process | agrees | 137 processes, 137 in linux.pslist; largest inherited write total: bash (pid 3976) 354309864 bytes; no TCP byte counters on this kernel |
| no live connection is dated before the machine started | agrees | 211 times on live connections, boot at 2014-06-24T10:22:33.691, 0 earlier |
| unanswered connection attempts: time since opening fits the number of repeats sent | agrees | 35 attempts in progress, 35 opened within the window their repeat count implies (repeats: 1x4, 2x4, 4x12, 5x15; waiting 1.4 to 62.8 s) |
| published netstat listing reproduced | agrees | 13 connections of 8700/iceweasel to port 443 in the published answer, 13 in the plugin's output, 0 differ |

**Art of Memory Forensics linux-sample-6.bin (KBeast rootkit)**: 3.2.0-4-amd64 (Debian 7); 512 MB; removed from the machine after the test; captured 2014-06-26. Source: https://downloads.volatilityfoundation.org/volatility3/images/linux-sample-6.bin.gz (sha256 30fd998a35fe605194364b33ce514b319d42da21a646d73f9ad3a445d308eca8). Run 2026-12-12, version 1.0.0.

| Check | Result | Detail |
|---|---|---|
| open sockets agree with linux.sockstat | agrees | 2 descriptor-socket pairs in sockstat, 2 in netflow, 0 differ |
| byte counters present exactly when the kernel has them | agrees | 0 established connections (1 closed ones looked at instead), counters absent |
| closed connections recovered, none dated after the capture | agrees | 4 freed sockets, 1 with a time, reaching back 0 minutes before the capture; 0 carry a user id or cgroup |
| no connection reported as unlinked from the kernel's tables | agrees | 0 UNLINKED rows |
| per-process I/O totals read for every process | agrees | 44 processes, 44 in linux.pslist; largest inherited write total: init (pid 1) 4230759 bytes; no TCP byte counters on this kernel |
| no live connection is dated before the machine started | agrees | 0 times on live connections, boot at 2014-06-26T04:16:07.861, 0 earlier |

**FCSC 2020 Académie de l'investigation, dmp.mem**: 5.4.0-4-amd64 (Debian testing); 1.3 GB LiME image of a running machine, copied over 70 s; removed from the machine after the test; captured 2020-03-26. Source: https://hackropole.fr/filer/fcsc2020-forensics-academie-de-l-investigation/public_filer/dmp.mem.tar.xz (sha256 a6b98f7b21cdc81ed319ff158bf4e56d885546fd1f98e860ef622066b0951fff). Run 2026-12-12, version 1.0.0.

| Check | Result | Detail |
|---|---|---|
| open sockets agree with linux.sockstat | agrees | 39 descriptor-socket pairs in sockstat, 39 in netflow, 0 differ |
| byte counters present exactly when the kernel has them | agrees | 19 established connections, counters present |
| closed connections recovered, none dated after the capture | agrees | 111 freed sockets, 109 with a time, reaching back 19 minutes before the capture; 111 carry a user id or cgroup |
| no connection reported as unlinked from the kernel's tables | agrees | 0 UNLINKED rows |
| per-process I/O totals read for every process | agrees | 264 processes, 264 in linux.pslist; largest inherited write total: bash (pid 1513) 204339179 bytes; most TCP traffic on open connections: chromium (pid 119187), 20 sockets, 55142 bytes out, 3963060 in |
| no live connection is dated before the machine started | agrees | 162 times on live connections, boot at 2020-03-26T23:23:32.955, 0 earlier |
| opening time from the sequence number agrees with the handshake time where both are known | agrees | 137 connections given an opening time, for 110 of them the exact moment; 25 of 25 with an exact handshake time also have one, 25 within 1.5 s before it (median 0.0 ms, largest 0.000 s) |
| CTF answer: number of distinct peers of established connections | agrees | 13 distinct peer addresses over 19 established connections, and the command typed at 23:29:19, checked against the published hash of the answer |
| the back door's shell was started right after its connection was accepted | agrees | handshake answered 23:32:23.110041, shell (pid 119511) forked 23:32:23.111723: 1.7 ms later |
| CTF answer: back door port and connected peer | agrees | port 36280, peer fd:6663:7363:1000:55cf:b9c6:f41d:cc24, held by 1515/ncat/5,119511/sh/5; checked against the published hash with the process time as Volatility 2 gives it (14 s later than Volatility 3) |

**SSTIC 2020 challenge, step 1 memory image**: 4.19.0-6-amd64 (Debian 10); 512 MB; removed from the machine after the test; captured 2020-04-02. Source: https://static.sstic.org/challenge2020/dump.tar.gz (sha256 2fccec288f8df44759028641487f5c0d42d32ce76a02fe996aafab01ee5e765d), dump/extracted/memory inflated. Run 2026-12-12, version 1.0.0.

| Check | Result | Detail |
|---|---|---|
| open sockets agree with linux.sockstat | agrees | 2 descriptor-socket pairs in sockstat, 2 in netflow, 0 differ |
| byte counters present exactly when the kernel has them | agrees | 0 established connections (3 closed ones looked at instead), counters present |
| closed connections recovered, none dated after the capture | agrees | 3 freed sockets, 3 with a time, reaching back 5 minutes before the capture; 3 carry a user id or cgroup |
| no connection reported as unlinked from the kernel's tables | agrees | 0 UNLINKED rows |
| per-process I/O totals read for every process | agrees | 76 processes, 76 in linux.pslist; largest inherited write total: backup.sh (pid 533) 97516567 bytes; no open connection has carried data |
| no live connection is dated before the machine started | agrees | 0 times on live connections, boot at 2020-04-02T10:56:31.251, 0 earlier |
| a change of the wall clock: size by the sequence-number clock against the kernel's audit records | agrees | connection 192.168.57.1:55862 was opened 5.159 s before its handshake time by the sequence-number clock; 5 audit records in the kernel log put the wall clock 5.171 s behind its present setting early on; the image's own syslog has systemd-timesyncd's 'Synchronized to time server for the first time' at 10:57:04 UTC, between that connection's opening and the capture |

**volatility3-test-data v0.0.1 linux-sample-1.bin**: 3.2.0-4-amd64 (Debian 7); 512 MB, captured from a running system; captured 2014-06-24. Source: https://github.com/volatilityfoundation/volatility3-test-data (release v0.0.1). Run 2026-12-24, version 4.11.0.

| Check | Result | Detail |
|---|---|---|
| open sockets agree with linux.sockstat | agrees | 30 descriptor-socket pairs in sockstat, 30 in netflow, 0 differ |
| last data on the SSH connection matches the last command typed in its shell | agrees | connection 192.168.201.1:59982 -> port 22 held by sshd [8497, 8502]; last data sent 2014-06-24T13:00:17.759; last command in its shell (pid [8503]) at 2014-06-24T13:00:17 |
| byte counters present exactly when the kernel has them | agrees | 1 established connections, counters absent |
| closed connections recovered, none dated after the capture | agrees | 3 freed sockets, 1 with a time, reaching back 155 minutes before the capture; 0 carry a user id or cgroup |
| no connection reported as unlinked from the kernel's tables | agrees | 0 UNLINKED rows |
| per-process I/O totals read for every process | agrees | 133 processes, 133 in linux.pslist; largest inherited write total: bash (pid 3976) 354309716 bytes; no TCP byte counters on this kernel: totals N/A |
| no live connection is dated before the machine started | agrees | 5 times on live connections, boot at 2014-06-24T10:22:33.691, 0 earlier |

## 9. Slow captures

AVML runs inside the guest and is held up at set points of the copy, while 300 connection pairs each exchange
data once more. Both states of every endpoint are recorded, so each must be
shown in exactly one of them, with that state's counters and times, and nothing may be dated outside the
machine's life. "Before the fix" is an earlier version of the plugin, which did not measure the copy span.

| Run | Copy took | Holds | Late exchanges spread over | Copy span reported | Endpoints shown before / after their late exchange | Failures | Failures before the fix |
|---|---|---|---|---|---|---|---|
| stall-centos7 | 166 s | 6 x 25 s | 136.4 s | 137.0 s | 0 / 600 | 0 | 0 |
| stall-long-centos7 | 775 s | 6 x 125 s | 645.4 s | 646.0 s | 67 / 533 | 0 | 1286 |
| stall-noble | 164 s | 6 x 25 s | 127.8 s | 129.0 s | 301 / 299 | 0 | 762 |

## 10. Wall clock set, or machine suspended

Six connection pairs are opened, the guest's clock is set or the guest is suspended, six more are opened, and
the guest is dumped paused. Expected: no opening time for the twelve endpoints
opened before a change and an exact one for the others; every handshake time right in the present setting of
the clock; the size of the change reported (modulo 274.878 s), and a suspension named as its cause.

| Change | Wall clock moved | Suspended | Plugin reports | Openings withheld | Openings exact and right | Handshakes right | Failures |
|---|---|---|---|---|---|---|---|
| set:-40 | -40.003 s | 0.0 s | back 39.998 to 43.150 s (or forward 231.728 to 234.880 s) | 12 | 12 | 24 | 0 |
| none | +0.000 s | 0.0 s | nothing | 0 | 24 | 24 | 0 |
| set:100 | +99.999 s | 0.0 s | forward 96.861 to 100.004 s | 12 | 12 | 24 | 0 |
| suspend:40 | +40.999 s | 41.0 s | forward 37.850 to 41.003 s | 12 | 12 | 24 | 0 |

## 11. SYN cookies

With `tcp_syncookies=2` the guest accepts six IPv4 and six IPv6 connections from cookies (half of them with
data both ways, so that the handshake time is no longer visible), then twelve ordinary ones.
Expected: exactly the twelve accepting sockets named as cookies, each
with a minute that contains its connect() call and no opening time; every other endpoint's opening time right.

| Run | Cookies the kernel sent | Recognised | Minute right | Other openings exact and right | Right, not exact (data moved) | Failures |
|---|---|---|---|---|---|---|
| cookie-centos7 | 12 | 12 | 12 | 18 | 18 | 0 |
| cookie-noble | 12 | 12 | 12 | 18 | 18 | 0 |

## 12. A SYN flood

Section 11 forces cookies. Here nothing is forced: the guest keeps the kernel's default (cookies only when a
listener's queue of half-open connections is full), and a real flood fills one listener's queue.
Inside a network namespace on a virtual cable, 50 opening packets a second per address family go
to listener A (queue of 64) from made-up addresses whose answers go nowhere, while ordinary connections, half of
them exchanging data, go one at a time to A and to an unflooded control listener B. Which connections the kernel
accepted from a cookie is read from its own counter. Expected: exactly those named, each with the right minute
and no opening time; every other opening time right; as many half-open requests listed as the flooded
listeners' queues hold in the same image (read by the lab plugin `linux.listenq`); no cookie at B. A kernel
without byte counters (mainline before 4.1) can give neither cookies nor opening times: it must give none.

Run with version 1.0.0 of the plugin and not repeated since: the images were not kept.

| Guest | Ordinary connections | Accepted from a cookie (kernel's count) | Named | Minute right | Other openings exact and right | Half-open requests listed / in the kernel's queues (same image) | Cookies at the control | Failures |
|---|---|---|---|---|---|---|---|---|
| alma9 | 80 | 24 | 24 | 24 | 136 | 128 / 128 | 0 | 0 |
| centos7 | 80 | 19 | 19 | 19 | 69 | 256 / 256 | 0 | 0 |
| debian10 | 80 | 28 | 28 | 28 | 132 | 127 / 127 | 0 | 0 |
| debian9 | 80 | 27 | 27 | 27 | 133 | 125 / 125 | 0 | 0 |
| jammy | 80 | 26 | 26 | 26 | 134 | 125 / 125 | 0 | 0 |
| noble | 80 | 27 | 27 | 27 | 133 | 130 / 130 | 0 | 0 |
| resolute | 80 | 23 | 23 | 23 | 137 | 129 / 129 | 0 | 0 |
| stonking | 80 | 25 | 25 | 25 | 135 | 128 / 128 | 0 | 0 |
| trusty | 80 | 6 | - | - | none given (160): no byte counters | 256 / 256 | 0 | 0 |
| xenial-i386 | 80 | 39 | 39 | 39 | 121 | 127 / 127 | 0 | 0 |
| xenial | 80 | 39 | 39 | 39 | 121 | 124 / 124 | 0 | 0 |

## 13. The same kernels on a server

The matrix of section 4 run again on another machine (HP DL360 Gen9, Ubuntu 24.04, kernel 6.8, QEMU 8.2.2 with KVM), every guest under KVM, with the
same images, workload and verifier. Where a closed connection was not recovered, a raw search went through the whole
image for a full socket with that connection's addresses and ports, as the kernel stores them after an orderly or
an abortive close. As a positive control the same search must find about 20 connections, spread over the run,
that the plugin did find in that image.

Run with version 1.0.0 of the plugin and not repeated since: the images were not kept.

| Guest | Kernel | Checks passed | Failed | Closed connections recovered | Not recovered and no copy in the image | Search found (control) | Notes |
|---|---|---|---|---|---|---|---|
| centos7 | 3.10.0-1160.80.1.el7.x86_64 | 392 | 0 | 97/97 | - | 20/20 |  |
| trusty | 3.13.0-170-generic | 268 | 0 | 97/97 | - | 20/20 |  |
| xenial | 4.4.0-210-generic | 395 | 0 | 97/97 | - | 20/20 |  |
| xenial-i386 | 4.4.0-210-generic | 396 | 0 | 97/97 | - | 20/20 |  |
| debian9 | 4.9.0-18-amd64 | 396 | 0 | 97/97 | - | 20/20 |  |
| bionic | 4.15.0-212-generic | 394 | 0 | 97/97 | - | 20/20 |  |
| bionic-i386 | 4.15.0-212-generic | 392 | 0 | 97/97 | - | 20/20 |  |
| alma8 | 4.18.0-553.187.1.el8_10.x86_64 | 393 | 0 | 91/97 | 6 of 6 | 20/20 | 8 failures before the fix in section 15 (one socket); 1 shown as partly overwritten after it |
| debian10 | 4.19.0-27-amd64 | 396 | 0 | 97/97 | - | 20/20 |  |
| focal | 5.4.0-216-generic | 401 | 0 | 97/97 | - | 20/20 |  |
| debian11 | 5.10.0-46-amd64 | 357 | 0 | 78/97 | 19 of 19 | 18/18 |  |
| alma9 | 5.14.0-741.27.1.el9_9.x86_64 | 398 | 0 | 93/97 | 4 of 4 | 20/20 |  |
| jammy | 5.15.0-203-generic | 367 | 0 | 78/97 | 19 of 19 | 19/19 |  |
| debian12 | 6.1.0-58-amd64 | 366 | 0 | 78/97 | 19 of 19 | 19/19 |  |
| noble | 6.8.0-147-generic | 371 | 0 | 80/97 | 17 of 17 | 19/19 |  |
| alma10 | 6.12.0-264.24.1.el10_3.x86_64 | 390 | 0 | 90/97 | 7 of 7 | 20/20 |  |
| debian13 | 6.12.121+deb13-amd64 | 369 | 0 | 79/97 | 18 of 18 | 19/19 |  |
| debian13-rt | 6.12.121+deb13-rt-amd64 | 404 | 0 | 97/97 | - | 20/20 |  |
| questing | 6.17.0-5-generic | 369 | 0 | 79/97 | 18 of 18 | 19/19 |  |
| resolute | 7.0.0-44-generic | 405 | 0 | 97/97 | - | 20/20 |  |
| stonking | 7.3.0-11-generic | 406 | 0 | 97/97 | - | 20/20 |  |

Fewer closed connections survive on the server for nine kernels. None of the lost ones is still in the image, so
the plugin missed nothing that was there: the memory had been reused before the dump.

## 14. Damaged memory

A kept dump is corrupted on purpose, the plugin is run with `--scan` on the damaged copy, and the result is
compared with the undamaged run. A lab plugin (`objmap`) says where each socket lies in the
file, so the damage can be aimed. Ways of damaging: flip random bits of a socket; turn its pointers into loops,
nulls or pointers into other objects; zero it; fill it with random bytes; copy one socket over another; overwrite
the page holding it; overwrite random pages anywhere; plant the scan's search pattern at random places; fill
random pages with random bytes around that pattern.

Must hold: the plugin ends, within the time limit, and invents no connection. A damaged socket may be dropped,
shown unchanged or shown with changed values. An undamaged one may change only for a reason that follows from
the damage.

19 kernels, those of section 4.

| Damage | Trials | Crashes or time-outs | Trials with an invented connection | Damaged sockets dropped | shown unchanged | shown changed | Longest run |
|---|---|---|---|---|---|---|---|
| flip | 190 | 0 | 0 | 108 | 172 | 83 | 7 s |
| pointers | 190 | 0 | 0 | 66 | 283 | 35 | 7 s |
| zero | 190 | 0 | 0 | 402 | 0 | 0 | 7 s |
| fill | 190 | 0 | 0 | 378 | 0 | 0 | 7 s |
| copy | 190 | 0 | 0 | 108 | 0 | 82 | 7 s |
| page | 190 | 0 | 0 | 1947 | 15 | 122 | 7 s |
| random | 190 | 0 | 0 | 41 | 0 | 0 | 7 s |
| plant | 190 | 0 | 0 | 0 | 57 | 11 | 6 s |
| noise | 190 | 0 | 0 | 20 | 0 | 0 | 7 s |

Undamaged connections that changed, by cause:

| Cause | Count |
|---|---|
| handshake record on its own | 44 |
| copy collapsed into its source | 16 |
| owner lost | 11 |
| time from a damaged request | 9 |
| cut off from its table | 9 |
| unexplained | 0 |

"Time from a damaged request": an accepted connection's exact handshake time comes from the record of its
handshake; with the record damaged, the time is shown as a bound instead. "Handshake record on its own": the
connection's row was damaged, so the record normally folded into it has a row. "Copy collapsed": two
byte-identical sockets are one row. "Cut off from its table": the chain leading to an object was broken, so it
was found only by the scan, or not at all. "Owner lost": the damage hit what the owning process holds, and the
connection was shown without an owner, not with a wrong one. In every case of the last two a warning said that
the tables, or that process, could not be read.

## 15. Defects the tests found

| Finding | Found by | Outcome |
|---|---|---|
| Members stored as bit-fields (`sk_type`, `sk_protocol` before 5.6) were read with size 0, so no full socket decoded on 5.4 | kernel matrix, first 5.4 run | fixed |
| Timer deadlines are 32-bit on 32-bit kernels; conversion was wrong once uptime passed five minutes | review after the pre-4.1 layout tests failed; now a unit test and every matrix run starts after the five-minute mark | fixed |
| The TCP microsecond clock is not the monotonic clock before 4.20 (17.8 ms apart on Debian 10 at 36 s uptime) | kernel source, then matrix | self-calibration added |
| Passively opened Multipath TCP subflows are allocated from a different protocol descriptor and were rejected | kernel matrix, 6.17 | fixed |
| A freed socket whose cgroup had been deleted was given the name of an unrelated sysfs entry | reading plugin output for the documentation | two-way validation added; cgroup ground truth added to the verifier |
| Aborted connections keep their remote address and times; they were hidden | kernel source (`tcp_disconnect`) | now shown |
| `timekeeper` has a different layout and symbol before 3.17; socket flags live in `struct sock` before 4.4 | kernel matrix, 3.13 | fixed |
| The receive stamp is not set at connection setup on 3.13; a zero stamp must mean "never" | kernel matrix, 3.13 | fixed |
| A guest's time service stepped its clock by 0.416 s between ground truth and capture, moving every date | kernel matrix, 5.4 | not a plugin fault; documented, and the verifier now measures and allows for the step |
| Kernels before 3.9 have an unrelated 32-bit member also named `bytes_acked`; it was reported as the byte total | back-test on the public 3.2 image | a counter is accepted only if it is 8 bytes wide |
| Red Hat's 4.18 carries Multipath TCP but keeps the 8-bit protocol member, which cannot hold 262, so subflows were found but not credited to their owner | kernel matrix, AlmaLinux 8 | MPTCP sockets are now recognised by protocol descriptor |
| Ports, IPv6 addresses, the time-wait chain and the wall clock are all in different places before 3.13 / 3.8 / 3.5 | back-test on the public 3.2 image | older locations added; layouts from 2.6.39 on are tested |
| In an image taken from a running machine, the tick counter and the wall clock are captured at different moments; every tick-based time was off by the gap (0.07 to 0.33 s measured) | live capture with AVML | ticks are now anchored with per-CPU idle records, which are consistent in any image; sockets as fallback |
| The same images contain hundreds of byte copies of socket records (the image file in the page cache); copies of live sockets were reported as UNLINKED, the status meant for hidden connections | live capture with AVML | slab layout rule plus two duplicate rules; copies get their own status and are hidden by default |
| A scanned remnant can be torn: correct addresses, and a kernel pointer where a byte count should be | live capture with AVML, CentOS 7 | scanned sockets whose counters cannot belong together are dropped |
| Volatility's `timeliner` (framework revision tested) repeats the last item's times on every row of its table | checking timeline output | upstream defect; the plugin's events were verified directly and through the body file |
| An image whose copy ran on for 71 s after the kernel's clock was read: stamps newer than "now" were taken for stamps that had gone round the counter and dated 49.7 days early | back-test on the FCSC 2020 image | the copy span is measured and allowed for; slow-capture test added (section 9) |
| A new log line called a property as a method and stopped the plugin | back-test on the FCSC 2020 image | fixed |
| A connection accepted from a SYN cookie looked like a change of the wall clock (its starting number is no clock reading) | the opening-time check on seven lab images (4.4 to 6.12: `listen(fd, 0)` answers with a cookie) | cookies are recognised from the kernel's cookie secrets; SYN-cookie test added (section 11) |
| "Established Exact" could be claimed with a stamp of a direction in which data had moved, where the untouched direction's stamp was never set (accepting side, 4.6 to 4.10) | reading the kernel source for the opening-time work | only an untouched, set stamp counts |
| On kernels without data-segment counts (4.1 to 4.5, Red Hat's 3.10) no handshake time was ever exact | SYN-cookie test on CentOS 7 | decided from byte and segment counts instead; 18 of 18 right on CentOS 7 |
| A freed socket can lie across a page boundary whose later page was reused on its own; everything read from that page (here zeros, so every counter 0) was reported as the socket's | kernel matrix on a server, AlmaLinux 8 (one socket of 97) | each page's share of a scanned socket is checked against members every socket sets at creation; values from a share that fails are shown as not available, with a warning; the verifier checks the rest |
| A TIME_WAIT entry or connection request still in use but cut off from the kernel's tables was reported as FREED | damaged-memory test (6 trials on 3 kernels) | the reference-count rule for full sockets now applies to all three kinds: such entries are UNLINKED |

## 16. Speed

On a 1 GB image, on a laptop: `linux.netflow` about 3 s, with `--scan` 4 to 5 s, `linux.procio` about 3 s. The
first run for a kernel takes about 10 s longer, while Volatility reads the symbol file.
For comparison core `linux.sockstat` took 23 s on the same image. The scan reads all of physical memory once,
so its time grows with image size; the rest grows with the number of processes and connections.

On a larger machine (Ubuntu 24.04, kernel 6.8.0-147-generic, 8 GB, 8 vCPUs) holding 40,276 sockets, 20,000 of them extra connections
over the loopback interface each with its own byte counts, captured into an 8.0 GB image.
The whole run is
verified as in section 2: 40,356 rows, 40,039 compared with `ss`, 120,712 checks
passed and 0 failed; 191 of 217 closed connections recovered
(the 26 others have no copy left anywhere in the image: their memory was
reused).

Run with version 1.0.0 of the plugin and not repeated since: the images were not kept.

Wall time and peak memory of the analysis on the research server (HP DL360 Gen9, KVM), shared with other jobs (load average about 30):

| Plugin | Wall time | Peak memory |
|---|---|---|
| `linux.netflow` | 79 s | 985 MB |
| `linux.netflow --scan` | 120 s | 985 MB |
| `linux.procio` | 76 s | 717 MB |

## 17. What has not been tested

- Acquisition tools other than AVML, against ground truth. One public LiME image and one VMware snapshot were
  compared with core Volatility only (section 8). Slow acquisition is tested with AVML held up for up to eleven
  minutes (section 9), not over a real network.
- A machine on which no CPU is idle during the capture and whose kernel is older than 4.20: the capture gap
  then cannot be measured, and all times share one error equal to it.
- Images larger than 8 GB, and more than about 40,000 sockets.
- Big-endian machines, on a real image. The code takes byte order from the symbol file: every symbol file
  above, rewritten as a big-endian build lays it out, decodes the same synthetic objects to the values put in
  (six kernels in the unit tests, all 157 checked once). Opening times are not computed there.
- Architectures other than x86 (32- and 64-bit) and 64-bit Arm.
- Container runtimes. Namespaces and cgroups are tested directly, not through Docker or Kubernetes.
- Kernels built without network namespaces or with unusual options. The layout tests cover distribution
  kernels only.
- Android.
- Freed TIME_WAIT entries and connection requests (under 400 bytes) lying across a reused page, on a real image:
  the check is covered by unit tests.

## 18. Staged cases

**Intrusions.** Each was staged by a script with random choices and investigated from the image alone, without
knowing them. The findings were then scored against the sealed record. One item of case-1, whose answer had been
seen beforehand, is left out.

| Case | Facts found | Missed |
|---|---|---|
| case-1 | 12 of 14 | upload: bytes the guest sent; upload: opened (±10 s) |
| case-2 (network evidence only) | 13 of 15 | upload: bytes the guest sent; upload: opened (±10 s) |
| case-2 (with the back door's script) | 15 of 15 | none |
| case-3 | 14 of 16 | upload: bytes the guest sent; upload: opened (±10 s) |
| case-4 | 10 of 16 | upload 10.0.2.2:57014: found; upload: bytes the guest sent; upload: opened (±10 s); upload: ended (±10 s); upload: sent by; operator: bytes the back door sent back |

**Unusual programs**, against what the guest reported:

| Program | Image | Checks passed |
|---|---|---|
| two processes sharing one descriptor table | sharedfd-noble | 9 of 9 |
| a process whose first thread has exited while another runs (6.8) | leaderexit-noble | 16 of 16 |
| the same on 3.10, whose kernel lists threads the older way | leaderexit-centos7 | 16 of 16 |
| a zombie (6.8) | zombie-noble | 15 of 15 |
| a zombie (3.10) | zombie-centos7 | 15 of 15 |

**A process taken off the kernel's list of processes** (6.8.0-147-generic):

| Check | Result |
|---|---|
| pid 1534 is not in the task list (linux.pslist) | pass |
| pid 1534 is in the table of process IDs (linux.pidhashtable) | pass |
| the listener's end is OPEN at 1533 | pass |
| the hidden process's end is OPEN at 1534/python3/3 | pass |
| its 1000 bytes are counted | pass |

**A connection and a listening port taken out of the kernel's tables:**

| Kernel | In `ss` | Shown by `linux.netflow` | Bytes shown | Bytes the far side received |
|---|---|---|---|---|
| 6.8.0-147-generic | no | ESTABLISHED, UNLINKED, 1586/python3/4; LISTEN, UNLINKED, 1586/python3/3 | 123,457 | 123,457 |
| 4.19.0-27-amd64 | no | ESTABLISHED, UNLINKED, 2219/python3/4; LISTEN, UNLINKED, 2219/python3/3 | 123,457 | 123,457 |

**Counters started again with TCP_REPAIR:**

| Technique | Kernel | Bytes the far side received | Bytes shown | Warning |
|---|---|---|---|---|
| repair | 6.8.0-147-generic | 20,005,000 | 5,000 | named as rebuilt |
| repair-timed | 4.19.0-27-amd64 | 20,005,000 | 5,000 | named as rebuilt |
| repair-timed | 5.14.0-741.27.1.el9_9.x86_64 | 20,005,000 | 5,000 | named as rebuilt |
| repair-timed | 6.8.0-147-generic | 20,005,000 | 5,000 | named as rebuilt |
| repair-timed-clean | 6.8.0-147-generic | 20,005,000 | 5,000 | none (the stated limit) |

