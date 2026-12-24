# Kernel notes

The kernel facts the plugins rely on, with where each was checked. "Source"
means read in the kernel tree at the tags v4.19, v5.4, v5.15, v6.1, v6.8,
v6.12 and v7.3 (file and function given, line numbers are v6.8). "Measured"
means confirmed on a running guest by the ground-truth tests
(`test-report.md`). Statements not marked either way are from the literature
review and carry its marking (`literature.md`).

## 1. Objects

### 1.1 Three object types, one common head

| Object | C type | Slab cache | Size (6.8, x86-64) | TCP state byte |
|---|---|---|---|---|
| Full socket | `struct tcp_sock` (`tcp6_sock` for IPv6) | `TCP`, `TCPv6` | 2304 (slot 2368) | anything except 6 and 12 |
| Time-wait | `struct tcp_timewait_sock` | `tw_sock_TCP`, `tw_sock_TCPv6` | 264 | 6 (`TCP_TIME_WAIT`) |
| Request | `struct tcp_request_sock` | `request_sock_TCP`, `request_sock_TCPv6` | 312 | 12 (`TCP_NEW_SYN_RECV`) |

All three begin with `struct sock_common`. `skc_state` therefore says which
type a given address holds, which is how both the kernel (`sk_fullsock()`)
and the plugin tell them apart.

Nesting of the full socket, each at offset 0 of the next:
`sock_common` ⊂ `sock` ⊂ `inet_sock` ⊂ `inet_connection_sock` ⊂ `tcp_sock`.

Each arrow means "is the first part of":

```mermaid
flowchart LR
    C["sock_common"] --> S["sock"] --> I["inet_sock"] --> K["inet_connection_sock"] --> T["tcp_sock<br>any other state"]
    C --> W["tcp_timewait_sock<br>state 6"]
    C --> R["tcp_request_sock<br>state 12"]
```

### 1.2 Members read

| Plugin use | Member | Notes |
|---|---|---|
| Family, state | `skc_family`, `skc_state` | |
| Addresses | `skc_daddr`, `skc_rcv_saddr`, `skc_v6_daddr`, `skc_v6_rcv_saddr` | IPv6 addresses are in `sock_common` since 3.13. Before, they are in the `ipv6_pinfo` that follows the `tcp_sock` inside a `tcp6_sock` (`inet6.daddr`, `inet6.rcv_saddr`), and for a time-wait entry in an `inet6_timewait_sock` located by `tw_ipv6_offset`. IPv4-mapped IPv6 is unwrapped |
| Remote port | `skc_dport`; before 3.8 `inet_sock.inet_dport` (`tw_dport`) | Network byte order |
| Local port | `skc_num` (before 3.8 `inet_sock.inet_num`, `tw_num`), else `inet_sock.inet_sport` | The number is zeroed when the port is released at close (`__inet_put_port`); `inet_sport` is not, so a closed socket whose `inet_sport` lies in a reused page has no known local port and is left out (counted). Measured |
| Protocol descriptor | `skc_prot`, `sk_prot_creator` | See 3.3 |
| Namespace | `skc_net` | `possible_net_t` since 4.1, bare pointer before, empty without `CONFIG_NET_NS`. Read as one pointer-sized member |
| Reference count | `skc_refcnt.refs.counter` (≥ 4.13), `skc_refcnt.counter` | 0 on a freed object |
| Hash linkage | `skc_nulls_node` | Offset only, to walk the chains of ehash and the listening hash |
| Flags | `skc_flags` (≥ 4.4), `sock.sk_flags` | Bit 0 is `SOCK_DEAD` (orphaned) |
| Type, protocol | `sk_type`, `sk_protocol` | Bitfields of one `unsigned int` before 5.6, plain `u16` after |
| Owner | `sk_socket`, `sk_uid.val` (≥ 4.10), `sk_cgrp_data` (≥ 4.5) | |
| Counters | `bytes_sent`, `bytes_acked`, `bytes_received`, `bytes_retrans`, `segs_in`, `segs_out`, `data_segs_in`, `data_segs_out` | Versions in section 2 |
| Times | `lsndtime`, `rcv_tstamp`, `icsk_ack.lrcvtime`, `tcp_mstamp` | Section 4 |
| Queues | `write_seq`, `snd_una`, `rcv_nxt`, `copied_seq` | Unacked = `write_seq − snd_una` (ss's Send-Q, `tcp_diag_get_info()`), less `max_window + 2` after an abortive close (section 5.3); unread = `rcv_nxt − copied_seq` (ss's Recv-Q). A SYN or FIN takes a sequence number and counts one in both, as in `bytes_acked` and `bytes_received`: `tcp_send_fin()` moves `write_seq` past this side's FIN, `tcp_recvmsg()` moves `copied_seq` past the received one only when the program reads the end of the stream. In CLOSE (after a reset or timeout, and in every freed socket) nothing left tells whether one is in a gap (`tcp_done()` sets `sk_shutdown` whole) |
| Round trip | `srtt_us` (≥ 3.15, and RHEL 7); `srtt` before | Stored as 8 × microseconds; before, 8 × ticks. 0 until a round trip is measured (`tcp_rtt_estimator()` stores at least 1) |
| Time-wait | `tw_timer.expires` (≥ 4.1), `tw_ttd` (before) | Section 4.5 |
| Request | `snt_synack` | `u64` microseconds since 4.13; `struct skb_mstamp` from 4.4 to 4.12 (the plugin then dates it by its `stamp_jiffies`, and tells copies apart by its `stamp_us` as well, microseconds of `local_clock()`); before 4.4 a `u32` tick count (`tcp_time_stamp`), read as one |

Members that sit inside anonymous structs or unions in some versions only
(the 6.8 cache-line groups, the `sock_common` address unions) are found by
name wherever they are.

## 2. Counters

### 2.1 Where each is written (source, v6.8)

| Member | Written in | Meaning |
|---|---|---|
| `bytes_acked` | `tcp_snd_una_update()` (`tcp_input.c`) only | Sum of all advances of `snd_una` |
| `bytes_received` | `tcp_rcv_nxt_update()` (`tcp_input.c`) only | Sum of all advances of `rcv_nxt` |
| `bytes_sent` | `__tcp_transmit_skb()` (`tcp_output.c`) | Payload of every data segment sent, retransmissions included |
| `bytes_retrans` | `__tcp_retransmit_skb()` | Payload of retransmissions |
| `segs_out`, `data_segs_out` | `__tcp_transmit_skb()` | |
| `segs_in`, `data_segs_in` | `tcp_segs_in()` (`include/net/tcp.h`) | |

```mermaid
flowchart LR
    subgraph out["Sending"]
        X["__tcp_transmit_skb()"] --> X1["bytes_sent<br>segs_out<br>data_segs_out"]
        Y["__tcp_retransmit_skb()"] --> Y1["bytes_retrans"]
        Y -->|"calls"| X
    end
    subgraph in["Receiving"]
        G["tcp_segs_in()"] --> G1["segs_in<br>data_segs_in"]
        V["tcp_rcv_nxt_update()"] --> V1["bytes_received"]
        A["tcp_snd_una_update()"] --> A1["bytes_acked"]
    end
```

All eight are zeroed by `tcp_disconnect()` in current kernels (section 5.3)
and nowhere else.

Kernels up to 3.8 have an unrelated `u32 tcp_sock.bytes_acked` (appropriate
byte counting, a congestion-control aid). The plugin takes a byte counter
only if the member is 8 bytes wide.

### 2.2 Semantics (measured)

- SYN and FIN each consume one sequence number. The connecting side's
  `bytes_acked` is payload + 1 once established; the accepting side's is
  payload. After an orderly close, the side that sent a FIN has one more in
  `bytes_acked`, and the side that received one has one more in
  `bytes_received`.
- `bytes_sent − bytes_retrans` is payload sent once. `bytes_acked` is the
  figure to quote for "delivered".
- Under kernel TLS and Multipath TCP the counters are those of the TCP
  subflow: ciphertext and MPTCP-level data respectively.

### 2.3 Introduction (literature review, verified from commit pages)

| Member | Commit | First release |
|---|---|---|
| `bytes_acked` | 0df48c26d841 | 4.1 |
| `bytes_received` | bdd1f9edacb5 | 4.1 |
| `segs_in`, `segs_out` | 2efd055c53c0 | 4.2 |
| `data_segs_in`, `data_segs_out` | a44d6eacdaf5 | 4.6 |
| `tcp_mstamp` | 69e996c58a35 (as `struct skb_mstamp`; a `u64` of microseconds from 4.13) | 4.12 |
| `bytes_sent`, `bytes_retrans` | ba113c3aa79a, fb31c9b9f6c8 | 4.19 |
| Cache-line regrouping of `tcp_sock` | d5fed5addb2b | 6.8 |

```mermaid
timeline
    4.1 : bytes_acked : bytes_received
    4.2 : segs_in : segs_out
    4.6 : data_segs_in : data_segs_out
    4.12 : tcp_mstamp
    4.13 : tcp_mstamp in microseconds
    4.19 : bytes_sent : bytes_retrans
```

Red Hat's kernels differ from the mainline release they are named after:
the 3.10.0-1160 kernel of RHEL / CentOS 7 has `bytes_acked`,
`bytes_received`, `segs_in`, `segs_out` and the 4.1-style timekeeper
(measured), and the 4.18 kernel of RHEL 8 has `bytes_sent` and
`bytes_retrans`.

The definitions come from RFC 4898 (TCP Extended Statistics MIB); the commit
messages name the corresponding objects. `tcp_get_info()` exports all of them
through `TCP_INFO`, which is what `ss -ti` prints and what the test workload
records as ground truth.

## 3. Finding objects

### 3.1 Descriptor tables

`task_struct.files → files_struct.fdt → fd[]`. A `struct file` whose `f_op`
is `socket_file_ops` has `private_data` pointing at a `struct socket`, whose
`sk` is the object. Tasks that share a `files_struct` (threads) are visited
once. The array is read page by page: a page that is not in the image loses
only the descriptors in it, and the process is reported as not read in full.

```mermaid
flowchart TD
    T["task_struct"] -->|files| F["files_struct"] -->|fdt| D["fdtable"] -->|"fd[N]"| L["file"]
    L -->|private_data| S["socket"] -->|sk| K["tcp_sock"]
    S -->|sk| M["mptcp_sock"] -->|conn_list| C["mptcp_subflow_context"] -->|tcp_sock| K
```

A Multipath TCP socket (`sk_protocol` 262) is not a TCP socket. Its
`mptcp_sock.conn_list` links `mptcp_subflow_context` entries whose `tcp_sock`
member is the subflow. The plugin credits each subflow to the holder of the
MPTCP descriptor.

An SMC socket (`AF_SMC`, 43) talks through a TCP socket the kernel makes for
it with `sock_create_kern`, so marked `sk_kern_sock`, with a `struct socket`
and no file; a connection its listener accepts inherits the mark. Measured
on 6.12: when a connection's data goes
over TCP (the peer has no SMC, or there is no SMC device), the kernel moves
the descriptor's file to the TCP socket (`file->private_data`), on the
client at once and on the server at accept, so the descriptor walk finds
it. An SMC listener's TCP listener keeps the SMC socket's address in
`sk_user_data` (low bits flags); the plugin credits it to the holder of
that SMC socket. A connection waiting at an SMC listener to be accepted has
no such link the kernel's symbol table describes (the SMC socket that
holds it is known only through the SMC module's types), and shows as
KERNEL; so, by the code, does the TCP connection under an SMC connection
whose data goes over RDMA or ISM, which the lab has no device for.

An io_uring ring is a file whose `f_op` is `io_uring_fops` and whose
`private_data` is its `struct io_ring_ctx`. The ring keeps a table of
"fixed" files, filled from the program's descriptors
(`IORING_REGISTER_FILES`, 5.1) or by operations that open or accept straight
into a slot (5.15; `IORING_OP_SOCKET`, 5.19). A file in it holds a reference
of its own: the program can close its descriptor, or never have had one,
and keep the socket. `/proc/PID/fd`, `ss -p` and `lsof` then show no process
for it. The plugin reads every ring it finds at a descriptor and credits each
socket in the table to the ring's holders, at `R:S`. The table's shape, told
apart by the kernel's types (RHEL 9's 5.14 and RHEL 10's 6.12, and 5.10 from
5.10.162, carry newer shapes than their version):

| Kernel | Table | Slot |
|---|---|---|
| 5.1–5.4 | `ctx->user_files`: `nr_user_files` file pointers | file pointer |
| 5.5 | `ctx->file_table`: tables of 512 (`IORING_FILE_TABLE_SHIFT` 9), the last one shorter | file pointer |
| 5.6–5.10 | `ctx->file_data->table`: the same | file pointer |
| 5.13–5.14 | `ctx->file_table.files`: the same | `io_fixed_file.file_ptr` |
| 5.15–6.12 | `ctx->file_table.files`: `nr_user_files` slots | `io_fixed_file.file_ptr` |
| 6.13– | `ctx->file_table.data.nodes`: `data.nr` pointers to `io_rsrc_node`, NULL for an empty slot | `io_rsrc_node.file_ptr` |

`file_ptr` carries flags in its low bits (`FFS_*`: bits 0–2 on 64-bit kernels,
0–1 on 32-bit ones, where the third is defined as 0), all below a pointer's
alignment. At most 1024 slots in 5.4, 32768 to 5.18, 2^20 from 5.19
(`IORING_MAX_FIXED_FILES`).
A ring cannot hold a ring. A thread can also register a ring with itself
(`IORING_REGISTER_RING_FDS`, 5.18) and close the ring's descriptor, or
make a ring that never has one (`IORING_SETUP_REGISTERED_FD_ONLY`, 6.5).
The 16 registered rings (`IO_RINGFD_REG_MAX`) are file pointers in
`task->io_uring->registered_rings`: an array of its own in 5.18 and 5.19
(`kcalloc` in `io_uring_alloc_task_context()`), inside `io_uring_task` from
6.0 and in RHEL 9's 5.14. The plugin reads each thread's, and credits what
their tables hold to the process, at `rI:S`.

A program can also send descriptors over a Unix socket (`SCM_RIGHTS`). Until
the receiver takes them, the kernel keeps their files in the message
(`UNIXCB(skb).fp`: a `scm_fp_list` of at most `SCM_MAX_FD`, 253, in the
`sk_buff`'s control block `cb`), and the message in the receiving sock's
`sk_receive_queue`, a list that ends at its head, which counts them
(`qlen`). A file kept there holds a reference of its own: the sender can
close its descriptor, and `ss -p` and `lsof` show no process for the socket.
What is sent on a connection to a listening socket before it is accepted
waits at the new connection, whose sock is the `sk` of a message in the
listening socket's queue. The layout is the same from 3.10 to 7.3
(`unix_skb_parms` begins `pid`, `uid`, `gid`, `fp`). The plugin reads the
queue of every Unix socket it finds and credits each socket waiting there to
the receiving socket's holders, at `D<I` (the I-th file waiting at
descriptor D), and follows what a waiting file holds in turn: a Unix
socket's own waiting files (`D<I<J`), a ring's table (`D<I:S`; from 6.7, and
in stable updates, `scm_fp_copy()` refuses to send a ring). Sockets can
wait at each other, or one at itself; the kernel's collector of such files
(`unix_gc()`) frees those no process can reach, and the plugin follows each
file once on a path. A socket waiting where no process holds the receiving
socket is UNOWNED.

From 4.18 a program can also map a TCP socket into its memory (`mmap`:
`tcp_mmap()`, read-only, for receiving without copying) and close its
descriptor; the mapping holds the file, and the connection stays open
(`/proc/PID/maps` shows `socket:[inode]`; `ss -p`, which reads only
`/proc/PID/fd`, names no process). The kernel keeps each file's mappings in
its inode's `i_mapping->i_mmap`, an interval tree of `vm_area_struct`
linked by `shared.rb` (in an anonymous union from 5.17 to 6.1), each in
the address space `vm_mm`. A socket's inode is in one allocation with its
`struct socket` (`socket_alloc`), and its mapping is its own `i_data`, so
the tree's root is at a fixed offset from the socket: one read per
connection, 0 for one never mapped. The plugin reads it for every live
connection (reached through a process or the established hash; not for
objects only the scan finds, whose pointers may be stale) and credits each
process whose `mm` a mapping is in (more than one after `CLONE_VM`
without `CLONE_THREAD`; not a kernel thread borrowing it), at `mem`.
Walking every process's mappings instead, as `lsof` does, took 1.4 s for
3,300 mappings on a lab image, three times the plugin's run.

Which table holds what:

```mermaid
flowchart LR
    L["LISTEN"] --> LH["Listening hash (3.2a)"]
    S["Full socket, SYN_SENT onward"] --> EH["Established hash (3.2)"]
    W["Time-wait stub"] --> EH
    R["Request, 4.4 and later"] --> EH
    Q["Request, before 4.4"] --> LQ["Its listener's queue (3.2b)"]
    C["Closed and freed"] --> P["No table: scan (3.3)"]
```

### 3.2 The established hash

`tcp_hashinfo.ehash` is an array of `ehash_mask + 1` buckets, each the head of
an `hlist_nulls` chain through `skc_nulls_node`. A chain ends with an odd
value rather than NULL. Before 3.13 a bucket has a second head (`twchain`)
for time-wait sockets; the plugin treats every pointer-sized word of a bucket
as a head. From 6.1 a network namespace can have its own table
(`net.ipv4.tcp_death_row.hashinfo`); the plugin walks the global one and every
namespace's.

The table holds full sockets from SYN_SENT onward, time-wait sockets, and
(since 4.4) request sockets. Before 4.4 a request waits at its listener
(3.2b) and does not hold all of what makes it recognisable, so a freed one is
not found by the scan. The table does not hold listeners (3.2a) or
unconnected sockets, which the plugin hides by default in any case.

A full socket in ehash with no `sk_socket` is either waiting in a listener's
accept queue (not `SOCK_DEAD`) or orphaned by `tcp_close()` (`SOCK_DEAD`).

### 3.2a The listening hash

Every listener is in a table of its own. Until 5.19 it is
`tcp_hashinfo.listening_hash`, 32 buckets inside `tcp_hashinfo` (from 4.17 a
listener is in `lhash2` too, by port and address, through
`icsk_listen_portaddr_node`). From 5.19, and in Red Hat's 5.14 and Ubuntu's
later 5.15, it is `lhash2` alone: `lhash2_mask + 1` buckets that
`tcp_hashinfo` points to. A namespace's own `inet_hashinfo` (6.1) is a
`kmemdup()` of the global one given an ehash of its own, so it shares the
global `lhash2` (`inet_pernet_hashinfo_alloc()`, v6.1, v6.8, v6.12, v7.3).

A bucket (`inet_listen_hashbucket`) is a `spinlock_t` (32 bytes on realtime
kernels), from 4.16 a count, and last the head of its chain: an
`hlist_nulls_head` through `skc_nulls_node` until 4.6 and from 5.5, an
`hlist_head` through `skc_node` from 4.7 to 5.4, and a union of the two in
some stable kernels (4.9, Ubuntu's 4.15). The two nodes share one place in
`sock_common`, and the head is the bucket's last member in all 144 symbol
files of the test set, so one walk serves every kernel. The plugin reads
only the head: on 64-bit the lock and count share a word that can look like
a pointer.

A listener the kernel opens for itself is in this table and nowhere else a
process can lead to: sunrpc's server sockets (an NFS server's, an NFSv4.0
client's callback service) are made with the kernel's mark (section 6), so it
is KERNEL. Measured: the callback service, two listeners
no process holds, is KERNEL on 4.15 (32-bit x86), 4.19, 5.4, Red Hat's
5.14, 5.15, 6.8 (AArch64) and 7.3, and UNOWNED on Red Hat's 3.10; every
listener `ss -tlnp` shows is listed, held by the same processes.

### 3.2b A listener's queue of requests (before 4.4)

Before 4.4 a request waits at its listener: `icsk_accept_queue.listen_opt`
points to a `listen_sock`, whose `syn_table` (its last member,
`nr_table_entries` pointers) holds chains of `request_sock` through
`dl_next`, a pointer to the next request itself. The plugin walks the queue
of every listener it found (all are in the listening hash). In all 23 symbol
files of the test set before 4.4 the types are there, and in none from 4.4,
which turns the walk off.

Such a request does not set its family, state, protocol or namespace: on
3.13 they hold what the memory held before (Red Hat's 3.10 sets the family);
4.1 sets the state, and from 4.4, in ehash, a request holds all four. The
plugin takes them from its listener, the family from the request's
operations: `tcp_request_sock_ops` is IPv4's, which an IPv6 listener uses for
an IPv4 request, and any other is the listener's family. The operations,
which the request does hold, must be a request's. Its addresses, ports,
answer time (`snt_synack`, a 32-bit tick count) and `snt_isn` are its own.
A request begins with `sock_common` from 3.13 (and in Red Hat's 3.10);
before, its addresses are members of `inet_request_sock` the plugin does not
read, and it says how many requests it could not.

Measured: every request `ss` lists is a HALFOPEN row with its answer time,
on 3.13 (6 of 6) and Red Hat's 3.10 (5 of 5); under a SYN
flood every request the two flooded listeners hold by the kernel's own count
(`listen_sock.qlen`) is listed, 256 of 256 on each (128 IPv4, 128 IPv6).

### 3.3 Scanning

Where IPv6 is built as a module (`CONFIG_IPV6=m`, as in Raspberry Pi's
arm64 kernels, `bcm2711_defconfig` and `bcm2712_defconfig`), the symbol file
has no `tcpv6_prot`. It is on `proto_list`, which `proto_register()` adds
every descriptor to, named "TCPv6" (`proto.name`; v3.10 to v7.3), and is
taken from there. The secret of IPv6's SYN cookies, `syncookie6_secret`,
is the module's too, so they cannot be recognised (see SYN cookies below).
Measured with symbol files cut of the 15 symbols `net/ipv6` and Multipath
TCP's IPv6 part (which needs IPv6 built in) define:
the same rows as with the whole file, through the tables and with `--scan`,
on 6.8 x86-64 (`cookie-noble`: 48 and 2,126 rows, 24 and 39 IPv6;
`m-noble`), 6.8 arm64 (`avml-arm64`) and Red Hat's 3.10 (`m-centos7`). In
`cookie-noble`, whose namespace accepted 12 connections from cookies, 6 of
them IPv6, the 18 IPv6 connections with an opening time lose it, and
nothing else changes; elsewhere nothing changes. Without the list, every
IPv6 row was missing.

`skc_prot` points at `tcp_prot` or `tcpv6_prot` for the life of a TCP object,
with two exceptions: kernel TLS and BPF sockmap replace `sk_prot` with their
own copy, and Multipath TCP subflows use `tcp_prot_override` /
`tcpv6_prot_override`. `sk_prot_creator` records which descriptor's slab the
object was allocated from and must be freed to; it is never replaced. For
passively opened MPTCP subflows it is the override, because `sk_clone_lock()`
sets it from the parent's current `sk_prot`. The same holds for a connection
accepted by a listener in a BPF socket map (as `sk_lookup` steering uses):
the listener's `sk_prot` is an entry of `tcp_bpf_prots` (an array; the
symbol files record its size, 2 by 4 entries on 6.8), so the connection's
`sk_prot_creator`, its time-wait entry's `tw_prot` and its requests'
`skc_prot` point there; `tcp_bpf_clone()` restores only the connection's
`sk_prot`.

The plugin searches physical memory for the addresses of all these
descriptors and tests the bytes around each hit as a candidate object with
the hit at the offset of `skc_prot` and of `sk_prot_creator`. Acceptance
requires a valid family and state, a namespace pointer that is a known
namespace or at least a mapped kernel address, and for full sockets
`sk_prot_creator` in the set, `sk_type == SOCK_STREAM` and
`sk_protocol == IPPROTO_TCP`.

The virtual address shown for a scanned object is its physical address plus
the direct-map offset. The plugin measures that offset from objects it reached
both ways (live sockets, the protocol's slab descriptor) instead of using an
architecture-specific symbol, which keeps the code free of per-architecture
constants.

## 4. Time

### 4.1 Sources

| Stamp | Unit and clock | Written in (v6.8) |
|---|---|---|
| `lsndtime` | jiffies, low 32 bits | `tcp_event_data_sent()` on each data segment sent; set once at establishment in `tcp_finish_connect()`, `tcp_create_openreq_child()`, `tcp_rcv_state_process()` |
| `icsk_ack.lrcvtime` | jiffies, low 32 bits | `tcp_event_data_recv()`; set once at establishment in `tcp_finish_connect()` and `tcp_create_openreq_child()` from 4.11. Before, only on the opening side and only where its last handshake ACK is delayed (source, v4.4 and v4.10). Measured: not set at establishment on 3.13 |
| `rcv_tstamp` | jiffies, low 32 bits | `tcp_ack()` on every acknowledgement processed; `tcp_connect_init()` |
| `tcp_mstamp` | microseconds of the TCP clock | `tcp_mstamp_refresh()`: every received segment, every transmit path, the retransmit, delayed-ack and keepalive timers, and receive-buffer tuning when the application reads |
| `tw_timer.expires` | jiffies, `unsigned long` | Armed when the time-wait socket is created: for `TCP_TIMEWAIT_LEN` (60 s) when `tw_substate` is TIME_WAIT; for FIN_WAIT2, for the rest of `tcp_fin_time()` but at least 3.5 RTO (`tcp_time_wait()`), so no closing time can be read from it. Re-armed for 60 s whenever a late segment arrives (`tcp_timewait_state_process()`: the FIN that turns FIN_WAIT2 into TIME_WAIT, an in-window bare ACK, any ACK or PAWS-rejected segment out of window), so expiry − 60 s is the close or the last such segment. Before 4.12 with `tcp_tw_recycle` on, a TIME_WAIT one is first armed for 3.5 RTO, recorded in `tw_timeout` (else `TCP_TIMEWAIT_LEN`); an entry whose `tw_timeout` is not 60 s gets no time |
| `tw_entry_stamp` (6.14+) | milliseconds of the TCP clock, `u32` (wraps every 49.7 days; the latest reading not after the entry's timer deadline is taken, or, without that deadline, the latest not after the capture if a reading one wrap earlier would precede start-up) | `tcp_time_stamp_ms(tp)` when the time-wait socket is created: the full socket's `tcp_mstamp`, its last activity, so never after the timer is armed. Three paths make a FIN_WAIT2 entry (v7.3): the ACK of this side's FIN (`tcp_rcv_state_process()`, which refreshes the clock: the moment the entry is made); `close()` of a socket already in FIN_WAIT2 after `shutdown()` (`__tcp_close()`, no refresh: the socket's last activity before the close); and, when `tcp_fin_time()` exceeds 60 s, the keepalive timer (`tcp_keepalive_timer()`, which refreshes the clock first: the moment the entry is made). A stamp more than 49.7 days before its deadline (a socket left half-closed that long) cannot be told from one a wrap later; set again (`tcp_clock_ms()`) only when the FIN arriving in FIN_WAIT2 carries a timestamp. Late segments in TIME_WAIT re-arm the timer but leave it. Used for FIN_WAIT2 entries only; TIME_WAIT ones keep the timer's time. On the 6.17, 7.0 and 7.3 images it agrees with expiry − 60 s to 0-2 ms on all 138 TIME_WAIT entries. The lab's `closed-fin-wait2` case on 7.3 (`ss`: FIN-WAIT-2) is dated 41 ms after the client's `close()` was called and 0.8 ms before its freed socket's last activity |
| `snt_synack` | microseconds of the TCP clock (4.13+); a 32-bit tick count before | When the first SYN-ACK is sent |

Because the establishment paths set `lsndtime` and `lrcvtime`, a connection
that has sent no data segment still has `lsndtime` at its establishment, and
likewise for receive. That is the basis of "Established Exact": the stamp of
a direction in which nothing has moved, where that stamp is set and start-up
rules out a reading a period (2³²/HZ s) earlier.

A listener that defers accepting (`TCP_DEFER_ACCEPT`, kept in
`icsk_accept_queue.rskq_defer_accept`; nginx's `deferred`) drops the bare
last ACK of the handshake and makes the socket when the first data arrives,
or when its wait runs out (`tcp_check_req()`, v6.8): both stamps are then set
up to that wait after the handshake. A socket on the port of such a listener
in the image gets no exact establishment time; where the listener has gone,
this is not known. A request's time (`snt_synack`, below) is exact where it
is a tick stamp start-up leaves one reading of, or where the TCP clock is
settled (4.4).

"Nothing has moved" is read from `data_segs_out` and `data_segs_in` (4.6
and later). Kernels 4.1 to 4.5, and Red Hat's 3.10, count bytes and segments
but not data segments. There:

- nothing received: `bytes_received` is 0 (a FIN counts as a byte);
- nothing sent, accepting side: `bytes_acked` is 0 and `write_seq` equals
  `snd_una` (nothing waiting);
- nothing sent, opening side: `bytes_acked` is 1 (its SYN), nothing
  waiting, `segs_in` is 1 (the SYN-ACK) and `segs_out` less `total_retrans`
  is 2 (the SYN and the ACK). An accepting socket whose one acknowledged
  byte is data has sent one segment apart from repeats, and does not match.
  (On 4.4 an accepted socket does not count the handshake's last ACK in
  `segs_in`: `tcp_v4_rcv()` hands it to `tcp_child_process()` before the
  count.)

Measured on Red Hat's 3.10: 18 of 18 opening sides
and accepting sides without data marked exact, with the right time.

### 4.2 Wall clock

`struct timekeeper` gives wall-clock time, monotonic time and their offset at
the last update. Its layout changed three times:

| Kernels | Location | Read-out members |
|---|---|---|
| ≥ 6.17 | `timekeeper_data[0].timekeeper` | `tkr_mono.{base, xtime_nsec, shift}` |
| 4.1 to 6.16 | `tk_core.timekeeper` | `tkr_mono.{base, xtime_nsec, shift}` |
| 3.17 to 4.0 | `tk_core.timekeeper` | `tkr.{base_mono, xtime_nsec, shift}` |
| 3.6 to 3.16 | `timekeeper` | `xtime_sec`, `xtime_nsec`, `shift`, `wall_to_monotonic` |
| 3.5 | `timekeeper` | `xtime` (a `timespec`), `wall_to_monotonic` |
| < 3.5 | global variables | `xtime`, `wall_to_monotonic` (both `timespec`) |

Which form a kernel has is decided from its symbol file, never from its
version number (Red Hat's 3.10 has the 4.1 form). The oldest form was checked
on a real image: the dates it gives for a 3.2 image agree with that image's
own shell history (`test-report.md`).

`wall = xtime_sec·10⁹ + (xtime_nsec >> shift)`; `offs_real` is wall minus
monotonic.

### 4.3 Jiffies

`jiffies_64` starts at `INITIAL_JIFFIES = 2³² − 300·HZ` and advances with
monotonic time, so `HZ` is the candidate among 100, 250, 300 and 1000 for
which `2³² − 300·HZ + mono·HZ` matches the counter. `tick_nsec` is used as a
cross-check where present.

A tick lasts `TICK_NSEC`, (10⁹ + HZ/2)/HZ ns (`include/linux/jiffies.h`):
the kernel counts one for each such length of its monotonic clock
(`tick_do_update_jiffies64()`). At HZ=300 that is 3,333,333 ns, not a third
of 10⁷, which adds up to a quarter of a second over 30 days. A 32-bit stamp
repeats every 2³² ticks (49.7 days at 1000, 198.8 at 250, 165.7 at 300,
497 at 100). Zero means "never set": sockets are zeroed or copied at
allocation. With `tcp_mstamp` (4.13 and later) the plugin adds whole periods until
the stamp is not later than it; where that stamp lies in a reused page, a
reading is shown only if one a period earlier would precede start-up.
Before 4.13 the most recent reading is taken, up to the clock's slack after
the capture (4.7): exact while the machine has been up for less than a
period less that slack, and warned about beyond. A stamp read as ahead of
the clock counts towards the length of the copy (4.7) only where a reading
one period earlier would precede start-up. Where it would not (the machine
up for a period less two hours or longer), a stamp set while the copy went
on past the slack is read as one a period older, and an opening found from
it whole periods too early; the warning about the machine's uptime says so.
From 4.13 a stamp
more than a period older than `tcp_mstamp` (data that stopped going one way
while the connection stayed active) is read whole periods too recent, and
warned about too. An establishment time read from a tick stamp is called
exact only where a reading a period earlier would precede start-up, and a
reading a period later would come after the longest copy the plugin allows
for (24 h after the clock, 4.7): one set during a copy that went on longer
than the clock's slack reads a period early, and before 4.13 nothing
measures how long the copy went on on a machine up longer than a period.
The same rule decides whether a stamp without `tcp_mstamp` is shown. Either
way a stamp more than `jiffies_64 − INITIAL_JIFFIES` ticks
old predates start-up and is reported as unknown.

### 4.4 The TCP clock

`tcp_clock_ns()` is `ktime_get_ns()` (CLOCK_MONOTONIC) from 4.20, and
`local_clock()` (the scheduler clock) in 4.13 to 4.19 (source: v4.19 and
v4.20 `include/net/tcp.h`). Both start near zero at
boot; the scheduler clock is not disciplined by NTP and drifts. The plugin
does not decide by version alone. For each socket it forms
`wall(newest tick stamp) − tcp_mstamp`. Since every path that writes a tick
stamp has refreshed `tcp_mstamp` first, this never exceeds the true offset
and equals it to within one tick whenever the last event was a packet. The
largest value supported by at least three sockets within two ticks is taken
as the offset (each object once: a byte copy of a socket, a COPY row, agrees
with it by nature and is not counted); if it is within two ticks of `offs_real` the clock is
monotonic and `offs_real` is used exactly. Kernels reporting 4.20 or later
skip the estimate, and where the per-CPU records anchor the ticks (4.5)
sockets do not move that anchor: they agree on the newest event most of
them saw, which need not set a tick stamp (a delayed ACK refreshes
`tcp_mstamp` and sends no data, `tcp_delack_timer_handler()`, v6.8). On an
earlier or unknown version, with fewer than three sockets in agreement or
no tick count, the clock is taken as monotonic and a warning says so;
nothing read from it is then called exact.

```mermaid
flowchart TD
    V{"Kernel version"}
    V -->|"before 4.13"| T["No microsecond stamp:<br>tick stamps only"]
    V -->|"4.20 or later"| M["Monotonic clock:<br>offs_real used exactly"]
    V -->|"4.13 to 4.19,<br>or not known"| A{"Do three sockets agree<br>within two ticks?"}
    A -->|no| W["Taken as monotonic, with a<br>warning; nothing called exact"]
    A -->|yes| O{"Within two ticks<br>of offs_real?"}
    O -->|yes| M
    O -->|no| S["Scheduler clock:<br>measured offset used"]
```

Measured: on 6.8 with the estimate forced on, 47 of 156 sockets lay within
one tick below `offs_real` and none above. On Debian 10 (4.19) the estimate
differed from `offs_real` by 17.8 ms at 36 s of uptime, and with it applied
all time checks pass.

The offset measured on 4.13 to 4.19 holds where the sockets' events lie.
The scheduler clock runs at the hardware's rate, the wall clock at the rate
NTP steers it to, at most 500 ppm away (`MAXFREQ`), so a microsecond time
elsewhere is off by up to 500 ppm of the distance; the plugin bounds it by
500 ppm of the time since start-up. It therefore calls no time from that
clock exact, takes a request's time as the establishment only from 4.20 (the
handshake's tick stamps serve before), widens the window an unanswered
attempt's opening is looked for in by that bound on both sides, and allows
for it when it unwraps a tick stamp against the last activity.

### 4.5 Anchoring ticks in an image that is not one instant

A tick stamp is dated by its distance from `jiffies_64`, and `jiffies_64` is
taken to be as old as the timekeeper's reading. They are separate variables
(`jiffies_64` in `.data..cacheline_aligned`, the timekeeper elsewhere), so an
acquisition tool on a running machine reads them at different moments.
Measured gaps: 71 ms and 328 ms (kernels 6.8 and 6.1), 123 ms (4.19).

`struct tick_sched` (per CPU, `tick_cpu_sched`) holds a pair that is
consistent regardless: `idle_entrytime`, set by `tick_nohz_start_idle()`,
and `last_jiffies`, set microseconds later by the idle path
(`tick_nohz_next_event()`; `tick_nohz_stop_sched_tick()` before 4.17). For a
CPU that is idle at the capture (`idle_active`, or bit 2 of `flags` from
6.10) the time lies inside the tick that was counted. A CPU that has left
idle is not used: its `idle_entrytime` can be newer than its `last_jiffies`
by the length of its last sleep (measured: thousands of ticks).

Tick boundaries lie on a fixed grid, and `last_jiffies_update` is one
boundary, so the pair gives the start of that tick, and with it the start of
every tick: exactly where the kernel counted the tick on time. A CPU that
goes idle after a tick began and before the kernel counted it (the
timekeeping CPU's tick interrupt delayed, as a virtual machine's can be)
pairs the count with a time in the next tick, and every tick is dated one
late. Sockets show that (below), and the anchor is moved back by whole
ticks: on noble-r4 and stall-noble, one tick (measured: a tick event half a
tick and 0.91 ticks after its socket's last activity before the move). The plugin stores the result as a correction to the
`jiffies_64` anchor. Measured on paused guests of kernels 3.10 to 7.3 the
correction is within one tick of zero; on the live captures it equals the
gap above, and all time checks then pass, including on 4.19 where the TCP
clock is not the monotonic clock.

Per-CPU addressing: the instance for CPU n is at
`__per_cpu_offset[n] + tick_cpu_sched`. On 64-bit x86 up to 6.14 the symbol
is a small offset and is used as is; elsewhere it is an ordinary (KASLR
shifted) address.

Sockets check either anchor (section 4.4) where the TCP clock is known to be
the monotonic one (4.20 and later), and only one way. The kernel refreshes
`tcp_mstamp` before it sets a tick stamp, so no tick event is later than its
socket's last activity; a socket lies below that bound by any refresh that
set no tick stamp (a delayed ACK, 40 ms or more after the last packet; a
keepalive probe). Three sockets above it show every tick dated late by at
least the third one's excess (the tick counter copied before the clock; the
timekeeper's reading, taken when the kernel handled the tick, microseconds
after it began: 13 µs on held2-stonking; or a per-CPU record taken while a
tick was not yet counted), and the anchor is moved back by that (by whole
ticks for a per-CPU anchor, which lies on the grid). Sockets agreeing within two ticks of it confirm the anchor. Sockets
agreeing below it do not tell a tick counter copied after the clock from
three delayed ACKs, and are not applied.

Where the kernel counts a tick late, an event in the delay is stamped with
the tick before, and dated up to the delay before it happened. Measured
against the connect() calls of the clock-step test (HZ
1000): exact handshake times up to 2.6 ms more than a tick before the call
began (step-none-noble; 0.9 ms on step-suspend-noble).

Where nothing ties the ticks (no idle CPU, and the sockets confirm nothing,
on 3 of the 46 lab images, all paused machines), the plugin warns, and calls
no time read from a tick stamp exact: in an image copied from a running
machine each may be off by the gap. `last_jiffies_update`, updated with
`jiffies_64`, cannot stand in: it lies next to the timekeeper (6 KiB from
`tk_core` on 6.8), 14 MB from `jiffies_64`, and is copied with the clock.

### 4.6 Narrow deadlines

`tw_timer.expires` is `unsigned long`: 4 bytes on a 32-bit kernel.
`tw_ttd` (before 4.1) is a `u32` in the 3.10 to 4.0 symbol files and an
`unsigned long` in 3.3 and earlier. `jiffies_64` exceeds 2³² five minutes
after boot, so a narrow deadline is read as its latest value no further
ahead of the current count than the longest time-wait timer and the
clock's slack. With default settings that timer is a FIN_WAIT2 entry's,
`tcp_fin_time()`: `tcp_fin_timeout` (60 s) or 3.5 retransmission timeouts
of at most 120 s, so 420 s. A deadline further ahead ran out a wrap ago or
more; one that would precede start-up is not a deadline (a `tcp_fin_timeout`
raised beyond 18 minutes makes a pending FIN_WAIT2 entry's deadline
read so). The reading is exact while the machine has been up for less than
a wrap less that look-ahead, and warned about beyond.

### 4.7 A copy that takes minutes

The timekeeper is read where it lies in the image, so "now" is the moment
that page was copied. An acquisition tool copies physical memory in address
order; the kernel's data is usually near the start, the socket caches
anywhere. Sockets copied later hold stamps that are newer than "now", by up
to the time the copy took: 71 s in the FCSC 2020 image (1.3 GB), 137 s in the
slow-capture test on 3.10.

Such a stamp is right; three shortcuts that assumed otherwise were not:

- `tcp_mstamp` later than "now" gave a negative idle time, which was clamped
  to zero. The loop that adds whole wraps to a tick stamp "until it is not
  later than the last activity" then added one wrap (49.7 days at HZ 1000) to
  any tick stamp more than a few seconds ahead of "now".
- `tcp_mstamp` more than 60 s ahead of "now" was treated as damaged.
- Without `tcp_mstamp`, a tick stamp up to 600 s ahead of the counter was
  taken at face value, anything beyond as a wrapped old stamp.

The plugin now measures how far the copy ran on: over the sockets reached
through the kernel's tables (those are real objects, not remnants), the
largest amount by which `tcp_mstamp` (or, before 4.13, a tick stamp) lies
after "now". That is a lower bound of the copy time, accepted up to 24 h
(2 h from tick stamps alone, where a wrapped stamp could be mistaken for it).
Every look-ahead window is widened by it, the idle time is allowed to be
negative, and a per-CPU tick record copied late is still accepted as an
anchor (4.5). From 10 s on the plugin reports it.

Measured (300 connection pairs, each exchanging data
once more during the copy): every one of the 600 endpoints shown in exactly
one of its two true states with that state's times, and the reported copy
time within 1 s of the true one:

| Kernel | Copy ran on past the clock | Reported | Failures, this code | Failures, code before |
|---|---|---|---|---|
| 6.8 | 128.6 s | 129.0 s | 0 | 762 (stamps 49.7 days early) |
| 3.10 | 137.4 s | 137.0 s | 0 | 0 (within its 600 s window) |
| 3.10 | 646.3 s | 646.0 s | 0 | 1286 |

### 4.8 The initial sequence number as a clock

`secure_tcp_seq()` (`net/core/secure_seq.c`) builds a connection's initial
sequence number as

    hash(local address, remote address, local port, remote port, net_secret)
    + (ktime_get_real_ns() >> 6)                               modulo 2^32

| Kernels | Hash | `net_secret` |
|---|---|---|
| >= 4.11 | IPv4: `siphash_3u32(saddr, daddr, sport << 16 | dport)`; IPv6: `siphash()` over the two addresses and the two ports (36 bytes); low 32 bits | 16 bytes (`siphash_key_t`) |
| <= 4.10 | `md5_transform()` with state `(saddr, daddr, (sport << 16) + dport, net_secret[15])` and `net_secret` as the block; for IPv6 the state is the local address and the block is `net_secret` with the remote address added to words 0 to 3 and the ports to word 4; word 0 of the result | 64 bytes (16 words) |

Source: v3.2, v3.10, v4.4, v4.9, v4.10, v4.11, v4.15, v5.4, v6.1, v6.8, v6.12
and master. The ports enter as they lie in memory (network byte order read
as a host number). On master the function returns the sequence number and
the timestamp offset from one 64-bit hash (`union tcp_seq_and_ts_off`); the
sequence number is its low half on a little-endian machine, which is the
only byte order the plugin handles here.

`net_secret` is drawn once and never changed: at a late init call in 3.2, at
the first use in 4.4 and later (`net_get_random_once()`), so it is all zero
on a machine that has not yet made or accepted a connection. `seq_scale()` adds the wall
clock (CLOCK_REALTIME) in units of 64 ns; 2^32 units are 274.877906944 s.

The side that calls `connect()` picks its number in `tcp_v4_connect()` /
`tcp_v6_connect()`, the accepting side in `tcp_conn_request()` when the SYN
arrives (`tcp_v4_init_seq()`), both with the addresses seen from their own
socket.

A socket does not keep its initial number, but `snd_una` (the first
unacknowledged byte) and `bytes_acked` (4.1 and later, section 2) move
together: `tcp_snd_una_update()` adds to both. So `snd_una - bytes_acked` is
the initial number on the opening side, whose SYN is counted as one byte, and
one more than it on the accepting side, whose child socket starts with
`snd_una = isn + 1` and a zero counter (`tcp_create_openreq_child()`). The
FIN is counted like the SYN. While a socket is in SYN_SENT nothing has been
acknowledged, so there `snd_una` itself is the initial number, on any kernel.
Before 4.1 (no `bytes_acked`; Red Hat's 3.10 has it backported) an
established socket gives neither number, so the plugin gives no opening
time and names no cookie. The flood test on Ubuntu's 3.13 checks that it
gives none: 160 ends without an opening time, no cookie named.

```mermaid
flowchart TD
    U["snd_una - bytes_acked<br>(less 1 on the accepting side)"] --> I["Initial sequence<br>number"]
    S["net_secret, addresses,<br>ports"] --> H["Hash"]
    I --> D(("minus"))
    H --> D
    D --> P["Wall clock,<br>modulo 274.88 s"]
    P --> O["Opened By: last such moment<br>not after the earliest record"]
    O --> E{"Whole period<br>ruled out?"}
    E -->|yes| X["Opened Exact: True"]
    E -->|no| Z["Opened Exact: False"]
```

Subtracting the hash leaves the wall clock at the opening, modulo 274.88 s,
to 64 ns (128 ns on the accepting side). Which period it was needs a bound
from elsewhere. Nothing a socket records is older than its opening, so the
plugin takes the last moment with that phase that is not after the earliest
record ("Opened By"), and calls it exact where a whole period in between can
be ruled out:

- the earliest record is the handshake (Established Exact, 4.1), or the last
  transmission of a handshake that never completed and is no longer waiting
  (no establishment time, and `lsndtime`, which every establishment path
  sets, reads zero; a socket whose stamps lie in a reused page is not taken
  for one), and the opening lies no further before it than the handshake
  can have taken. An unanswered SYN (or
  SYN-ACK) is repeated after 1 s, then 2 s more, 4 s more ...
  (`TCP_TIMEOUT_INIT`, 3 s before 3.1), each wait at most 120 s
  (`TCP_RTO_MAX`); from 6.5 the first `tcp_syn_linear_timeouts` (default 4)
  waits of a connection's own SYN stay at 1 s, which only shortens them.
  Where the version is not known, the first wait is taken as 3 s. Each
  repeat is counted in
  `total_retrans` (`tcp_retransmit_skb()`; for an accepted socket
  `tcp_create_openreq_child()` copies the request's count), and the answer
  came before the next was due. The timer wheel (4.8 and later) fires a
  timer up to one granule of its level late, at most 8/63 of its length,
  plus a tick. The limit is therefore the waits up to the next repeat, each
  increased by a seventh, plus 2 s: 3.1 s with no repeat, 147 s with six.
  Seven repeats can take 247 s, which with late timers is more than a
  period; repeats of data are counted too. A count that allows a period, or
  none, rules none out. The count misses two things (v4.19): a repeat the
  kernel failed to send (`__tcp_retransmit_skb()` returns -EAGAIN, -EBUSY,
  -ENOMEM or -EHOSTUNREACH before `total_retrans += segs`, as when the
  route is lost), and a first wait a BPF program sets
  (`BPF_SOCK_OPS_TIMEOUT_INIT` in `tcp_timeout_init()`, 4.13, up to 120 s).
  Either can make a handshake take longer than its count allows: the
  opening then contradicts its record and is withheld, and is called exact
  wrongly only where the excess comes within the window of a whole number
  of periods. A socket still waiting is not affected (its record is its
  first packet), except in one case no count bounds: an opening packet
  the machine itself keeps dropping (its queue full: `tcp_retransmit_skb()`
  returns more than 0) is sent again without backing off and without
  counting (`icsk_retransmits` stays 1, v4.19 `tcp_timer.c:512-521`), and
  where an attempt ends by count (v4.19 `tcp_timer.c:231`, v6.12 `:260`)
  it goes on without end. Before 4.13 one older than 255 repeats of 120 s
  is given no opening; from 4.13 one that went on for 2³² ms (49.7 days)
  would be read a wrap late. Not guarded. The last attempt (`tcp_mstamp`) is in TCP's clock,
  which on 4.13 to 4.19 may have drifted (4.4): the window is widened by the
  bound on both sides;
- a socket still in SYN_SENT: the record is its first SYN, sent just after
  the number was chosen, and its count of repeats plays no part.
  `tcp_connect()` stores when it sends it in `retrans_stamp`, and
  `tcp_retransmit_skb()` sets that only `if (!tp->retrans_stamp)` (v3.10,
  v4.4, v4.19, v5.4, v6.12). Before 4.13 it is the tick count
  (`tcp_time_stamp`, jiffies); from 4.13 it is `tcp_time_stamp(tp)`, TCP's
  clock in milliseconds just refreshed (`tcp_mstamp_refresh()` precedes it
  in v4.13, v4.14, v4.16, v4.18, v4.19), of which 32 bits are kept, read
  back from the socket's `tcp_mstamp`, which never runs back. From 6.7 a
  connection using microsecond timestamps (`tcp_usec_ts`) keeps
  microseconds (`tcp_time_stamp_ts()`, v6.12), which repeat every 71.6
  minutes: its opening is not called exact. The window is the stamp's error
  on both sides (the tick margin; from 4.13 TCP's clock's bound and the
  millisecond) and 0.1 s for the moment between `tcp_v4_connect()` choosing
  the number and `tcp_connect()` sending it, where only a memory allocation
  can wait (`GFP_KERNEL`, which can wait longer where memory is short: such
  an opening is withheld, and the warnings name that cause). An opening
  further before it is withheld, as for a socket
  connected again after `tcp_disconnect()`, which keeps its numbering
  (`write_seq += max_window + 2`, and a number is chosen only
  `if (!tp->write_seq)`, v4.19). A tick stamp is read as its latest
  reading (4.7); one that comes out older than any attempt lasts (255
  repeats of 120 s) was read a wrap early, and none is given. The capture
  itself is no bound: the socket's page may have been copied long after the
  clock (4.7), or long before it where the kernel is not low in memory
  (physical KASLR, x86-64 4.8 and later). Measured on the 46 waiting
  attempts of ten lab images (3.10 to 6.12, two or five repeats each): the
  first SYN's stamp lies 1.5 to 4.3 ms before the opening's moment before
  4.13 (a tick at HZ 250 and 1000, and the anchor's error), and 0.1 to
  1.0 ms before it from 4.13 (the millisecond it is rounded down to);
- from 4.11 a connection opened with TCP_FASTOPEN_CONNECT chooses its number
  in `connect()` and sends its first SYN with its first data
  (`tcp_fastopen_defer_connect()` returns between the two, v4.19), any time
  later. Whatever its record, a socket whose `fastopen_connect` bit is set,
  or cannot be read (a symbol file that gives the socket's bit fields no
  place, as dwarf2json 0.7.0 does for some kernels), has no opening called
  exact.

Start-up does not bound it: the number holds the wall clock's setting at the
opening, start-up is known in the present one, and the kernel keeps no record
of when the clock was set (`clock_was_set_seq` counts settings, but also each
change of clock source: 3 to 7 on lab machines whose clock was never set).
A setting between the opening and the capture by about a whole number of
periods, to within the limit, leaves no contradiction; one back by more than
lies between the opening and the earliest record puts the opening whole
periods after the moment given.

Where the earliest record is the handshake and the opening does not lie
within the limit, the two contradict each other and no opening time is given
(4.9).

The number is not taken from the clock when an address pair is reused while
the old connection is still in TIME_WAIT (the new one continues the old
numbering, `tw_snd_nxt + 65535 + 2`), on the accepting side of a SYN cookie
(4.10, recognised and excluded), when a socket was restored in repair
mode (recognised by its repair queue and excluded), or when a socket was
disconnected (`connect()` with `AF_UNSPEC`) and connected again:
`tcp_disconnect` leaves `write_seq` at `write_seq + max_window + 2` (2 for
a socket never connected) and `tcp_v4_connect` / `tcp_v6_connect` draw a
new number only where it is 0. That last is recognised and excluded from
6.6, by `sk_disconnects` (a socket made by accepting starts from its
listener's count), and on any kernel for a socket that listened first: a
non-zero `sk_max_ack_backlog` on a socket that neither listens nor was made
by accepting (only `listen()` sets it, and accepting copies it); and for a
socket made by accepting that left its listener's port: connect makes the
`inet_bind_bucket` of a port it chooses with `fastreuse` -1, where a child
shares its listener's (0 or 1, set by binding; a bucket a listener holds
is no sign), and `bind()` to a named port sets `SOCK_BINDPORT_LOCK`, which
`sk_clone_lock` clears in a child. Before 6.6 `bind()` to port 0 leaves
neither. A contradiction then shows where the handshake time is known (the
chance of passing by accident is the limit divided by the period, about 1 in
90 for a plain handshake); elsewhere a wrong, not-exact time results.

Measured on the lab images (against the recorded connect()
windows, 26 images, 3.10 to 7.3, amd64, i386 and arm64): every opening time
given lies in its window or whole periods after it, and every one marked
exact lies in it. On third-party images: FCSC 2020 (5.4),
25 of 25 sockets with an exact handshake time open within 1.5 s before it,
median below 0.1 ms; Art of Memory Forensics sample 2 (3.2, MD5), 35 of 35
pending attempts opened within the window their own repeat counter implies
(1.4 s to 62.8 s before the capture; for a wrong hash the chance of that is
below 10^-25).

### 4.9 The wall clock being set, and suspension

Every stamp in 4.1 counts from the start of the machine (ticks, or
CLOCK_MONOTONIC, or the scheduler clock) and is turned into a date with the
timekeeper's present offset, `offs_real`. That offset changes when

- the clock is set: `settimeofday()`, `clock_settime()`, `adjtimex()` with an
  offset to apply at once, the RTC being read at start-up, a leap second.
  (Slewing by NTP changes the length of the tick for both clocks alike and
  leaves the offset alone.) `clock_was_set_seq` in the timekeeper counts
  these, and every resume from suspension (`timekeeping_update()` with
  `TK_CLOCK_WAS_SET`, called from `timekeeping_resume()`; present in our
  symbol files from 4.4, and in Red Hat's 3.10; absent in 3.13);
- the machine is suspended: CLOCK_MONOTONIC, the tick counter and the TCP
  clock stand still, and on resume `__timekeeping_inject_sleeptime()` adds
  the time slept to the wall clock and to `offs_boot` (a variable
  `total_sleep_time` in 3.2).

An event before such a change is therefore dated in terms of the present
setting: later than a log written at the time says, by a forward step or by
the time since spent suspended. `offs_boot` is the total time suspended and
so the largest such error from suspension; the plugin reports it when it is
not zero. Which events lie before which suspension is not recorded.

The sequence-number clock (4.8) is the one stamp that holds the wall clock
as it read then. For a socket whose record is its handshake (an exact
handshake time, or an attempt of one still unanswered), the opening
should lie within the handshake's length t before it; if the offset has
changed by D since, it lies (D + t) modulo 274.88 s before it instead, to
within twice the stamp margin. Three or more sockets that disagree by the
same amount (within 1.5 s) are reported as a likely change of the clock:

- its size lies between the largest of their gaps less the longest that
  socket's handshake can have taken, and the smallest gap;
- it came after every one of them was opened: after the latest of their
  records less that socket's longest handshake;
- it came before the record of the first later socket whose opening agrees,
  unless that socket's gap could also be D plus its own handshake (a socket
  opened before the change can agree where its allowance is long: the
  count of repeats it is judged by includes repeats of data).

Fewer are reported as contradictions. The same pattern arises without a
change from numbers that continue an earlier connection's (TIME_WAIT reuse,
4.8): a client that reuses its ports at a steady pace, each within a minute
of a connection this side closed, makes sockets whose openings all lie about
the reuse interval before their handshakes. The warning names that cause
too. Either way those sockets get no opening time, and every socket whose
opening is withheld for a contradiction is named in one of the two
warnings.

Measured (6.8, 6 connection pairs before and 6 after
the change, both endpoints of each):

| Change | Reported size | Reported window | Openings before the change | After |
|---|---|---|---|---|
| clock set forward 100.0 s | forward 97.004 to 100.004 s | 7.1 s, holds the change | 12 withheld | 12 exact, right |
| clock set back 40.0 s | back 39.998 to 43.008 s | 7.2 s, holds the change | 12 withheld | 12 exact, right |
| none | nothing | | 12 exact, right | 12 exact, right |
| suspended 41 s | forward 37.993 to 41.003 s, "matches the 41 s the machine spent suspended" | 10.8 s, holds the resume | 12 withheld | 12 exact, right |

On the lab image `noble-r4` (`--all --scan`) three freed, unanswered IPv6
attempts from just after start-up disagree by 221.4 to 224.4 s; the kernel
counted 22 settings of the clock in that machine's life (3 to 7 from
start-up alone on the lab machines).

On a third-party image (SSTIC 2020, 4.19): one
accepted SSH connection opened 5.159 s before its handshake time. The
kernel log in the same image holds audit records, each the wall clock as it
read then next to the log's own stamp; by them the wall clock was 5.171 s
behind its present setting early on, and the image's syslog has the time
service's first synchronisation between that connection and the capture.

### 4.10 SYN cookies

`tcp_conn_request()` answers a SYN with a cookie instead of keeping a
request when `tcp_syncookies` is 2, or when it is 1 (the default) and the
listener's request queue is full (`inet_csk_reqsk_queue_is_full()`). The
cookie is the server's initial sequence number
(`secure_tcp_syn_cookie()`, `net/ipv4/syncookies.c`, the same in
`net/ipv6/syncookies.c`):

    hash(addresses, ports, 0, secret 0) + client's initial number
    + count << 24
    + (hash(addresses, ports, count, secret 1) + segment-size index) mod 2^24

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: SYN
    alt request queue has room
        S->>S: keep a request
        S->>C: SYN-ACK, number from the clock
    else request queue is full
        S->>C: SYN-ACK, number is the cookie
        Note over S: nothing is kept
    end
    C->>S: ACK of that number
    Note over S: a cookie is checked,<br>then the socket is made
```

`count` is `jiffies_64 / (60 * HZ)` (`tcp_cookie_time()`); a cookie is
accepted for two counts after it was made (four before 3.13). The index
picks the segment size from a table of four (eight before 3.13): 536, 1300,
1440, 1460 for IPv4, 1220, 1420, 1440, 8940 for IPv6. Addresses and ports
are the client's first, as in the SYN.

| Kernels | Hash | Secrets |
|---|---|---|
| >= 4.11 | IPv4: `siphash_4u32(saddr, daddr, sport << 16 \| dport, count)`; IPv6: `siphash()` over the two addresses, `count` and the two ports (40 bytes); low 32 bits | `syncookie_secret[2]`, `syncookie6_secret[2]`: two SipHash keys each |
| <= 4.10 | `sha_transform()` on one 64-byte block: the four (IPv4) or ten (IPv6) words of input, filled up from the secret, with the next five words of the secret as the starting state; word 1 of the result | two 17-word arrays each; IPv6 uses the first 11 words |

Source: v3.10, v3.13, v4.4, v4.10, v4.11, v4.19, v5.10, v6.1, v6.8, v6.12,
master. From 3.13 each secret is drawn at its family's first cookie
(`net_get_random_once()`), as in Red Hat's 3.10, which has both (all zero
in the lab's 3.10 capture without cookies); v3.10 itself has one, drawn at
boot, that keys IPv6's cookies too. Their size is their type's in the symbol
file, else the version's (32 bytes from 4.11, 136 before).

A family's cookies cannot be recognised where its secret is not in the
image (IPv6's where IPv6 is built as a module, which holds it, and before
3.13 outside Red Hat's kernels; or a secret whose page is missing), nor,
without the tick count, where its secret has been drawn. Such a connection,
any but an unanswered attempt, is given no opening time and counts toward
no clock warning, unless its namespace never accepted a connection from a
cookie. The kernel counts those per namespace (`LINUX_MIB_SYNCOOKIESRECV`,
SyncookiesRecv in `/proc/net/netstat`: per-CPU copies at
`net->mib.net_statistics`, an array of one pointer in 3.10;
`cookie_v4_check()` and `cookie_v6_check()`, v3.10 to master). It is read
only for a namespace on the kernel's list (a freed socket's may be gone)
and only with every CPU's entry of `__per_cpu_offset`: `nr_cpu_ids` of
them, which is the constant `NR_CPUS`, the array's length, where the
kernel has one CPU or `CONFIG_FORCE_NR_CPUS` (6.2; `include/linux/
cpumask.h`, v6.8). From 6.9 a
cookie a BPF program checks (`cookie_bpf_check()`) is not counted, and is
recognised only if made with the kernel's own function; otherwise its
connection is dated as an ordinary one. Measured: 12 in `cookie-noble`
(6.8) and `cookie-centos7` (Red Hat's 3.10), the 12 recognised in each; 0
in each of `m-noble`'s three namespaces.

A socket accepted from a cookie keeps both starting numbers in the
difference of its counters: its own is `snd_una - bytes_acked - 1`, the
client's `rcv_nxt - bytes_received - 1`. Taking the first hash and the
client's number away leaves `count` modulo 256 in the top 8 bits; the
remaining 24 bits, less the second hash for that count, must be a valid
index, and the socket's `rx_opt.mss_clamp` is set to that table entry
(`tcp_create_openreq_child()`). For a number that is not a cookie, the
chance of passing is one in 2^24 per count tried (per table entry equal to
the segment-size limit; every entry where that limit lies in a reused page).
Where the handshake time is known (an exact Established By) the plugin
accepts a count from the five minutes before it (the kernel honours a
cookie for two minutes, four before 3.13): the low 8 bits leave at most
one. Where it is not, it tries the counts whose low 8 bits match, newest
first, back to the start or at most 64 of them (256 minutes apart: about 11
days), and only on sockets whose local port a listener in the image holds.
It then gives the chance that an ordinary socket matches somewhere in that
search: at most 64 in 2^24 (1 in 262,144), or four times that where the
segment-size limit is unknown.

The queue-full test is `len >= sk_max_ack_backlog` up to 6.12 and `len >
sk_max_ack_backlog` from `3479c7549fb1` (January 2025, "allow a connection
when sk_max_ack_backlog is zero"). Before that change, `listen(fd, 0)`
answers the first connection with a cookie. In the lab images (the test
program makes one connection to such a listener), it was accepted from a
cookie on Ubuntu's 4.4 and 4.15 (amd64 and i386), Debian's 4.19 and Red
Hat's 4.18, 5.14 and 6.12; normally, as after the change, on Ubuntu's 5.4,
5.15, 6.8, 6.17, 7.0 and 7.3 and Debian's 5.10, 6.1 and 6.12 (the change is
in mainline from 6.14; the others are stable updates). Red Hat's 3.10
computes the queue length differently and sent no cookie; on 3.13 a cookie
cannot be recognised (no byte counters).

Measured: in the lab images, the one connection accepted by a listener with
a queue of zero, on 4.4 (SHA-1), 4.15 (amd64 and i386), 4.18, 4.19, 5.14 and
6.12, recognised as a cookie, with a minute that contains the client's own
opening time; on these the sequence-number clock had shown it as a
contradiction before. With cookies forced (6 IPv4 and 6
IPv6 connections, half with data both ways): 12 of 12 recognised on 6.8
(SipHash) and on Red Hat's 3.10 (SHA-1), minutes right, none of the 12
ordinary connections named.

## 5. End of life

```mermaid
flowchart TD
    E["Connection in use"] -->|"orderly close"| D["tcp_done()"]
    E -->|"abortive close"| A["tcp_disconnect()"]
    D --> K["Kept: counters, stamps,<br>addresses, remote port"]
    A --> Z["Remote port and counters zeroed<br>(which ones: 5.3)<br>Kept: stamps, remote address"]
    K --> F["Freed, contents in place (5.2)"]
    Z --> F
    D -->|"this side closed first"| T["Time-wait stub, 60 s"]
```

### 5.1 Orderly close

`tcp_close()` → state machine → `tcp_done()` / `inet_csk_destroy_sock()`:
the socket is unhashed, its port released (`skc_num = 0`), `sk_socket`
cleared by `sock_orphan()`, and on the last reference `__sk_destruct()` →
`sk_prot_free()` → `kmem_cache_free()`. Counters, stamps, addresses,
`skc_dport`, `inet_sport`, `sk_uid`, `sk_cgrp_data` (pointer value) and
`skc_net` are not written on this path. Measured on every kernel in the
matrix: the final counters of freed sockets match the last `TCP_INFO` plus
the FIN accounting.

The side that closes first becomes a time-wait socket: a new, smaller object.
The full socket is freed at that point.

### 5.2 Freed memory

- `tcp_prot.slab_flags = SLAB_TYPESAFE_BY_RCU` (`tcp_ipv4.c`). Lookups under
  RCU may touch a socket that was just freed, so the slab promises the memory
  stays a socket of the same type.
- `slab_want_init_on_free()` (`mm/slab.h`) returns false for
  `SLAB_TYPESAFE_BY_RCU` caches. `init_on_free=1` therefore does not wipe
  freed TCP sockets. It does wipe whole pages when they return to the page
  allocator.
- For such caches SLUB keeps its free-list pointer after the object rather
  than inside it (slot 2368 for object 2304 on 6.8). The literature review
  found that 7.0 moves it inside the object, over `sk_rcu`. Measured on 7.0
  and 7.3: every freed socket in the test was still recovered with correct
  values, so no member the plugin reads is affected.
- On reuse the whole object is replaced: `sk_alloc()` passes `__GFP_ZERO`
  and `sk_prot_alloc()` clears the object; `sk_clone_lock()` copies the
  listener over it.
- When every slot of a slab is free and the node already holds enough partial
  slabs, SLUB returns the pages to the page allocator (after an RCU grace
  period for this cache). Measured: a second after 800 sockets were closed
  together, the cache held about 130 slots. The other records were by then in
  free pages, where the scan still finds them until the page is handed out
  again. With `init_on_alloc=1` (the default on the distributions tested) a
  page is zeroed when handed out.

```mermaid
flowchart LR
    L["Live object"] -->|"last reference dropped"| F["Free slot<br>contents in place"]
    F -->|"slot reused"| X["Overwritten"]
    F -->|"slab empty"| P["Free page<br>contents in place"]
    P -->|"page handed out"| X
```

This is why the plugin scans physical memory instead of walking slab
free lists: most remnants of a burst of closes are no longer in the cache.

### 5.2a Objects and copies

Scanning also finds byte copies of socket objects that are not objects: when
an acquisition tool writes the image to the machine's own disk, the file's
pages sit in the page cache while the rest of memory is read, so the image
contains parts of itself (shifted by the image format's headers). Measured:
343, 429 and 1,212 copies in three live captures. A copy of a live socket has
a non-zero reference count and is in no table, which would otherwise be
reported as UNLINKED.

The reference-count rule applies to all three kinds. `inet_twsk_put()` and
`reqsk_put()` free a TIME_WAIT entry or a connection request only when the
count reaches zero, as `sk_free()` does for a full socket. A scanned one with
references left is UNLINKED, not FREED. The damaged-memory test produces such
entries whenever it cuts the hash chain leading to a TIME_WAIT entry.

Four rules separate them:

- **Slab geometry.** SLUB places objects at `slab base + i × kmem_cache.size`
  (after `red_left_pad` on debug builds), where the slab is a naturally
  aligned block of `PAGE_SIZE << order` bytes with the order in `oo`, or in
  `min` when the larger allocation failed. The caches are `proto.slab`,
  `proto.twsk_prot->twsk_slab` and `proto.rsk_prot->slab`, separately for
  `tcp_prot` and `tcpv6_prot`; an object is held to the grid of the cache
  its descriptor allocated it from (`sk_prot_creator`, `tw_prot`), since
  `IPV6_ADDRFORM` turns an IPv6 socket with an IPv4 peer into an IPv4 one in
  place, in IPv6's cache (v6.8 `ipv6_sockglue.c`, `sk_prot` and `sk_family`
  only), and its TIME_WAIT entry comes from IPv6's cache too. A request
  comes from the cache of the operations that made it, `rsk_ops->slab`
  (`reqsk_alloc()`): IPv4's for an IPv4 SYN to an IPv6 listener, which
  `tcp_v6_conn_request()` hands to `tcp_v4_conn_request()` while the
  request takes the listener's family (`inet_reqsk_alloc()`), and a cache of
  its own for a Multipath TCP request (`request_sock_subflow_v4`/`_v6`,
  `subflow_ops_init()`; v6.8), with larger objects (384 to 408 bytes
  in the lab's x86-64 captures, against 312 for TCP's on 6.8): a freed
  subflow request measured against TCP's grid looks like a copy. A candidate off this grid
  is a copy. A
  freed object in a page that has gone back to the page allocator is still on the
  grid, because pages do not move. Measured on kernels 3.10 to 7.3, 32-bit
  x86 and arm64: every object reached through a kernel table is on the grid.
  If more than 5% were not, the plugin would drop the rule for that cache.
  KFENCE (5.12 and later, where on) serves a sample of all allocations from
  its own pool, `__kfence_pool`: object *i* in page 2 + 2*i*, at the page's
  start or its end, off the slab grid. When it hands an object out it fills
  the rest of the page with a canary: byte *j* of the page is
  `0xAA ^ (j & 7)` (`mm/kfence/kfence.h`; written a byte at a time in 5.15,
  eight at a time in 6.8, the same bytes). An object counts as placed at
  the start of such a page, or at its end after canary all the way from
  the page's start; elsewhere in the pool the grid decides (a copy in an
  object's page, or what a page held before a pool set up after start-up
  took it without clearing it). The page itself says this, whenever it was
  copied: the object's record (`kfence_metadata[i].addr`, set at each
  allocation) can be copied at another moment of a capture from a running
  machine, after the slot was given out again. The pool lies in the direct
  map, so its physical place is the pool's address less the direct-map
  offset the scan measures; its pages are not translated, since KFENCE
  unmaps the first two, every guard page, and every freed object's page.
  Its size is a build setting: the length of `kfence_metadata` where that
  is an array (as in the Ubuntu 5.15 symbol file; a pointer in the others
  seen), else the number of records each holding an address in its
  object's page (records the image lacks are passed over, as many in a
  row as one page holds the addresses of). Measured on an arm64 6.8
  capture with KFENCE sampling every millisecond: the
  four freed TCP objects KFENCE's own list names are the four the plugin
  places, two at a page's end after the canary; without the rule those two
  were shown as COPY.
- **Identity.** The established hash cannot hold two objects with the same
  namespace, addresses and ports, and holds every referenced socket past
  LISTEN and before CLOSE, time-wait entry and request; such an object that
  duplicates one of them reached through the tables is a copy. Listeners
  (`SO_REUSEPORT`) and closed or unbound sockets are not in it and can share
  addresses and ports; they are left to the next rule.
- **Struct socket.** A socket a file holds is the `sk` of its `struct
  socket` (its `sk_socket`; `sock_orphan()` clears it on close, before the
  socket can be freed), so a scanned socket naming the struct socket of one
  reached through the tables is a copy of it. The subflows of a Multipath
  TCP connection share its struct socket (`mptcp_sock_graft()`; the first,
  which listens for a listening connection, from its creation in
  `__mptcp_socket_create()`; v6.8), whose `sk` is the Multipath TCP socket,
  not a TCP one: a copy of one is a scanned socket naming the struct socket
  a reached one names, with the same namespace, addresses and ports (each
  subflow has its own), as is a copy whose struct socket is not in the
  image. Measured: the four copies on the grid of listeners and closed
  sockets in two AVML captures (arm64 and x86-64, 6.1 and 6.8) each name the
  struct socket of the socket they copy; in the Debian 12 capture (6.1) the
  struct socket of both subflows of its Multipath TCP connection holds the
  Multipath TCP socket. A released struct socket names no sock
  (`inet_release()` clears its `sk` before closing the socket, and the close
  takes every sock off it: `sock_orphan()`, and `__mptcp_close()` for the
  subflows), so a scanned socket naming one is a copy made while the
  connection was open. Measured: on cookie-noble (and the four clock-step
  images of the same guest) two whole sockets out of every table, ESTABLISHED
  with a reference count of 1, name struct sockets whose `sk` and `file` are
  0, and lie in pages that are neither slab nor file pages; two more on
  cookie-centos7 (3.10) name released struct sockets.
- **Content.** Two scanned objects equal in identity, counters and all time
  stamps are one object seen twice.

About one copy in 300 lands on the grid by chance (in two AVML captures,
four listeners and closed sockets among 1,640 copies), which is what the
other rules are for.

A fourth check guards against torn remnants. A `tcp_sock` is larger than
half a page, and a copy in the page cache continues in whatever page is
physically next, so its tail can be unrelated memory. Measured once: a remnant
with correct addresses and a kernel pointer in `bytes_acked`. A scanned full
socket is dropped if a byte counter is 2^56 or more, or if `bytes_acked`
exceeds `(segs_out + 2) × 65536` (likewise received against `segs_in`): a
segment carries at most 65535 bytes.

### 5.2b Objects that cross a page boundary

A `tcp_sock` (2,304 bytes on 6.8) usually straddles a 4 KiB page boundary.
When SLUB hands a slab's pages back, each page is reused on its own. The
pages are the kernel's own: 16 or 64 KiB where an arm64 kernel is built
so, as the arm64 layer reads from the translation granule; the plugin
splits an object at those boundaries only. A
freed socket's first page can then still hold the socket while the next one
holds anything, including zeros from `init_on_alloc`. Measured once, on a
server under KVM (AlmaLinux 8, 4.18): a freed client socket intact up to
offset 1,408 (the page boundary), with zeros from there on. The plugin
reported its counters as 0, all of them wrong.

Rule: these members are set when every full socket is created, are copied
to accepted sockets by `sk_clone_lock()`, and are never zero afterwards
(writes checked in 4.19, 6.8 and 7.3):

| Member | Set at creation | Later writes |
|---|---|---|
| `icsk_sync_mss` | `tcp_sync_mss` (`tcp_init_sock`) | none |
| `icsk_af_ops` | `&ipv4_specific` / `&ipv6_specific` (`tcp_v4_init_sock`, `tcp_v6_init_sock`) | other operation tables (v4-mapped, MPTCP), and for an SMC listener a copy inside its `smc_sock`: kernel addresses |
| `af_specific` (with TCP MD5 or AO) | `&tcp_sock_ipv4_specific` / `&tcp_sock_ipv6_specific` | `&tcp_sock_ipv6_mapped_specific` (`tcp_v6_connect`, `tcp_v6_syn_recv_sock`); nothing else (6.8) |
| `icsk_rto` | `TCP_TIMEOUT_INIT` | `__tcp_set_rto()` (at least `rto_min`), back-off, `tcp_timeout_init()` (falls back to `TCP_TIMEOUT_INIT` when a BPF program returns 0 or less) |
| `mss_cache` | `TCP_MSS_DEFAULT` | `tcp_sync_mss()`, at least `TCP_MIN_SND_MSS` |
| `snd_ssthresh` | `TCP_INFINITE_SSTHRESH` | the congestion module's `ssthresh()` (at least 2 in the kernel's modules), `tcp_current_ssthresh()`, or `prior_ssthresh` when larger |
| `snd_cwnd_clamp` | `~0` | a locked `cwnd` route metric (0 would stop the connection sending) |

For an object found only by the scan, each page's share of the object is
checked against the members that lie wholly inside it. A share that breaks one
is not this socket's: every member read from it is shown as not available,
and the plugin warns with the number of such objects. If the share holds what
identifies the socket (family, state, addresses, ports, type, protocol,
namespace, protocol pointers), the object is dropped. A share holding none of
these members cannot be checked. If it holds part of the addresses or ports
(before 3.13, an IPv6 object's addresses lie past the structure, and count),
the object is dropped too: a name nothing vouches for. Anything else read from
it is kept. Over the 157 layouts, an object's time lies in such a share at
1.6-2 % of start positions for a request, about 1 % for a TIME_WAIT entry
and about 0 % for a full socket; the time bounds (after start-up, no later
than the capture) turn most bytes of something else there into "not
available". The check is not applied to objects reached through the
kernel's tables, whose pages are all their own.

After the change, that socket is shown with its addresses and ports and with
counters not available. The 21 server kernels and every kept dump pass. TIME_WAIT
entries and connection requests (under 400 bytes) get the same check, against
`tw_substate` (TIME_WAIT or FIN_WAIT2) and `rsk_ops` (`tcp_request_sock_ops`,
`tcp6_request_sock_ops` or Multipath TCP's, `subflow_request_sock_ops` in
5.6 to 5.8: in 6.8 the only ones a request is made with, by
`tcp_conn_request()` and from a SYN cookie).

`icsk_sync_mss`, `af_specific` and `rsk_ops` must hold exactly one of the
addresses named; the others only a kernel address or a non-zero value. A
reused page of zeros with a few words written by its new owner passes the
weaker checks, and is caught where the page holds one of the exact ones: on
all 157 layouts, a page boundary after `icsk_sync_mss` and before
`af_specific` leaves `af_specific` as the only exact member in the later
page. Where IPv6
is a module its tables are not in the symbol file, and `af_specific` and
`rsk_ops` take any kernel address. So does a member that holds another
address in any object reached through the kernel's tables (a kernel's own
variant), before the scan.
Objects left out for their name are counted and reported. So is an object
whose reused page held a part of its name that is not one of the members
that drop it at once (`IDENTITY_MEMBERS`) and so was only blanked: an IPv6
entry's addresses, or the `inet_sport` of a closed socket, whose port number
is zeroed. Shown, such a socket would have local port 0: on the kept images,
3 freed sockets (CentOS 7, cut 512-768 bytes in) and 21 copies (Ubuntu
24.04, cut 608 bytes in). Cost of the name
rule on intact objects, over all page positions: 1-9 of 512 for a full
socket; 25 of 512 for an IPv6 TIME_WAIT entry before 3.13, whose address
block lies past the entry and is vouched for only when the entry lies
within one page.

### 5.3 Abortive close

`tcp_disconnect()` runs for `connect(AF_UNSPEC)`, a failed connect, an
unaccepted child dropped by its listener (`inet_child_forget()`), and
`tcp_close()` with SO_LINGER and zero timeout or in repair mode. It writes:

| Member | v4.19 | v5.4 | v5.15 and later |
|---|---|---|---|
| `skc_dport` | 0 | 0 | 0 |
| `skc_rcv_saddr` (unless bound) | 0 | 0 | 0 |
| `bytes_sent`, `bytes_retrans` | 0 | 0 | 0 |
| `bytes_acked`, `bytes_received` | kept | 0 (e858faf556d4, 5.3) | 0 |
| `segs_*`, `data_segs_*` | kept | kept | 0 (784f8344de75, 5.6) |
| `skc_daddr`, `inet_sport`, all time stamps | kept | kept | kept |
| `write_seq` | `+ max_window + 2` | same | same |

It also empties the write queue. `write_seq - snd_una` then counts what was
outstanding plus `max_window + 2` (`max_window` is kept), so Unacked Bytes
takes that off: what was outstanding when the connection was cut off
(measured: 0 on the lab's disconnected connection, whose bytes had all been
acknowledged). A socket with less than `max_window + 2` between the two did
not go through it, and the count is N/A.

A close with unread data in the receive queue sends a reset but does not go
through `tcp_disconnect()`; its counters survive. Measured.

The plugin therefore calls no establishment time exact for a socket in CLOSE
with remote port 0: its stamps are the aborted connection's, its counters no
longer say whether data was sent since the handshake. A socket that connects
again waits in SYN_SENT with the old stamps; no stamp is set before the
handshake ends (`tcp_finish_connect()` sets `lsndtime` and `lrcvtime`,
`tcp_ack()` `rcv_tstamp`, v6.8), so the plugin shows none of them for a
socket in SYN_SENT. Data sent with the SYN (TCP Fast Open) sets `lsndtime`,
and is not told apart.

## 6. Attribution

- A process's open files are `files->fdt->fd`, an array of `max_fds` file
  pointers. The framework's `files_struct.get_fds()` gives the array's first
  entry, descriptor 0's file, which is NULL in a process that has closed
  it, as daemons do; the array is there whenever its address is not zero.
  `alloc_fdtable()` grows a table in powers of two up to the fs.nr_open
  setting (`sysctl_nr_open`, 1048576 unless changed, as large as 2^31 − 64),
  rounded up to a whole word of its bitmaps; `expand_files()` refuses more
  (v4.19, v6.8 `fs/file.c`). A server holding more than 262144 descriptors
  has a table of 524288. A larger count than the setting allows (or than
  1048576, which a setting lowered later leaves standing) is not a table.
- In an image taken while the system ran, a process can exit during the
  copy: its record copied before, its descriptor table after it was freed.
  SLUB keeps a free object's link to the next inside it, at
  `kmem_cache.offset`: halfway into the object (v5.15; at its start or end
  in v5.4), XORed with a per-cache secret and its own byte-swapped address
  under `CONFIG_SLAB_FREELIST_HARDENED`. In a free `files_struct` (704 bytes
  on 6.1 x86-64) that is descriptor 24's entry, and the rest are NULL
  (`close_files()` clears each). Such an entry is not a file, and the table
  counts as not read in full. Measured on a Debian 12 AVML capture:
  (udev-worker) 821, asleep by its record, its table free and linked to the
  next free one 13 objects on.
- `sk_uid` is set at `sock_init_data()` from the creating task's fsuid. An
  accepted connection is a copy of its listener (`sk_clone_lock()`), and
  accepting it sets `sk_uid` again from the new socket's inode, made by the
  accepting task (`sock_graft()` from 4.10, `sk_set_socket()` in 7.3); one
  never accepted keeps the listener's. `sk_cgrp_data` is the listener's
  (`cgroup_sk_clone()`; 6.8) and is not set again.
- `sk_cgrp_data` (≥ 4.5) holds a pointer to the cgroup in the default (v2)
  hierarchy. Before 5.15 it is a tagged union (`val`): with the low bit set
  it holds net_cls/net_prio data instead of a pointer. The path is rebuilt from
  `cgroup.kn → kernfs_node.{name, parent}` (`__parent` since 6.15). A freed
  socket's reference has been dropped, so the cgroup may be gone: the plugin
  requires `cgroup.self.cgroup == cgroup` and `kn.priv == cgroup` at each
  level, having observed a reused `kernfs_node` yield a sysfs path without
  the second check. A system that uses only cgroup v1 never mounts the
  default hierarchy, so every socket points at its root, which names
  nothing: where `cgrp_dfl_root.nr_cgrps` is 1 (the root alone), no path is
  given.
- The namespace number is `net.ns.inum`, matched through
  `net_namespace_list`.
- `sk_alloc()` sets `sk_kern_sock`, a bit in `struct sock` from 4.11, from
  its `kern` argument: 1 for a socket kernel code makes for itself
  (`sock_create_kern()`), 0 for a program's (`socket()`) (v4.19, v5.4,
  v5.15, v6.1, v6.8, v6.12, v7.3 `net/core/sock.c`). A connection a
  listener accepts is a copy of the listener (`sock_copy()` copies all of
  `struct sock` but a span inside `sock_common`), so it carries the
  listener's mark. Multipath TCP makes its subflows with
  `sock_create_kern()`, and refuses its layer on a socket without the mark
  (`subflow_ulp_init()`, v6.8 `net/mptcp/subflow.c`). Its accept is the
  only other writer: a connection that fell back to plain TCP is a subflow
  of the kernel's listener, and accepting it sets the mark to the caller's
  (`mptcp_stream_accept()`, v6.8 `net/mptcp/protocol.c`), so one a program
  accepted is the program's. A connection with the
  mark that no process holds is KERNEL. Measured: an NFS
  mount's connection to a server that never answers is KERNEL, with no
  owner, on 4.15 (32-bit x86), Red Hat's 5.14, 5.15, 6.8 (AArch64) and 7.3,
  and UNOWNED on Red Hat's 3.10; `ss -p` names no process for it either.
  `sk_net_refcnt`, which `sk_alloc()`
  sets to `!kern` from 4.2, is no such mark: Multipath TCP sets it to 1 on
  its subflows (v6.8), and 7.3's `sk_net_refcnt_upgrade()` does so for
  other kernel sockets.
- A socket whose descriptor was closed stays open while a call holds its
  file. An io_uring request polling it (`io_poll_wake`; `io_async_wake`,
  5.7-5.19) or a thread waiting in a call on it (`woken_wake_function`,
  `autoremove_wake_function`, `default_wake_function`) is an entry in its
  wait queue (`sk_wq->wait`). So is a thread in `poll()` or `select()`,
  whose entry (`pollwake`) holds the file itself (`poll_table_entry.filp`)
  and has the call's `poll_wqueues` as `private`, with the thread as
  `polling_task`; and a Linux AIO poll request (`io_submit`,
  `IOCB_CMD_POLL`, 4.18; `aio_poll_wake`), which no thread waits for: its
  entry is inside the request (`aio_kiocb.poll.wait`), which holds the
  file and names its context (`ki_ctx`), one of those in its process's
  `mm->ioctx_table` (v4.18, v7.3 `fs/aio.c`). The queue is read to its end: an epoll watch
  outlasts the descriptor it was made with while anything else holds the
  file, so any number can be put ahead (1,100 tested). A call
  that waits on something else leaves no entry: `splice()` from an empty
  pipe into the socket waits on the pipe, and an io_uring splice request
  is run by a worker thread (io-wq; `iou-wrk-N`, a thread of the process
  from 5.12, flagged `PF_IO_WORKER`, a kernel thread before) that waits the
  same way. The worker's `io_worker` (`task_struct.worker_private`;
  `pf_io_worker` 5.12-5.16) has the request it runs (`cur_work`, and
  `next_work`), the `work` inside an `io_kiocb`, whose `file` is the
  socket's. A thread's own call leaves the file on its kernel stack,
  between the stack pointer saved when it stopped (`thread.sp`; arm64
  `thread.cpu_context.sp`) and the top (`task_struct.stack` plus the
  stack's size: `init_stack`'s length, else `sizeof(union thread_union)`):
  also as `struct fd`, flags in its low bits; and from 6.5, where
  `splice_to_socket()` takes the socket at the start, the socket too
  (volshell: held5-stonking 7.3, the file and the socket; held5-xenial
  4.4 and held6-jammy 5.15, the file alone). That part also holds
  addresses earlier calls left, of records since freed: on a hole-punched
  copy of held-stonking, chronyd's stack held a socket python3 holds (a
  saved register, its own closed socket's record reused). Over the sockets
  of 87 images whose holders are known, a thread of a process holding no
  such socket had one of its three records (sock, socket, file; each from
  its own cache) on its stack 37 times, two of them never; the holders'
  own threads had two 106 times. Two are required:
  such an owner is marked `~T?`.

## 7. Per-process I/O accounting

`struct task_io_accounting` is embedded in `task_struct.ioac` (per thread)
and `signal_struct.ioac` (per process).

```mermaid
flowchart LR
    X["Exiting thread's ioac"] -->|"__exit_signal()"| S["signal->ioac"]
    C["Reaped child's ioac<br>and signal->ioac"] -->|"wait_task_zombie()"| S
    T["Live threads' ioac"] --> P["/proc/&lt;pid&gt;/io"]
    S --> P
```

- `/proc/<pid>/io` is `do_io_accounting(whole=1)` (`fs/proc/base.c`):
  `signal->ioac` plus every live thread's `ioac`.
- `__exit_signal()` adds an exiting thread's `ioac` to `signal->ioac`.
  `wait_task_zombie()` adds a reaped child's `ioac` and `signal->ioac` to the
  parent's `signal->ioac` (`kernel/exit.c`).
- `rchar`, `wchar`, `syscr`, `syscw` (`CONFIG_TASK_XACCT`) are updated in
  `fs/read_write.c` on the read, write, readv, writev, pread, pwrite,
  sendfile and copy_file_range paths. `net/socket.c` has no such call.
  Measured on every kernel in the matrix: `send()`/`recv()` change none of
  the four; `write()`/`read()` on the same socket change all four exactly.
- `read_bytes`, `write_bytes`, `cancelled_write_bytes`
  (`CONFIG_TASK_IO_ACCOUNTING`) are charged at block submission and page
  dirtying. Measured: reading back a file just written charges nothing to
  `read_bytes`.
- A process's start is kept as time since start-up with suspended time
  counted (CLOCK_BOOTTIME): `start_boottime`, which `copy_process()` sets
  from `ktime_get_boottime_ns()` (v6.1, v6.8, v6.12 `kernel/fork.c`); before
  5.5 `real_start_time` from `ktime_get_boot_ns()` (v4.19), a `timespec`
  before 3.17. Start-up's wall-clock time is `offs_real − offs_boot` (4.2,
  4.9). `/proc/stat` gives start-up in whole seconds, so `ps` drops its
  fraction of a second, as the framework's `get_create_time()` does.
  Measured: on 34 lab images (3.10 to 7.3, the 3.10 and 3.13 ones with the
  `timespec`), `linux.procio`'s start times lie later than the framework's
  by start-up's fraction of a second as the guest's own clock gave it
  after the dump, to within 42 µs.

## 8. Not done

- **Dating events before a suspension.** The total time suspended is known
  (4.9), not when each suspension was. The kernel log records each one
  ("PM: suspend entry" and "exit" with the wall clock) while it lasts in the
  ring buffer; the plugin does not read it.
- **The opening time before 4.1**, except for attempts still unanswered: the
  byte counter it is computed from does not exist.
- **SYN cookies on 32-bit kernels before 3.13**, whose cookie counter is the
  32-bit tick count (`jiffies / (HZ * 60)`), which differs from the 64-bit
  one five minutes after start. The plugin uses the 64-bit count and so
  misses them there.
- UDP, SCTP and QUIC have no comparable per-association counters in the
  socket.
- Listeners are shown only with `--all` (all of them: the listening hash,
  3.2a).
- **Requests waiting at listeners before 3.13** (but for Red Hat's 3.10):
  such a request keeps its addresses in members of its own, which the plugin
  does not read; they are counted in a warning (3.2b).
- **The process behind a connection waiting at an SMC listener**, and behind
  the TCP connection under an SMC connection whose data goes over RDMA or
  ISM: only the SMC module's types tie them to their SMC socket (3.1).
