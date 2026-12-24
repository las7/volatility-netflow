# Output reference

Everything `linux.netflow` and `linux.procio` print: every column, status and
warning, and how to read them. For what the plugins are and how to run them,
see the [README](../README.md); for the kernel facts behind each value, see
[kernel-notes.md](kernel-notes.md).

- [Columns of `linux.netflow`](#columns-of-linuxnetflow)
- [Owner notation](#owner-notation)
- [Status](#status)
- [Reading the numbers](#reading-the-numbers)
- [Warnings](#warnings)
- [Columns of `linux.procio`](#columns-of-linuxprocio)

## Columns of `linux.netflow`

| Column | Meaning |
|---|---|
| Status | How the object was found and whether it is alive (table below) |
| NetNS | Network namespace of the socket (the number `lsns` shows). N/A before kernel 3.8, which does not number namespaces |
| Owners | Every process holding the connection, as `PID/name/place`: the place is a descriptor number, or one of the places listed under [Owner notation](#owner-notation) that `ss -p`, `lsof` and `linux.lsof` cannot see. Empty for a connection no process holds |
| UID | User id of the process that created the socket or, for a connection this machine accepted, of the one that accepted it (a connection never accepted keeps its listener's). N/A before 4.10 |
| Cgroup | Control group (v2) of the creating process (for an accepted connection, the listener's, which it inherits): the systemd unit, login session or container. N/A where the v2 hierarchy holds no group but its root, or cannot be read: on a system that uses only the older cgroup v1 (Red Hat 8 by default) every socket names that root, which says nothing |
| Family, Local Addr, Local Port, Remote Addr, Remote Port | The connection |
| State | TCP state |
| Accepted | True if this machine accepted the connection: its far end opened it (inbound). False if this machine opened it (outbound). Accepting marks the new socket with the interface and time-to-live of the packet that completed the handshake, and the kernel refuses the options that would set them on any other TCP socket: a program cannot turn the answer by its choice of ports (an outbound connection from port 443 is still False) nor by listening first. N/A where it cannot be read; for a connection rebuilt with TCP_REPAIR, which is made on a new socket; for a socket made by accepting and disconnected since (connect with AF_UNSPEC), with a warning; and for a listener or a socket never connected. A socket made by accepting holds its listener's port, so one that connected out from a port connect chose, or bound a port it named, is known so on any kernel; from 6.6 the kernel also counts disconnects. Before 6.6 a socket accepted, disconnected, bound to a port bind chose (port 0) and connected elsewhere shows True |
| Peer TTL | For a connection this machine accepted, the time-to-live (over IPv6, the hop limit) that the far end's packet completing the handshake arrived with (with TCP Fast Open, its first packet): what the far end set, commonly 64 (Linux, macOS), 128 (Windows) or 255 (network equipment), less one for each router on the way. The far end chooses it, so it hints at its system and distance without proving either. N/A otherwise |
| Bytes Sent | Payload bytes transmitted, retransmissions included |
| Bytes Acked | Bytes the peer has acknowledged, as the kernel (and `ss`) counts them: the payload, plus this side's SYN and FIN, each counted as a byte (see below). **The figure for "how much was sent"** |
| Bytes Received | Bytes received in order: the payload, plus the other side's FIN, counted as a byte |
| Bytes Retrans | Retransmitted payload bytes |
| Segs Out, Segs In, Data Segs Out, Data Segs In | Packet counts |
| Last Data Sent, Last Data Received, Last Ack Received | When each last happened |
| Last Activity | Last time the kernel touched the connection; for a closed one, when it ended. Before 4.13, which keeps no stamp for it, the newest of the three times above, and not given when one of those is unknown. On 4.13 to 4.19 counted by the scheduler clock, which NTP does not steer: off by up to the rate NTP corrects the clock at (0.05% at most, usually far less) times its distance from the moments the plugin measured that clock at |
| Established By | The connection existed by this time |
| Established Exact | True if that is the actual time of the handshake, to the tick (from a tick stamp, only where start-up rules out a reading 2³²/HZ seconds earlier, a copy of the image lasting under a day rules out one 2³²/HZ seconds later, and the tick counter is tied to the clock). Not for a socket on the port of a listener that defers accepting (`TCP_DEFER_ACCEPT`), which is made when data comes; where that listener has gone, this is not known. Not for a connection cut off by an abortive close (remote port 0), whose counters the kernel wiped |
| Opened By | When this end opened the connection, read from its initial sequence number, to the microsecond: at this moment, or a whole number of 274.878 s periods earlier (or later, if the clock has been set back since). N/A where the number was not drawn from the clock and that is known: a SYN cookie, a connection rebuilt with TCP_REPAIR, or a socket disconnected (connect with AF_UNSPEC) and connected again, which goes on from its earlier numbering (known from 6.6; on any kernel for a socket that listened first, and for one made by accepting as Accepted tells). Before 6.6 a socket that was connected first, or accepted and bound to a port bind chose, is not known so: its time can be wrong, not exact unless by a chance of about 1 in 90 (docs/kernel-notes.md, 4.8) |
| Opened Exact | True if "earlier" is ruled out: the opening lies just before the first packet of an attempt still waiting, or before the handshake (or the last attempt of one never answered) by no more than the packets sent twice allow. A count that allows a whole period rules out nothing: seven repeats, data included (six before 3.1). Never for a connection opened with TCP_FASTOPEN_CONNECT (4.11), whose first packet can wait for data, nor for an attempt still waiting that keeps TCP's times in microseconds (6.7) |
| RTT ms | Smoothed round-trip time; N/A until the kernel has measured one (a listener, an attempt not yet answered, a connection cut off by an abortive close); 0.0 is under a microsecond |
| Unacked Bytes | Sent or queued and not yet acknowledged, as `ss` shows it for a connection (Send-Q; for a listener `ss` shows its backlog there, the plugin 0): the bytes the program wrote, plus this side's SYN or FIN while unacknowledged, each counted as one (as in Bytes Acked); for a connection cut off by an abortive close (remote port 0), what was outstanding when it was cut off (the kernel then drops it) |
| Unread Bytes | Received and not yet read by the program, as `ss` shows it for a connection (Recv-Q; for a listener `ss` shows how many connections wait to be accepted, which the plugin lists as PENDING rows): the bytes, plus the other side's FIN until the program reads the end of the stream, counted as one (as in Bytes Received) |
| Found By | `fd` (held by a process: in a descriptor table, or through it in an io_uring ring or a message waiting at a Unix socket, as Owners gives), `ehash` (kernel connection table), `lhash` (kernel table of listeners), `synq` (a listener's queue of connection requests, where they wait before kernel 4.4), `scan` |
| Sock Offset | Kernel address of the object |

The time columns, on a connection this machine opened:

```mermaid
sequenceDiagram
    participant A as This machine
    participant B as Far end
    Note over A: Opened By
    A->>B: SYN
    B->>A: SYN-ACK
    A->>B: ACK
    Note over A: Established By
    A->>B: data
    Note over A: Last Data Sent
    B->>A: acknowledgement
    Note over A: Last Ack Received
    B->>A: data
    Note over A: Last Data Received
    A->>B: FIN
    B->>A: FIN
    Note over A: Last Activity (when it ended)
```

## Owner notation

Each owner is `PID/name/place`. A process can hold a socket in more places
than its descriptor table, and the plugin looks in all of them:

| Place | Where the process holds the socket |
|---|---|
| `N` | Descriptor N, in the descriptor table of any of its threads (a thread can have one of its own) |
| `R:S` | Slot S of the table of files of the io_uring ring at descriptor R. A socket a program put there, or opened or accepted straight into it (a *direct descriptor*), needs no descriptor of its own |
| `rI:S` | Slot S of the ring a thread of the process registered with itself as ring I (`IORING_REGISTER_RING_FDS`, 5.18), which needs no descriptor either |
| `D<I` | The I-th file waiting, unreceived, in a message at the Unix socket at descriptor D. A program can send a descriptor over a Unix socket (`SCM_RIGHTS`) and close its own; until the receiver takes it, the message keeps the socket open (sent on a connection not yet accepted, it waits at the listening socket). Places compose: `5<1<0` is the first file waiting at a Unix socket that itself waits, second, at descriptor 5 |
| `mem` | A mapping of the process's memory: from 4.18 a program can map a TCP socket (`mmap`) and close its descriptor, and the mapping keeps the socket open. Listed first, as `lsof` lists `mem` |
| `R~`, `rI~`, `D<I~` | A request waiting in the io_uring ring at that place: a receive, a send the peer is not taking, or an accept, which from 5.19 can go on accepting connections for good. From 5.7; before, the request waits in a kernel thread and is not seen |
| `aio~` | A Linux AIO poll request of the process (`io_submit`, `IOCB_CMD_POLL`, 4.18), which no thread waits for |
| `~T` | Thread T of the process waits in a system call on the socket (an accept, a receive, a send or a connect, or a `poll()` or `select()`) after another thread closed the descriptor. Also an io_uring worker thread T of the process (`iou-wrk`, 5.12) running a request on the socket that waits on something else, as a splice from an empty pipe into the socket does |
| `~T?` | Thread T whose kernel stack, in the part in use, holds two of the socket's three records (its sock, its socket and its file): most likely a system call it is in works on the socket while it waits on something else, as such a splice by a thread does from 6.5 (before, its stack holds the file alone, and the socket shows as UNOWNED). One record alone is not taken: a stack also holds addresses earlier calls left, of records since freed whose memory may now be the socket's. Read where the symbol table gives a thread's stack and saved stack pointer (x86, arm64) |

```mermaid
flowchart LR
    P["Process 1234"]
    P --> D["Descriptor 5"] -->|"5"| S(["TCP socket"])
    P --> R["io_uring ring at 7"] -->|"7:3"| S
    P --> G["Registered ring 0"] -->|"r0:3"| S
    P --> U["Message waiting at<br>Unix socket 6"] -->|"6&lt;0"| S
    P --> M["Memory mapping"] -->|"mem"| S
    P --> Q["Request waiting<br>in ring 7"] -->|"7~"| S
    P --> I["AIO poll request"] -->|"aio~"| S
    P --> T["Thread 1240 in<br>a system call"] -->|"~1240"| S
```

The places after `N` hold a socket with no descriptor of its own, and `ss -p`,
`lsof` and `linux.lsof` name no process for it. The waiting places (`~`) are
looked for only for a socket nothing else holds, and a thread's stack (`~T?`)
only for a socket nothing of these holds either. The TCP sockets under a
Multipath TCP socket (its subflows) and the TCP listener under an SMC listener
(`AF_SMC`) are named at the place of that socket.

A process names itself, so a `%`, `,` or `/` in a name, or a character that
cannot be printed, is written as `%` and the hex of its bytes (`%2C` for `,`):
the text splits into owners one way only.

## Status

| Status | Meaning |
|---|---|
| OPEN | A process holds a descriptor for it |
| PENDING | Fully established, waiting for a server to accept it; no descriptor yet |
| ORPHAN | The program closed it; the kernel is still finishing |
| UNOWNED | Alive and held by no process (no descriptor, ring, message or mapping leads to it, and no request or system call of a process waits on it), and not marked as the kernel's own: a descriptor in a message waiting at a Unix socket that no process holds, a process's socket that kernel code keeps after the process let go of it, or one held by a process taken out of both the kernel's list of processes and its table of process IDs (a rootkit can hide one so; `linux.psscan` still finds it; one taken off the list alone is found, and named in a warning). Before 4.11, and where the mark cannot be read, the kernel's own connections (KERNEL) show here too |
| KERNEL | Alive, made by the kernel, and held by no process: a network file system's connection (an NFS mount's to its server), a connection a server in the kernel accepted, or a Multipath TCP subflow whose connection no process holds; with `--all`, a listener of the kernel's (an NFS server's, or an NFS client's callback service). Also the TCP connection under an SMC socket (`AF_SMC`) that a process holds: one waiting at an SMC listener to be accepted (seen on 6.12), and by the kernel's code one under an SMC connection whose data goes over RDMA or ISM (not tested: no such device in the lab). The SMC socket is named in it only through the SMC module's types, which the kernel's symbol table lacks. The kernel marks a socket it makes (`sk_kern_sock`, from 4.11), and a connection its listener accepts carries the mark |
| HALFOPEN | A connection request answered but not completed. Before 4.4 it waits in its listener's queue, which is read from 3.13 (Red Hat's 3.10 too); before that, how many there are is said |
| TIMEWAIT | Closed by this side, the kernel keeping a stub: State TIME_WAIT, closed within the last 60 seconds (Last Activity: when it closed, or when a late packet from the other side last arrived, restarting the 60 seconds; none before 4.12 when `tcp_tw_recycle` shortened the wait); or State FIN_WAIT2, the other side's close still awaited, for as long as `tcp_fin_timeout` allows (Last Activity from kernel 6.14: the socket's last activity when the stub replaced it, which is when this side's close was acknowledged; when this side had stopped sending with `shutdown()` before closing, its last activity before the close; when the wait is set longer than 60 s, the moment the stub replaced the socket, that much less 60 s after the acknowledgement. None before 6.14, as the timer's length is not known). Addresses only, as `ss` shows them |
| FREED | A closed connection, recovered from memory not yet reused (`--scan`) |
| UNLINKED | Alive, and in no kernel table where its state puts it: found only by `--scan`, or held by a process (Owners names it) but missing from the table of connections or of listeners, as a rootkit hides one from `ss` and `netstat` (a warning names these, and a listener so is shown without `--all`). Not seen on any whole test image; worth a close look. A live connection whose place in the table is missing from the image also shows as UNLINKED: the warnings below say when that can be. So does a remnant whose reference count lay in a page reused or missing (one partly overwritten): whether it was freed cannot then be told |
| COPY | The bytes of a connection record somewhere the kernel never keeps one, usually a piece of the memory image itself that was in the file cache during capture; or a record naming as its own a `struct socket` the kernel has since released (a copy made while the connection was open, of a connection since closed). Hidden unless `--all` |

How the plugin decides:

```mermaid
flowchart TD
    A{"Reached through a process<br>or a kernel table?"}
    A -->|"no, only by --scan"| B{"A copy of<br>a record?"}
    B -->|yes| COPY
    B -->|no| C{"Reference<br>count is 0?"}
    C -->|yes| FREED
    C -->|no| UNLINKED
    A -->|yes| D{"Missing from the table<br>its state puts it in?"}
    D -->|yes| UNLINKED
    D -->|no| E{"Kind of record"}
    E -->|"time-wait stub"| TIMEWAIT
    E -->|"connection request"| HALFOPEN
    E -->|"full socket"| F{"Held by<br>a process?"}
    F -->|yes| OPEN
    F -->|no| G{"Still has a<br>struct socket?"}
    G -->|yes| H{"Marked as the<br>kernel's own?"}
    H -->|yes| KERNEL
    H -->|no| UNOWNED
    G -->|no| I{"Closed by<br>its program?"}
    I -->|yes| ORPHAN
    I -->|no| PENDING
```

## Reading the numbers


Where each byte column is counted. **Unacked Bytes** is everything written and
not yet confirmed.

```mermaid
flowchart LR
    W["Program writes"] --> Q["Waiting to be sent"]
    Q --> S["Sent<br><b>Bytes Sent</b>"]
    S -->|"arrives"| A["Confirmed by the far end<br><b>Bytes Acked</b>"]
    S -->|"lost"| X["Sent again<br><b>Bytes Retrans</b>"]
    X -->|"counted again"| S
    N["Arrives in order<br><b>Bytes Received</b>"] --> U["Not read yet<br><b>Unread Bytes</b>"] --> P["Program reads"]
```

Rules of thumb, each checked against live systems:

- On the side that opened the connection Bytes Acked is the payload plus 1,
  and an orderly close adds 1 to Bytes Acked and to Bytes Received.
- A SYN or FIN counts as one in Unacked and Unread Bytes too, as in `ss`:
  CLOSE_WAIT with 1 unread byte means only the end of the stream is waiting
  to be read.
- Remote port 0 with a real remote address means the connection was aborted
  by this host. The kernel wipes the port and (since 5.3 / 5.6) the counters
  but leaves the address and times.
- A connection this machine accepted leaves a record of its handshake
  (state NEW_SYN_RECV). Where the connection has a row of its own, that
  record (known by the starting number the handshake's answer carried) is
  not listed again: its time is the row's Established By. `--all` lists it,
  with the connection's status while the kernel still holds it (until a
  program accepts the connection).
- A FREED row has no PID. Its UID and Cgroup remain: for an accepted
  connection, UID names whoever accepted it and Cgroup the listener's group.
- Columns are empty where the kernel does not have the figure: no byte
  counters before 4.1, no Bytes Sent before 4.19. Vendor kernels can have
  them earlier (RHEL 7's 3.10 has byte and segment counts). On such old
  kernels the plugin still gives addresses, owners and times.
- Opened By is the calendar clock as it read at that moment, the way a log
  line written then would show it. Every other time counts back from the
  capture in terms of the clock's present setting. If the two contradict
  each other the plugin gives no opening time and says so: the clock was
  set in between, or the machine was suspended (see below). A setting by
  about a whole number of 274.878 s periods leaves no contradiction, and
  nothing else in the image shows when the clock was set. Needs the byte
  counters, except for a connection attempt that is still unanswered
  (dated from its first packet), and is
  not given for a connection accepted from a SYN cookie, whose starting
  number is no clock reading. Where such a connection cannot be recognised
  (the tick count is missing, or the cookie secret is not in the image, as
  IPv6's is not where IPv6 is built as a module), it is not given for any
  connection but an unanswered attempt in a namespace where the kernel has
  counted connections accepted from cookies. Those connections do not count
  toward the warnings that the clock was set either.
- Last Data Sent, Last Data Received and Last Ack Received, Established By
  where it comes from them, and Last Activity before 4.13 are read from the
  kernel's tick count: each is the start of the tick (1/HZ s: 1 to 10 ms) in
  which the kernel counted the event. The event lies in that tick, or later
  where the kernel counted the tick late, as a virtual machine can (by up to
  2.6 ms on the lab's guests). Exact rules out every other reading of a
  stamp, not that spread.

## Warnings

Printed as warnings, because they change how the rows are to be read:

| Message | Meaning |
|---|---|
| "not a single instant ... captured N s apart" | The image was taken from a running machine: the kernel's tick count and its clock were copied that far apart. Times read from tick stamps are corrected for it, by the records each processor keeps when it goes idle, by the connections, or by both (the message says which) |
| "The symbol table gives no place to the bits of the kernel's TCP socket" | The symbol file lists the socket's bit fields without their positions (seen in tables made by dwarf2json 0.7.0 for 6.4 and 6.6 kernels). The message names the bits and what each costs: without `fastopen_connect`, whether a connection waited for data to send its first packet (TCP_FASTOPEN_CONNECT) cannot be read, so Opened Exact is never True; without `tcp_usec_ts` (6.7), whether an attempt still waiting keeps its first packet's time in microseconds cannot be read, so it is given no Opened By; without `kern_sock` (4.11), whether a connection was made by the kernel for its own use cannot be read, so one held by no process shows as UNOWNED, not KERNEL; any other is taken as absent |
| "Nothing in this image ties the kernel's tick counter to its clock" | No CPU's record shows it idle (every CPU was busy when the image was taken, or the records are missing), so none says when its last tick began, and the connections cannot show it (before 4.20, or too few of them, or only ones lagging behind the clock, as a delayed acknowledgement leaves them). A paused virtual machine is unaffected; in an image copied from a running machine the tick counter and the clock may have been copied apart, and every time read from a tick stamp is off by that gap, unseen (0.02 to 0.5 s measured). None of those times is called exact, and Opened By may then be a whole period off |
| "Parts of the kernel's tables of connections and listeners could not be read from the image" | The hash tables that hold every connection and every listener (bucket by bucket, each a chain of entries), or before 4.4 a listener's queue of requests, have parts missing from the image: a table header, buckets, the rest of a chain, or part of an entry (a connection or listener whose record runs into a missing page cannot be named, so it is counted, not shown; one a process holds is reported with that process instead, by the next warning). An entry whose members hold what no TCP object does ("not read as TCP": the tables hold nothing else, so it is damaged or of a kind the plugin does not know) is counted too. Those no process holds (TIME_WAIT, HALFOPEN, PENDING, ORPHAN, KERNEL) are found only there, so some may be missing; `--scan` finds those still in memory, but shows the live ones as UNLINKED. `linux.procio` reads the table too, for connections a process holds only in a mapping of its memory, which its totals may then miss |
| "N connection request(s) waiting at listeners could not be read" | Before 3.13 (but for Red Hat's 3.10) a request keeps its addresses in members of its own the plugin does not read, so the requests waiting in listeners' queues are counted, not shown; so is any entry of a queue that is not a request's record |
| "What N process(es) hold could not be read in full from the image (PID ...)" | Parts of the image are missing or damaged: a descriptor table, an open file, a socket, the subflow list of a Multipath TCP socket, the table of files of an io_uring ring, or the messages waiting at a Unix socket (or the symbol table lacks the types of either). In an image taken while the system ran, it can also be a process that exited while the image was copied, whose table was freed after its record was copied. Connections those processes hold may be missing, or may not name them as owner, so an UNOWNED, KERNEL (a Multipath TCP subflow), ORPHAN, PENDING or UNLINKED row may in fact belong to one of them; `linux.procio` shows their TCP columns as N/A |
| "N process(es) are in the kernel's table of process IDs but not in its list of processes" | The kernel enters a process in its table of process IDs and its list of processes together, and takes it out of both together. One found only in the table (with the framework's `linux.pidhashtable`) was taken off the list, which is how a rootkit hides a process from `ps` and `linux.pslist`; in an image copied from a running machine it can also be one that was starting or ending as the copy went by. Such a process is shown as any other: the connections it holds have it as owner, and `linux.procio` lists it. A process taken out of both is not seen (`linux.psscan` finds it by its record); nor is the table read on 64-bit Arm, as the framework's `linux.pidhashtable` is for Intel machines only |
| "Some processes could not be read from the image" | The kernel's list of processes is broken in the image, or a process's own record is not all there. Those processes are missing (from `linux.pslist` too), and their connections show as UNOWNED, KERNEL (Multipath TCP subflows), ORPHAN, PENDING or UNLINKED. A process whose record is there is kept even when its parent's is not (`linux.pslist` drops it); `linux.procio` then shows its PPID as N/A and names it. Processes being collected by their parent are left out. Zombies are kept, and one whose first thread has exited while another still runs, with the connections its threads hold; `linux.pslist` drops both |
| "The symbol file lacks ... (built as a module), and the kernel's list of protocols, where it is found instead, could not be read in full ..." | IPv6 is built as a module here (as on Raspberry Pi's kernels), so the symbol file does not have its TCP descriptor, and the kernel's list it is found on instead is broken in the image (or the symbol file lacks that too). IPv6 connections, and IPv4 ones accepted by an IPv6 listener, may be missing |
| "The symbol table lacks the types of io_uring's rings (...)" | The kernel has io_uring but the symbol table does not describe its rings. Connections a process holds only in a ring (Owners `R:S` and `rI:S`) show as UNOWNED (the subflows of a Multipath TCP one as KERNEL), and a process holding a ring at a descriptor is named as not read in full |
| "The symbol table lacks the types of Unix sockets' messages (...)" | The symbol table does not describe the messages waiting at a Unix socket (`sk_buff`, `unix_skb_parms`, `scm_fp_list`). Connections a process holds only in such a message (Owners `D<I`) show as UNOWNED (the subflows of a Multipath TCP one as KERNEL), and a process holding a Unix socket is named as not read in full |
| "The symbol table lacks the types of memory mappings (...)" | The kernel can map a TCP socket into a process's memory (4.18 on), but the symbol table does not describe the mappings (`socket_alloc`, `address_space`, `vm_area_struct`). Connections a process holds only in a mapping (Owners `mem`) show as UNOWNED |
| "What waits on N socket(s) that no process otherwise holds could not be read from the image ..." | A socket's wait queue (its `sk_wq`), an entry in it, or an io_uring request, AIO request or `poll()` call an entry leads to, is not in the image, or no process has the AIO context the request is in, or the symbol table lacks their types (named in the message), or the queue holds more than 1,048,576 entries. A program can put an epoll watch ahead of what holds the socket for each watch it may have (fs.epoll.max_user_watches, about 1.6 million per user with 8 GiB of memory); the plugin reads past any number below that bound. A process holding the socket only through a request or system call waiting on it is not named, and the socket shows as UNOWNED. Gives the first four sockets |
| "Whether N connection(s) are mapped into a process's memory could not be read from the image ..." | The part of a socket that lists its mappings (its inode's `i_mmap`, in one allocation with its `struct socket`), or a mapping it leads to, is not in the image. A process holding the connection only in a mapping is not named; with no other holder the connection shows as UNOWNED. Gives the first four connections |
| "Connections could not be tied to processes (...)" | The kernel's symbols lack what marks an open file as a socket (`socket_file_ops`), so descriptor tables cannot be searched. No connection has an owner: open ones show as UNOWNED, KERNEL (Multipath TCP subflows), ORPHAN or PENDING, and `linux.procio`'s TCP columns are N/A |
| "The kernel's list of network namespaces is broken in the image" | The list is read from both ends, so only the namespaces at the break are lost. NetNS is N/A for connections in them; on 6.1 and later a namespace can have a connection table of its own, and connections in it may be missing |
| `linux.procio`: "The I/O records of N process(es) could not be read in full from the image (PID ...)" | Part of a process's list of threads, a thread, or the record of what exited threads did, is missing from the image. Its row is kept, with Threads and the totals N/A rather than a sum that leaves something out |
| `linux.procio`: "The parents of N process(es) could not be read from the image (PID ...)" | A parent's record is not in the image. Those processes are listed, with PPID N/A (`linux.pslist` leaves them out) |
| `linux.procio`: "The start times of N process(es) could not be worked out (PID ...; shown as N/A): ..." | The kernel's clock, which a start time is counted from, could not be read from the image (every process), or a process's record holds no start time that can be a date; the reason follows |
| `linux.procio`: "TCP totals are not available (shown as N/A): ..." | The sockets could not be looked for at all (the reason follows, for example a symbol the kernel's symbols lack). Every TCP column is N/A |
| `linux.procio`: "Zombies ... cannot be told apart on this kernel" | The kernel's list of names for task states (`task_state_array`, part of its `/proc` support) is not in its symbols or the image, so the value that marks a zombie is not known. Zombies are then left out, as `linux.pslist` leaves them out |
| "The kernel's ... could not be read from the image" (its wall clock, tick count or tick rate) | The part of the image holding that clock is missing. Times that rest on it are N/A: all of them without the wall clock |
| "tick rate (HZ) is uncertain", "Two readings of the kernel's tick rate (HZ) disagree" | The kernel does not record how many times a second it ticks; the plugin works it out from two clocks, and here they do not settle it. Times read from tick stamps (most of them) may be wrong. None of the kept test images produces it |
| "The kernel's offset between its steady clock and the wall clock (offs_real) could not be read from the image" | The part of the image holding it is missing, and the connections did not give it either. The times TCP keeps in microseconds (Last Activity from 4.13 on, and when a request was answered) are N/A; the others are not affected |
| "Which clock TCP's microsecond stamps count in is not known" | On 4.13 to 4.19 TCP stamps with the scheduler clock, which drifts from the steady clock the wall clock is kept by; the plugin measures that from the connections, and here too few of them agree (or the tick count is missing). Last Activity, when a request was answered, and how long the copy ran on are read as if it were the steady clock, off by that drift (milliseconds soon after start-up, more the longer the machine has been up), and none of them is called exact |
| "Copying this image went on for at least N s after the kernel's clock was read" | Connections can show activity up to that long after the image's "now". Allowed for |
| "has been suspended for N s in total" | The machine slept (a laptop). Anything from before a sleep is dated too late, by at most N s. Not corrected: the kernel records the total, not when |
| "The opening times of N connection(s) lie the same amount too long before their handshakes or first packets" | Most likely the calendar clock was set, or the machine slept, after those connections were opened. The size of the change is given as a range, and a window it happened in. Dates that old are in terms of the present setting, not of the clock that logs were written with. The same pattern comes, without any change of the clock, from a client that reuses its ports at a steady pace, each within a minute of a connection this side closed (the new connection continues the old one's numbers), and, for attempts still waiting, from first packets held up after their numbers were chosen (as when the machine is short of memory); the warning names those causes too |
| "N socket(s) that processes hold are missing from the kernel's table of connections or of listeners" | The kernel keeps a connection in its table of connections from SYN_SENT until it closes, and a listener in its table of listeners; `ss`, `netstat` and `/proc/net/tcp` list sockets from those tables. A socket a process holds (by a descriptor, a ring, a waiting message or a mapping) that is missing from the one its state puts it in was taken out of it, as a rootkit hides a connection or a listening port, or in an image of a running machine was caught as it entered or left it. It is shown as UNLINKED, with its owners and counters. Not said where part of a table could not be read, or where the socket's namespace is not known |
| "N connection(s) were rebuilt with TCP_REPAIR" | A live connection's repair queue is set, which a program can choose only in repair mode (TCP_REPAIR) and which leaving that mode does not clear: the connection was frozen, closed without a word to its far side, and rebuilt on a new socket. Checkpoint/restore tools (CRIU) move a container's connections so; a program run as root can so start a connection's counters again while its far side sees one unbroken connection. Its byte and segment counts begin at the rebuild, Established By is the rebuild's handshake and not exact, and Opened By is N/A |
| "The opening time of N connection(s) contradicts the time of its handshake or first packet" | The same for one or two connections, which is too few to be sure of the cause; for an attempt still waiting, its first packet may also have been held up after the number was chosen |
| "N connection(s) are held by sockets made by accepting a connection and disconnected since" | A program can disconnect a socket it accepted (connect with AF_UNSPEC) and connect it anywhere: the socket keeps the marks of accepting, so its outbound connection looks accepted. A socket made by accepting holds its listener's port: one whose port connect chose (its bind bucket made by connect) or that bound a port it named was disconnected since, on any kernel. From 6.6 the kernel counts disconnects, and a socket made by accepting starts from its listener's count, so one accepted at a listener disconnected before it listened looks the same. Accepted, Peer TTL and Opened By are N/A for all |
| "N connection(s) were accepted from a SYN cookie" | When those connections arrived, the listener's queue of half-open connections was full: a flood of connection requests, overload, or a queue of length zero. Gives the port and the minute. Such a connection has no opening time |
| "N socket object(s) were partly overwritten" | With `--scan`: part of the memory of each of these sockets (or TIME_WAIT or request entries), found only by the scan, had been reused, or is missing from the image. The values from that part are N/A; the rest are shown |
| "N more socket object(s) found by the scan were left out" | With `--scan`: each was recognised as a TCP object (its protocol pointer, family and state check out), but the part of it holding its addresses or ports lies in a page that had been reused, is not in the image, or, cut off by a page boundary, holds nothing the plugin can check them against. Shown, it could carry another connection's name. Mostly copies in freed memory. A second message of this kind counts objects whose byte and segment counts cannot belong together (a piece of another page); it would also count a connection that moved more than 2^32 segments (about 6 TB), whose segment count starts again from zero |
| "The machine had been up for N days, about as long as the kernel's 32-bit tick stamps can count or longer" | A connection's 32-bit tick stamps repeat every 2³²/HZ seconds (49.7 days at HZ 1000), and each is read as the most recent time it can stand for, up to the clock's slack (10 minutes, more for an image copied slowly) after the capture. Before 4.13 nothing else bounds them: once the machine has been up for one period less that slack, a connection idle for about that long shows its times too recent, by whole periods (Last Activity and Established By, the newest and oldest of three stamps, by some other amount). From 4.13 its 64-bit last-activity stamp settles them, except for data that stopped going one way more than a period before that last activity (a connection that only ever sends, for example): that time shows whole periods too recent. Where the 64-bit stamp lies in a reused page of a scanned socket, the times it would settle are shown only when start-up leaves a single reading. An establishment or opening time read from a tick stamp is marked exact only where start-up rules out a reading a period earlier. Before 4.13, once the machine has been up for one period less two hours, a stamp set while the image was still being copied, later than the slack, cannot be told from one a period older and is read so: the times of such a connection, its opening time included, show whole periods too early (how long the copy went on is measured from tick stamps only up to two hours, and only where start-up rules out the older reading). A 32-bit kernel (and 3.10 to 4.0, in `tw_ttd`) also keeps a time-wait entry's timer deadline in 32 bits, read up to a timer's length (7 minutes) beyond that slack: an entry freed about one period ago or longer shows a time too recent (a TIME_WAIT entry's by whole periods). The message names which applies |

## Columns of `linux.procio`

| Column | Meaning |
|---|---|
| PID, PPID, COMM, Start Time | The process (all its threads together): its ID, its parent's ID (N/A, with a warning, when the parent's record is not in the image), its name, when it started |
| Zombie | True for a process that has exited and whose parent has not collected it yet (`linux.pslist` does not list these). Its totals are final; they move to the parent's Exited columns when it is collected. N/A when its first thread has exited and its other threads are not all in the image, so whether one still runs cannot be told |
| Threads | Its threads, as `/proc/<pid>/status` counts them (one that has exited stays counted until the kernel lets it go); their counters are added up |
| RChar, WChar | Bytes through the `read` / `write` family of system calls, to anything |
| SysCR, SysCW | Number of those calls |
| Read Bytes, Write Bytes | Bytes that reached a storage device |
| Cancelled Write Bytes | Written, then discarded before reaching storage (file deleted or truncated) |
| Exited RChar, Exited WChar, Exited Read Bytes, Exited Write Bytes | The part of the totals inherited from threads that exited and children that exited and were reaped |
| TCP Sockets, TCP Bytes Acked, TCP Bytes Received | From `linux.netflow`, for the connections the process holds open: in its descriptor table, in an io_uring ring it has open, in a message waiting at a Unix socket it holds, in a mapping of its memory, or by an io_uring request, AIO request or system call of its own waiting on one no process otherwise holds (not one found only on a thread's kernel stack, `~T?`, which may be left from an earlier call), and under its Multipath TCP and SMC sockets (Owners). N/A with `--no-sockets` (faster: sockets are not looked for), when the sockets cannot be read, for a process whose descriptor table, open files or sockets are not all in the image, and for the byte totals on kernels before 4.1, which count no TCP bytes (0 for a process that holds none) |

```mermaid
flowchart LR
    T1["Running threads"] -->|"added up"| P["Process totals<br><b>RChar, WChar, ...</b>"]
    T2["Threads that exited"] --> E["Inherited part<br><b>Exited columns</b>"]
    C["Children that exited<br>and were reaped"] --> E
    E --> P
```

`send()` and `recv()` are not counted in RChar/WChar; `write()` and `read()`
on a socket are. The TCP columns exist because of that.

A counter the kernel was built without is N/A, not 0: RChar to SysCW need
`CONFIG_TASK_XACCT`, the storage columns `CONFIG_TASK_IO_ACCOUNTING`. All 164
distribution kernels whose symbols were checked keep all seven. A process
whose threads cannot all be read from the image is still listed, with Threads
and the totals N/A, and a warning names it; the Exited columns stay, as they
are kept in a record of their own. Start Time is start-up's wall-clock time
plus how long after start-up the process started (suspended time counted),
to the microsecond, with the clock as set when the image was taken, as `ps`
dates processes (`ps` drops the fraction of a second start-up had; so does
the framework's `get_create_time()`, which the plugin does not use). It is
N/A when the kernel's clock cannot be read; a warning says so and why.
