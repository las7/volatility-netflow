# volatility-netflow

[![CI](https://github.com/las7/volatility-netflow/actions/workflows/ci.yml/badge.svg)](https://github.com/las7/volatility-netflow/actions/workflows/ci.yml)
[![License: VSL 1.0](https://img.shields.io/badge/license-VSL%201.0-blue.svg)](LICENSE)
[![Volatility 3](https://img.shields.io/badge/Volatility%203-%E2%89%A5%202.11-informational.svg)](https://github.com/volatilityfoundation/volatility3)

Volatility 3 plugins that recover, from a Linux memory image, how much data
each TCP connection carried, when it was opened and last used, and which
process, user, service or container it belonged to, including connections
that have already closed.

| Plugin | Answers |
|---|---|
| `linux.netflow` | For every TCP connection: bytes sent, acknowledged and received; when it was opened, established and last active; whether this machine accepted it; and every process holding it. Includes connections that have closed, while their memory lasts |
| `linux.procio` | For every process: bytes read and written (what `/proc/<pid>/io` shows), the share inherited from exited children and threads, and the TCP totals of the connections it holds |

## Why

The first questions in an intrusion are usually *what left, how much, and
who sent it*. On Linux the standard answer is "check the flow logs", and when
there are none, published reports say the volume could not be determined
([docs/literature.md](docs/literature.md), section 4). Windows keeps an
on-disk record for this (SRUM); Linux keeps none by default. The kernel's
own per-connection counters are the nearest thing, and they are exact. They
live only in kernel memory, so with a memory image they can be read after
the fact.

## Features

- **Exact volumes.** Byte and segment counts per connection, read from the
  kernel's TCP counters (the figures `ss -i` shows).
- **Times.** When each end opened the connection (from its initial sequence
  number, to the microsecond), when it was established, and when data last
  moved. The image's own clock problems (a capture that was not a single
  instant, a clock that was set, a machine that slept) are measured and
  reported.
- **Direction.** Whether this machine accepted the connection or opened it,
  and the time-to-live the far end's handshake arrived with.
- **Attribution.** Process, user, cgroup (systemd unit, login session or
  container) and network namespace. This includes holders that `ss -p`,
  `lsof` and `linux.lsof` cannot see: io_uring rings, descriptors in flight
  over Unix sockets, memory mappings, waiting io_uring and AIO requests, and
  blocked system calls.
- **Closed connections.** `--scan` recovers connections from freed memory,
  with their counters, end time and cgroup.
- **Tampering shows.** It names connections unlinked from the kernel's
  tables, processes hidden from the task list, counters restarted with
  `TCP_REPAIR`, and sockets disconnected and reused after being accepted.
- **No guessing.** A value that cannot be read is N/A, never 0. Anything
  the image is missing is named in a warning, along with what it costs.
- **Wide support.** Kernels 3.10 to 7.3 on 32-bit x86, x86-64 and arm64
  are tested end to end. Structure layouts are checked for about 150 kernel
  builds from 2.6.39 on.

## Requirements

- [Volatility 3](https://github.com/volatilityfoundation/volatility3)
  framework 2.11 or later (`linux.procio` needs 2.26, for `linux.pslist` 4).
  With an older framework the plugins are skipped and the others work as
  before (`-vv` says why).
- A symbol file for the image's exact kernel, as for any Volatility Linux
  plugin. A symbol file without TCP's socket structures, or without members
  of them the plugin needs, is refused with an error naming what is missing.
- 64-bit Arm images need a framework with an AArch64 layer.

## Installation

The plugins are two files. Clone the repository and pass its `plugin`
directory to Volatility with `-p`:

```sh
git clone https://github.com/las7/volatility-netflow.git
vol -p volatility-netflow/plugin -f memory.img linux.netflow
```

`-p` takes the directory that contains `linux/netflow.py`.

## Usage

```sh
vol -f memory.img -p plugin linux.netflow             # live connections
vol -f memory.img -p plugin linux.netflow --scan      # also closed ones, from freed memory
vol -f memory.img -p plugin linux.netflow --pid 3994  # only what process 3994 holds
vol -f memory.img -p plugin linux.procio              # per-process I/O
vol -f memory.img -p plugin timeliner                 # the timeline, with connection events
```

| Option | Effect |
|---|---|
| `--scan` | Also search all of physical memory for connection objects that are no longer in any kernel table: connections that have closed. Slower: it reads the whole image once (about 1 second more per GiB on a laptop) |
| `--pid N [N ...]` | Only connections held by these processes (`linux.procio`: only these processes) |
| `--all` | Also show listening sockets (a process's, and the kernel's own: KERNEL), sockets that never had a peer, copies (status COPY), and the handshake records of connections that have a row of their own |
| `--no-sockets` | `linux.procio` only: leave out the TCP columns. Faster, as sockets are not looked for |

Example (kernel 6.8, columns trimmed):

```
Status   Owners           Cgroup                    Local            Remote          State        Sent     Acked    Received  Last Activity
OPEN     3994/nf-main/18  /user.slice/.../session   10.0.2.15:44256  10.0.2.2:9000   ESTABLISHED  2097171  2097172  50000     08:23:19.647
PENDING  -                /user.slice/.../session   127.0.0.1:41283  127.0.0.1:50818 ESTABLISHED  0        0        7777      08:23:18.427
ORPHAN   -                /user.slice/.../session   127.0.0.1:41646  127.0.0.1:39759 FIN_WAIT1    229187   32742    0         08:23:24.202
TIMEWAIT -                -                         127.0.0.1:59048  127.0.0.1:33921 TIME_WAIT    -        -        -         08:23:26.100
FREED    -                /system.slice/ssh.socket  10.0.2.15:22     10.0.2.2:60947  CLOSE        91743    91744    3343      08:15:13.092
```

The last row is an SSH session that ended eight minutes before the capture.
It has no process and is in no kernel table, yet it was recovered from freed
memory with its byte counts, end time and service.

## Output

Each row of `linux.netflow` has a **Status**:

| Status | Meaning |
|---|---|
| OPEN | A process holds it |
| PENDING | Established, waiting for a server to accept it |
| ORPHAN | The program closed it; the kernel is still finishing |
| UNOWNED | Alive and held by no process |
| KERNEL | Alive and made by the kernel for its own use (an NFS mount's connection, for example) |
| HALFOPEN | A connection request answered but not completed |
| TIMEWAIT | Closed by this side; the kernel keeps a stub with its addresses |
| FREED | Closed; recovered from memory not yet reused (`--scan`) |
| UNLINKED | Alive but missing from the kernel table its state puts it in, as a rootkit hides a connection. Worth a close look |
| COPY | Bytes of a connection record somewhere the kernel never keeps one (`--all`) |

The other columns give the namespace, owners, user, cgroup, addresses,
state, direction, byte and segment counts, times, round-trip time and queue
sizes. [docs/reference.md](docs/reference.md) explains every column,
status and warning, and how to read the numbers.

Warnings belong to the result. They say when the image is not a single
instant, when part of it is missing and what that costs, when the clock was
set or the machine slept, and when something looks hidden.

## Validation

Every scenario is checked against ground truth recorded inside the guest
before its memory is dumped. [docs/test-report.md](docs/test-report.md) has
the current results:

- **A kernel matrix.** 3.10 to 7.3 (Ubuntu, Debian, AlmaLinux, CentOS) on
  32-bit x86, x86-64 and arm64, each with every kind of connection, and
  every counter compared with what the kernel reported.
- **Images captured from running machines** with AVML, and slow captures in
  which connections change while memory is being copied.
- **Back-tests on six public images** this project did not make: the
  Volatility project's own test image, two *Art of Memory Forensics* samples
  (one with the KBeast rootkit), the SSTIC 2020 and FCSC 2020 challenges,
  and the 13Cubed challenge.
- **Damaged and incomplete images.** Corrupted bytes, pointers and pages,
  and pages left out one at a time. There were no crashes and no invented
  connections, and each loss was named in a warning.
- **Evasion.** Processes taken off the task list, connections unlinked from
  the kernel's tables, counters restarted with `TCP_REPAIR`, and sockets
  held only by io_uring, in-flight descriptors, mappings, waiting requests
  or blocked system calls.
- **Four staged intrusions investigated blind.** In each, the plugins gave
  the control link, the running upload and the operator's connection, with
  exactly the bytes the far side's TCP received.

Core Volatility's `linux.sockscan` already lists the addresses and ports of
socket objects. These plugins add the counters, the times, the live/freed
distinction, and the attribution of connections that no descriptor shows.

## Limitations

- TCP only; counts and times only, no content.
- Closed connections are recovered only while their memory has not been
  reused: reliably for the most recent ones, for hours on a quiet host, for
  seconds on a host with heavy connection turnover. A connection this
  machine closed first leaves a 60-second stub (TIMEWAIT) with its addresses
  and close time but no counts. The `linux.procio` counters of the process
  that sent it then bound how much it sent.
- Dates use the machine's clock as it stood at capture. The plugin corrects
  for an image that is not a single instant. It does not correct for a clock
  that was set, or a machine that slept, before the capture; it reports
  both.
- An attacker with kernel-level access can alter any of it. A program run as
  root can restart an open connection's counters with `TCP_REPAIR`. The
  plugin names such a connection, unless the rebuild was timed to within
  about three seconds of the moment that hides it.

## Documentation

| Document | Contents |
|---|---|
| [docs/reference.md](docs/reference.md) | Every column, owner notation, status and warning |
| [docs/explained-from-zero.md](docs/explained-from-zero.md) | What the plugins do and why it works, for a reader new to Linux internals |
| [docs/kernel-notes.md](docs/kernel-notes.md) | The kernel facts relied on, by version, with sources |
| [docs/test-report.md](docs/test-report.md) | Validation results |
| [docs/literature.md](docs/literature.md) | Prior work |
| [CHANGELOG.md](CHANGELOG.md) | Release history |

## Contributing

Bug reports with the kernel version, Volatility version and the command run
are the most useful contribution. See [CONTRIBUTING.md](CONTRIBUTING.md). To
report a security problem, see [SECURITY.md](SECURITY.md).

## License

Licensed under the [Volatility Software License, Version 1.0](LICENSE), the
license of Volatility 3 itself.
