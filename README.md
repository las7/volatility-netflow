<div align="center">

# volatility-netflow

**How much data each TCP connection moved, when, and for which process,<br>
recovered from a Linux memory image.**

[![CI](https://github.com/las7/volatility-netflow/actions/workflows/ci.yml/badge.svg)](https://github.com/las7/volatility-netflow/actions/workflows/ci.yml)
[![License: VSL 1.0](https://img.shields.io/badge/license-VSL%201.0-blue.svg)](LICENSE)
[![Volatility 3](https://img.shields.io/badge/Volatility%203-%E2%89%A5%202.11-informational.svg)](https://github.com/volatilityfoundation/volatility3)

<img src="docs/demo.svg" alt="linux.netflow --scan and linux.procio output on a memory image of a staged intrusion" width="100%">

</div>

<sub>A staged intrusion. A second <code>rsyslogd</code> (PID 1521, child of
1519, not the system's 851) holds the control link, and its child
<code>rsync</code> is uploading. <code>--scan</code> also recovers closed
connections from freed memory, including what is left of an earlier upload
(the TIME_WAIT row). <code>linux.procio</code> shows the impostor wrote
43 MB. Rows and columns trimmed; times cut to the millisecond.</sub>

Linux keeps no record of how much data a connection carried. Without flow
logs, incident reports end up saying the volume could not be determined.
The kernel does count every connection's bytes, exactly, but only in
memory. `linux.netflow` and `linux.procio` are
[Volatility 3](https://github.com/volatilityfoundation/volatility3) plugins
that read those counters from a memory image, together with the times, the
owners, and the connections that have already closed.

## Quick start

```sh
git clone https://github.com/las7/volatility-netflow.git
vol -p volatility-netflow/plugin -f memory.img linux.netflow
```

That is the whole installation: `-p` points Volatility at the directory
holding `linux/netflow.py`. You need Volatility 3 framework 2.11 or later
(2.26 for `linux.procio`) and a symbol file for the image's kernel, as for
any Linux plugin.

## Features

- Bytes and segments sent, acknowledged and received per connection, from
  the kernel's own counters (the figures `ss -i` shows)
- When each end opened the connection, to the microsecond, and when it was
  established and last used
- Whether this machine accepted the connection or opened it
- The process, user, cgroup (systemd unit, login session or container) and
  network namespace behind each connection, including holders that `ss -p`
  and `lsof` cannot see: io_uring rings, descriptors in flight over Unix
  sockets, memory mappings, waiting AIO and io_uring requests, and blocked
  system calls
- Closed connections recovered from freed memory, with their counts and end
  time (`--scan`)
- Connections unlinked from the kernel's tables, processes hidden from the
  task list, and counters restarted with `TCP_REPAIR` are flagged
- Per-process I/O totals, as `/proc/<pid>/io` shows them, including what
  exited children and threads did (`linux.procio`)
- N/A where a value cannot be read, never 0, and a warning naming every
  part of the image that is missing and what it costs
- Linux 3.10 to 7.3 on 32-bit x86, x86-64 and arm64

## Compared with the built-in plugins

|  | `linux.sockstat` | `linux.sockscan` | `linux.netflow` |
|---|:---:|:---:|:---:|
| Addresses, ports and state | ✓ | ✓ | ✓ |
| Protocols other than TCP | ✓ | ✓ |  |
| Byte and segment counts |  |  | ✓ |
| Opened, established and last-activity times |  |  | ✓ |
| Live and closed connections told apart |  |  | ✓ |
| Owners that hold no file descriptor |  |  | ✓ |
| Connections hidden from the kernel's tables flagged |  |  | ✓ |

Use `linux.sockstat` for UDP, Unix and other socket families. Use
`linux.netflow` when the question is what a TCP connection carried and who
was behind it.

## Usage

From the cloned directory:

```sh
vol -f memory.img -p plugin linux.netflow             # live connections
vol -f memory.img -p plugin linux.netflow --scan      # also closed ones, from freed memory
vol -f memory.img -p plugin linux.netflow --pid 3994  # only what process 3994 holds
vol -f memory.img -p plugin linux.procio              # per-process I/O
vol -f memory.img -p plugin timeliner                 # the timeline, with connection events
```

| Option | Effect |
|---|---|
| `--scan` | Also search physical memory for connections no longer in any kernel table, that is, closed ones. Reads the whole image once (about 1 s more per GiB) |
| `--pid N [N ...]` | Only connections held by these processes (`linux.procio`: only these processes) |
| `--all` | Also show listening sockets, sockets that never had a peer, copies (COPY), and the handshake records of connections that have a row of their own |
| `--no-sockets` | `linux.procio` only: leave out the TCP columns, which is faster |

## Reading the output

Each row has a status:

| Status | Meaning |
|---|---|
| OPEN | A process holds it |
| PENDING | Established, waiting for a server to accept it |
| ORPHAN | The program closed it; the kernel is still finishing |
| UNOWNED | Alive and held by no process |
| KERNEL | Made by the kernel for its own use, such as an NFS mount's connection |
| HALFOPEN | A connection request answered but not completed |
| TIMEWAIT | Closed by this side; the kernel keeps a stub with its addresses |
| FREED | Closed, and recovered from memory not yet reused (`--scan`) |
| UNLINKED | Alive but missing from the table its state puts it in, as when a rootkit hides it |
| COPY | The bytes of a connection somewhere the kernel never keeps one (`--all`) |

Warnings are part of the result. They say when the image was not copied in
a single instant, what is missing from it, when the clock was set or the
machine slept, and what looks hidden. [docs/reference.md](docs/reference.md)
explains every column, status and warning.

## Testing

Each scenario runs in a virtual machine that records the truth (every
connection's bytes and times, as the kernel reported them) before its memory
is dumped, and the plugins' output is checked against it.

- 20 kernels from 3.10 to 7.3 (Ubuntu, Debian, AlmaLinux, CentOS) on
  32-bit x86, x86-64 and arm64: 7,392 checks, none failing
- Structure layouts of 157 kernel builds, from 2.6 to 7.3
- Six public images the project did not make: the Volatility test image,
  two *Art of Memory Forensics* samples (one with the KBeast rootkit), and
  the SSTIC 2020, FCSC 2020 and 13Cubed challenges
- 1,750 deliberately damaged images: no crashes and no invented
  connections
- Rootkit-style hiding, `TCP_REPAIR` counter resets, and four staged
  intrusions investigated blind

The full results are in [docs/test-report.md](docs/test-report.md).

## Limitations

- TCP only, and counts and times only: no packet contents.
- The kernel keeps byte counts from Linux 4.1, and bytes sent from 4.19
  (some vendor kernels, such as RHEL 7's 3.10, have them earlier). Older
  kernels still give addresses, owners and times.
- A closed connection can be recovered only until its memory is reused:
  for hours on a quiet host, for seconds on a busy one. A connection this
  side closed leaves a 60-second TIME_WAIT stub with its addresses and close
  time but no counts.
- Times are in the machine's clock as it stood at the capture. A clock that
  was set, or a sleep, before the capture is reported, not corrected.
- Anyone with kernel access can change what memory shows. A program run as
  root can restart a connection's counters with `TCP_REPAIR`; this is
  flagged unless the rebuild was timed to within about three seconds.
- arm64 images need a Volatility build with an AArch64 layer.

## Documentation

- [Reference](docs/reference.md): every column, owner notation, status and
  warning
- [Explained from zero](docs/explained-from-zero.md): what the plugins do
  and why it works, for readers new to Linux internals
- [Kernel notes](docs/kernel-notes.md): the kernel facts relied on, by
  version, with sources
- [Test report](docs/test-report.md) and [prior work](docs/literature.md)

## Contributing

Bug reports are the most useful contribution. Please include the kernel
version, the Volatility version and the command you ran. See
[CONTRIBUTING.md](CONTRIBUTING.md), and [SECURITY.md](SECURITY.md) for
security problems.

## License

[Volatility Software License 1.0](LICENSE), the license of Volatility 3.
