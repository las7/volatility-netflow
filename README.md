<div align="center">

# volatility-netflow

**How much data each TCP connection moved, when, and for which process,<br>
recovered from a Linux memory image.**

[![License: VSL 1.0](https://img.shields.io/badge/license-VSL%201.0-blue.svg)](LICENSE)
[![Volatility 3](https://img.shields.io/badge/Volatility%203-%E2%89%A5%202.11-informational.svg)](https://github.com/volatilityfoundation/volatility3)

[Quick start](#quick-start) •
[Example](#example) •
[Features](#features) •
[Usage](#usage) •
[Output](#reading-the-output) •
[Limitations](#limitations) •
[Documentation](#documentation)

<img src="docs/demo.svg" alt="linux.netflow --scan and linux.procio run on a memory image of a staged intrusion" width="100%">

<i>A staged intrusion: a fake <code>rsyslogd</code> (PID 1521) and the
<code>rsync</code> it started, caught uploading.</i>

</div>

<br>

Linux does not log how much data a connection carried. The kernel does count
it, but only in memory.

This project adds two plugins to
[Volatility 3](https://github.com/volatilityfoundation/volatility3) that read
those counters from a memory image:

| Plugin | Shows |
|---|---|
| `linux.netflow` | Each TCP connection, open or closed, with its bytes, times and owner |
| `linux.procio` | How much each process read and wrote |

## Quick start

```sh
git clone https://github.com/las7/volatility-netflow.git
vol -p volatility-netflow/plugin -f memory.img linux.netflow
```

There is nothing else to install. You need:

- Volatility 3 framework 2.11 or later (2.26 for `linux.procio`)
- A [symbol table](https://github.com/volatilityfoundation/volatility3#symbol-tables)
  for the image's kernel, as for any Linux plugin

## Example

The connections in the image above, laid out in time:

<img src="docs/timeline.svg" alt="Timeline of the staged intrusion: a control link held by the fake rsyslogd from 22:07:53, a first upload that ended at 22:08:44, a second upload by rsync that started then and was still sending at capture, and three short harmless health checks" width="100%">

The orange connections had already closed, so tools on the running machine no
longer list them. `--scan` finds what is left of them in memory.

The first upload's own byte count is gone. The process that sent it still shows 43 MB written in `linux.procio`: the 21.7 MB
file it staged, and the same 21.7 MB sent.

## How it works

The kernel keeps one record for each TCP connection. The plugin reaches those
records through the programs that hold them, through the kernel's own tables
and, with `--scan`, by searching memory for the ones already closed.
[Explained from zero](docs/explained-from-zero.md) walks through each step.

## Features

- Bytes and segments sent, acknowledged and received
- When each connection was opened, established and last used
- Which side opened it
- The process, user, cgroup and network namespace behind it
- Owners that `ss -p` and `lsof` miss, such as io_uring rings and memory
  mappings
- Closed connections, recovered from freed memory
- Flags for hidden connections, hidden processes and reset counters
- `N/A` for a value that cannot be read, never a false 0

Works on Linux 3.10 to 7.3, on 32-bit x86, x86-64 and arm64.

### Compared with the built-in plugins

|  | `linux.sockstat` | `linux.sockscan` | `linux.netflow` |
|---|:---:|:---:|:---:|
| Addresses, ports and state | ✓ | ✓ | ✓ |
| UDP, Unix and other sockets | ✓ | ✓ | – |
| Byte and segment counts | – | – | ✓ |
| Connection times | – | – | ✓ |
| Live and closed told apart | – | – | ✓ |
| Owners without a file descriptor | – | – | ✓ |
| Hidden connections flagged | – | – | ✓ |

## Usage

Run these from the cloned directory:

```sh
# Live connections
vol -p plugin -f memory.img linux.netflow

# Closed connections too
vol -p plugin -f memory.img linux.netflow --scan

# Only what process 3994 holds
vol -p plugin -f memory.img linux.netflow --pid 3994

# How much each process read and wrote
vol -p plugin -f memory.img linux.procio

# Volatility's timeline, with connection events
vol -p plugin -f memory.img timeliner
```

| Option | Effect |
|---|---|
| `--scan` | Search all of memory for closed connections (adds about 1 s per GiB) |
| `--pid N [N ...]` | Show only these processes |
| `--all` | Add listening sockets, sockets without a peer, and duplicate records |
| `--no-sockets` | Skip the TCP columns of `linux.procio`, which is faster |

## Reading the output

Every connection has a status:

| Status | Meaning |
|---|---|
| `OPEN` | Held by a process |
| `PENDING` | Established, waiting for a server to accept it |
| `ORPHAN` | Closed by its program; the kernel is still finishing |
| `UNOWNED` | Alive, but held by no process |
| `KERNEL` | Made by the kernel for its own use, such as an NFS mount |
| `HALFOPEN` | Requested and answered, but not completed |
| `TIMEWAIT` | Closed by this side; only a stub is left |
| `FREED` | Closed, and recovered from freed memory (`--scan`) |
| `UNLINKED` | Alive, but missing from the kernel's tables, as when a rootkit hides it |
| `COPY` | A stray copy of a connection's record (`--all`) |

> [!IMPORTANT]
> Read the warnings too. They say what is missing from the image, whether the
> clock was changed, and what looks hidden.

The [reference](docs/reference.md) explains every column, status and warning.

## Testing

Test machines record what every connection really did before their memory is
captured. The plugins' output is then checked against that record.

| Tested on | Result |
|---|---|
| 20 kernels, 3.10 to 7.3 | 7,392 checks, none failing |
| 157 kernel builds, 2.6 to 7.3 | Structure layouts all read correctly |
| 1,750 damaged images | No crashes, no invented connections |
| 6 public images, such as the SSTIC 2020 and 13Cubed challenges | Every check agrees |
| 4 staged intrusions, investigated blind | 50 of 62 facts recovered |

The [test report](docs/test-report.md) has the full results.

## Limitations

- Only TCP is covered, and only counts and times, not packet contents.
- Received and acknowledged bytes are counted from Linux 4.1, and sent bytes
  from 4.19. Some vendor kernels have them earlier.
- A closed connection can be recovered until its memory is reused: hours on a
  quiet host, seconds on a busy one.
- Times follow the machine's clock. If it was changed before the capture, the
  plugin says so but does not correct them.
- Someone with root can alter what memory shows. Counters reset with
  `TCP_REPAIR` are flagged in most cases, not all.
- arm64 images need a Volatility build with an AArch64 layer.

## Documentation

| Document | Covers |
|---|---|
| [Reference](docs/reference.md) | Every column, owner notation, status and warning |
| [Explained from zero](docs/explained-from-zero.md) | How it works, for readers new to Linux internals |
| [Kernel notes](docs/kernel-notes.md) | The kernel facts relied on, by version, with sources |
| [Test report](docs/test-report.md) | What was tested, and the results |
| [Prior work](docs/literature.md) | Related tools and research |

## Contributing

Bug reports are welcome. Include the kernel version, the Volatility version and
the command you ran. See [CONTRIBUTING.md](CONTRIBUTING.md) for code changes and
[SECURITY.md](SECURITY.md) for security problems.

## License

[Volatility Software License 1.0](LICENSE), the same as Volatility 3.
