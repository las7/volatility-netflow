<div align="center">

# volatility-netflow

**How much data each TCP connection moved, when, and for which process,<br>
recovered from a Linux memory image.**

[![CI](https://github.com/las7/volatility-netflow/actions/workflows/ci.yml/badge.svg)](https://github.com/las7/volatility-netflow/actions/workflows/ci.yml)
[![License: VSL 1.0](https://img.shields.io/badge/license-VSL%201.0-blue.svg)](LICENSE)
[![Volatility 3](https://img.shields.io/badge/Volatility%203-%E2%89%A5%202.11-informational.svg)](https://github.com/volatilityfoundation/volatility3)

[Quick start](#quick-start) •
[Reading the output](#reading-the-output) •
[Usage](#usage) •
[Limitations](#limitations) •
[Documentation](#documentation)

<img src="docs/demo.svg" alt="linux.netflow --scan and linux.procio run on a memory image of a staged intrusion" width="100%">

<i>A staged intrusion: a fake <code>rsyslogd</code> (PID 1521) and the
<code>rsync</code> it started, caught uploading. Some rows and columns are
left out.</i>

</div>

<br>

By default, Linux does not log how much data a connection carried. The kernel
does count it, but only in memory. This project adds two plugins to
[Volatility 3](https://github.com/volatilityfoundation/volatility3) that read
those counters from a memory image:

| Plugin | Shows |
|---|---|
| `linux.netflow` | Each TCP connection, open or closed, with its bytes, times and owner |
| `linux.procio` | How much each process read and wrote |

They work on images of x86 machines, 32- and 64-bit, with Linux 3.10 to 7.3. For
UDP and other sockets, use Volatility's own `linux.sockstat`.

## Quick start

You need Volatility 3 framework 2.11 or later (2.26 for `linux.procio`) and, as
for any Linux plugin, a symbol table for the image's exact kernel.

```sh
git clone https://github.com/las7/volatility-netflow.git
cd volatility-netflow
vol -p plugin -f /path/to/memory.img linux.netflow --scan --brief
```

There is nothing else to install.

If Volatility stops with "A translation layer requirement was not fulfilled", it
has no symbol table for that kernel. For many Ubuntu, Debian, Kali, AlmaLinux and
Rocky Linux kernels
[one option fetches it](docs/troubleshooting.md#a-translation-layer-requirement-was-not-fulfilled).

## Example

The connections in the image above, laid out in time. To try the plugins on it,
[download the image](https://github.com/las7/volatility-netflow/releases/tag/v4.11.0).

<img src="docs/timeline.svg" alt="Timeline of the staged intrusion: a control link held by the fake rsyslogd from 22:07:53, a first upload that ended at 22:08:44, a second upload by rsync that started then and was still sending at capture, and three short harmless health checks" width="100%">

The orange connections had already closed, so tools on the running machine no
longer list them. `--scan` finds what is left of them in memory.

The first upload's own byte count is gone. The process that sent it still shows
43 MB written in `linux.procio`: the 21.7 MB file it staged, and the same
21.7 MB sent with `sendfile()`.

## Reading the output

`linux.netflow` prints 34 columns, or with `--brief` the 14 to start with:
the addresses, the status, and these:

| Column | Tells you |
|---|---|
| Owners | The processes that hold the connection, as `PID/name/descriptor` |
| Cgroup, UID | The service or login session, and the user, it belongs to. For a closed connection, the nearest thing to an owner |
| Bytes Acked | How much the far end confirmed. The figure for "how much was sent" |
| Bytes Received | How much came in |
| Accepted | True if the far end opened the connection |
| Opened By | When it was opened. Only certain where Opened Exact is True |
| Last Activity | When it was last used. For a closed connection, when it ended |

`-` means a value is not known. It never means 0.

Status says what became of the connection. The five that matter most (the
[reference](docs/reference.md#status) has the others):

| Status | Meaning |
|---|---|
| `OPEN` | Held by a process |
| `TIMEWAIT` | Closed by this side, usually within the last minute; only a stub is left |
| `FREED` | Closed, and recovered from freed memory (`--scan`) |
| `UNOWNED` | Alive, but held by no process. Worth a look |
| `UNLINKED` | Alive, but missing from the kernel's tables, as when a rootkit hides it |

> [!IMPORTANT]
> Read the warnings too. They say what is missing from the image, whether the
> clock was changed, and what looks hidden.

The [cookbook](docs/cookbook.md) answers common questions with ready commands.
Before a value goes into a report, see
[what it proves](docs/citing.md).

## Usage

```sh
# Save every column, for a spreadsheet
vol -q -r csv -p plugin -f memory.img linux.netflow --scan > connections.csv

# How much each process read and wrote
vol -p plugin -f memory.img linux.procio

# Events for a timeline, closed connections included. Use the file this writes,
# volatility.body: the table it prints has wrong times (a bug in Volatility)
vol -p plugin -f memory.img timeliner --plugin-filter linux.netflow --create-bodyfile
```

| Option | Plugin | Effect |
|---|---|---|
| `--scan` | `linux.netflow` | Also search all of memory for closed connections (about 1 s per GiB on a laptop) |
| `--all` | `linux.netflow` | Also show listening sockets, sockets without a peer, and duplicate records |
| `--brief` | `linux.netflow` | Show only the columns to read first |
| `--pid N [N ...]` | both | Show only these processes. Hides closed connections, which no process holds |
| `--no-sockets` | `linux.procio` | Leave out the TCP columns (shown as `-`) |

### Compared with the built-in plugins

|  | `linux.sockstat` | `linux.sockscan` | `linux.netflow` |
|---|:---:|:---:|:---:|
| Addresses, ports and state | ✓ | ✓ | ✓ |
| UDP, Unix and other sockets | ✓ | ✓ | – |
| Byte and segment counts | – | – | ✓ |
| Connection times | – | – | ✓ |
| Which side opened the connection | – | – | ✓ |
| Live and closed told apart | – | – | ✓ |
| Owners without a file descriptor, such as io_uring rings | – | – | ✓ |
| Hidden connections flagged | – | – | ✓ |

## Limitations

- Only TCP is covered, and only counts and times, not packet contents.
- Received and acknowledged bytes are counted from Linux 4.1, and sent bytes
  from 4.19. Some vendor kernels have them earlier.
- A closed connection can be recovered until its memory is reused: hours on a
  quiet host, seconds on a busy one.
- Times follow the machine's clock. If it was changed before the capture, the
  plugin can often tell, and says so, but does not correct them.
- Someone with root can alter what memory shows. Counters reset with
  `TCP_REPAIR` are flagged in most cases, not all.
- No Volatility release up to 2.29 opens arm64 images. The plugins were tested on
  them with the code of an
  [open pull request](https://github.com/volatilityfoundation/volatility3/pull/1088).

## Testing

Test machines record what every connection really did before their memory is
captured. The plugins' output is then checked against that record.

| Tested on | Result |
|---|---|
| 20 kernels, 3.10 to 7.3 | 7,392 checks, none failing |
| 157 kernel builds, 2.6 to 7.3 | Structure layouts all read correctly |
| 1,710 damaged images | No crashes, no invented connections |
| 6 public images, such as the SSTIC 2020 and 13Cubed challenges | Every check agrees |
| 4 staged intrusions, investigated blind | 49 of 61 facts recovered |

The [test report](docs/test-report.md) has the full results and
[what was not tested](docs/test-report.md#17-what-has-not-been-tested).

## Documentation

| To | Read |
|---|---|
| Answer a question about an image | [Cookbook](docs/cookbook.md) |
| Get past an error or an odd result | [Troubleshooting](docs/troubleshooting.md) |
| Quote a value in a report | [Citing a finding](docs/citing.md) |
| Look up a column, status or warning | [Reference](docs/reference.md) |
| Learn how it works, with no Linux knowledge | [Explained from zero](docs/explained-from-zero.md) |
| Check a kernel fact, or change the code | [Kernel notes](docs/kernel-notes.md) |
| See what was tested | [Test report](docs/test-report.md) |
| Find related tools and research | [Prior work](docs/literature.md) |

## Contributing

[Bug reports](https://github.com/las7/volatility-netflow/issues/new/choose) are
welcome; the form asks for what is needed. See [CONTRIBUTING.md](CONTRIBUTING.md)
for code changes and [SECURITY.md](SECURITY.md) for security problems.

## License

[Volatility Software License 1.0](LICENSE), the same as Volatility 3.
