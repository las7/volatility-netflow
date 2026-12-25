# Citing a finding

For an examiner who puts a row of `linux.netflow` or `linux.procio` in a
report: what to keep, what each value proves, what it does not, and which
warnings belong next to it.

## Keep what makes the result repeatable

```sh
git rev-parse HEAD                      # the exact version of the plugins
sha256sum memory.img SYMBOL_FILE
vol -q -r csv -p plugin -f memory.img linux.netflow --scan > connections.csv 2> connections.log
```

`connections.log` holds Volatility's version and every warning. Keep it with the
rows. Note also how the image was made: from a paused virtual machine, or from a
running one, and with which tool.

## What a value proves

| To say | Quote | It does not show |
|---|---|---|
| A process held this connection | Owners, on an `OPEN` row | That this process sent the data. A child inherits its parent's connections, and two processes can hold one. The name is the process's own choice. An owner marked `?` is likely, not certain |
| N bytes were sent | Bytes Acked, less 1 if this machine opened the connection, and less 1 more if it was closed in an orderly way | What they were. The count is of what went over TCP: with TLS or SSH, the encrypted bytes. Bytes Sent also counts data sent twice |
| N bytes were received | Bytes Received, less 1 if the far end has closed its side | That a program read them (see Unread Bytes) |
| A connection existed | Established By has a value | How it went on. A row without that time may be an attempt that got no answer |
| It was opened at T | Opened By, where Opened Exact is True | Where Opened Exact is False: it was opened at T, or a multiple of 274.878 seconds earlier (later, if the clock was set back since). Do not quote T alone |
| It existed by T | Established By | When it began, unless Established Exact is True |
| Data was last sent at T | Last Data Sent | When the first or most of the data was sent |
| It ended at T | Last Activity, on a `FREED` row | On a `TIMEWAIT` row the time can be later than the end. On a row in state `NEW_SYN_RECV` it is when the handshake was answered |
| This machine opened it | Accepted is False | Which program asked for it |
| The far end opened it | Accepted is True | Who the far end is. Before Linux 6.6 a program can, by one trick, make its own outbound connection look accepted ([how](reference.md#which-side-opened-it)) |
| A closed connection belonged to this service or user | Cgroup and UID, on a `FREED` row | Which process it was. No PID is left |
| Something hid this connection | `UNLINKED`, with the warning that names it | Who did it. In an image of a running machine it can also be a connection caught as it opened or closed |
| A process wrote N bytes | WChar in `linux.procio` | Where to. It counts files, pipes and sockets together, leaves out `send()`, and includes commands the process ran that have ended (the Exited columns show how much) |

The addresses are those this machine saw. Behind a proxy or address translation,
the far end is that device.

## What a missing row proves

Nothing. The record of a closed connection stays only until its memory is used
again. Write "the image holds no record of a connection to X", not "there was no
connection to X".

## Times

All times are UTC, by the machine's own clock as it was set when the image was
taken. State how far that clock was off, if you know. A warning says when the
plugin finds that the clock had been set. No warning does not prove that it was
not: the plugin can only tell from the connections in the image.

Times differ in how fine they are. Opened By is good to the microsecond. Last
Data Sent, Last Data Received, Last Ack Received and most values of Established
By are the start of a kernel tick, which lasts 1 to 10 milliseconds. So Established
By can read slightly earlier than Opened By on the same row. That is no error.

## Warnings to quote

Keep them all. Quote these if they came with the rows you cite:

| Warning | What to add to the finding |
|---|---|
| "Copying this image went on for at least N s" | The rows are not all from the same moment |
| "Nothing in this image ties the kernel's tick counter to its clock" | Most times share an unknown error, up to half a second in our measurements |
| "This machine has been suspended for N s in total" | Times before a sleep are too late, by at most N seconds |
| "The opening times of N connection(s) lie the same amount too long", "The opening time of N connection(s) contradicts" | The clock was probably set in between. Older times do not match logs written then |
| "The machine had been up for N days" | Some times can be weeks off, mostly too recent. The message says which |
| "N connection(s) were rebuilt with TCP_REPAIR" | Their counts start at the rebuild, so more may have been sent |
| "What N process(es) hold could not be read in full", "Some processes could not be read" | Owners can be incomplete, and a missing owner means nothing |
| "Some sockets found by --scan cannot be shown in full, or at all" | A value shown as `-` is lost, not zero |

The reference explains [every warning](reference.md#warnings).

## How reliable the values are

On 20 kernels from 3.10 to 7.3, the rows were compared with what the test machine
itself had recorded: 7,392 checks, none failing. Counts had to be equal and times
within 60 milliseconds. Images taken from running machines with AVML passed
another 1,960. The [test report](test-report.md) has the method, the
[kernels](test-report.md#4-kernel-matrix) and
[what was not tested](test-report.md#17-what-has-not-been-tested). Check whether
your kernel and your acquisition tool are among those covered.

Two limits matter in a dispute:

- Someone with control of the kernel can change any of these values, and the row
  need not show it. Without that, a program cannot lower the counts of
  an open connection, except by rebuilding it (`TCP_REPAIR`, which needs root).
  [What an attacker can do](explained-from-zero.md#11-limits-and-how-the-evidence-can-be-destroyed)
  lists the known ways.
- A record caught while it was changing, or damaged in the image, can hold a wrong
  value that the plugin does not notice.

So confirm the finding from a second source where there is one: Volatility's own
`linux.sockstat` for addresses, state and process, and firewall or router logs, or
the far end, for the amount and the time.

## An example

The first row of the picture in the [README](../README.md), as a finding:

> When the image was taken, process 1591, which gave its name as `rsync`, held an
> open TCP connection from 10.0.2.15 port 34148 to 10.0.2.2 port 55927. This machine
> had opened it at 22:08:44.887952 UTC on 20 December 2026, by its own clock. The
> far end had confirmed 1,261,568 bytes. The last data was sent at 22:11:18.473 UTC.
> What was sent is not known from this record.

| From | Value |
|---|---|
| Status, Owners | `OPEN`, `1591/rsync/4` |
| Accepted | False |
| Opened By, Opened Exact | 22:08:44.887952, True |
| Bytes Acked | 1,261,569, less 1 because this machine opened the connection |
| Last Data Sent | 22:11:18.473600 |
| Warnings | none |
