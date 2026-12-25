# Troubleshooting

Find what you see:

- Volatility stops:
  ["A translation layer requirement was not fulfilled"](#a-translation-layer-requirement-was-not-fulfilled),
  ["invalid choice linux.netflow"](#invalid-choice-linuxnetflow),
  ["Unsatisfied requirement plugins.ProcIO.pslist"](#unsatisfied-requirement-pluginsprociopslist),
  [an arm64 image](#arm64-images)
- Rows are missing:
  [nothing is listed](#nothing-is-listed),
  [a connection I know of is missing](#a-connection-i-know-of-is-missing)
- Rows look wrong:
  [no row has an owner](#no-row-has-an-owner),
  [`-` in every byte column](#--in-every-byte-column),
  [remote port 0](#remote-port-0),
  [every connection is listed twice](#every-connection-is-listed-twice),
  [times do not match the logs](#times-do-not-match-the-logs)
- [A warning](#a-warning)
- [It is slow](#it-is-slow)

## "A translation layer requirement was not fulfilled"

Volatility could not make sense of the image. The usual reason is that it has
no symbol table for the image's kernel. Every Linux plugin then stops the same
way, not only these two.

1. Ask the image which kernel it holds:

   ```sh
   vol -f memory.img banners
   ```

   It prints a line that starts with `Linux version`. If it prints none, the
   file is cut short, compressed, or not an image of a Linux machine.

2. Get the symbol table for exactly that line. One for the same version but
   another build does not fit.

   - With internet access, let Volatility look for it in a
     [public collection](https://github.com/Abyss-W4tcher/volatility3-symbols)
     for Ubuntu, Debian, Kali, AlmaLinux and Rocky Linux on x86:

     ```sh
     vol -u https://github.com/Abyss-W4tcher/volatility3-symbols/raw/master/banners/banners.json \
         -p plugin -f memory.img linux.netflow
     ```

     The download tells GitHub which kernel you are looking at.

   - Without, find the line in the collection's
     [list](https://github.com/Abyss-W4tcher/volatility3-symbols/raw/master/banners/banners_plain.json)
     on another machine, download the file named there, put it in any folder,
     and add `-s FOLDER`. Do not unpack it.

   - If the collection does not have it, make one from the distribution's
     debug kernel. Volatility's documentation
     [says how](https://volatility3.readthedocs.io/en/latest/symbol-tables.html).

## "invalid choice linux.netflow"

Volatility did not load the plugin.

- `-p` must name the folder `plugin` of this repository, not `plugin/linux`.
  The path counts from the folder you are in. Volatility does not say so when
  the folder does not exist.
- `linux.netflow` needs Volatility 2.11 or later. The first line `vol` prints
  is its version. An older one leaves the plugin out, and says why with `-vv`.

## "Unsatisfied requirement plugins.ProcIO.pslist"

`linux.procio` needs Volatility 2.26 or later. `linux.netflow` runs from 2.11.

## arm64 images

The kernel's line from `banners` names `aarch64`. No Volatility release up to
2.29 opens such an image, with any plugin. An
[open pull request](https://github.com/volatilityfoundation/volatility3/pull/1088)
adds what is missing. These plugins were tested with that code added to
Volatility 2.29 by hand.

## Nothing is listed

- By default `linux.netflow` shows only connections that were still in the
  kernel's hands when the image was taken. Add `--scan` for the ones already
  closed, and `--all` for listening sockets.
- `--pid` also hides every connection that no process holds, which includes
  all closed ones.
- UDP and other sockets are not covered. Use Volatility's `linux.sockstat`.
- "Kernels this old are not supported": the plugin cannot read this kernel.

## A connection I know of is missing

It may have closed, and its memory may have been used again: within seconds on
a busy server, after hours on a quiet one. Nothing in the image then shows it.
The [test report](test-report.md#6-how-long-closed-connections-stay-recoverable)
has measurements.

It may also lie in a part of memory the image lacks. A
[warning](reference.md#warnings) then says that something "could not be read
from the image".

So a missing row does not show that there was no connection.

## No row has an owner

Closed connections (`FREED`, `TIMEWAIT`) never have one: no process holds them
any more. On most `FREED` rows, UID and Cgroup still say which user, and which
service or login session, the connection belonged to.

If open connections have none either, look for one of these warnings:

- "Connections could not be tied to processes": the symbol table lacks a
  symbol the plugin needs, which the message names. Use one made from the full
  debug kernel (`dwarf2json linux --elf vmlinux`).
- "Some processes could not be read from the image", "What N process(es) hold
  could not be read in full": parts of the image are missing. Status is then
  unsafe too: an `UNOWNED` or `ORPHAN` row may belong to one of those processes.

A single `UNOWNED` row among others that have owners is worth a look. The
[reference](reference.md#status) lists what leads to one.

## `-` in every byte column

The kernel does not count them. Received and acknowledged bytes are counted
from Linux 4.1, sent and retransmitted bytes from 4.19. Some vendor kernels
have them earlier, such as Red Hat's 3.10 and 4.18. Owners, addresses and most
times are still there.

`N/A` is different. It marks the small records the kernel keeps of a handshake
or of a connection just closed (`TIMEWAIT` and `HALFOPEN` rows, and any row in
state `NEW_SYN_RECV`). They hold no counts on any kernel.

## Remote port 0

This machine cut the connection off instead of closing it, or its attempt to
connect failed. The kernel then wipes the port and, from 5.3 on, the byte counts,
which show as `-`. The remote address and the times are real.

## Every connection is listed twice

Both ends are on this machine, as with `127.0.0.1`. Each end has a record of its
own, so there is a row for each, with the addresses swapped.

## Times do not match the logs

- All times are UTC. Logs are often in local time.
- They follow the machine's clock as it stood when the image was taken. If the
  clock had been set, or the machine had slept, a warning usually says so and by
  how much.
- The table that Volatility's `timeliner` prints gives rows the times of other
  rows (a bug seen in 2.28 and 2.29). Use the file `--create-bodyfile` writes.

## A warning

Each one changes how some rows are to be read, and says which. The reference
[explains them all](reference.md#warnings).

## It is slow

- After new symbol tables are added, the first run is slow: Volatility reads
  each new one once.
- `--scan` reads the whole image: about 1 second per GiB on a laptop.
- `linux.procio --no-sockets` leaves out the search for sockets.

## Something else

Open an [issue](https://github.com/las7/volatility-netflow/issues/new/choose).
The form asks for what is needed to look into it.
