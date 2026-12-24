# NetFlow from RAM, explained from zero

This document explains what the two plugins do, why it works, and how far to
trust the answers. It assumes no Linux knowledge. Each term is defined where it
first appears, and there is a glossary at the end. Section numbers are stable,
so other documents refer to them.

Contents

1. The short version
2. Background: memory, kernel, connections
3. The record the kernel keeps for each connection
4. The numbers in that record
5. The clocks in that record
6. Finding the records in a memory image
7. What happens when a connection ends
8. Who did it: tying a connection to a program
9. Reading the output: worked examples
10. The second plugin: per-program read and write totals
11. Limits, and how the evidence can be destroyed
12. How we know it is right
13. Glossary

---

## 1. The short version

When a computer talks to another computer over the network, its operating
system keeps a running tally for that conversation: how many bytes went out,
how many came in, and when data last moved. Linux keeps this tally only in
memory. Nothing writes it to disk, and no log holds it unless someone set up
extra monitoring beforehand.

An investigator who has a copy of the machine's memory can therefore answer
questions that are otherwise unanswerable after the fact:

- How much data did this program send to that address?
- Did this machine open the connection, or did the other end?
- When did it open the connection, and when did it last send anything?
- Which connections ended shortly before the memory was captured, and how much
  did they carry?

```mermaid
flowchart LR
    A["Connections send<br>and receive data"] --> B["The kernel keeps<br>a tally of each"]
    B --> C["Someone copies<br>the memory"]
    C --> D["The plugins read<br>the tallies"]
    D --> E["Who, when,<br>and how much"]
```

`linux.netflow` reads the tallies out of a memory image for every TCP
connection it can find, including some that have already ended.
`linux.procio` reads a different tally the system keeps per program: total
bytes read and written, including by helper programs that have already exited.

"NetFlow" is the name network engineers use for records of the form *who
talked to whom, when, and how much*. Routers produce such records when
configured to. This tool recovers the same kind of record from a single
machine's memory, with one thing a router cannot know: which program on the
machine was responsible.

---

## 2. Background: memory, kernel, connections

### 2.1 Memory and memory images

A computer has two kinds of storage. The disk keeps files when the power is
off. Memory (RAM) is the working space: everything the machine is doing right
now lives there, and it is lost when the power goes.

A **memory image** (or memory dump) is a file containing a copy of all of RAM
at one moment. Investigators take one because RAM holds things the disk never
sees: running programs, passwords in use, and network state. A memory image of
a machine with 16 GB of RAM is a 16 GB file of raw bytes with no labels. The
work of memory forensics is knowing where things are in that file.

### 2.2 The kernel

The **kernel** is the core of the operating system. Ordinary programs
(a web server, a shell, a piece of malware) cannot touch the network card
or the disk themselves. They ask the kernel, and the kernel does it for them.
Because every network byte passes through the kernel, the kernel is the one
place that knows about all of them.

Linux is a kernel. Ubuntu, Debian, Red Hat and Android are complete systems
built around it. Kernel versions are numbered (4.19, 5.15, 6.8, ...) and the
internal layout of the kernel's data changes between versions. That matters
later.

### 2.3 Programs and processes

A **process** is a running program. Each has a number (the process ID, or
PID) and a short name. A process is started by another process, its *parent*.
When you type a command in a terminal, the terminal's shell is the parent of
the command.

### 2.4 Network connections

Machines on a network have **addresses** (for example `10.0.2.15`), and each
machine has numbered **ports** (0 to 65535) so that many conversations can run
at once. A web server traditionally waits on port 443; the program that calls
it picks an arbitrary free port on its own side.

**TCP** is the protocol most traffic uses (web, SSH, databases, most malware
command channels). A TCP **connection** is a two-way conversation between
exactly two endpoints. It is identified by four values: the two addresses and
the two ports. It has a clear life:

1. **Opening.** One side (the *client*) sends a request to connect. The other
   side (the *server*) answers, the client confirms. This three-message
   exchange is the *handshake*.
2. **Data.** Either side sends bytes. The receiver acknowledges what arrived,
   so the sender knows it got through. Every byte is numbered (a *sequence
   number*), and an acknowledgement says "I have everything up to number N".
3. **Closing.** A side that is finished sends a "finished" message (FIN). When
   both have, the connection is over. A side can also abort with a "reset"
   message (RST), which ends things immediately.

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    rect rgba(88, 166, 255, 0.12)
    Note over C,S: Opening
    C->>S: SYN (may I connect?)
    S->>C: SYN-ACK (yes)
    C->>S: ACK (confirmed)
    end
    rect rgba(63, 185, 80, 0.12)
    Note over C,S: Data
    C->>S: bytes 1 to 1000
    S->>C: I have everything up to 1000
    end
    rect rgba(210, 153, 34, 0.12)
    Note over C,S: Closing
    C->>S: FIN (I am finished)
    S->>C: FIN (so am I)
    C->>S: ACK
    end
```

Data travels in **segments**: chunks of typically up to about 1,400 bytes,
each with a small header. A 1 MB upload is several hundred segments.

### 2.5 Sockets and descriptors

When a program opens a connection, the kernel creates a **socket**: the
kernel's object for one end of that connection. The program does not get the
object itself. It gets a small number, a **file descriptor**, that stands for
it ("your connection is number 5"). The kernel keeps a table per process that
maps those numbers to objects. A child process inherits its parent's table, so
two processes can hold the same connection.

So there are three layers, and the plugin walks all of them:

```mermaid
flowchart LR
    subgraph P1["Process 3994 (nf-main)"]
        D5["descriptor 5"]
        D6["descriptor 6"]
    end
    subgraph P2["Its child, 3995"]
        E5["descriptor 5"]
    end
    D5 --> S1(["socket"])
    E5 --> S1
    D6 --> S2(["socket"])
    S1 --> R1["kernel's record of<br>connection A"]
    S2 --> R2["kernel's record of<br>connection B"]
```

---

## 3. The record the kernel keeps for each connection

For every TCP connection the kernel keeps one record, a block of about 2,300
bytes of memory (2,304 on the 6.8 kernel we measured). Think of it as a paper
form with a few hundred boxes: the two addresses, the two ports, the state of
the conversation, timers, and statistics. In the kernel's source code this
form is called `struct tcp_sock`.

The form is built in layers, each a longer version of the one before, all
starting at the same place in memory:

```
┌─────────────────────────────────────────────────────────────────────┐
│ sock_common   addresses, ports, state, which protocol, namespace    │  every kind of
├─────────────────────────────────────────────────────────────────────┤  network object
│ sock          owner (user id, cgroup), link to the program's side   │  starts like this
├─────────────────────────────────────────────────────────────────────┤
│ inet_sock     the local port as originally chosen                   │
├─────────────────────────────────────────────────────────────────────┤
│ inet_connection_sock   time data was last received                  │
├─────────────────────────────────────────────────────────────────────┤
│ tcp_sock      byte counters, segment counters, time of last send,   │
│               time of last activity, sequence numbers               │
└─────────────────────────────────────────────────────────────────────┘
```

Two smaller forms share the same first layer and matter later:

- a **request** record (about 300 bytes): a connection attempt that has been
  answered but not yet completed, and
- a **time-wait** record (about 260 bytes): a stub the kernel keeps for 60
  seconds after a connection closes, so that stray late packets are not
  mistaken for a new conversation. (The same stub also stands in for a
  connection this side has closed while the other side has not yet: its
  state is then FIN_WAIT2, and it is kept for as long as the
  `tcp_fin_timeout` setting says. From kernel 6.14 the stub notes the
  connection's last activity as it stood when the stub replaced it, which
  the plugin shows as its Last Activity: usually the moment this side's
  close was acknowledged.)

The kernel fills in these forms for its own purposes. It needs the counters to
decide how fast to send, and it shows them to administrators through a
standard command (`ss -ti`). Nobody put them there for investigators. That is
why they are trustworthy as evidence (ordinary programs cannot change them)
and also why nothing saves them.

---

## 4. The numbers in that record

The plugin reports these. Each is a running total since the connection opened.

| Column | The kernel's name | What it counts |
|---|---|---|
| Bytes Acked | `bytes_acked` | Bytes we sent that the other side has confirmed receiving |
| Bytes Sent | `bytes_sent` | Bytes we put on the wire, including repeats of lost data |
| Bytes Retrans | `bytes_retrans` | The repeats alone |
| Bytes Received | `bytes_received` | Bytes that arrived from the other side, in order |
| Segs Out / Segs In | `segs_out`, `segs_in` | Segments sent / received, of any kind |
| Data Segs Out / In | `data_segs_out`, `data_segs_in` | Segments that carried data |
| Unacked Bytes | from sequence numbers | Handed to the kernel by the program, not yet confirmed |
| Unread Bytes | from sequence numbers | Arrived, but the program has not read them yet |
| RTT ms | `srtt_us` (`srtt` before 3.15) | How long a message takes to reach the other side and be confirmed, averaged; empty until the kernel has timed one |

**Which number is "how much was uploaded"?** Bytes Acked. It is what the other
side confirmed it has. Bytes Sent is at least as large, because it counts
resends.

**Small print that matters when checking numbers by hand.** We confirmed each
of these against a live system (section 12):

- The handshake and the "finished" message each use up one sequence number, as
  if they were one byte. So on the side that *opened* the connection, Bytes
  Acked is one more than the data sent. After a normal close, both Bytes Acked
  and Bytes Received have gained one more. A connection that carried no data
  at all and closed normally shows 2 and 1, not 0 and 0.
- The same one counts in Unacked Bytes until the other side confirms it, and
  in Unread Bytes until the program reads the end: a connection the other
  side has closed shows 1 unread byte until the program notices. These two
  columns are the Send-Q and Recv-Q that `ss` shows.
- The counters are 64-bit, so they do not overflow in practice.
- They count TCP payload. If the program encrypts (TLS, SSH), they count the
  encrypted bytes, which is slightly more than the content.

**Which kernels have which numbers.** The counters were added to Linux over
time. On an older system the plugin shows the ones that exist and leaves the
others empty.

| Linux version | What exists |
|---|---|
| Before 4.1 | No byte counters. Times, addresses, state and owner only |
| 4.1 | Bytes Acked, Bytes Received |
| 4.2 | Segs In, Segs Out |
| 4.6 | Data Segs In, Data Segs Out |
| 4.13 | An exact "last activity" time |
| 4.19 and later | Everything, including Bytes Sent and Bytes Retrans |

Vendors copy features into older kernels. Red Hat's 4.18 kernel (RHEL 8) has
all of them, and its 3.10 kernel (RHEL and CentOS 7) has the byte and segment
counters. The plugin reads whatever the image's own kernel has, so this needs
no special handling.

---

## 5. The clocks in that record

The record also holds three "when did this last happen" stamps and, on newer
kernels, a fourth:

| Column | Meaning |
|---|---|
| Last Data Sent | Last time we sent a segment carrying data |
| Last Data Received | Last time a segment carrying data arrived |
| Last Ack Received | Last time the other side acknowledged anything |
| Last Activity | Last time the kernel did anything at all with this connection (before 4.13, which keeps no stamp for it: the newest of the three above, and none if one of them is unknown) |

For a connection that has ended, Last Activity is, to within a fraction of a
second, when it ended. (For a TIME_WAIT stub it can be later: a late packet
from the other side restarts the stub's minute, and Last Activity is then
when that packet came.)

Turning these into dates takes some care, because the kernel does not store
dates. It stores readings of its own internal clocks.

### 5.1 Ticks

The first three stamps are stored in **ticks** (the kernel calls them
*jiffies*). The kernel keeps a counter that goes up a fixed number of times
per second. That number, called **HZ**, is chosen when the kernel is built: it
is 1000 on current Ubuntu, 250 on Debian and on older or 32-bit Ubuntu, 100 on
some others. HZ is not stored anywhere in memory, so the plugin works it out:
the kernel also keeps a precise count of seconds since it started, and the
tick counter starts from a known value, so only one HZ fits both.

That starting value is deliberately odd. The counter starts five minutes
*before* the point where its lower half overflows, so that overflow bugs show
up five minutes after every boot instead of weeks later. All our tests run
past that five-minute mark on purpose.

### 5.2 From ticks to dates

The kernel has one structure (the *timekeeper*) that holds the current date
and time. The plugin reads "the date now" and "the tick count now" from the
same instant in the image. A stamp that is 5,000 ticks behind the current
count, at 1000 ticks per second, happened 5 seconds before the image was
taken.

```mermaid
flowchart LR
    S["Stamp in the record<br>tick 995,000"] --> D["5,000 ticks apart"]
    N["Kernel's tick count now<br>1,000,000"] --> D
    D -->|"1000 ticks a second"| A["5 seconds ago"]
    T["Kernel's date now<br>12:00:05"] --> R["12:00:00"]
    A --> R
```

### 5.3 The overflow problem, and how it is solved

The stamps hold only the lower 32 bits of the tick counter. At 1000 ticks per
second that range repeats every 49.7 days. A connection that has been idle for
60 days would look as if it was last used 10 days ago.

The fourth stamp fixes this where it exists (kernel 4.13 and later). It is 64
bits wide and never repeats, and it is always at least as recent as the other
three. So the plugin adds whole 49.7-day periods to a tick stamp until it is
no longer newer than the last-activity stamp. We tested this with connections
idle for up to 400 days. It cannot help with one direction that went quiet
more than a whole range before the connection's last activity (a connection
that only ever sends, for example): that stamp may be a whole range older
than it reads. The plugin warns on any machine up that long. When that stamp lies in a part of a freed socket
whose memory was reused, the other three are shown only if the machine has
been up for less than the whole range, so that only one reading is possible.

On kernels older than 4.13 there is no fourth stamp. The plugin then takes
the most recent time a stamp can stand for, allowing it to lie up to ten
minutes after the capture (an image copied from a running machine can hold
stamps newer than its clock). While the machine has been up for less than
the whole range less those ten minutes, that is the only one after start-up, so it is
right. On a machine that has been up for longer, a connection idle for 55
days reads as idle for 5 days, and nothing in the socket can tell them apart.
The plugin warns when the machine has been up that long.

Either way, a stamp cannot be older than the machine's start-up: the tick
counter starts at a fixed value then, so the plugin knows how many ticks
ago that was. A stamp that would be older is not one the kernel wrote, and
is shown as not available.

### 5.4 Which clock the fourth stamp uses

The last-activity stamp counts microseconds, but of which clock depends on the
kernel version:

- Since 4.20 it is the kernel's steady "time since start" clock, which the
  timekeeper converts to a date exactly.
- From 4.13 to 4.19 it is a different internal clock that drifts slowly from
  the first. After a month of running they can differ by seconds or minutes.
- Vendor kernels can be either.

The plugin does not guess. Every connection record carries both a tick stamp
and a last-activity stamp, and the kernel always refreshes the second whenever
it sets the first. So on any connection whose last event was a packet, the two
describe the same instant. The plugin compares them across all connections;
the value that several connections agree on is the exact offset between the
two clocks. On a real Debian 10 image (kernel 4.19) the two clocks were
already 17.8 milliseconds apart 36 seconds after boot, and the plugin found
and applied that. In simulation it recovered offsets up to 20 minutes to
within one tick.

### 5.5 "Established" times

The kernel does not store when a connection opened, at least not as a time.
From the stamps above the plugin gives two things (section 5.8 adds a third,
from a different source):

- **Established By.** The earliest of the three event stamps. The connection
  existed by then.
- **Established Exact.** True when that time is the actual opening time. This
  is the case when no data has moved in one direction (that direction's stamp
  was set once, at the handshake, and never touched again), or when the
  connection's *request* record is still in memory (section 7.4): that record
  holds the moment the handshake was answered. On a machine up for longer than
  the stamps' range (section 5.3), a time taken from a stamp is called exact
  only where an earlier reading would fall before the machine started, and a
  later one after any copy of the image could have ended (a day after it
  began; section 5.6).

### 5.6 Images taken from a running machine

Everything above assumes the image shows one instant. An image of a paused
virtual machine does. An image taken from inside a running machine does not:
copying memory takes seconds, and the machine keeps working meanwhile.

That matters here because "the date now" and "the tick count now" are two
separate values in two different places in memory. If the copying tool reads
one a third of a second after the other, every date computed from ticks is
off by a third of a second. We measured exactly that on test machines
captured while running: gaps of 0.07, 0.12 and 0.33 seconds.

The kernel offers a way around it. Each processor, whenever it goes idle,
writes down the current time and the current tick count next to each other,
in one small record. Those two belong together, however the image was taken.
Because ticks are all the same length, one such pair is enough to say when
every tick began. (Almost: a processor that goes idle just after a tick began
but before the kernel counted it pairs the time with the count before, and
a virtual machine can count a tick milliseconds late. The connection records
then show every tick dated one too late, and the plugin moves it back.) The
plugin uses these records instead of relying on the two separate values, and
tells you when it found a gap:

```
This image is not a single instant: the kernel's tick counter and wall clock
were captured 0.328 s apart. Times derived from tick stamps were corrected
using per-CPU tick records.
```

Where no processor was idle, the plugin falls back on the connection records
themselves (section 5.4), which works on kernel 4.20 and later.

A long copy has a second effect. "The date now" is read from one place in
the image, so it is the moment *that place* was copied, usually early. A
connection record copied a minute later can hold stamps that are a minute
newer than "now". Such a stamp is right, and the plugin has to take it at
face value instead of concluding that a stamp from the future must be
damaged, or must be a very old one that has gone round the counter (section
5.3). It measures how far the copy ran on, from the newest stamp on any
connection the kernel's own tables lead to, allows for exactly that much,
and tells you:

```
Copying this image went on for at least 646 s after the kernel's clock was
read: the newest connection activity is that much later. Each connection is
shown as it was when its own memory was copied, so rows are not all from the
same moment.
```

We found this on a public challenge image whose copy had taken 71 seconds:
rows of connections that were in use during the copy came out dated 49.7
days too early. Section 12.7 describes the test that now covers it.

### 5.7 A caution about clocks being changed

The plugin computes dates as "seconds before the capture, on the clock as it
stood at capture". If the machine's clock was corrected between an event and
the capture, the plugin's date for that event differs from what a log written
at the time says, by the size of the correction. We saw this in testing: a
test machine's time service moved the clock by 0.416 seconds between our
ground-truth recording and the capture, and every date moved with it. The
intervals between events are unaffected.

The same happens, on a larger scale, when a machine is **suspended** (a
laptop with its lid closed). The kernel's tick counter and its "time since
start" clock stand still while the machine sleeps; the calendar clock does
not. So "5,000 ticks before the capture" is 5 seconds of *being awake*
before the capture. Anything that happened before the machine slept is
dated too late, by the time it has slept since. The kernel keeps the total
time it has spent suspended, and the plugin prints it when it is not zero,
because it is the largest error this can cause:

```
This machine has been suspended for 41 s in total since it started. The
kernel's counters stand still during suspension, so whatever happened before
a suspension is dated later than it happened, by the time spent suspended
since then (at most 41 s). Times after the last resume are not affected.
```

Section 5.9 describes how the plugin notices a changed clock by itself.

### 5.8 The opening time: a clock hidden in the sequence number

There is one place where the kernel does write down, in effect, the calendar
time at which a connection was opened. It is not meant as a time stamp.

TCP numbers every byte it sends (section 2.4). Each end starts counting at a
number it picks itself, the **initial sequence number**. If that number were
predictable, a stranger could forge packets that fit into someone else's
connection, so it must not be. If it were purely random, a delayed packet
from an old connection between the same two programs could by bad luck fit
into a new one. The standard answer to both (RFC 6528) is the sum of two
parts:

- a secret scramble of the two addresses and the two ports. The same pair
  of programs always gets the same value; nobody without the secret can
  compute it;
- a clock, so that the number keeps moving forward from one connection to
  the next.

Linux uses its calendar clock for the second part, counted in steps of 64
billionths of a second. The secret is 16 random bytes that the kernel draws
once after it starts and keeps in its memory, which means they are in the
image. So the plugin can compute the scramble for every connection, subtract
it, and is left with the reading of the calendar clock at the moment the
number was picked: when the program asked to connect, on the side that
opened the connection, and when the first packet arrived, on the side that
accepted it.

```mermaid
flowchart LR
    R["Record: where the count<br>stands, less bytes counted"] --> N["Starting number"]
    K["Secret, from the image"] --> H["Scramble of the<br>addresses and ports"]
    N --> M(("minus"))
    H --> M
    M --> C["Clock reading within<br>a 274.878 s period"]
    C --> O["<b>Opened By</b>"]
```

Two details make this work. First, a connection record does not keep its
starting number, but it keeps where the count stands now and how many bytes
have been counted (section 4), and the difference is the start. That needs
kernel 4.1 or later. Second, the clock part is only 32 bits wide, so it
starts again from zero every 274.878 seconds. The number tells us *where
within such a four-and-a-half-minute period* the connection was opened, to
well under a millionth of a second, but not *which* period.

For the period the plugin uses what section 5.5 gives. Nothing a connection
records can be older than its own opening. So the opening is the latest
moment with the right position in the period that is not later than the
earliest thing the record holds. The two columns:

- **Opened By.** That moment. The connection was opened then, or a whole
  number of periods (274.878 s each) earlier.
- **Opened Exact.** True when "earlier" can be ruled out, which is the case
  when the earliest thing the record holds is the handshake itself, and the
  opening lies just before it. "Just before" is judged by the connection's
  own count of repeated packets: an opening packet that gets no answer is
  sent again after 1 second, then 2 more, then 4 more; with no repeats the
  handshake took under a second. It is also true for an attempt that never
  got an answer: the socket records when it first sent its opening packet,
  which it did just after choosing the number. (The machine's start-up is no help here: the sequence
  number holds the clock as it was set at the opening, start-up is known in
  the present setting, and a time service often sets the clock in the first
  minutes after boot.)

An example of why this is worth having. On a public challenge image an SSH
client program was holding a connection on which data had moved in both
directions, so the stamps only said "established by 23:38:20". The sequence
number says: opened at 23:34:51.728863, or 274.878 s earlier, or another
274.878 s earlier. The program itself was started at 23:30:16.813 (from the
process list). One period before 23:34:51.728863 is 23:30:16.851: the
program connected 38 milliseconds after it started.

Where the opening time contradicts the handshake time, the plugin gives none
and says so (next section). A few connections get their starting number some
other way than from the clock. The commonest, SYN cookies, the plugin
recognises (section 5.10). Another is a socket that was disconnected and
connected again: its numbers go on from before. The plugin recognises that
from kernel 6.6, and on any kernel for a socket that listened first or was
made by accepting (as above), and gives no opening time. The kernel notes list the others.

### 5.9 Two clocks that disagree: noticing that the clock was set

The opening time is a reading of the calendar clock *as it stood then*.
Every other time is a count from the capture backwards, in terms of the
calendar clock *as it stands now*. Normally these agree, and a connection
that carries no data (so its handshake stamp is untouched) shows it: its
opening lies a few thousandths of a second before its handshake.

If the calendar clock was set in between, or the machine slept, they
disagree, and by the same amount for every connection opened before the
change. The plugin looks for that. Three or more connections that are off by
the same amount are reported as a likely change of the clock, with its size
(a range, as far as a clock that repeats every 274.878 s can tell) and a
window it happened in:

```
The opening times of 12 connection(s) lie the same amount too long before
their handshakes. Most likely the wall clock was set after they were opened:
it has since been moved forward by between 97.004 and 100.004 s, or back by
between 174.874 and 177.874 s, or either plus a multiple of 274.878 s. The
change came after 2026-12-13T03:47:37.209090+00:00 and before
2026-12-13T03:47:44.288090+00:00. (Otherwise their sequence numbers continue
those of earlier connections on the same address pairs: ports reused at a
steady pace, each within a minute of a connection this side closed.) ...
No opening time is given for these connections, and the other times of
anything that old are in terms of the present setting, not of the clock as
it read then.
```

That is from a test (section 12.8) in which the clock was set forward by
100 seconds between two groups of connections. The size is a range because
each handshake took some time, up to a few seconds; the window runs from
the latest moment the last of the old connections can have been opened to
the handshake of the first one opened afterwards. After a suspension the
same warning adds "This matches the 41 s the machine spent suspended."

The bracketed sentence names the one other way to get the same pattern: a
client that reconnects from the same port within a minute of this machine
closing the previous connection on it continues that connection's numbers,
so its opening seems to lie the reconnection interval before its handshake.
A load test that cycles through its ports can do that for many connections
at once.

For those connections no opening time is printed, and you know that the
dates of anything that old are in terms of today's clock, not of the clock a
log file was written with.

We did not go looking for this. A public challenge image (section 12.5)
produced one connection whose opening lay 5.159 seconds before its handshake.
The same image holds the machine's own log lines: its time service had
synchronised the clock for the first time between that connection and the
capture.

### 5.10 SYN cookies: a server that was overwhelmed

A server normally remembers each half-finished connection (it has answered
the first packet and waits for the third) in a short queue. When that queue
is full, which is what a flood of fake connection requests does on purpose,
Linux stops remembering. It writes what it needs to know into the starting
number of its answer instead, scrambled with another secret, and checks it
when the third packet comes back. That number is called a **SYN cookie**. It
contains the minute it was made in, not a reading of the fine clock.

The plugin reads that secret from memory too, so it can test every accepted
connection: is its starting number a cookie? A number that is not a cookie
passes by chance about once in 16 million tries, and must also match the
packet size the connection actually uses. Where the handshake time is known
there are only one or two minutes to try. Where it is not, the plugin tries
up to 64 possible minutes (one every 256 minutes, the only ones the cookie
allows) and says how likely a coincidence was. For each one it finds it
prints

```
1 connection(s) were accepted from a SYN cookie: when the first packet of
each arrived, the listener's queue of half-open connections was full ...
By local port: 51899 (1). 127.0.0.1:51899 < 127.0.0.1:32944 in the minute
from 2026-12-12T02:10:18.848171+00:00
```

and gives that connection no opening time. Two uses:

- **Evidence of a flood.** A run of cookie connections on one port is a sign
  that someone was flooding it with connection requests, or that it was
  overloaded.
- **Avoiding a false alarm.** Before the plugin recognised cookies, such a
  connection looked like a clock change (section 5.9), because its starting
  number is no clock reading. That is how we found them: seven of our test
  machines showed one unexplained "contradiction" each. All seven were
  connections that a test program had made to a server whose queue length was
  zero, which on those kernels means every first connection gets a cookie.
  The cookie's minute contained the moment the other side opened the
  connection every time.

---

## 6. Finding the records in a memory image

```mermaid
flowchart LR
    I[("Memory image")]
    I --> A["Route one:<br>programs' descriptors"]
    I --> B["Route two:<br>the kernel's tables"]
    I --> C["Route three:<br>search all of memory"]
    A --> A1["OPEN, or UNLINKED if<br>missing from its table"]
    B --> B1["PENDING, ORPHAN,<br>KERNEL, UNOWNED,<br>TIMEWAIT, HALFOPEN"]
    C --> C1["FREED, COPY, or<br>UNLINKED if still in use"]
```

### 6.1 Knowing the layout

A memory image is unlabelled bytes. To read a form you must know where each
box is, and the boxes move between kernel versions (and between builds of the
same version). Volatility solves this with a **symbol file** for the exact
kernel that was running: a table that says, for every structure, which member
sits at which position, and where the kernel's fixed objects are. Symbol files
are generated from the debugging information that distributions publish for
their kernels.

The plugin never assumes a position. It asks the symbol file for each member
by name. If a member does not exist in this kernel, that column is empty, and
where a member has moved between versions the plugin knows both places. This
is how one plugin covers kernels from 2011 to today, 32-bit and 64-bit, Intel
and Arm (section 12).

Names can mislead, too. Kernels before 3.9 have a member called
`bytes_acked` that is something else entirely (a small working value of a
retired feature). The plugin accepts the name only when the member is the
64-bit total.

For safety, modern kernels load themselves at a random position at each boot.
Volatility works that position out before the plugin starts.

### 6.2 Route one: through the programs

The kernel has a list of all processes. For each, the plugin walks its
descriptor table (section 2.5). Every entry that is a network socket leads to
a connection record. This route says **who owns the connection**: PID, program
name, and descriptor number.

A program can also hand a connection to an *io_uring ring*, a kernel queue it
submits work through, and close its own descriptor. The ring's table of files
keeps the connection open, and the usual tools (`ss -p`, `lsof`) then name no
program for it. The ring is itself an open file of the program, so the plugin
reads its table too: `1234/server/7:3` means slot 3 of the ring at the
program's descriptor 7. A thread can also keep a ring registered with itself
and close the ring's descriptor; the plugin reads each thread's registered
rings, and `1234/server/r0:3` means slot 3 of the thread's registered ring 0.

A program can also send a connection's descriptor in a message over a *Unix
socket*, a channel between programs on the same machine, and close its own.
Until the message is read, the kernel keeps the connection in it. The plugin
reads the messages waiting at every Unix socket a program holds:
`1234/server/5<0` means the first file waiting at the program's descriptor 5.

Last, a program can *map* a connection into its memory (`mmap`, as it would
a file) and close its descriptor; the mapping keeps the connection open.
For each connection, the plugin looks at the list of mappings the kernel
keeps with it, and `1234/server/mem` means a mapping in that program's
memory.

A connection can also stay open with nothing holding it but something
waiting on it. A program can ask its io_uring ring to receive, send or
accept on a connection and then close the descriptor: the waiting request
keeps the connection open until it is done, and a waiting accept can go
on taking new connections for good. Or one thread can be waiting inside a
system call (`send`, `accept`) on the connection while another thread
closes the descriptor. For a connection nothing else holds, the plugin
reads the kernel's list of what waits on it: `1234/server/7~` means a
request waiting in the ring at descriptor 7, and `1234/server/~1240` means
thread 1240 of that program waiting in a system call.

Connections found this way are shown with status **OPEN** (unless they are
missing from the kernel's own table: section 6.3).

### 6.3 Route two: through the kernel's own table

Not every live connection is held by a program:

- A connection can be fully set up by the kernel and waiting for a server
  program to pick it up. Data can already have arrived. Status: **PENDING**.
- A program can close a connection (or be killed) while the kernel still has
  data to deliver or a closing exchange to finish. The kernel keeps working on
  it with no owner. Status: **ORPHAN**.
- The kernel itself opens connections for its own use: a network file
  system's connection to its server, for example. It marks a connection it
  makes for itself, and from kernel 4.11 the plugin reads that mark.
  Status: **KERNEL**.
- A connection can be alive with no descriptor in any process and no such
  mark. A program can put a descriptor into a message to another local
  program and close its own copy; until the message is collected, the
  connection belongs to nobody. Status: **UNOWNED**. (Before kernel 4.11 the
  kernel's own connections show as UNOWNED too.) The plugin finds owners
  through the kernel's list of processes and, where that misses one, its
  table of process IDs: a rootkit hides a process by taking it off the list,
  and the plugin names any it finds that way in a warning. One taken out of
  the table as well holds its connections unseen: they show as UNOWNED, and
  `linux.psscan` still finds the process.

The kernel finds the right connection for each arriving packet by looking in
one large table (the *established hash*), and the listener for the first
packet of a new connection in a second, smaller one (the *listening hash*).
The plugin walks both tables. Anything there that route one did not reach
falls into one of the four groups above; a listener the kernel opened for
itself, such as a network file server's, shows as KERNEL with `--all`. The
first table also holds the two small record types from section 3:
**TIMEWAIT** stubs of connections that closed within the last 60 seconds, and
**HALFOPEN** requests. Before kernel 4.4 a request waits instead in a small
queue of its listener's, which the plugin reads from every listener it found.

The two routes also check each other. A connection is in the first table
from the moment it starts connecting until it is closed, and a listener is
always in the second; `ss`, `netstat` and `/proc/net/tcp` list sockets from
those tables. One that a program holds (route one) but its table does not
has been taken out of it, which is how a rootkit hides a connection or a
listening port from those tools. Status: **UNLINKED**, with its owner and
counters as usual, and a warning names it. (In an image of a running
machine, a connection caught at the instant it entered or left its table
looks the same.)

### 6.4 Route three: searching all of memory

When a connection is completely finished, the kernel removes its record from
every table and marks the memory as free for reuse. Routes one and two can no
longer reach it. The bytes of the record are usually still there (section 7).

To find them, the plugin looks for a fingerprint. Every TCP record contains,
in a known box, the memory address of one particular kernel object: the
description of the TCP protocol itself (`tcp_prot`, or `tcpv6_prot` for IPv6).
That address is the same in every TCP record on the machine, it is an unusual
value (eight bytes long on a 64-bit machine), and closing a connection does
not erase it. The plugin
searches the whole image for it (this is the `--scan` option) and, at each
hit, checks whether a believable connection record surrounds it:

- the address family is IPv4 or IPv6,
- the state is one of the 13 valid TCP states,
- the socket type and protocol say "TCP stream",
- the box that records which pool the record was allocated from also holds
  the fingerprint (features such as kernel TLS swap the first box, never this
  one),
- the namespace pointer is a real kernel address.

Random memory does not pass. We fed the checks 39,000 blocks of random bytes
with the fingerprint planted in the right place and none was accepted.

Records found only this way, whose "users" count is zero, are shown as
**FREED**: connections that have ended. One whose count is not zero but which
is in no table is shown as **UNLINKED**. The same rule holds for TIMEWAIT stubs
and HALFOPEN requests. No undamaged test image had one. They appear when the
test deliberately breaks the chain of a kernel table that leads to a record.
On a real machine an UNLINKED row deserves a close look, since hiding a
connection from the kernel's tables is what a rootkit would do.

```mermaid
flowchart TD
    H["Fingerprint found"] --> B{"Does a believable<br>record surround it?"}
    B -->|no| X["Ignored"]
    B -->|yes| V{"Can its counters<br>belong together?"}
    V -->|no| Y["Dropped, and counted"]
    V -->|yes| K{"Is it a copy of<br>another record?"}
    K -->|yes| COPY
    K -->|no| U{"Is its users<br>count zero?"}
    U -->|yes| FREED
    U -->|no| UNLINKED
```

**Copies.** The search also turns up exact copies of connection records in
places where the kernel never keeps one. The usual cause is the capture
itself: a tool that writes the image to the machine's own disk leaves parts
of the image in memory, so later parts of the image contain earlier parts. In
our captures of running machines there were up to 1,200 such copies. Left alone they would look like live connections that are in none of
the kernel's tables, which is what a hidden connection looks like.

The plugin tells them apart in four ways. Real records sit at fixed
positions inside the allocator's blocks (section 7.2), and a copy almost
never does. (A few records are handed out by KFENCE, a memory-error
detector, from pages of its own: at the start of the page, or at its end
after a filler pattern it writes. A record there counts as placed too.) A
connection that is in the kernel's tables cannot have a second live record.
A program's connection is tied to the handle the program holds (the kernel's
"struct socket"), and that handle names exactly one record: a found record
naming a handle that names another record is a copy of that one, and so is
one naming a handle the kernel has already closed, since the kernel unties
every record from a handle before closing it (a copy made while the
connection was open, of a connection since ended). And two found records
that agree in every counter and time stamp are one record seen twice.
Copies get the status **COPY** and are hidden unless `--all` is given.

A found record can also be damaged: half of it overwritten, or a copy whose
two halves come from unrelated places. Its addresses may look right while its
counters are nonsense (in one test, a memory address appeared where a byte
count should be). The plugin drops any found record whose counters cannot
belong together, for example more bytes than its packets could have carried.

A freed record can also be **partly overwritten**. A TCP record is about half
the size of a page (the 4 KB unit in which the kernel hands out memory), so
most records sit across the line between two pages. When a block of slots is
given back, its pages can be handed out again one by one: the first page may
still hold the old record while the second already holds something else,
often zeros. If the plugin read on blindly it would report the zeros as the
connection's byte counts. So it checks each page's part of the record against
values every TCP record receives when it is created and keeps for its whole
life. For example, one box always holds the address of the kernel function
that sizes packets, and another is never zero. A part that fails these checks
belongs to something else. The plugin shows the values read from that part as
not available, and it warns how many records were affected. If that part held
the addresses or ports, the record is dropped altogether; so it is when the
part holding them has nothing to check it against, as at the very end of a
page. In testing this
happened to one closed connection out of about 2,000. Before the check, the
plugin reported that connection with every counter at 0.

The smaller records (a TIME_WAIT entry, a request) can sit across a page line
too, and they get the same check against what each of them always holds: a
TIME_WAIT entry's own state byte is always TIME_WAIT or FIN_WAIT2, and a
request always points at the kernel's request functions. A TIME_WAIT entry's
time also has to be one the kernel could have set: its one-minute timer is
started after the machine starts and no later than the capture. In the test captures,
copies of TIME_WAIT entries lying elsewhere in memory showed a time 50 days
before the machine started, or 19 days after the capture; those times are now
shown as not available.

Core Volatility already has a plugin that scans for socket objects
(`linux.sockscan`). It lists addresses and ports. It does not read the
counters or times, and it does not say which results are live and which are
remnants. Those are what this plugin adds.

---

## 7. What happens when a connection ends

This section explains why ended connections can be recovered at all, and for
how long.

### 7.1 The states

The State column shows where a connection is in its life. ESTABLISHED means
open and usable. FIN_WAIT1, FIN_WAIT2, CLOSE_WAIT, LAST_ACK and CLOSING are
stages of the closing exchange. TIME_WAIT is the 60-second stub. CLOSE means
finished.

```mermaid
stateDiagram-v2
    [*] --> SYN_SENT: this side connects
    [*] --> SYN_RECV: far side connects
    SYN_SENT --> ESTABLISHED
    SYN_RECV --> ESTABLISHED
    ESTABLISHED --> FIN_WAIT1: this side closes first
    FIN_WAIT1 --> FIN_WAIT2: far side confirms
    FIN_WAIT1 --> CLOSING: both close at once
    FIN_WAIT2 --> TIME_WAIT: far side closes
    CLOSING --> TIME_WAIT
    TIME_WAIT --> [*]: after 60 seconds
    ESTABLISHED --> CLOSE_WAIT: far side closes first
    CLOSE_WAIT --> LAST_ACK: this side closes
    LAST_ACK --> CLOSE
    CLOSE --> [*]
```

### 7.2 Where records live, and what "free" means

The kernel creates and destroys connection records constantly, so it does not
ask for memory one record at a time. It takes pages of memory in blocks of
eight (32 KB), cuts each block into equal slots (13 TCP records per block on
the kernel we measured), and hands slots out as needed. This is the **slab
allocator**. A block of slots is a *slab*.

Freeing a record means only that the slot is marked available. Nothing is
erased. The contents stay until the slot is given to a new connection, at
which point the kernel wipes it to zeros and starts a fresh form.

Some hardened systems are configured to erase memory the moment it is freed
(`init_on_free`). Even there, TCP records are an exception: the kernel's
networking code relies on being able to glance at a just-freed record safely,
so the allocator is told never to wipe this type on free. We read this in the
kernel source for versions 5.4, 6.8 and 7.3. No mainstream distribution we
checked turns `init_on_free` on by default in any case.

A closed connection can be recovered in both middle stages:

```mermaid
stateDiagram-v2
    state "Slot in use: a live connection" as Used
    state "Slot free: the old record is still there" as Free
    state "Block given back: the old record is still there" as Back
    state "Overwritten: gone" as Gone
    [*] --> Used: connection opens
    Used --> Free: connection ends
    Free --> Gone: a new connection takes the slot
    Free --> Back: every slot in the block is free
    Back --> Gone: something else takes the memory
```

### 7.3 What a finished record still contains

Closing a connection in the normal way clears almost nothing in the record:

| Kept | Cleared |
|---|---|
| Both addresses, the remote port | The local port in its usual box (a second copy survives, and the plugin uses it) |
| All byte and segment counters | The link to the owning program |
| All four time stamps | |
| The user id and the cgroup of the program that created it | |
| The network namespace | |

So a FREED row tells you: this machine talked to that address and port, sent
and received this much, finished at this time, and the connection was made
under this user and this service or container. It does not tell you the PID,
because the link to the process is gone.

### 7.4 The small records

Two other remnants help reconstruct history:

- **Time-wait stubs** list every connection this side closed first in the last
  60 seconds, with the closing time. They are live objects, found by route
  two, and need no scan.
- **Freed request records** exist for *incoming* connections (kernel 4.4 and
  later; an older kernel does not mark a request as one, so a freed one
  cannot be recognised). Each holds the
  time the server answered the handshake, to the microsecond, and the
  starting number it answered with. When a request and a connection record
  have the same addresses and ports and that number is the one the
  connection started from, the plugin joins them: the request gives the
  exact start, the connection record gives the end and the volume, and the
  two make one row. (Same addresses and ports alone are not enough: a
  client that reuses its port leaves a request from each earlier
  connection.)

### 7.5 Aborted connections

There is a second way to close. A program can ask for an immediate reset
instead of the polite closing exchange. Port scanners and some malware do
this, and it also happens when a server drops a connection it never picked
up. The kernel then runs a clean-up routine first, and that routine zeroes the
remote port and the counters (the byte counters since kernel 5.3, the segment
counters since 5.6).

What survives is still useful: the remote *address*, the local port, and the
time stamps. The plugin shows such a row with remote port 0 and zero counters.
Read it as "a connection to this address was aborted at about this time".

### 7.6 How long remnants last

This was measured, not assumed (section 12.4). The answer depends on what the
machine does next, not on the clock.

A freed slot is reused when a new connection needs one. Beyond that, when all
13 slots of a slab are free, the kernel may give the whole 32 KB block back to
the general memory pool, where anything can claim and erase it.

| Situation | What survived |
|---|---|
| 40 connections close among 600 that stay open, nothing else happens | 40, 40 and 39 of 40 in three runs |
| ... then 100 new connections come and go, one at a time | 34, 34, 38 of 40 |
| ... then 2,000 new connections, one at a time | 3, 0, 10 of 40 |
| ... then 2,000 new connections, 8 or more at a time | 0 of 40 |
| 400 connections close at once on a quiet machine, capture immediately | 375 of 400 |
| ... the same machine left alone for 1, 10 and 30 minutes | 335 of 400 each time |
| ... after 60 minutes | 179 of 400 |
| 400 close, then more than 400 new ones are open at the same time | 0 of 400 |

The rows where 400 connections close at once on a quiet machine, as a chart:

```mermaid
xychart-beta
    title "Recovered, of 400"
    x-axis ["at once", "1 min", "10 min", "30 min", "60 min"]
    y-axis "Recovered" 0 --> 400
    bar [375, 335, 335, 335, 179]
```

In plain terms: remnants are **recent history**. On a quiet machine (a
database server with pooled connections, a jump host, a workstation, an
appliance) they last for a long time, because few new connections arrive. On a
busy web server handling hundreds of new connections per second they are
overwritten within seconds. The counters of connections that are **still
open** are always there, whatever the load.

---

## 8. Who did it: tying a connection to a program

| Column | Where it comes from | Survives closing? |
|---|---|---|
| Owners | Descriptor tables: `PID/name/descriptor`, one entry per holder (`PID/name/R:S` for slot S of an io_uring ring at descriptor R, `rI:S` of registered ring I, `D<I` for the I-th file waiting at the Unix socket at descriptor D, `mem` for a mapping of its memory, `R~` for a request waiting in ring R, `~T` for thread T waiting in a system call) | No |
| UID | The user id recorded in the socket when it was created | Yes |
| Cgroup | The control group of the creating process | Yes, while that group still exists |
| NetNS | The network namespace the socket belongs to | Yes |

**Control groups** (cgroups) are how Linux groups processes for accounting.
On a modern system every service and every login session has its own, and so
does every container. The name is readable: `/system.slice/ssh.socket` is the
SSH service, `/user.slice/user-1000.slice/session-49.scope` is one login
session of user 1000, and a container runtime's groups carry the container's
id. For a FREED row this is the nearest thing to "which program": it names the
service or container even though the process link is gone.

If the group itself has been deleted since (the session ended, the container
was removed), the name can no longer be read and the column is empty. The
plugin checks the group's records in both directions before trusting a name,
because a deleted group's memory gets reused for unrelated things.

**Network namespaces** give a container its own private set of network
interfaces and ports. The number shown is the one `lsns` and
`/proc/<pid>/ns/net` show on a live system. The plugin reports the namespace
the *socket* belongs to. That can differ from the namespace of the process
holding it (a process can open a socket inside a container and step back
out), and the socket's is the one that says where the traffic went.

A **Multipath TCP** connection is a front object plus one or more ordinary TCP
connections doing the carrying. The plugin follows the link and credits the
carriers to the process that holds the front.

**Which end opened it.** Port numbers do not say which machine started a
connection. A program chooses its own port, so a reverse shell can connect
out from port 443 or 22 and look like a visitor to a web or SSH server; `ss`
and `netstat` show only the ports. The kernel records the answer in a way no
program can fake. When a machine *accepts* a connection, the new socket is
stamped with the network interface that the last packet of the handshake
arrived on, and with that packet's time-to-live (TTL: a hop count that each
router on the way lowers by one). A socket made any other way keeps empty
defaults, and the kernel refuses the settings that would fill them in on a
TCP socket. The **Accepted** column reads the stamp: True means the far end
opened the connection, False means this machine did. **Peer TTL** gives the
far end's TTL as it arrived: a little under 64 suggests a Linux or macOS
machine a few routers away, a little under 128 a Windows one. The far end
sets that number, so it is a hint, not proof.

```mermaid
flowchart LR
    A["Far end connects"] --> B["This machine accepts:<br>the kernel stamps the socket"] --> C["Accepted: True"]
    D["This machine connects"] --> E["No stamp, whatever<br>port it uses"] --> F["Accepted: False"]
```

One trick remains. A program can accept a connection, disconnect the socket,
and connect it somewhere else; the socket keeps its stamp. But a socket made
by accepting uses its listener's port, and connecting out gives it a port of
its own: the plugin sees that on any kernel, and shows such a connection's
Accepted as N/A with a warning. Only one variant escapes it before kernel
6.6 (from 6.6 the kernel counts disconnects): binding the socket to a port
the kernel picks before connecting out.

---

## 9. Reading the output: worked examples

These rows are from a test image (kernel 6.8). Columns are trimmed for width.

**An upload in progress**

```
Status Owners            Local            Remote          Sent     Acked    Received  Last Data Sent
OPEN   3994/nf-main/18   10.0.2.15:44256  10.0.2.2:9000   2097171  2097172  50000     08:23:19.639
```

Process 3994 has sent 2,097,171 bytes to 10.0.2.2 port 9000 and received
50,000. Acked is one more than Sent because this side opened the connection
(section 4). The last data left at 08:23:19.

**Data waiting that no program has collected**

```
Status   Owners  Local            Remote           State        Received
PENDING  -       127.0.0.1:41283  127.0.0.1:50818  ESTABLISHED  7777
```

The kernel accepted this connection and has received 7,777 bytes for it, and
no program has picked it up. A tool that only walks process tables does not
show this connection at all.

**A connection whose program is gone**

```
Status  Owners  Local            Remote           State      Sent    Acked
ORPHAN  -       127.0.0.1:41646  127.0.0.1:39759  FIN_WAIT1  229187  32742
```

The program closed this connection with data still queued. The kernel has
sent 229,187 bytes, of which the other side has confirmed 32,742.

**A connection that already ended**

```
Status Cgroup                    Local         Remote          Sent   Acked  Received  Last Activity
FREED  /system.slice/ssh.socket  10.0.2.15:22  10.0.2.2:60947  91743  91744  3343      08:15:13.092
```

An inbound SSH session from 10.0.2.2. It carried 91,743 bytes out and 3,343
in, and ended at 08:15:13, eight minutes before the capture. No process
exists for it any more, and it is in none of the kernel's tables.

**An aborted connection**

```
Status  Local            Remote       State  Sent  Acked  Last Data Sent  Last Activity
FREED   127.0.0.1:45707  127.0.0.1:0  CLOSE  0     0      08:18:12.529    08:23:13.735
```

Remote port 0 and zero counters mean the connection was reset by this side
(section 7.5). The remote address and the times are real.

**When a connection was opened**

```
Local            Remote           Acked     Received  Established By  Exact  Opened By        Exact
127.0.0.1:51432  127.0.0.1:34623  20971521  0         02:17:21.349    True   02:17:21.350569  True
::1:37782        ::1:38921        8081      4040      02:17:22.529    False  02:17:22.525670  False
```

The first connection uploaded 20 MB and received nothing, so its receive
stamp still holds the handshake: Established Exact is True. This kernel
counts ticks of 10 ms, so "02:17:21.349" means "in the 10 ms that start
then". The sequence number puts the opening at 02:17:21.350569, inside that
tick, and it is exact.

The second connection moved data both ways, so its stamps only say it
existed by 02:17:22.529. The sequence number says it was opened at
02:17:22.525670, or a whole number of 274.878-second periods earlier. The
machine had been running for six minutes, so one period earlier
(02:12:47.648) is also possible, and Exact is False. The test program's own
record says its connect() call returned at 02:17:22.530.

**How an analyst uses it**

| Question | Where to look |
|---|---|
| How much left this machine, and to where? | Sort by Bytes Acked. Group by remote address |
| Which program sent it? | Owners for open connections; Cgroup and UID for closed ones |
| Is this implant active or dormant? | Last Data Sent and Last Data Received on its connection |
| Was anything talking just before we captured? | TIMEWAIT and FREED rows, by Last Activity |
| When did the attacker's inbound session start? | Opened By where its Exact is true; otherwise Established By where its Exact is true, or a FREED request row |
| Was the clock changed, or the machine suspended, before the capture? | The warnings (sections 5.7 and 5.9) |
| Was a service flooded with connection requests? | The SYN cookie warning (section 5.10) |
| Is anything hidden? | PENDING, ORPHAN, KERNEL and UNOWNED rows have no descriptor by design, and an UNLINKED row is in none of the kernel's tables (one a program holds was taken out of them, as by a rootkit); check each (a KERNEL row should be one the machine's setup explains, such as a file system it mounts over the network) |
| Is part of the image missing? | Warnings that something "could not be read from the image" (section 11) |

---

## 10. The second plugin: per-program read and write totals

`linux.procio` reports what the file `/proc/<pid>/io` shows on a live system.

The kernel keeps a small ledger for each thread of each program:

| Column | Meaning |
|---|---|
| RChar / WChar | Bytes passed through the `read` and `write` family of requests, to anything: files, pipes, terminals, sockets |
| SysCR / SysCW | How many such requests were made |
| Read Bytes / Write Bytes | Bytes that actually had to come from or go to a disk |
| Cancelled Write Bytes | Bytes written and then discarded before reaching the disk (the file was deleted or truncated) |

**Inheritance is the useful part.** When a thread exits, its ledger is added
to its process. When a process exits and its parent collects it, its ledger is
added to the *parent's*. The plugin shows this inherited share separately
(the "Exited" columns). A shell that ran `tar` and `curl` an hour ago still
carries their totals, even though neither process exists any more. A web
server carries the totals of every helper it ran.

```mermaid
flowchart LR
    T["tar wrote 900 MB<br>and exited"] --> S["shell, still running<br><b>Exited WChar</b>: 940 MB"]
    C["curl wrote 40 MB<br>and exited"] --> S
```

**What it does not count.** Programs can send network data in two ways. The
`write` family is counted in WChar. The `send` family is not. We measured this
on every kernel in the test matrix: 3 MB moved with `send`/`recv` left all
four counters unchanged, and 2 MB moved with `write`/`read` on the same socket
appeared exactly. So WChar is a floor for network traffic, not a measure of
it. For that reason the plugin adds three columns computed from
`linux.netflow`: the number of TCP connections the process holds open and
their total bytes acknowledged and received. Kernels before 4.1 keep no byte
counts for connections, so there the totals are shown as not available (N/A),
never as zero: zero would claim the connections carried nothing.

Cancelled Write Bytes deserves a look during an investigation: a large value
means the program wrote a lot of data and then deleted it before it was saved,
which is what staging and wiping looks like.

**Zombies and other ended programs.** A program that has exited but whose
parent has not collected it yet (a "zombie") is listed, with Zombie set: its
totals are final, and they reach the parent's Exited columns only when the
parent collects it, so this row is the only place they show. `linux.pslist`
does not list zombies. Which number the kernel uses to mark a zombie
differs between versions (16 on 3.10, 32 on later kernels), so the plugin
reads it from the kernel's own list of state names, the one
`/proc/<pid>/status` uses. A program whose first thread has exited while
another thread still runs has not exited, and is listed as a live program
(`linux.pslist` leaves it out, and even `/proc/<pid>/fd` shows it holding
nothing; section 12.11). A program caught at the moment its parent collects
it is left out: its totals may already be in the parent's. Where part of a program's record is missing from
the image, its totals are shown as N/A rather than as a sum that leaves
something out, and a warning names the program (section 12.10).

---

## 11. Limits, and how the evidence can be destroyed

**Limits of the data**

- TCP only. UDP has no per-connection counters in the kernel.
- No content. These are counts and times, not the bytes that were sent.
- A FREED row has no PID.
- Counters are per connection. A program that opens a new connection per
  request spreads its traffic over many short-lived records.
- Kernels before 4.1 have no byte counters (section 4).
- Dates depend on the machine's clock at capture (section 5.6). A clock
  that was set, or a machine that slept, before the capture is reported but
  not corrected for (sections 5.7 and 5.9).
- The opening time needs kernel 4.1 or later, except for an attempt still
  waiting for an answer, and is not given for connections accepted from a
  SYN cookie.
- Remnants of closed connections are opportunistic (section 7.6).

**Limits of the image**

- An image taken from a running machine is not one instant: memory changes
  while it is being copied. The plugin corrects the effect on dates
  (section 5.6) and sets aside the copies this produces (section 6.4), and
  both were tested on five such images. A single record caught in the middle
  of an update can still be inconsistent, and the plugin cannot detect every
  such case.
- A symbol file for the exact kernel is required.
- Parts of an image can be missing: the tool that copied memory skipped
  some of it, or the file was cut short. Where a missing part holds
  something the plugins need (a program's list of open files, a
  connection record, a piece of the kernel's tables of connections and listeners, the
  kernel's clock), they say so in a warning and show what depends on it as
  N/A rather than guessing (section 12.10). A connection whose record is
  in the missing part cannot be listed at all.

**How an attacker can defeat it**

| Action | Effect | Privilege needed |
|---|---|---|
| Abort connections instead of closing them | Counters and remote port of the closed connection are wiped; address and times remain | None |
| Open many connections after the fact | Remnants are overwritten | None |
| Use UDP, or tunnel inside another process's connection | Traffic is counted elsewhere or not at all | None |
| Park the descriptor in an unreceived local message | The connection leaves every process's table. It is still found, with its counters, and credited to whoever holds the receiving socket | None |
| Map the connection into memory and close its descriptor | The connection leaves every process's table. It is still found, with its counters, and credited to the process whose memory maps it | None |
| Close the descriptor while an io_uring request or another thread waits on the connection (a receive, a send, an accept) | The connection or listening port leaves every process's table and `ss -p` names no program. It is still found, with its counters, and credited to the program whose request or thread waits on it | None |
| Close the descriptor while a thread waits in `poll()` or `select()` for something that never comes (urgent data), or while a Linux AIO poll request waits for it, with no thread at all | The connection leaves every process's table; what waits holds it. The plugin reads the wait and names the program: the thread, or `aio~` for the AIO request | None |
| Close the descriptor while a thread copies into the connection from an empty pipe (splice), or an io_uring worker thread does, so that nothing waits on the connection itself; whatever is written into the pipe later goes out on it | The connection leaves every process's table, and nothing waits on it. The plugin names the io_uring worker by the request it runs. It finds a thread by its kernel stack, which holds two of the connection's records, and credits the program with a `?` (one record alone can be left there by an earlier call); before Linux 6.5 such a thread's stack holds only one, and the connection shows with no owner | None, before 6.5 |
| Bury that request or thread under more than a thousand epoll watches on the connection, kept after their descriptors are closed | The plugin reads the whole list of what waits on a connection, so it still names the program; past about a million entries it stops and says so | None |
| Connect out from a port servers use (443, 22), or from a socket that listened first, so that the connection looks like a visitor's | `ss` and `netstat` show only ports, and cannot tell. Accepted shows False: only accepting stamps a socket, and no program can set the stamp | None |
| Accept a connection, disconnect the socket and connect it elsewhere | The socket keeps the stamp of accepting, but its port is no longer its listener's: the plugin shows Accepted as N/A, with a warning. Before 6.6, binding the socket to a port the kernel picks before connecting hides that, and the outbound connection shows Accepted True | None |
| Disconnect a socket and connect it again, so that its sequence numbers go on from before and its opening time is false | From 6.6, and on any kernel for a socket that listened first or was made by accepting, the plugin gives no opening time. Before 6.6 a socket that was connected first can show a wrong opening time, called exact only by a chance of about 1 in 90 | None |
| Rebuild the connection with TCP_REPAIR, as checkpoint/restore tools (CRIU) move one | Its counters start again at zero while the far side sees one unbroken connection. The plugin names it as rebuilt and gives no opening time; if the rebuild is timed to agree with its handshake and its repair queue is set back, it looks opened at the rebuild | Root (CAP_NET_ADMIN) |
| Take the connection or listening port out of the kernel's tables, as a rootkit does | `ss`, `netstat` and `/proc/net/tcp` no longer list it. The plugin still reaches it through the program that holds it, and shows it as UNLINKED with a warning | Kernel-level |
| Edit the records in kernel memory | Any value can be changed | Kernel-level (root plus a module or equivalent) |
| Reboot | Everything is gone | Root |

Without kernel-level access, the only way to lower a counter on a connection
that is still open is to rebuild it (TCP_REPAIR, which needs root), and the
plugin names a rebuilt connection unless the rebuild was timed and its trace
removed.

---

## 12. How we know it is right

Every statement above about what a number means was checked against a running
system, not taken from documentation.

### 12.1 Ground truth

A test program runs inside a virtual machine and creates connections of every
kind the plugin must handle: open ones, half-closed ones, one waiting to be
picked up, one orphaned, ones in a container's namespace, one shared by two
processes, one using kernel TLS, one using Multipath TCP, IPv4 and IPv6, and
about a hundred that are closed in different ways. Each carries a byte count
chosen to be unmistakable (11,111 one way and 2,222 the other, and so on).

Just before leaving each connection alone, the program asks the kernel for its
official statistics (the same ones `ss -ti` prints) and writes them down. Then
the virtual machine is frozen and its memory copied. The plugin runs on the
copy, and a checker compares every row with what was written down: counters
must match exactly, times to within 60 milliseconds, and owner, state,
namespace and cgroup exactly.

A second, independent check compares against the system's own `ss` listing of
every connection on the machine, and for the second plugin against
`/proc/<pid>/io` of every process.

```mermaid
sequenceDiagram
    participant W as Test program
    participant K as Kernel
    participant M as Memory image
    participant C as Checker
    W->>K: open, use and close connections
    W->>K: what are the official statistics?
    K->>W: bytes, times, state
    W->>C: written down as the truth
    K->>M: machine frozen, memory copied
    M->>C: what the plugin reads from the copy
    Note over C: every value compared
```

### 12.2 Kernels and machines

The full check passes on 20 systems with kernels from 3.10 (the Red Hat 7
kernel, first released in 2014) to 7.3: Ubuntu 14.04 to 26.10, Debian 10 to
13, CentOS 7 and AlmaLinux 8, 9 and 10, including two 32-bit systems and one
64-bit Arm system. In total more than 5,000 individual checks pass and none
fails. The plugin code is the same for all of them. The table is in `test-report.md`.

### 12.3 Layouts

Separately from running systems, the plugin's reading of the kernel's
structures is checked against 157 published symbol files (kernels 2.6.39 to
7.3; Ubuntu, Debian, Kali, AlmaLinux, Rocky, CentOS; generic, cloud and
realtime builds; 32-bit and 64-bit, and one Arm). For each, a test builds an
artificial connection record with known contents at that kernel's positions,
decodes it, and checks every value, then corrupts one member at a time and
checks that the record is rejected. All pass.

The checker itself is tested the same way: a stored, passing result is
deliberately corrupted in 52 different ways (a byte count off by one, a wrong
owner, a time shifted, a row missing) and the checker must object to each. It
does.

### 12.4 Images taken from running machines

Five test machines (kernels 3.10, 4.19, 6.1 and 6.8, and 6.8 on Arm) were
captured from the inside with AVML, a standard acquisition tool, while the
test connections were open. The same comparison with the ground truth is then
run on that image. All checks pass on all five. These runs are what exposed
the two problems described in sections 5.6 and 6.4, neither of which can
appear in an image of a paused machine.

### 12.5 Images we did not make

The Volatility project publishes a Linux memory image that it uses to test
its own code (Debian 7, kernel 3.2, captured in June 2014). It has no ground
truth, so the plugin is compared with what core Volatility plugins report for
the same image:

- The 30 open TCP sockets and their owners are the same as `linux.sockstat`
  lists.
- The one established connection is an SSH session. The shell history that
  core Volatility recovers from that session's shell shows the last command
  typed at 13:00:17. The plugin dates the connection's last data at
  13:00:17.76.
- Six closed connections are recovered, among them two file-sharing (SMB)
  connections from another machine that ended two and a half hours before the
  capture. This kernel has no byte counters, so those rows have times only.
- `linux.procio` shows a shell whose exited children wrote 354 MB. The image
  is 512 MB; that shell is very likely where the memory capture was run.

A second image comes from a public training exercise (the 13Cubed Linux
memory forensics challenge: an Ubuntu 22.04 desktop, kernel 6.5, 4 GB):

- The 13 open TCP sockets and their owners match `linux.sockstat`.
- The shell history shows the command `subl index.html` at 20:02:53. The
  plugin shows the editor's first connection established at 20:02:55.6.
- 137 closed connections are recovered with byte counts, user id and cgroup,
  reaching back 16 minutes. Every one belongs to the browser's cgroup or to
  the network manager.
- No connection is reported as hidden.

Four more public challenge images, run one at a time and deleted after:

- **FCSC 2020** (a French national challenge; Debian, kernel 5.4, 1.3 GB).
  The 39 open connections and their owners match `linux.sockstat`. The two
  published answers that concern the network are found in the plugin's
  output. 25 connections have an exact handshake time and an opening time;
  all 25 opening times lie just before their handshake (the middle value of
  the difference is below a tenth of a millisecond). The copy of this image
  took 71 seconds while the machine ran on; this is the image that showed the
  problem described in section 5.6, and its fix.
- **The Art of Memory Forensics, samples 2 and 6** (Debian 7, kernel 3.2,
  2014; published with answers). Sample 2: the listing of connections given
  in the book's answers is reproduced exactly (13 of 13), 76 closed
  connections are recovered reaching back more than three hours, and so are
  35 connection attempts that were still waiting for an answer, each resent
  between one and five times. Sample 6 (a machine with a
  rootkit that hides a network port): the two listening sockets match
  `linux.sockstat`, and one closed SSH session is recovered.
- **SSTIC 2020** (a French conference challenge; Debian 10, kernel 4.19).
  An SSH session, 22.4 MB received from 192.168.57.6 by user 1000, and a
  backup script that wrote 97.5 MB. The SSH connection's opening time lies
  5.159 s before its handshake time, which is how the plugin noticed that
  the clock had been set in between (section 5.9). The image's own system
  log confirms it: the time service synchronised the clock for the first
  time after that connection was opened. A second, independent measure from
  the kernel's log gives 5.171 s.

### 12.6 Persistence

The survival figures in section 7.6 come from repeated runs of the same test
program with a phase of new connections or other activity after the closes,
three runs per case.

### 12.7 Copies that take minutes

A test machine was made to keep 300 connections and, while its memory was
being copied, to send data on each of them once more, while the copying was
paused six times. So every connection exists in the image
in either its earlier or its later state, depending on whether it was copied
before or after its second exchange, and both states are recorded. The
plugin must show each in one of its two true states, with that state's
times. With the copy running on for 129 seconds past the kernel's clock
(kernel 6.8) and for 646 seconds (kernel 3.10), all 600 connection ends are
right. The plugin as it was before the fix described in section 5.6 got 762
and 1,286 of these checks wrong.

### 12.8 Clocks that were changed

A test machine opened six connections, then had its clock set forward 100
seconds, set back 40 seconds, left alone, or was suspended for 40 seconds,
then opened six more. In each case the plugin gave no
opening time for the first twelve connection ends and the exact one for the
last twelve, and it reported the change as 99.997 s forward, 40.005 s back,
nothing, and 40.996 s forward "which matches the 41 s the machine spent
suspended".

### 12.9 SYN cookies

A test machine was set to answer every connection request with a SYN cookie,
opened six IPv4 and six IPv6 connections (half of them with data both ways),
was set back to normal and opened twelve more. On
kernel 6.8 and on Red Hat's 3.10, which use two different scrambling
methods, the plugin named all twelve cookie connections, with the right
minute, and none of the others.

### 12.10 Memory missing from the image

One page (4,096 bytes) at a time was left out of a copy of a real capture:
the page holding a program's list of open files, the
page holding a connection record, the page holding the kernel's clock, the
page holding one of its network namespaces, the page holding one of a
program's threads, the page holding a program that had started five
others, the page holding the parts of a Multipath TCP connection, the page holding the
running thread of a program whose first thread had ended, the page holding
the end of a connection record that no program holds, the page just
after a program's local (non-network) socket, and (on two kernels) the page
just after a TIME_WAIT record that ends close before it.
Each time, the plugins named what they could not read and which programs
it concerns, and showed the values that depend on it as N/A; where what was
lost is a connection's owner, the warning says the connection may be shown
as UNOWNED, as it then is. Every other row was exactly as on the full
image. The same test on the
plugins as they were before this reporting was added shows the values
quietly wrong instead: a program with a missing list counted as holding
no connections, blank times with no reason given, the connections of a
namespace whose record was missing left out, a program's read and write
totals that left out two of its four threads, and the five programs that
the missing one had started left out too, their connections shown as
nobody's; the program whose running thread was missing marked as a
zombie holding no connections; the connection whose record ran into the
missing page left out with no word; the program whose local socket
ran up to it named as unreadable, though it holds no network connection;
and the TIME_WAIT record, all of which was in the image, left out and
counted as unreadable.

### 12.11 A program whose first thread has ended

A program's first thread can end while its other threads go on. The
kernel keeps that thread in the list of programs, marked as exited, until
the last one ends, and the record of the program's open files goes with it.
The test (on Ubuntu 24.04 and on CentOS 7, whose
older kernel keeps a program's threads in a list of a different kind) is
such a program holding a connection. On CentOS 7 even `ps` gets it wrong,
calling the running program "defunct". Both plugins list it, with its connection and the read and
write totals that `/proc` gave just before the copy. Before this was
handled, it was left out, as `linux.pslist` leaves it out, and its
connection was shown as nobody's. On two images taken from running
machines, a program that had really exited was found with a record that
another program had already taken over; the plugins tell the two cases apart by
looking for a thread of the same program that is still running.

### 12.12 Zombies

The test starts a child that writes and reads back 7,000
bytes and exits; its parent does not collect it. It ran on Ubuntu 24.04
(6.8) and on CentOS 7 (3.10), whose kernels mark a zombie with different
numbers. On both, `linux.procio` lists the zombie, marked as one, with the
final totals that `/proc/<pid>/io` gave for it; before this it was in no
row. This, and the tests of sections 12.11 and the shared descriptor
table, are checked against what each guest reported.

---

## 13. Glossary

| Term | Meaning |
|---|---|
| ACK | A message confirming receipt of data up to a given sequence number |
| cgroup | A named group of processes; one per service, login session or container |
| Descriptor | The small number a program uses to refer to an open file or socket |
| ehash | The kernel's table of live TCP connections, used to route arriving packets |
| FIN | The message a side sends when it has finished sending |
| Handshake | The three opening packets of a TCP connection (SYN, SYN-ACK, ACK) |
| HZ | How many times per second the kernel's tick counter advances |
| Initial sequence number | The number a side starts counting its bytes from; on Linux a scramble of the addresses plus a clock reading |
| ISF / symbol file | A description of one kernel build's data layouts, used by Volatility |
| Jiffies | The kernel's tick counter |
| Kernel | The core of the operating system; the only software that touches hardware |
| lhash | The kernel's table of listening TCP sockets, used to find the listener for a new connection |
| synq | A listener's queue of connection requests answered but not completed; where requests wait before kernel 4.4 |
| Memory image | A file holding a copy of all of a machine's RAM at one moment |
| N/A | Not available: the value could not be read or does not exist on this kernel. Never a stand-in for zero |
| Namespace | A private view of a resource; a network namespace is a private network stack |
| Page | The unit memory is handled in, 4,096 bytes on most machines; an image can lack some pages |
| PID | Process ID |
| PPID | The process ID of a program's parent: the program that started it |
| Process | A running program |
| RST | The message that aborts a connection |
| Segment | One TCP packet |
| Sequence number | The running number TCP gives every byte it sends |
| Slab | A block of memory cut into equal slots for one kind of record |
| Socket | The kernel's object for one end of a connection |
| Suspend | Putting a machine to sleep with its memory kept powered (a closed laptop) |
| SYN, SYN-ACK | The first and second packets of a connection: "let us talk", "agreed" |
| SYN cookie | A starting number in which an overloaded server stores what it would otherwise have to remember |
| `tcp_sock` | The kernel's name for its per-connection record |
| TIME_WAIT | The 60-second stub kept after a connection closes |
| UID | User ID |
| Volatility | The memory-analysis framework these plugins are written for |
| Wall clock | The calendar clock (date and time of day), as opposed to the kernel's counts since start-up |
| Zombie | A program that has exited but whose parent has not yet collected its exit status |
