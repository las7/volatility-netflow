# Cookbook

Eight questions to ask a Linux memory image, and commands that answer them.
Every output below is real. It comes from memory images of test machines on
which scripts played the intruder. The image behind recipes 1, 2, 6 and 8 is on
the [release page](https://github.com/las7/volatility-netflow/releases/tag/v4.11.0).
The [reference](reference.md) explains every column, status and warning.

1. [How much data left this machine, where to, and which program sent it?](#1-how-much-data-left-this-machine-where-to-and-which-program-sent-it)
2. [What was connected before I got here?](#2-what-was-connected-before-i-got-here)
3. [Which side opened the connection?](#3-which-side-opened-the-connection)
4. [Is something hidden?](#4-is-something-hidden)
5. [Who holds a connection that `ss -p` names no process for?](#5-who-holds-a-connection-that-ss--p-names-no-process-for)
6. [What happened when?](#6-what-happened-when)
7. [Can I trust the times?](#7-can-i-trust-the-times)
8. [How do I get this into a spreadsheet, jq or a SIEM?](#8-how-do-i-get-this-into-a-spreadsheet-jq-or-a-siem)

## First, save the rows

Run the two plugins once, then ask the files:

```sh
vol -q -r json -p plugin -f memory.img linux.netflow --scan > flows.json 2> warnings.txt
vol -q -r json -p plugin -f memory.img linux.procio > procs.json
```

Read `warnings.txt` before anything else. It says what is missing from the
image and what looks wrong in it.

The recipes read these files with [jq](https://jqlang.org). In their output,
`-` is a value that is not known or does not apply. Times are in UTC.

## 1. How much data left this machine, where to, and which program sent it?

<!-- image: case-1 -->
```sh
jq -r '["Owners", "Remote", "Acked", "Received"],
  (map(select(."Bytes Acked" > 0)) | sort_by(-."Bytes Acked")[:5][]
   | [.Owners // "-", "\(."Remote Addr"):\(."Remote Port")", ."Bytes Acked", ."Bytes Received"])
  | @tsv' flows.json | column -ts$'\t'
```

```
Owners                        Remote              Acked    Received
1591/rsync/4                  10.0.2.2:55927      1261569  0
1521/rsyslogd/5,1591/rsync/5  10.0.2.2:55925      7497     3170
1776/sshd/4                   10.0.2.2:55971      3387     2831
-                             185.125.189.54:443  1160     5648
-                             185.125.190.49:443  804      12740
```

Bytes Acked is the figure to report: the far machine has confirmed receiving
that much. `rsync` has sent 1.26 MB. `rsyslogd` holds a second connection,
which `rsync` holds too because `rsyslogd` started it. The rows without an
owner have already closed.

A connection that closed can lose its count, so also ask how much each process
has written:

```sh
jq -r '["PID", "Name", "Written", "By exited children", "Acked, open connections"],
  (map(select(.PPID != 2)) | sort_by(-.WChar)[:4][]
   | [.PID, .COMM, .WChar, ."Exited WChar", ."TCP Bytes Acked"])
  | @tsv' procs.json | column -ts$'\t'
```

```
PID   Name      Written   By exited children  Acked, open connections
1     systemd   45454907  43531336            0
1521  rsyslogd  43473525  0                   7497
851   rsyslogd  184828    0                   0
972   sshd      135411    97792               0
```

PID 1521 wrote 43 MB itself, while its open connections carried 7 KB. Those 43 MB
went to files, or over connections since closed: recipe 2 finds one. The figure
for PID 1 is mostly that of its finished children. (`PPID != 2` leaves out
kernel threads.)

What this does not prove: Written is a lead, not an amount sent. It counts files
as well as connections, and leaves out what went through `send()`: for `rsync`
it is 0. Nor is a name proof, since a process picks its own: the real `rsyslogd`
here is PID 851.

## 2. What was connected before I got here?

<!-- image: case-1 -->
```sh
jq -r '["Last activity", "Port", "Remote", "State", "Acked", "Received", "UID", "Cgroup"],
  (map(select(.Status == "FREED" or .Status == "TIMEWAIT") | select(."Remote Port" > 0))
   | sort_by(."Last Activity")[]
   | [(."Last Activity" // "-")[:19], ."Local Port", "\(."Remote Addr"):\(."Remote Port")", .State,
      ."Bytes Acked" // "-", ."Bytes Received" // "-", .UID // "-", (.Cgroup // "-" | split("/")[-1])])
  | @tsv' flows.json | column -ts$'\t'
```

```
Last activity        Port   Remote               State         Acked  Received  UID  Cgroup
2026-12-20T22:07:34  22     10.0.2.2:55913       NEW_SYN_RECV  -      -         -    -
2026-12-20T22:07:36  22     10.0.2.2:55919       NEW_SYN_RECV  -      -         -    -
2026-12-20T22:07:36  33666  185.125.189.54:443   CLOSE         1160   5648      106  pollinate.service
2026-12-20T22:07:42  45808  185.125.190.107:443  CLOSE         804    4972      0    snapd.service
2026-12-20T22:07:46  43024  185.125.190.49:443   CLOSE         804    12740     0    session-1.scope
2026-12-20T22:07:50  22     10.0.2.2:55929       NEW_SYN_RECV  -      -         -    -
2026-12-20T22:07:51  22     10.0.2.2:55932       NEW_SYN_RECV  -      -         -    -
2026-12-20T22:08:44  54602  10.0.2.2:55926       TIME_WAIT     -      -         -    -
2026-12-20T22:09:23  41682  10.0.2.2:55928       CLOSE         85     60        0    session-6.scope
2026-12-20T22:09:53  32964  10.0.2.2:55928       CLOSE         85     60        0    session-6.scope
2026-12-20T22:10:54  51958  10.0.2.2:55928       CLOSE         85     60        0    session-6.scope
```

These connections have closed. The State says what is left of each:

- `CLOSE`: the full record. Last activity is when it ended.
- `TIME_WAIT`: a stub, kept by the side that closed first. It has no byte
  count and no owner. This one, to port 55926, was the upload that recipe 1
  misses; recipe 6 shows what happened around it.
- `NEW_SYN_RECV`: the record of a handshake. Someone connected to port 22 at
  that moment.

No process holds a closed connection, but its cgroup still names the service,
login session or container that made it. `session-6.scope` is login session 6.

What this does not prove: that the list is complete. A record lasts until its
memory is used again, which takes hours on a quiet machine and seconds on a
busy one.

## 3. Which side opened the connection?

<!-- image: case-3 -->
```sh
jq -r '["Owners", "UID", "Local", "Remote", "Accepted", "Peer TTL"],
  (.[] | select(.Status == "OPEN")
   | [.Owners, .UID, "\(."Local Addr"):\(."Local Port")", "\(."Remote Addr"):\(."Remote Port")",
      .Accepted, ."Peer TTL" // "-"])
  | @tsv' flows.json | column -ts$'\t'
```

```
Owners                                  UID  Local            Remote          Accepted  Peer TTL
1596/updatedb/6                         0    10.0.2.15:50454  10.0.2.2:56275  false     -
1525/systemd-resolve/4,1596/updatedb/4  0    10.0.2.15:8443   10.0.2.2:56284  true      64
1525/systemd-resolve/5,1596/updatedb/5  0    10.0.2.15:54942  10.0.2.2:56273  false     -
1783/sshd/4                             0    10.0.2.15:22     10.0.2.2:56319  true      64
```

Accepted is `true` where the far end opened the connection and `false` where
this machine did, whatever the port numbers. Here someone connected in, on port
8443, to a program that calls itself `systemd-resolve` but runs as root (the
real one has a user of its own). That program also opened a connection out, to
port 56273.

What this does not prove: who the far end is. The address can be a proxy's.
Peer TTL is a hint at its system (Linux and macOS start at 64, Windows at 128,
and each router takes off one), but the far end chooses it.

## 4. Is something hidden?

A connection:

<!-- image: unlink-6.8 -->
```sh
grep 'missing from' warnings.txt | fold -s -w 90
jq -r '.[] | select(.Status == "UNLINKED")
  | [.Status, .Owners, "\(."Local Addr"):\(."Local Port")", "\(."Remote Addr"):\(."Remote Port")", ."Bytes Acked"]
  | @tsv' flows.json | column -ts$'\t'
```

```
WARNING  volatility3.plugins.linux.netflow: 2 socket(s) that processes hold are missing
from the kernel's table of connections or of listeners: 0.0.0.0:47013 > 0.0.0.0:0
(LISTEN); 10.0.2.15:44978 > 10.0.2.2:57106 (ESTABLISHED). They are shown as UNLINKED; ss
and netstat do not list them. A rootkit can hide a socket so, but an image copied from a
running machine can also catch one entering or leaving its table. Owners names the
processes to check.
UNLINKED  1586/python3/4  10.0.2.15:44978  10.0.2.2:57106  123458
UNLINKED  1586/python3/3  0.0.0.0:47013    0.0.0.0:0       0
```

`UNLINKED` with an owner means that a process holds the socket and the kernel's
own table does not list it. The test took both sockets out of the tables, as a
rootkit does. `ss` on that machine showed them before and not after.

A process:

<!-- image: dkom-noble -->
```sh
grep 1534 warnings.txt | fold -s -w 90
jq -r '.[] | select(.Owners // "" | test("(^|,)1534/"))
  | [.Status, .Owners, "\(."Remote Addr"):\(."Remote Port")", ."Bytes Acked"] | @tsv' flows.json
```

```
WARNING  volatility3.plugins.linux.netflow: 1 process(es) are in the kernel's table of
process IDs but not in its list of processes (PID 1534). They are shown like any other,
but linux.pslist does not list them. A rootkit can hide a process so, but an image copied
from a running machine can also catch one starting or ending.
OPEN	1534/python3/3	127.0.0.1:4321	1001
```

The test took PID 1534 off the kernel's list of processes. On this image
`linux.pslist --pid 1534` finds nothing, while `linux.netflow` finds the process
and what it sent.

What this does not prove: that a machine without such warnings is clean. A
rootkit can leave the tables alone and change what `ss` prints. The connections
it hides then show here as ordinary `OPEN` rows. If you have the output of `ss`
from the running machine, compare the two. `linux.malware.check_afinfo` and
`linux.malware.check_syscall` look for such changes.

## 5. Who holds a connection that `ss -p` names no process for?

<!-- image: held3-noble -->
```sh
jq -r '["Owners", "Local", "Remote", "Acked", "Received"],
  (.[] | select(.Owners and (.Owners | test("/[0-9]+(,|$)") | not))
   | [.Owners, "\(."Local Addr"):\(."Local Port")", "\(."Remote Addr"):\(."Remote Port")",
      ."Bytes Acked", ."Bytes Received"])
  | @tsv' flows.json | column -ts$'\t'
```

```
Owners               Local            Remote           Acked   Received
2128/python3/~2132   127.0.0.1:55226  127.0.0.1:47310  120441  1100
2128/python3/32~     127.0.0.1:55212  127.0.0.1:47310  119441  1000
2128/python3/32~     127.0.0.1:55208  127.0.0.1:47310  9001    900
2128/python3/mem     127.0.0.1:55192  127.0.0.1:47310  8001    800
2128/python3/29<1<0  127.0.0.1:55176  127.0.0.1:47310  6001    600
2128/python3/30<0    127.0.0.1:55168  127.0.0.1:47310  5001    500
2128/python3/29<0    127.0.0.1:55160  127.0.0.1:47310  4001    400
2128/python3/r0:2    127.0.0.1:55154  127.0.0.1:47310  3001    300
2128/python3/27:599  127.0.0.1:55142  127.0.0.1:47310  2001    200
2128/python3/27:1    127.0.0.1:55130  127.0.0.1:47310  1001    100
```

An owner is `PID/name/place`. The place is usually a descriptor number, and `ss -p`
looks nowhere else: on the running machine it listed all ten of these with no
process.

`27:599` is slot 599 of the io_uring ring at descriptor 27. `29<0` is a
connection waiting in a message at the Unix socket at descriptor 29. `mem` is a
memory mapping, `32~` a request waiting in a ring, and `~2132` a system call
that thread 2132 is waiting in. The reference has
[the full list](reference.md#owner-notation).

What this does not prove: that anyone meant to hide them. Programs that use
io_uring for speed look the same.

## 6. What happened when?

<!-- image: case-1 -->
```sh
{ jq -r '.[] | select(."Remote Port" > 0) | . as $c
    | ("Opened By", "Last Activity") as $event | select($c[$event])
    | [$c[$event][:23], $event, "\(."Local Port") > \(."Remote Addr"):\(."Remote Port")", .Owners // .State]
    | @tsv' flows.json
  jq -r '.[] | [."Start Time"[:23], "Process started", .COMM, .PID] | @tsv' procs.json
} | sort | grep -A 9 T22:07:52 | column -ts$'\t'
```

```
2026-12-20T22:07:52.425  Process started  sudo                    1519
2026-12-20T22:07:52.506  Process started  rsyslogd                1521
2026-12-20T22:07:53.169  Opened By        60032 > 10.0.2.2:55925  1521/rsyslogd/5,1591/rsync/5
2026-12-20T22:07:53.383  Process started  sudo                    1582
2026-12-20T22:07:53.459  Process started  sh                      1583
2026-12-20T22:08:44.860  Last Activity    54602 > 10.0.2.2:55926  TIME_WAIT
2026-12-20T22:08:44.874  Process started  rsync                   1591
2026-12-20T22:08:44.887  Opened By        34148 > 10.0.2.2:55927  1591/rsync/4
2026-12-20T22:09:23.779  Opened By        41682 > 10.0.2.2:55928  CLOSE
2026-12-20T22:09:23.781  Last Activity    41682 > 10.0.2.2:55928  CLOSE
2026-12-20T22:09:53.850  Opened By        32964 > 10.0.2.2:55928  CLOSE
```

This merges the connections, closed ones included, with the start of each
process. The fake `rsyslogd` starts and calls out within a second. At 22:08:44
the first upload ends, and within 30 ms `rsync` starts and opens the second.
`grep` picks the stretch to show; leave it out to see everything.

What this does not prove: when a connection was opened, from Opened By alone.
Unless Opened Exact is true, it can also be a whole number of 274.878 s periods
earlier. The start of the process helps to settle it: `rsyslogd` started less than
a second before the connection at 22:07:53.

For mactime, Plaso and other timeline tools, write a body file:

```sh
vol -q -p plugin -f memory.img timeliner --plugin-filter linux.netflow --create-bodyfile > /dev/null
```

This writes `volatility.body`, closed connections included. Do not use the table
that `timeliner` prints: a bug in Volatility 2.28 and 2.29 gives its rows wrong
times.

## 7. Can I trust the times?

Ask the warnings:

<!-- image: step-set-noble -->
```sh
grep 'clock was set' warnings.txt | sed 's/ (Ports reused.*//' | fold -s -w 90
jq -r '["Local port", "Established By", "Opened By"],
  (map(select(.Status == "OPEN" and .Accepted == false)) | sort_by(."Established By")[3:9][]
   | [."Local Port", ."Established By"[:23], (."Opened By" // "-")[:23]])
  | @tsv' flows.json | column -ts$'\t'
```

```
WARNING  volatility3.plugins.linux.netflow: The opening times of 14 connection(s) lie the
same amount too long before their handshakes or first packets. No opening time is given
for them. Most likely the wall clock was set after they were opened: moved forward by
between 96.861 and 100.004 s, or back by between 174.874 and 178.017 s, or either plus a
multiple of 274.878 s. The change came after 2026-12-13T03:47:37.066232+00:00 and before
2026-12-13T03:47:44.288090+00:00. Other times from before it are by the clock as now set:
allow for that when matching them to logs.
Local port  Established By           Opened By
34692       2026-12-13T03:47:40.062  -
34702       2026-12-13T03:47:40.153  -
34714       2026-12-13T03:47:40.216  -
34716       2026-12-13T03:47:44.281  2026-12-13T03:47:44.282
34730       2026-12-13T03:47:44.334  2026-12-13T03:47:44.337
34746       2026-12-13T03:47:44.393  2026-12-13T03:47:44.394
```

The test set this machine's clock forward by 100 s between the third and the
fourth of these connections. The plugin dates everything by the clock's setting
at the capture, so times from before the change differ from the machine's logs:
the test's own log has the first of these connections at 03:46:00, not 03:47:40.
To compare the two, take the change off the plugin's time. Here the connections
from before it are the ones with no Opened By.

A laptop or virtual machine that was suspended has the same trouble:

<!-- image: step-suspend-noble -->
```sh
grep 'been suspended' warnings.txt | fold -s -w 90
```

```
WARNING  volatility3.plugins.linux.netflow: This machine has been suspended for 41 s in
total since it started. Whatever happened before a suspension is dated later than it
happened, by at most that much. Times after the last resume are not affected.
```

What this does not prove: that a clock without a warning was never changed. The
plugin can only tell while connections from before the change are still in
memory. Nor does it say who changed it: a time service does so too.

## 8. How do I get this into a spreadsheet, jq or a SIEM?

A spreadsheet reads CSV:

<!-- image: case-1 -->
```sh
vol -q -r csv -p plugin -f memory.img linux.netflow --scan > flows.csv
```

Missing values are `-` or `N/A` there, not empty cells.

A SIEM wants one flat JSON object on each line, and field names without spaces.
`web01` is the name you give the machine:

```sh
jq -c --arg host web01 '.[] | del(.__children) | with_entries(select(.value != null))
  | with_entries(.key |= (ascii_downcase | gsub(" "; "_"))) | {host: $host} + .' flows.json > flows.jsonl
head -1 flows.jsonl | jq '{host, status, owners, remote_addr, remote_port, bytes_acked, last_activity}'
```

```json
{
  "host": "web01",
  "status": "OPEN",
  "owners": "1591/rsync/4",
  "remote_addr": "10.0.2.2",
  "remote_port": 55927,
  "bytes_acked": 1261569,
  "last_activity": "2026-12-20T22:11:18.474342+00:00"
}
```

Volatility nests rows in `__children`. For these two plugins it is always empty.
For one that nests, such as `linux.pstree`, start with
`.[] | recurse(.__children[])` instead of `.[]`.

jq also adds up. Connections and bytes for each remote address:

```sh
jq -r 'map(select(."Bytes Acked" > 0)) | group_by(."Remote Addr")
  | map([.[0]."Remote Addr", length, (map(."Bytes Acked") | add)]) | sort_by(-.[2])[] | @tsv' flows.json
```

```
10.0.2.2	6	1272708
185.125.189.54	1	1160
185.125.190.107	1	804
185.125.190.49	1	804
```

Without jq, `--brief` leaves the columns to read first, and Volatility's own
`--filters` picks rows. This is what `rsync` holds:

```sh
vol -q -r pretty --filters Owners,rsync -p plugin -f memory.img linux.netflow --brief
```

```
Volatility 3 Framework 2.29.0
  | Status |                       Owners | UID |                                      Cgroup | Local Addr | Local Port | Remote Addr | Remote Port | Accepted | Bytes Acked | Bytes Received |                  Last Activity |                      Opened By | Opened Exact
* |   OPEN |                 1591/rsync/4 |   0 | /user.slice/user-1000.slice/session-5.scope |  10.0.2.15 |      34148 |    10.0.2.2 |       55927 |    False |     1261569 |              0 | 2026-12-20 22:11:18.474342 UTC | 2026-12-20 22:08:44.887952 UTC |         True
* |   OPEN | 1521/rsyslogd/5,1591/rsync/5 |   0 | /user.slice/user-1000.slice/session-5.scope |  10.0.2.15 |      60032 |    10.0.2.2 |       55925 |    False |        7497 |           3170 | 2026-12-20 22:11:18.377701 UTC | 2026-12-20 22:07:53.169476 UTC |        False
```

A filter matches any part of a value: `Local Port,22` also finds 2200, and
`'Local Port,^22$!'` does not. Two filters mean either, not both.

Volatility's `--hide-columns` leaves out more columns. Do not use it together with
`--filters`, except with `-r pretty`: Volatility 2.29 then looks in the wrong
column, and can print an empty table as if nothing matched.
