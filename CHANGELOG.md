# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the plugins'
`_version` follows Volatility 3's convention of
[semantic versioning](https://semver.org/) for the interface other plugins
use.

## [4.11.0] - 2026-12-25

First public release: `linux.netflow` 4.11.0 and `linux.procio` 1.2.0.

### `linux.netflow`

- One row per TCP connection, listener, handshake record and time-wait stub,
  found through the kernel's connection and listener tables, through every
  process's descriptor tables, and, with `--scan`, through all of physical
  memory for connections that have closed.
- Byte, segment and retransmission counters, round-trip time and queue
  sizes, as the kernel keeps them.
- Times: opening time from the initial sequence number, establishment time,
  last data sent and received, and last activity. Measures and reports
  captures that are not a single instant, clock changes and suspends, and
  tick-counter wrap.
- Direction (Accepted) and the peer's TTL or hop limit from the handshake.
- Owners for sockets held without a descriptor: io_uring fixed files and
  registered rings, descriptors in flight in Unix-socket messages, memory
  mappings, waiting io_uring and AIO requests, system calls blocked on a
  socket whose descriptor another thread closed (`poll()`, `select()`,
  `accept()`, `recv()`, `send()`, `connect()`), io_uring workers, and,
  marked `?`, threads whose kernel stack holds the socket.
- Detects connections and listeners unlinked from the kernel's tables,
  owners taken off the task list, counters restarted with `TCP_REPAIR`,
  sockets disconnected after being accepted, and connections accepted from
  SYN cookies.
- User, cgroup v2 path and network namespace of every socket; Multipath TCP
  subflows and SMC sockets under their parent.
- Events for `timeliner`, closed connections included.
- `--brief` for the 14 columns to read first.

### `linux.procio`

- Per-process I/O counters as `/proc/<pid>/io` shows them, with the share
  inherited from exited threads and reaped children.
- TCP totals of the connections each process holds (from `linux.netflow`).
- Lists zombies, and processes found in the PID table but missing from the
  task list.
