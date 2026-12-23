# This file is Copyright 2026 The volatility-netflow authors and licensed under the
# Volatility Software License 1.0, which is available at
# https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Per-connection traffic accounting from Linux memory ("NetFlow from RAM").

For every TCP connection in a memory image this reads the counters the kernel
itself keeps in ``struct tcp_sock`` (the ones ``ss -ti`` prints through
``tcp_get_info()``): bytes sent, acknowledged, received and retransmitted,
segment counts, and the times of the last send, last receive and last activity.

Connections are found three ways:

* process file descriptor tables (who owns the socket),
* the kernel's tables of connections and listeners (sockets no process owns
  any more: orphans still closing, connections not yet accepted, kernel
  users, and TIME_WAIT entries; and a socket a process holds that is missing
  from its table was hidden from ss, as by a rootkit),
* a scan of physical memory for socket objects that have been freed but not
  yet overwritten (closed connections).  ``--scan`` turns this on.

The parts of this file, in order:

* ``walk_list``, ``readable_tasks``, ``list_threads`` and ``list_processes``:
  read the kernel's lists (of processes, threads, namespaces, Multipath TCP
  subflows) from both ends, and say when part of one could not be read,
  rather than losing entries unsaid; ``holding_threads`` and
  ``descriptor_tables``: which threads' open files are a process's, and
  their tables; ``has_exited`` and ``zombie_state``: what a process's
  threads and the kernel's names for task states say about one whose first
  thread has exited (linux.procio uses both);
* ``StructReader``: reads structure members by name, in whichever place the
  kernel version keeps them;
* ``KernelClock``: turns the kernel's tick counts and clock stamps into dates;
* ``IsnClock`` and ``SynCookies``: what a connection's initial sequence number
  says (when it was opened; or that it came from a SYN cookie, and when);
* ``Flow``: one row, what one kernel object says about one connection;
* ``RingFiles``, ``UnixQueues``, ``SocketMappings``, ``SocketWaiters``,
  ``AioContexts``, ``IoWorkers`` and ``ThreadStacks``: what holds a socket
  besides a descriptor (an io_uring ring, a message waiting at a Unix socket,
  a memory mapping, a request or thread waiting on it, a thread in a call
  on it);
* ``SockDecoder``: recognises a TCP object in raw bytes and reads it;
* ``NetFlow``: finds the objects, says what became of each (status), dates
  them, and prints one row per object.
"""

import collections
import dataclasses
import datetime
import ipaddress
import logging
import math
import re
import struct
import types
from typing import (
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    Iterator,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

from volatility3 import framework
from volatility3.framework import constants, exceptions, interfaces, objects, renderers
from volatility3.framework.constants import architectures
from volatility3.framework.configuration import requirements
from volatility3.framework.interfaces import plugins
from volatility3.framework.objects import templates, utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins import timeliner

vollog = logging.getLogger(__name__)

#: The first framework release with everything the plugins use (2.11:
#: constants.architectures)
REQUIRED_FRAMEWORK = (2, 11, 0)


def require_framework(version: Tuple[int, int, int]) -> None:
    """Refuses an older framework as an ImportError: the framework's loader
    leaves the plugin out (``-vv`` says why) and the rest of Volatility works.
    Its own check raises RuntimeError, which the loader does not catch, and
    an older release's ``constants`` module answers None for a name it lacks,
    so nothing would stop the plugin before it broke every command."""
    try:
        framework.require_interface_version(*version)
    except RuntimeError as error:
        raise ImportError(f"{error} (needed by linux.netflow)") from error


require_framework(REQUIRED_FRAMEWORK)

AF_UNIX = 1
AF_INET = 2
AF_INET6 = 10
AF_SMC = 43
IPPROTO_TCP = 6
SOCK_STREAM = 1

TCP_STATES = {
    1: "ESTABLISHED",
    2: "SYN_SENT",
    3: "SYN_RECV",
    4: "FIN_WAIT1",
    5: "FIN_WAIT2",
    6: "TIME_WAIT",
    7: "CLOSE",
    8: "CLOSE_WAIT",
    9: "LAST_ACK",
    10: "LISTEN",
    11: "CLOSING",
    12: "NEW_SYN_RECV",
    13: "BOUND_INACTIVE",
}
TCP_SYN_SENT = 2
TCP_FIN_WAIT2 = 5
TCP_TIME_WAIT = 6
TCP_CLOSE = 7
TCP_LISTEN = 10
TCP_NEW_SYN_RECV = 12

_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
NS_PER_S = 1_000_000_000
_V4_MAPPED = bytes(10) + b"\xff\xff"  # first 12 bytes of ::ffff:a.b.c.d


SOCK_DEAD_BIT = 0  # enum sock_flags { SOCK_DEAD, ... }
SOCK_BINDPORT_LOCK = 8  # sk_userlocks: bound to a port it named
TCP_TIMEWAIT_LEN_SECONDS = 60  # include/net/tcp.h: TCP_TIMEWAIT_LEN (60*HZ)
# The longest a time-wait entry's timer is armed for with the default
# settings: a FIN_WAIT2 one's runs for tcp_fin_time(), tcp_fin_timeout (60 s)
# or 3.5 retransmission timeouts, which are at most 120 s each.
TW_TIMER_LONGEST_SECONDS = 420

# Liveness of the kernel object a row was read from.
STATUS_OPEN = "OPEN"  # a process holds a file descriptor for it
STATUS_KERNEL = "KERNEL"  # live, made by the kernel for its own use, held by none
STATUS_UNOWNED = "UNOWNED"  # live, has a struct socket, held by none, not the kernel's
STATUS_PENDING = "PENDING"  # live, established, waiting in a listener's accept queue
STATUS_ORPHAN = "ORPHAN"  # live, the application closed it, the kernel is finishing
STATUS_TIMEWAIT = "TIMEWAIT"  # live TIME_WAIT entry (addresses only)
STATUS_SYNRECV = "HALFOPEN"  # live request entry (handshake not finished)
STATUS_FREED = "FREED"  # freed object, found only by scanning: a closed connection
STATUS_UNLINKED = "UNLINKED"  # looks allocated but is in no kernel table
STATUS_COPY = "COPY"  # the bytes of a socket, somewhere a socket cannot be

_STATUS_ORDER = [
    STATUS_OPEN,
    STATUS_KERNEL,
    STATUS_UNOWNED,
    STATUS_PENDING,
    STATUS_ORPHAN,
    STATUS_SYNRECV,
    STATUS_TIMEWAIT,
    STATUS_UNLINKED,
    STATUS_FREED,
    STATUS_COPY,
]


# Output columns that show a counter of a full socket as it is.
_COUNTER_COLUMNS = (
    ("Bytes Sent", "bytes_sent"),
    ("Bytes Acked", "bytes_acked"),
    ("Bytes Received", "bytes_received"),
    ("Bytes Retrans", "bytes_retrans"),
    ("Segs Out", "segs_out"),
    ("Segs In", "segs_in"),
    ("Data Segs Out", "data_segs_out"),
    ("Data Segs In", "data_segs_in"),
)


# What reading a kernel object can raise: its memory is not in the image, or
# this kernel's symbols lack the type or member.
READ_ERRORS = (
    exceptions.InvalidAddressException,
    exceptions.SymbolError,
    AttributeError,
)


def walk_list(head, symbol_type: str, member: str) -> Tuple[list, bool]:
    """The entries of a kernel list (``struct list_head``), and whether the
    list could be read whole.

    The framework's walk ends quietly at an entry that is not in the image,
    so the list is walked both ways, as linux.pslist walks the task list:
    what lies past a break is reached from the other end, and only the
    entries at the break are lost.  The list was read whole if either walk
    came back round to the head; an entry that is not in the image stops
    both.  (In an image taken from a running machine, a list that was
    changing during the copy can stop one walk early while the other goes
    round.)  Raises InvalidAddressException when the head is not in the
    image.
    """
    whole = False
    found: Dict[int, object] = {}
    for direction in ("next", "prev"):
        link = getattr(head, direction)
        walk = []
        for entry in head.to_list(symbol_type, member, forward=direction == "next"):
            try:
                following = getattr(getattr(entry, member), direction)
            except exceptions.InvalidAddressException:
                # (framework releases before 2.26 give the entry whose links
                # are not in the image before they stop; later ones do not)
                break
            walk.append(entry)
            link = following
        if direction == "prev":
            walk.reverse()  # in the list's order
        for entry in walk:
            found.setdefault(entry.vol.offset, entry)
        whole = whole or link.dereference().vol.offset == head.vol.offset
    return list(found.values()), whole


# (pid, process name, place): the place is a descriptor's number; "rI" for
# the ring a thread of the process registered as ring I; "mem" for a socket
# mapped into the process's memory (as lsof's "mem"); then, for what an
# open file holds in turn, ":S" for slot S of an io_uring ring's table of
# files, "<I" for the I-th file waiting in a message at a Unix socket
# ("7:3" is slot 3 of the ring at descriptor 7, "r0:2" slot 2 of registered
# ring 0, "5<1:0" slot 0 of a ring that waits, second, at descriptor 5);
# "R~" for a request waiting in the ring at R, "~T" for thread T waiting in
# a system call (see NetFlow._credit_waiters)
Owner = Tuple[int, str, Union[int, str]]
# what a process holds: (place, sock address), and each ring as (place "R~",
# ring context)
Held = List[Tuple[Union[int, str], int]]
# a slab cache's layout: (spacing, slab sizes in bytes, left pad); see fits_slab
SlabRule = Tuple[int, Tuple[int, ...], int]


def owner_order(owner: Owner) -> Tuple[int, str, List[Tuple[str, int]]]:
    """Owners by process, then place: descriptors by number, what each holds
    in turn after it, then registered rings by number, then waiting threads."""
    pid, comm, place = owner
    steps = re.findall(r"([r:<~]?)(\d+)", str(place))
    return pid, comm, [(mark, int(number)) for mark, number in steps]


def escaped_name(name: str) -> str:
    """A process name as part of the Owners text: a process sets its own
    name, so a ``%``, ``,`` or ``/`` in it, or a character that cannot be
    printed, is written as ``%`` and the hex of its UTF-8 bytes (``%2C``
    for ``,``): the text splits into owners and fields one way only."""
    return "".join(
        (
            character
            if character.isprintable() and character not in "%,/"
            else "".join(f"%{byte:02X}" for byte in character.encode())
        )
        for character in name
    )


def readable_tasks(tasks: list) -> Tuple[list, bool]:
    """Of these tasks, those whose record is all in the image, and whether
    that is every one.  Unlike task_struct.is_valid (which linux.pslist
    applies), this keeps a task when what it points to, such as its parent's
    record, is not in the image, and a task that has exited.  A task with a
    negative ID is left out, and the list not whole: the kernel gives no task
    one, so what the list led to there is not a task's record."""
    readable = [
        task
        for task in tasks
        if task._context.layers[task.vol.layer_name].is_valid(
            task.vol.offset, task.vol.size
        )
        and task.pid >= 0
        and task.tgid >= 0
    ]
    return readable, len(readable) == len(tasks)


def list_threads(process) -> Tuple[list, bool]:
    """A process's threads, each once, the first one first, and whether the
    kernel's list of them could be read whole.  Threads that have exited
    but are still in the list are included, as /proc/<pid>/io includes
    them.  Raises InvalidAddressException when the list's head is not in
    the image."""
    if process.signal.has_member("thread_head"):  # 3.14 and later
        head, member = process.signal.thread_head, "thread_node"
    else:
        head, member = process.thread_group, "thread_group"
    listed, whole = walk_list(head, process.vol.type_name, member)
    readable, all_read = readable_tasks(listed)
    # (thread_head lists the first thread too)
    others = [t for t in readable if t.vol.offset != process.vol.offset]
    return [process, *others], whole and all_read


def has_exited(process) -> Optional[bool]:
    """Whether every thread of the process has exited (a zombie, or one
    being collected); None if that cannot be told.  The first thread of a
    live process can exit before the others: it stays, a zombie, until the
    last one exits.  The threads themselves are looked at, not the count of
    live ones: in an image taken from a running machine, a collected
    process's records can already be another process's."""
    try:
        if not process.exit_state:
            return False
        threads, whole = list_threads(process)
        if any(t.tgid == process.tgid and not t.exit_state for t in threads):
            return False
    except READ_ERRORS:
        return None
    return True if whole else None


def holding_threads(process) -> Tuple[list, bool]:
    """The threads whose open files are the process's, the first one first,
    and whether all of them could be read: every thread of a process (what
    any of them holds, the process holds), a kernel thread alone."""
    if process.is_kernel_thread:
        return [process], True
    try:
        threads, whole = list_threads(process)
    except exceptions.InvalidAddressException:
        return [process], False
    return [thread for thread in threads if thread.tgid == process.tgid], whole


def descriptor_tables(threads: list) -> list:
    """The tables of open files these threads hold, each once, in order.
    Threads share one table unless one was made without CLONE_FILES or has
    unshared it since.  None for a thread that has exited."""
    tables = {}
    for thread in threads:
        if thread.files:
            tables.setdefault(int(thread.files), thread.files)
    return list(tables.values())


def zombie_state(vmlinux) -> Optional[int]:
    """The exit_state of a zombie on this kernel: 16 on some (such as 3.10),
    32 on later ones.  Read from the kernel's own names for the states
    (task_state_array, as /proc/<pid>/status shows them), in which the
    zombie's name is at the position of its bit.  None if it cannot be
    read."""
    try:
        names = [
            utility.pointer_to_string(name, 32)
            for name in vmlinux.object_from_symbol("task_state_array")
        ]
    except (TypeError, *READ_ERRORS):
        return None
    index = next((i for i, name in enumerate(names) if name.startswith("Z")), 0)
    return 1 << (index - 1) if index else None


def list_processes(vmlinux) -> Tuple[list, bool]:
    """The processes in the kernel's task list (the first thread of each),
    and whether all of them could be read: the list whole, and each one's
    record in the image.  Zombies are kept (linux.pslist leaves them out);
    processes that have been collected, or are being, are left out."""
    init_task = vmlinux.object_from_symbol("init_task")
    try:
        tasks, whole = walk_list(init_task.tasks, init_task.vol.type_name, "tasks")
    except exceptions.InvalidAddressException:
        return [], False  # the list's head is not in the image
    processes, all_read = readable_tasks(tasks)
    zombie = zombie_state(vmlinux)
    # listed unless it has been collected, or begun to be, as far as can be
    # told (one that cannot be told is kept, what is unknown shown as N/A)
    kept = [t for t in processes if t.exit_state == zombie or has_exited(t) is not True]
    return kept, whole and all_read


def processes_off_the_list(plugin: plugins.PluginInterface, listed: list) -> list:
    """The processes the kernel's table of process IDs holds and its list of
    processes does not (the first thread of each), as linux.pidhashtable
    finds them.  The kernel enters a process in both, and takes it out of
    both, at once: one only in the table was taken off the list (as a
    rootkit hides a process), or, in an image copied from a running
    machine, was starting or ending.  An empty list where the table
    cannot be read, or this framework's linux.pidhashtable cannot be used
    (not version 1, or not for this architecture: Intel only).  ``plugin``:
    the one asking, whose kernel the table is read from."""
    try:
        from volatility3.plugins.linux import pidhashtable

        table = pidhashtable.PIDHashTable
        context, config_path = plugin.context, plugin.config_path
        if table.version[0] != 1 or table.unsatisfied(context, config_path):
            return []
        listed_pids = {int(task.tgid) for task in listed}
        found = [
            task
            for task in table(context, config_path).get_tasks()
            if task.pid == task.tgid and int(task.tgid) not in listed_pids
        ]
    except (ImportError, exceptions.VolatilityException, *READ_ERRORS) as error:
        vollog.debug("The table of process IDs could not be read: %s", error)
        return []
    return readable_tasks(found)[0]


def warn_of_processes_off_the_list(processes: list) -> None:
    """Says which processes processes_off_the_list found, if any."""
    if processes:
        vollog.warning(
            "%d process(es) are in the kernel's table of process IDs but not in its "
            "list of processes (PID %s): taken off the list, as a rootkit hides a "
            "process, or, in an image copied from a running machine, starting or "
            "ending as it was copied. They are shown as the others are "
            "(linux.pslist does not list them).",
            len(processes),
            pid_list(int(task.tgid) for task in processes),
        )


def examples(items: Sequence, describe: Callable[..., str]) -> str:
    """Examples for a warning: the first four, described."""
    shown = "; ".join(describe(item) for item in items[:4])
    return shown + (" ..." if len(items) > 4 else "")


def process_start(process, boot_ns: Optional[int]) -> Optional[datetime.datetime]:
    """When a process started: start-up's wall-clock time (``boot_ns``,
    KernelClock.boot_wall_ns) plus how long after start-up it started,
    counting time suspended (``start_boottime`` from 5.5, ``real_start_time``
    before, a timespec before 3.17), to the microsecond.  None if either is
    not known.  The process's record must be in the image (as
    list_processes gives them)."""
    if boot_ns is None:
        return None
    for name in ("start_boottime", "real_start_time"):
        if process.has_member(name):
            since = process.member(name)
            ns = _timespec_ns(since) if hasattr(since, "tv_sec") else int(since)
            return _ns_datetime(boot_ns + ns)
    return None


def pid_list(pids: Iterable[int]) -> str:
    """Process IDs for a warning: the first ten, in order."""
    pids = sorted(pids)
    return ", ".join(map(str, pids[:10])) + (", ..." if len(pids) > 10 else "")


def _timespec_ns(timespec) -> int:
    """A ``struct timespec`` (or timespec64) in nanoseconds."""
    return int(timespec.tv_sec) * NS_PER_S + int(timespec.tv_nsec)


def _symbol_size(vmlinux, name: str) -> Optional[int]:
    """Size of a kernel variable's type, where the symbol file records it."""
    try:
        # (an unresolved type template raises SymbolError on .size, None
        # AttributeError)
        return vmlinux.get_symbol(name).type.size
    except READ_ERRORS:
        return None


#: SyncookiesRecv, connections accepted from a SYN cookie: its place among
#: the kernel's counters (include/uapi/linux/snmp.h; /proc/net/netstat prints
#: them in that order, so it does not change)
LINUX_MIB_SYNCOOKIESRECV = 2


def _per_cpu_bases(context, vmlinux, byteorder: str) -> Optional[List[Optional[int]]]:
    """What each CPU adds to a per-CPU address to reach its own copy
    (``__per_cpu_offset``, for the ``nr_cpu_ids`` CPUs the kernel may use;
    None for one whose entry is not in the image).  None where the kernel
    has no such array or the number of CPUs is not known."""
    if not vmlinux.has_symbol("__per_cpu_offset"):
        return None
    size = vmlinux.get_type("pointer").size
    if vmlinux.has_symbol("nr_cpu_ids"):
        cpus = _read_symbol_int(context, vmlinux, "nr_cpu_ids", 4, byteorder) or 0
    else:
        # the constant NR_CPUS (CONFIG_FORCE_NR_CPUS, 6.2): the array's length
        cpus = (_symbol_size(vmlinux, "__per_cpu_offset") or 0) // size
    if not 1 <= cpus <= 8192:  # (NR_CPUS at most)
        return None
    layer = context.layers[vmlinux.layer_name]
    start = vmlinux.get_absolute_symbol_address("__per_cpu_offset")
    bases: List[Optional[int]] = []
    for cpu in range(cpus):
        try:
            raw = layer.read(start + cpu * size, size)
            bases.append(int.from_bytes(raw, byteorder))
        except exceptions.InvalidAddressException:
            bases.append(None)
    return bases


def tick_nsec(hz: int) -> int:
    """How long a tick lasts at ``hz`` ticks a second: TICK_NSEC, a second
    over HZ rounded to the nanosecond (3,333,333 ns at HZ=300)."""
    return (NS_PER_S + hz // 2) // hz


def _secret_size(
    vmlinux,
    name: str,
    kernel_version: Optional[Tuple[int, int]],
    siphash: int,
    older: int,
) -> Optional[int]:
    """Size of one of the kernel's hash secrets: SipHash keys from 4.11, an
    older hash's before (net/core/secure_seq.c and syncookies.c changed
    together).  Taken from the symbol file where it records one of the two
    sizes, else from the kernel version; None if neither says."""
    size = _symbol_size(vmlinux, name)
    if size in (siphash, older):
        return size
    if kernel_version is None:
        return None
    return siphash if kernel_version >= (4, 11) else older


def _read_symbol_int(
    context, vmlinux, name: str, size: int, byteorder: str, signed: bool = False
) -> Optional[int]:
    """A kernel variable as an integer; None as for ``_read_symbol``."""
    raw = _read_symbol(context, vmlinux, name, size)
    return None if raw is None else int.from_bytes(raw, byteorder, signed=signed)


def _read_symbol(context, vmlinux, name: str, size: Optional[int]) -> Optional[bytes]:
    """``size`` bytes of a kernel variable.  None if the size is not known,
    the kernel has no such variable, or its memory is not in the image."""
    if not size or not vmlinux.has_symbol(name):
        return None
    try:
        layer = context.layers[vmlinux.layer_name]
        return layer.read(vmlinux.get_absolute_symbol_address(name), size)
    except READ_ERRORS:
        return None


def _hash_inputs(
    values: Dict[str, object],
) -> Optional[Tuple[int, bytes, bytes, bytes, bytes]]:
    """What the kernel computes a connection's sequence-number hashes from:
    ``(family hashed as, local address, remote address, local port, remote
    port)``, ports as their two bytes in network order.  An IPv4 connection on
    an IPv6 socket (remote address ``::ffff:a.b.c.d``) is hashed as IPv4."""
    remote_port = values.get("dport")
    local_port = values.get("sport")
    if not local_port or not any(local_port):
        number = values.get("num")
        local_port = int(number).to_bytes(2, "big") if number else None
    if not remote_port or not local_port:
        return None
    family = values.get("family")
    local_6, remote_6 = values.get("v6_rcv_saddr"), values.get("v6_daddr")
    if family == AF_INET6 and remote_6 and not remote_6.startswith(_V4_MAPPED):
        if not local_6:
            return None
        return AF_INET6, local_6, remote_6, local_port, remote_port
    if family not in (AF_INET, AF_INET6):
        return None
    local, remote = values.get("rcv_saddr"), values.get("daddr")
    if not local or not remote:
        return None
    return AF_INET, local, remote, local_port, remote_port


def _datetime_ns(when: datetime.datetime) -> int:
    """A date as nanoseconds since 1970, to the microsecond."""
    return ((when - _EPOCH) // datetime.timedelta(microseconds=1)) * 1000


def latest_not_after(value: int, limit: int, period: int) -> int:
    """What a counter read when it held ``value`` modulo ``period``, given
    that this was no later than ``limit``: the latest such reading.  The
    kernel keeps many counters only in part (the low 32 bits of the tick
    count, the 2^38 ns period of a sequence number's clock)."""
    return limit - (limit - value) % period


def _ns_datetime(nanoseconds: Optional[int]) -> Optional[datetime.datetime]:
    """Nanoseconds since 1970 as a date, to the microsecond (the inverse of
    _datetime_ns); None for no time or one that cannot be a date."""
    if nanoseconds is None or nanoseconds <= 0:
        return None
    try:
        return datetime.datetime.fromtimestamp(
            nanoseconds // 1000 / 1_000_000, tz=datetime.timezone.utc
        )
    except (OverflowError, OSError, ValueError):
        return None


class StructReader:
    """Reads chosen members of one kernel structure straight from bytes.

    Member paths are dotted (``a.b.c``) and may pass through anonymous structs
    and unions, which the symbol files name ``unnamed_field_N``.  A member that
    moved between kernel versions is given as a tuple of paths, newest first;
    the first one this kernel has is used.  Members that a kernel version does
    not have resolve to ``None``, so one field list works across versions.  A
    width in bytes, where given, must match: a member of another width under
    the same name means something else.  A member's kind is "u" or "s" (an
    unsigned or signed number), "p" (a pointer, given masked with
    ``address_mask`` as the framework masks addresses) or "bytes".
    """

    def __init__(
        self,
        context: interfaces.context.ContextInterface,
        vmlinux: interfaces.context.ModuleInterface,
        type_name: str,
        fields: Dict[str, Tuple[object, ...]],
        byteorder: str = "little",
        address_mask: int = -1,
    ) -> None:
        self._symbol_space = context.symbol_space
        self._byteorder, self._address_mask = byteorder, address_mask
        self._template = vmlinux.get_type(type_name)
        self.size = self._template.size
        # alias -> (offset, size, kind, bit_start, bit_length)
        self._fields: Dict[str, Optional[Tuple[int, int, str, int, int]]] = {}
        # members the type has but cannot be read: bit fields the symbol
        # file gives no place (as dwarf2json 0.7.0 writes some kernels')
        self.unplaced: Set[str] = set()
        for alias, (paths, kind, *width) in fields.items():
            if isinstance(paths, str):
                paths = (paths,)
            resolved = (self._resolve(path, kind, *width) for path in paths)
            field = next((r for r in resolved if r is not None), None)
            if field is False:
                self.unplaced.add(alias)
                field = None
            self._fields[alias] = field

    def _concrete(self, template):
        """Member templates are lazy references by type name; look them up."""
        if not isinstance(template, templates.ReferenceTemplate):
            return template  # already concrete (a base type, bitfield, pointer, ...)
        try:
            return self._symbol_space.get_type(template.vol.type_name)
        except exceptions.SymbolError:
            return template

    def _find_member(self, template, name: str) -> Optional[Tuple[int, object]]:
        template = self._concrete(template)
        if "members" not in template.vol:
            return None
        members = template.vol.members
        if name in members:
            return members[name]
        for member_name, (offset, member_template) in members.items():
            if member_name.startswith("unnamed_field"):
                found = self._find_member(member_template, name)
                if found is not None:
                    return offset + found[0], found[1]
        return None

    def _resolve(
        self, path: str, kind: str, width: Optional[int] = None
    ) -> Union[None, bool, Tuple[int, int, str, int, int]]:
        """Where a member lies: None where this kernel does not have it,
        False where the symbol file gives no place for its bits."""
        template = self._template
        offset = 0
        for part in path.split("."):
            found = self._find_member(template, part)
            if found is None:
                return None
            offset += found[0]
            template = found[1]
        template = self._concrete(template)
        if kind != "bytes" and not self._one_value(template):
            return None  # several in one, as struct skb_mstamp (4.4-4.12)
        bit_start = bit_length = 0
        size = template.size
        vol = template.vol
        if "start_bit" in vol and "end_bit" in vol:
            bit_start = vol["start_bit"]
            bit_length = vol["end_bit"] - vol["start_bit"]
            size = vol["base_type"].size
            if bit_start < 0 or bit_length <= 0 or vol["end_bit"] > 8 * size:
                return False
        if width is not None and size != width:
            return None
        return offset, size, kind, bit_start, bit_length

    def _one_value(self, template) -> bool:
        """Whether a member holds one value: no struct or union, or one that
        wraps a single member that does (possible_net_t, refcount_t)."""
        while "members" in template.vol:
            members = list(template.vol.members.values())
            if len(members) != 1:
                return False
            template = self._concrete(members[0][1])
        return True

    def has(self, alias: str) -> bool:
        return self._fields.get(alias) is not None

    def offset_of(self, alias: str) -> Optional[int]:
        field = self._fields.get(alias)
        return None if field is None else field[0]

    def size_of(self, alias: str) -> Optional[int]:
        field = self._fields.get(alias)
        return None if field is None else field[1]

    def span(self, alias: str, shift: int = 0) -> Optional[Tuple[int, int]]:
        """The byte range ``(low, high)`` the member takes up, moved along by
        ``shift``; None if the kernel has no such member."""
        field = self._fields.get(alias)
        if field is None:
            return None
        low = field[0] + shift
        return low, low + (field[1] or 1)

    def end(self) -> int:
        """The byte just past the last member this reader reads."""
        return max(
            (offset + size for offset, size, *_ in filter(None, self._fields.values())),
            default=0,
        )

    def overlaps(
        self, alias: str, ranges: Iterable[Tuple[int, int]], shift: int = 0
    ) -> bool:
        """True if the member, moved along by ``shift``, lies at least partly
        in one of the byte ranges ``(low, high)``."""
        span = self.span(alias, shift)
        return span is not None and any(_overlap(span, other) for other in ranges)

    def unpack(self, data: bytes) -> Dict[str, object]:
        """Decodes every resolvable member from ``data`` (the structure bytes)."""
        out: Dict[str, object] = {}
        for alias, field in self._fields.items():
            if field is None:
                out[alias] = None
                continue
            offset, size, kind, bit_start, bit_length = field
            raw = data[offset : offset + size]
            if size == 0 or len(raw) < size:
                # an empty struct (feature configured out) or truncated data
                out[alias] = None
            elif kind == "bytes":
                out[alias] = raw
            else:
                value = int.from_bytes(raw, self._byteorder, signed=(kind == "s"))
                if bit_length:
                    value = (value >> bit_start) & ((1 << bit_length) - 1)
                out[alias] = value & self._address_mask if kind == "p" else value
        return out


class KernelClock:
    """Turns the kernel's internal clocks into wall-clock time.

    TCP stamps most events in *jiffies* (a counter that ticks ``HZ`` times a
    second, and ``HZ`` is a build option that is not stored anywhere), and one
    in microseconds of the monotonic clock.  The timekeeper structure gives the
    wall-clock and monotonic time of the last tick, and ``jiffies_64`` the tick
    count at that same moment, so any stamp can be placed relative to it.
    """

    HZ_CANDIDATES = (100, 250, 300, 1000)

    def __init__(
        self,
        context: interfaces.context.ContextInterface,
        vmlinux_module_name: str,
        byteorder: str = "little",
        ticks: bool = True,
    ) -> None:
        """Reads the clocks; with ``ticks`` False, the wall clock alone (no
        tick count or rate, and no warnings: what linux.procio needs)."""
        vmlinux = context.modules[vmlinux_module_name]
        self._byteorder = byteorder
        self.jiffies_64: Optional[int] = None
        self.wall_ns: Optional[int] = None
        self.mono_ns: Optional[int] = None
        self.offs_real_ns: Optional[int] = None
        # Total time the machine has spent suspended since it started.
        self.suspended_ns: Optional[int] = None
        # Settings of the wall clock the kernel has counted since it started
        # (each change of clock source counts as one).
        self.clock_set_count: Optional[int] = None
        self.hz: Optional[int] = None
        # Offset between the clock TCP stamps events with and wall-clock time,
        # and how it was established (see calibrate_tcp_clock).
        self.tcp_offset_ns: Optional[int] = None
        self.tcp_clock_source = "unknown"
        # Correction for images in which the tick counter and the wall clock
        # were not captured at the same instant, and what checked it (see
        # apply_cpu_tick_records and calibrate_tcp_clock; ticks_checked).
        self.tick_skew_ns = 0
        self.tick_anchor = self.UNCHECKED_ANCHOR
        # How far a stamp may lie after the captured clock and still be taken
        # at face value, and how long copying the image is known to have gone
        # on after the clock was read (see observe_capture_span).
        self.future_slack_s = self.FUTURE_SLACK_SECONDS
        self.capture_span_ns = 0
        self.kernel_version = self._kernel_version(vmlinux, context)
        # what each CPU adds to a per-CPU address (see _per_cpu_bases)
        self.per_cpu_bases: Optional[List[Optional[int]]] = None

        timekeeper = self._timekeeper(vmlinux)
        try:
            if timekeeper is not None:
                self._read_timekeeper(timekeeper)
            if self.wall_ns is None and vmlinux.has_symbol("xtime"):
                # before 3.5 the wall clock is a pair of global variables
                self._set_from_timespecs(
                    vmlinux.object_from_symbol("xtime"),
                    vmlinux.object_from_symbol("wall_to_monotonic"),
                )
        except READ_ERRORS as error:
            vollog.debug("Cannot read the timekeeper: %s", error)
        self.suspended_ns = self._read_suspended(vmlinux, timekeeper)
        try:
            if timekeeper is not None and timekeeper.has_member("clock_was_set_seq"):
                self.clock_set_count = int(timekeeper.clock_was_set_seq)
        except (exceptions.VolatilityException, AttributeError, TypeError):
            pass
        if not ticks:
            return

        self.per_cpu_bases = _per_cpu_bases(context, vmlinux, byteorder)
        jiffies = _read_symbol_int(context, vmlinux, "jiffies_64", 8, byteorder)
        if jiffies is None:
            jiffies = _read_symbol_int(context, vmlinux, "jiffies", 8, byteorder)
        self.jiffies_64 = jiffies
        self.hz = self._infer_hz(vmlinux, context)
        self.tcp_offset_ns = self.offs_real_ns
        self.apply_cpu_tick_records(
            self._cpu_tick_records(vmlinux, context, self.per_cpu_bases),
            vmlinux.get_type("pointer").size,
            # monotonic time of one tick boundary
            _read_symbol_int(
                context, vmlinux, "last_jiffies_update", 8, byteorder, signed=True
            ),
        )
        self._warn_unread()

    def _warn_unread(self) -> None:
        """Says which of the readings every time rests on are missing."""
        unread = [
            name
            for name, value in (
                ("wall clock", self.wall_ns),
                ("tick count", self.jiffies_64),
                ("tick rate (HZ)", self.hz),
            )
            if value is None
        ]
        if unread:
            vollog.warning(
                "The kernel's %s could not be read from the image: the times that "
                "rest on %s are shown as N/A%s.",
                " and ".join(unread),
                "it" if len(unread) == 1 else "them",
                " (all of them)" if self.wall_ns is None else "",
            )

    @property
    def boot_wall_ns(self) -> Optional[int]:
        """When the machine started, as the wall clock is now set: what a
        time since start-up that counts suspended time (CLOCK_BOOTTIME) is
        added to.  None if the clock could not be read."""
        if self.offs_real_ns is None or self.suspended_ns is None:
            return None
        return self.offs_real_ns - self.suspended_ns

    @staticmethod
    def _timekeeper(vmlinux):
        """The kernel's ``struct timekeeper`` under the name its version uses,
        or None if it has none of them."""
        if vmlinux.has_symbol("timekeeper_data"):  # >= 6.17
            return vmlinux.object_from_symbol("timekeeper_data")[0].timekeeper
        if vmlinux.has_symbol("tk_core"):  # >= 3.17
            return vmlinux.object_from_symbol("tk_core").timekeeper
        if vmlinux.has_symbol("timekeeper"):  # before 3.17
            return vmlinux.object_from_symbol("timekeeper")
        return None

    @staticmethod
    def timekeeper_layout(has_member) -> Optional[Tuple[str, str]]:
        """Where a kernel keeps the clock read-out inside ``struct timekeeper``.

        Returns ``(read base, monotonic base)`` as member names: the read base
        is the sub-structure holding ``xtime_nsec`` and ``shift`` ("" for the
        timekeeper itself), the monotonic base is the member with the
        monotonic time of the last update ("" when it has to be derived from
        ``wall_to_monotonic``).

        * 4.1 and later: ``tkr_mono`` with ``base``
        * 3.17 to 4.0:   ``tkr`` with ``base_mono``
        * 3.6 to 3.16:   members of the timekeeper itself, no monotonic base
        * 3.5:           a ``timespec`` named ``xtime`` inside the timekeeper
          (returned as ``("xtime", "")``)
        * before 3.5:    not in the timekeeper at all (None): the global
          variables ``xtime`` and ``wall_to_monotonic``
        """
        if has_member("tkr_mono"):
            return "tkr_mono", "base"
        if has_member("tkr"):
            return "tkr", "base_mono"
        if has_member("xtime_sec") and has_member("xtime_nsec") and has_member("shift"):
            return "", "base_mono" if has_member("base_mono") else ""
        if has_member("xtime") and has_member("wall_to_monotonic"):
            return "xtime", ""
        return None

    def _read_timekeeper(self, timekeeper) -> None:
        layout = self.timekeeper_layout(timekeeper.has_member)
        if layout is None:
            return
        read_base_name, mono_name = layout
        if read_base_name == "xtime":
            self._set_from_timespecs(timekeeper.xtime, timekeeper.wall_to_monotonic)
            return
        read_base = (
            getattr(timekeeper, read_base_name) if read_base_name else timekeeper
        )
        frac_ns = int(read_base.xtime_nsec) >> int(read_base.shift)
        self.wall_ns = int(timekeeper.xtime_sec) * NS_PER_S + frac_ns
        if mono_name:
            self.mono_ns = self._ktime(getattr(read_base, mono_name)) + frac_ns
        else:
            # wall_to_monotonic is minus the wall-clock time of boot
            self.mono_ns = self.wall_ns + _timespec_ns(timekeeper.wall_to_monotonic)
        self.offs_real_ns = self._ktime(timekeeper.offs_real)

    def _set_from_timespecs(self, xtime, wall_to_monotonic) -> None:
        """Wall clock as a timespec plus the (negative) offset to monotonic."""
        self.wall_ns = _timespec_ns(xtime)
        to_mono = _timespec_ns(wall_to_monotonic)
        self.mono_ns = self.wall_ns + to_mono
        self.offs_real_ns = -to_mono

    @classmethod
    def _read_suspended(cls, vmlinux, timekeeper) -> Optional[int]:
        """Total time the machine has spent suspended since it started.

        The kernel keeps it as the difference between the clock that counts
        suspended time (CLOCK_BOOTTIME) and the one that does not
        (CLOCK_MONOTONIC): ``offs_boot`` from 3.5, ``total_sleep_time``
        (inside the timekeeper, or a variable of its own) before.
        """
        try:
            if timekeeper is not None and timekeeper.has_member("offs_boot"):
                value = cls._ktime(timekeeper.offs_boot)
            elif timekeeper is not None and timekeeper.has_member("total_sleep_time"):
                value = _timespec_ns(timekeeper.total_sleep_time)
            elif vmlinux.has_symbol("total_sleep_time"):
                value = _timespec_ns(vmlinux.object_from_symbol("total_sleep_time"))
            else:
                return None
        except (exceptions.VolatilityException, AttributeError, TypeError):
            return None
        # more than fifty years is not a reading
        return value if 0 <= value < 50 * 365 * 86400 * NS_PER_S else None

    @staticmethod
    def _kernel_version(vmlinux, context) -> Optional[Tuple[int, int]]:
        """(major, minor) from the kernel's banner string."""
        banner = _read_symbol(context, vmlinux, "linux_banner", 64)
        if banner is None:
            return None
        match = re.match(rb"Linux version (\d+)\.(\d+)", banner)
        return (int(match.group(1)), int(match.group(2))) if match else None

    @staticmethod
    def _ktime(value) -> int:
        # ktime_t is a plain s64 since 4.10 and a union { s64 tv64; } before
        if hasattr(value, "tv64"):
            return int(value.tv64)
        return int(value)

    @classmethod
    def fit_hz(cls, jiffies_64: int, mono_ns: int) -> Tuple[int, float]:
        """Finds the tick rate that explains the tick counter.

        jiffies_64 starts at INITIAL_JIFFIES = 2^32 - 300*HZ (so that a wrap
        of the 32-bit counter is exercised five minutes after boot) and then
        advances HZ times per monotonic second.  Returns the best candidate
        and by how many seconds it misses.
        """

        def miss(hz: int) -> float:
            predicted = cls.initial_jiffies(hz) + (mono_ns * hz) // NS_PER_S
            return abs(predicted - jiffies_64) / hz

        best = min(cls.HZ_CANDIDATES, key=miss)  # (the first of equals)
        return best, miss(best)

    def _infer_hz(self, vmlinux, context) -> Optional[int]:
        """HZ is a build option that is stored nowhere: work it out."""
        best = None
        if self.jiffies_64 is not None and self.mono_ns is not None:
            best, best_error = self.fit_hz(self.jiffies_64, self.mono_ns)
            if best_error > 30:
                vollog.warning(
                    "The kernel's tick rate (HZ) is uncertain: the closest standard "
                    "rate, %d per second, misses the tick count by %.0f s. Times "
                    "read from tick stamps may be wrong.",
                    best,
                    best_error,
                )
        # Cross-check with tick_nsec (nanoseconds per tick) where it exists.
        size = vmlinux.get_type("pointer").size
        recorded = (
            _read_symbol_int(context, vmlinux, "tick_nsec", size, self._byteorder) or 0
        )
        if recorded:
            from_tick = min(
                self.HZ_CANDIDATES, key=lambda hz: abs(tick_nsec(hz) - recorded)
            )
            if best is None:
                best = from_tick
            elif best != from_tick:
                vollog.warning(
                    "Two readings of the kernel's tick rate (HZ) disagree: %d per "
                    "second from the tick count, %d from tick_nsec. The first is "
                    "used; times read from tick stamps are wrong if the second is "
                    "right.",
                    best,
                    from_tick,
                )
        return best

    @staticmethod
    def initial_jiffies(hz: int) -> int:
        """The tick counter at start-up (INITIAL_JIFFIES): five minutes short
        of wrapping its 32 bits, so that code mishandling the wrap fails early."""
        return (1 << 32) - 300 * hz

    @property
    def tcp_clock_monotonic(self) -> bool:
        """Whether TCP's microsecond clock is the monotonic clock: from 4.20.
        Before, it is the scheduler clock (see calibrate_tcp_clock)."""
        return (self.kernel_version or (0, 0)) >= (4, 20)

    @property
    def tcp_error_ns(self) -> Optional[int]:
        """How far a time read from TCP's microsecond clock can lie from the
        truth (a setting of the wall clock since aside).  Nothing where it is
        the monotonic clock and its offset was read.  Where the connections
        measured it against tick times tied to the clock: that measurement's
        margin, and on 4.13 to 4.19 the scheduler clock's drift since
        start-up, NTP's limit at most.  None where nothing bounds it."""
        if self.tcp_offset_ns is None or not self.tcp_clock_settled:
            return None
        if self.tcp_clock_monotonic and self.tcp_offset_ns == self.offs_real_ns:
            return 0
        if not self.ticks_checked or self.mono_ns is None:
            return None
        drift = 0 if self.tcp_clock_monotonic else self.MAX_DRIFT * self.mono_ns
        return self.stamp_margin_ns + int(drift)

    @property
    def tcp_clock_settled(self) -> bool:
        """Whether the clock TCP's microsecond stamps count in is known: the
        monotonic clock from 4.20, before that only where the sockets agreed
        on it (calibrate_tcp_clock)."""
        return self.tcp_clock_source in ("monotonic", "calibrated")

    @property
    def tick_ns(self) -> int:
        """How long a tick lasts (tick_nsec).  The kernel moves the tick count
        on by one for every such length of its monotonic clock."""
        return tick_nsec(self.hz)

    @property
    def stamp_margin_ns(self) -> int:
        """How long after a time read from a tick stamp the event can lie:
        the stamp is rounded down to a tick, the kernel can count a tick late
        (2.6 ms past it measured in virtual machines), and the tick anchor
        can be off."""
        return 2 * tick_nsec(self.hz or 100) + 5_000_000

    @property
    def ticks_known(self) -> bool:
        """The tick counter, its rate and the wall clock are all known, so a
        tick count can be turned into a date."""
        return (
            self.jiffies_64 is not None and bool(self.hz) and self.wall_ns is not None
        )

    #: A 32-bit tick stamp may trail the 64-bit TCP stamp by this much before
    #: it is taken to have wrapped.
    UNWRAP_SLACK_SECONDS = 5.0
    #: The fastest NTP steers the kernel's clock away from the rate of the
    #: hardware it counts (MAXFREQ, 500 ppm): a clock the kernel does not
    #: steer, the scheduler clock, drifts from it by no more than this.
    MAX_DRIFT = 500e-6
    #: In an image taken from a running machine a stamp can be newer than the
    #: captured clock.  Up to this far ahead it is taken at face value; the
    #: window grows when sockets show the copy went on for longer.
    FUTURE_SLACK_SECONDS = 600
    #: No copy is taken to have lasted longer than this.  A microsecond stamp
    #: is 64 bits wide and cannot be mistaken for an old one; a tick stamp is
    #: 32 bits wide, and one that looks ahead may be nearly a whole wrap old.
    MAX_CAPTURE_SPAN_SECONDS = 86400
    MAX_CAPTURE_SPAN_TICK_ONLY_SECONDS = 7200

    @property
    def latest_jiffies(self) -> int:
        """The newest tick count a stamp can hold: the captured count plus the
        clock's slack (see observe_capture_span)."""
        return self.jiffies_64 + self.future_slack_s * self.hz

    @property
    def latest_wall_ns(self) -> int:
        """The latest wall-clock time a stamp can hold, likewise."""
        return self.wall_ns + self.future_slack_s * NS_PER_S

    @property
    def up_ticks(self) -> int:
        """Ticks counted since start-up."""
        return self.jiffies_64 - self.initial_jiffies(self.hz)

    def _ticks_before_capture(self, stamp: int) -> int:
        """Ticks from a 32-bit stamp to the captured tick count, for its
        latest reading no further ahead than the clock's slack.

        Negative for a stamp written after the tick counter was captured,
        which happens when memory is copied from a running machine.
        """
        return self.jiffies_64 - latest_not_after(stamp, self.latest_jiffies, 1 << 32)

    def newest_tick_stamp(self, stamps: Iterable[Optional[int]]) -> Optional[int]:
        """The most recent of several 32-bit tick stamps (zero: never set)."""
        stamps = [stamp for stamp in stamps if stamp]
        if not stamps or self.jiffies_64 is None or not self.hz:
            return None
        return min(stamps, key=self._ticks_before_capture)

    def observe_capture_span(
        self,
        sockets: Iterable[Tuple[Iterable[Optional[int]], Optional[int]]],
    ) -> None:
        """Measures how long the copy went on after the clock was read.

        Copying memory from a running machine takes seconds to hours, and the
        machine keeps working meanwhile.  The clock is read where the kernel's
        own data lies, usually early; a socket whose page is copied a minute
        later can carry stamps a minute newer than that clock.  Those stamps
        are right, and they are the only record of how long the copy went on
        after the clock (a lower bound: it says nothing of sockets that did
        nothing meanwhile, or were copied before the clock).

        ``sockets`` are the tick stamps and the TCP-clock stamp of sockets
        reached through the kernel's own tables (objects found by scanning
        may hold anything).  The furthest any of them lies after the clock
        becomes ``capture_span_ns``, and the look-ahead window is widened to
        cover it.  Without this, a tick stamp further ahead than the window
        is read as one that wrapped: 49.7 days too early at HZ=1000.
        """
        if self.wall_ns is None:
            return
        span = 0
        for tick_stamps, microseconds in sockets:
            if microseconds and self.tcp_offset_ns is not None:
                ahead = microseconds * 1000 + self.tcp_offset_ns - self.wall_ns
                if 0 < ahead <= self.MAX_CAPTURE_SPAN_SECONDS * NS_PER_S:
                    span = max(span, ahead)
            elif self.ticks_known:
                # a kernel without the microsecond clock (before 4.13)
                limit = self.MAX_CAPTURE_SPAN_TICK_ONLY_SECONDS * self.hz
                for stamp in tick_stamps:
                    if not stamp:
                        continue
                    ahead_ticks = (stamp - self.jiffies_64) & 0xFFFFFFFF
                    # (unless a reading one wrap earlier is after start-up)
                    if 0 < ahead_ticks <= limit and self._only_reading_of(
                        self.jiffies_64 + ahead_ticks
                    ):
                        span = max(span, -self._ns_back(-ahead_ticks))
        self.capture_span_ns = span
        self.future_slack_s = self.FUTURE_SLACK_SECONDS + span // NS_PER_S + 1

    def _ticks_back(
        self, stamp: Optional[int], minimum_age: Optional[float], latest: bool
    ) -> Optional[int]:
        """Ticks from a 32-bit stamp back to the captured count (see
        jiffies32_to_datetime)."""
        if not stamp or self.jiffies_64 is None or not self.hz:
            return None
        delta = self._ticks_before_capture(stamp)
        if minimum_age is not None:
            # whole wraps, until no younger than the later event (whose age
            # may be read off a clock that drifts: see MAX_DRIFT)
            floor = (
                minimum_age
                - self.UNWRAP_SLACK_SECONDS
                - self.MAX_DRIFT * abs(minimum_age)
            )
            while self._ns_back(delta) / NS_PER_S < floor:
                delta += 1 << 32
        elif not latest and not self._only_reading_of(self.jiffies_64 - delta):
            return None  # a reading one wrap earlier is as possible
        if delta > self.up_ticks:
            return None  # before start-up
        return delta

    def _ns_back(self, ticks: int) -> int:
        """How long before the captured wall clock the tick count ``ticks``
        before the captured one was, in nanoseconds: the ticks' length less
        the skew of the tick count against the clocks (tick_skew_ns)."""
        return ticks * self.tick_ns - self.tick_skew_ns

    def jiffies32_to_datetime(
        self,
        stamp: Optional[int],
        minimum_age: Optional[float] = None,
        latest: bool = True,
    ) -> Optional[datetime.datetime]:
        """The wall-clock time of a 32-bit jiffies stamp; None where it is unknown.

        The stamp is the low 32 bits of the tick counter, so on its own an age
        is only known modulo 2^32 ticks (49.7 days at HZ=1000, 497 days at
        HZ=100).  A stamp of zero means "never set": socket memory starts
        zeroed.

        ``minimum_age`` is the age of a later-or-equal event known from a
        64-bit clock (the socket's last activity).  With it, whole wraps are
        added until the stamp is no younger than that event, which makes the
        answer exact for connections idle for longer than a wrap.  Without
        it, the most recent reading up to the clock's slack after the
        capture is taken: right unless the machine has been up for about a
        wrap or longer (see NetFlow._warn_if_ticks_wrapped); or, with
        ``latest`` False, only a reading no other can stand for
        (_only_reading_of).  A stamp older than start-up was not set by the
        kernel: unknown.
        """
        ticks = self._ticks_back(stamp, minimum_age, latest)
        if ticks is None or self.wall_ns is None:
            return None
        return _ns_datetime(self._wall_ns_ticks_ago(ticks))

    def tick_time_exact(self, when: Optional[datetime.datetime]) -> bool:
        """Whether a time read from a 32-bit tick stamp is exact: the tick
        counter is tied to the clock (ticks_checked), and it is the only time
        the stamp can stand for (_only_reading_of)."""
        ticks = self.datetime_to_jiffies(when)
        return self.ticks_checked and ticks is not None and self._only_reading_of(ticks)

    def _only_reading_of(self, ticks: int) -> bool:
        """Whether a 32-bit tick stamp read as the full count ``ticks`` stands
        for that reading alone: one a wrap earlier would precede start-up,
        and one a wrap later would follow the longest copy
        (MAX_CAPTURE_SPAN_SECONDS after the clock was read)."""
        wrap = 1 << 32
        return (
            ticks - wrap < self.initial_jiffies(self.hz)
            and ticks + wrap - self.jiffies_64 > self.MAX_CAPTURE_SPAN_SECONDS * self.hz
        )

    def jiffies_to_datetime(self, stamp: Optional[int]) -> Optional[datetime.datetime]:
        """Full-width jiffies value (for example a timer's expiry).  Callers
        bound it: no later than the capture, no earlier than start-up."""
        if stamp is None or not self.ticks_known:
            return None
        return _ns_datetime(self._wall_ns_ticks_ago(self.jiffies_64 - stamp))

    def _wall_ns_ticks_ago(self, ticks: int) -> int:
        """Wall-clock time of the tick count ``ticks`` before the captured one."""
        return self.wall_ns - self._ns_back(ticks)

    def datetime_to_jiffies(self, when: Optional[datetime.datetime]) -> Optional[int]:
        """The full-width tick count at a moment (inverse of jiffies_to_datetime)."""
        if when is None or not self.ticks_known:
            return None
        behind_ns = self.wall_ns + self.tick_skew_ns - _datetime_ns(when)
        return self.jiffies_64 - behind_ns // self.tick_ns

    def timer_deadline(
        self, value: Optional[int], size: int, longest_s: int
    ) -> Optional[int]:
        """A timer's deadline, held in ``size`` bytes, as a full tick count.

        Timer deadlines are ``unsigned long``: the whole tick counter on a
        64-bit kernel, only its low 32 bits on a 32-bit one (and in the
        ``u32 tw_ttd`` of 3.10 to 4.0).  A narrow value is taken as its latest
        reading no further ahead of the capture than a timer of ``longest_s``
        seconds (and the clock's slack): right unless the machine has been up
        for longer than a wrap (see NetFlow._warn_if_ticks_wrapped).  A
        deadline before start-up is not one.
        """
        if value is None or not self.ticks_known:
            return None
        if size < 8:
            limit = self.latest_jiffies + longest_s * self.hz
            value = latest_not_after(value, limit, 1 << (8 * size))
        return value if value >= self.initial_jiffies(self.hz) else None

    def timer_armed_at(
        self, deadline: Optional[int], length_s: int
    ) -> Optional[datetime.datetime]:
        """When a timer due at ``deadline`` (a full tick count) was armed for
        ``length_s`` seconds.  A timer is armed after start-up and no later
        than the capture (give or take the clock's slack): a deadline that
        says otherwise is not one."""
        if deadline is None or not self.ticks_known:
            return None
        armed = deadline - length_s * self.hz
        if not self.initial_jiffies(self.hz) <= armed <= self.latest_jiffies:
            return None
        return self.jiffies_to_datetime(armed)

    #: bit of ``tick_sched.flags`` that says the CPU is idle (6.10 and later;
    #: a bit-field member ``idle_active`` before)
    TS_FLAG_IDLE_ACTIVE = 1 << 2

    #: What ties the tick counter to the clock (tick_anchor): nothing, the
    #: records of idle CPUs, or the connections (4.20 and later).
    UNCHECKED_ANCHOR = "tick counter"
    PER_CPU_ANCHOR = "per-CPU tick records"
    SOCKETS_ANCHOR = "sockets"
    skew_sockets = 0  # how many sockets moved the anchor (_correct_late_anchor)

    @property
    def ticks_checked(self) -> bool:
        """Whether something in the image ties the tick counter to the clock.
        Where nothing does, the two may have been copied at different moments
        and every time read from a tick stamp is off by the gap, unseen."""
        return self.tick_anchor != self.UNCHECKED_ANCHOR

    def _cpu_tick_records(
        self, vmlinux, context, bases: Optional[List[Optional[int]]]
    ) -> List[Tuple[int, int, bool]]:
        """Reads, per CPU, ``(tick count, monotonic ns, idle now)``.

        Each time a CPU goes idle it notes the time (``tick_sched.
        idle_entrytime``) and, microseconds later, the tick count
        (``last_jiffies``).  The two sit in one structure, so unlike the
        global tick counter and the timekeeper, which are separate variables
        in different pages, they are consistent with each other even in an
        image copied from a running machine.  For a CPU that is idle at the
        capture the time lies within the tick that was counted.
        """
        records: List[Tuple[int, int, bool]] = []
        try:
            if bases is None or not vmlinux.has_symbol("tick_cpu_sched"):
                return records
            tick_sched = vmlinux.get_type("tick_sched")
            if not (
                tick_sched.has_member("last_jiffies")
                and tick_sched.has_member("idle_entrytime")
            ):
                return records
            layer = context.layers[vmlinux.layer_name]
            mask = (1 << (8 * vmlinux.get_type("pointer").size)) - 1
            # 64-bit x86 kernels up to 6.14 keep a per-CPU variable's symbol as a
            # small offset into each CPU's area; elsewhere it is an address in
            # the template area and the per-CPU offset is a difference.
            symbol = vmlinux.get_symbol("tick_cpu_sched").address
            if symbol >= 1 << 24:
                symbol = vmlinux.get_absolute_symbol_address("tick_cpu_sched")
            for base in bases:
                if base is None:
                    continue  # (its entry is not in the image)
                address = (symbol + base) & mask
                if not layer.is_valid(address, tick_sched.size):
                    continue
                record = vmlinux.object(
                    object_type="tick_sched", offset=address, absolute=True
                )
                if record.has_member("idle_active"):
                    idle = bool(int(record.idle_active))
                elif record.has_member("flags"):
                    idle = bool(int(record.flags) & self.TS_FLAG_IDLE_ACTIVE)
                else:
                    idle = False
                ticks = int(record.last_jiffies)
                entered = self._ktime(record.idle_entrytime)
                if ticks and entered > 0:
                    records.append((ticks, entered, idle))
        except READ_ERRORS as error:
            vollog.debug("Cannot read the per-CPU tick records: %s", error)
        return records

    def apply_cpu_tick_records(
        self,
        records: Iterable[Tuple[int, int, bool]],
        pointer_size: int,
        grid_ns: Optional[int],
    ) -> None:
        """Anchors tick stamps to the clock with the per-CPU records.

        A stamp is dated by its distance in ticks from the global tick
        counter, and that counter is taken to be as old as the timekeeper's
        clock reading.  In an image that is not a single instant the two were
        captured at different moments, and every tick-based time is off by the
        gap.  A record from an idle CPU says in which tick a known monotonic
        time fell; ticks have a fixed length and all begin on one grid
        (``grid_ns`` is any one boundary), so this fixes when every tick began,
        with no reference to the moment of capture.

        Sets ``tick_skew_ns``: the monotonic time at which the captured tick
        count began, minus the timekeeper's monotonic time.  In a consistent
        image it lies within one tick below zero.
        """
        if not self.ticks_known or self.mono_ns is None:
            return
        tick_ns = self.tick_ns
        # the record may have been copied long after the clock was read
        latest = self.mono_ns + self.MAX_CAPTURE_SPAN_SECONDS * NS_PER_S
        votes: Dict[int, int] = collections.Counter()
        for ticks, entered, idle in records:
            if not idle:
                # A CPU that has left idle may carry a time newer than its
                # tick count by the length of its last sleep.
                continue
            if pointer_size < 8:
                # only the low 32 bits are kept: take the nearest count
                ticks = latest_not_after(ticks, self.latest_jiffies, 1 << 32)
            if not 0 < entered < latest:
                continue
            if grid_ns is not None:
                began = latest_not_after(grid_ns, entered, tick_ns)  # its start
            else:
                began = entered - tick_ns // 2  # within half a tick of it
            skew = began + (self.jiffies_64 - ticks) * tick_ns - self.mono_ns
            if abs(skew) < 3600 * NS_PER_S:
                votes[skew] += 1
        if not votes:
            return
        self.tick_skew_ns = max(votes, key=lambda skew: (votes[skew], -abs(skew)))
        self.tick_anchor = self.PER_CPU_ANCHOR

    def report_tick_skew(self) -> None:
        """Warns where the anchor moved the ticks by more than two: the tick
        counter and the clock were copied at different moments."""
        if not self.tick_skew_ns or abs(self.tick_skew_ns) <= 2 * self.tick_ns:
            return
        sources = []
        if self.tick_anchor == self.PER_CPU_ANCHOR:
            sources.append(self.PER_CPU_ANCHOR)
        if self.skew_sockets:
            sources.append(f"{self.skew_sockets} sockets")
        vollog.warning(
            "This image is not a single instant: the kernel's tick counter and "
            "wall clock were captured %.3f s apart. Times derived from tick "
            "stamps were corrected using %s.",
            abs(self.tick_skew_ns) / NS_PER_S,
            " and ".join(sources),
        )

    def tcp_us_to_wall_ns(self, microseconds: Optional[int]) -> Optional[int]:
        """A TCP-clock stamp in microseconds (``tcp_sock.tcp_mstamp``,
        ``tcp_request_sock.snt_synack``) as wall-clock nanoseconds."""
        if not microseconds or self.tcp_offset_ns is None or self.wall_ns is None:
            return None
        wall = microseconds * 1000 + self.tcp_offset_ns
        if wall > self.latest_wall_ns:
            return None  # later than the copy can have run: not a real stamp
        return wall

    def tcp_ms32_to_datetime(
        self, stamp: Optional[int], not_after: Optional[int] = None
    ) -> Optional[datetime.datetime]:
        """A TCP-clock stamp in milliseconds of which only the low 32 bits are
        kept (``inet_timewait_sock.tw_entry_stamp``; they repeat every 49.7
        days), taken as its latest reading not after ``not_after``: a full
        tick count known to come no earlier than the stamp, such as the
        deadline of the timer armed when it was taken.  Without one, its
        latest reading not after the capture, and only if a reading one
        repeat earlier would lie before start-up."""
        if not stamp or self.tcp_offset_ns is None or self.wall_ns is None:
            return None
        if not_after is None:
            limit_ns = self.latest_wall_ns
        else:
            limit_ns = self._wall_ns_ticks_ago(self.jiffies_64 - not_after) + int(
                self.UNWRAP_SLACK_SECONDS * NS_PER_S
            )
        limit_ms = (limit_ns - self.tcp_offset_ns) // 1_000_000
        reading = latest_not_after(stamp, limit_ms, 1 << 32)
        if reading <= 0 or (not_after is None and reading > 1 << 32):
            return None  # before start-up, or which repeat is meant is not known
        return self.tcp_us_to_datetime(reading * 1000)

    def tcp_us_to_datetime(
        self, microseconds: Optional[int]
    ) -> Optional[datetime.datetime]:
        return _ns_datetime(self.tcp_us_to_wall_ns(microseconds))

    def tcp_us_age(self, microseconds: Optional[int]) -> Optional[float]:
        """Seconds between a TCP-clock stamp and the captured clock.

        Negative for a stamp written after the clock was read.
        """
        wall = self.tcp_us_to_wall_ns(microseconds)
        return None if wall is None else (self.wall_ns - wall) / NS_PER_S

    def _tcp_offset_samples(
        self, pairs: Iterable[Tuple[int, int]], nominal: Optional[int]
    ) -> List[int]:
        """``wall(tick stamp) - tcp stamp`` for each socket, largest first
        (see calibrate_tcp_clock)."""
        differences = []
        for stamp, microseconds in pairs:
            if not stamp or not microseconds:
                continue
            wall = self._wall_ns_ticks_ago(self._ticks_before_capture(stamp))
            difference = wall - microseconds * 1000
            # Both candidate clocks start at boot, so the offset is within
            # drift of the monotonic one; anything else is a wrapped stamp.
            if nominal is None or abs(difference - nominal) < 86_400 * NS_PER_S:
                differences.append(difference)
        return sorted(differences, reverse=True)

    def _correct_late_anchor(self, differences: List[int], nominal: int) -> int:
        """Moves the tick anchor back where sockets show it late.

        With TCP's clock the monotonic one, ``wall(tick stamp) - tcp stamp``
        is at most the clock offset on every socket: the kernel refreshes the
        TCP stamp before it sets a tick stamp (calibrate_tcp_clock).  A
        socket above it shows that every tick is dated late by at least that
        much: the tick counter copied before the clock in an image of a
        running machine, the clock read when the kernel handled the tick
        rather than when it began, or, from a per-CPU record, a tick the
        kernel had not yet counted when the CPU went idle (a virtual machine
        can count one late).  Three sockets must show it.  The per-CPU anchor
        lies on the grid of tick starts, and moves by whole ticks.  Returns
        how far it moved.
        """
        late = differences[2] - nominal
        if late <= 0:
            return 0
        if self.tick_anchor == self.PER_CPU_ANCHOR:
            late = -(-late // self.tick_ns) * self.tick_ns
        else:
            self.tick_anchor = self.SOCKETS_ANCHOR
        self.tick_skew_ns -= late
        self.skew_sockets = len(differences)
        return late

    def calibrate_tcp_clock(self, pairs: Iterable[Tuple[int, int]]) -> None:
        """Works out which clock TCP's microsecond stamps count in.

        Since 4.20 that clock is CLOCK_MONOTONIC, whose offset to wall-clock
        time the timekeeper gives exactly.  From 4.13 to 4.19 it is the
        scheduler clock (``local_clock()``), which also starts near zero at
        boot but is not steered by NTP and drifts away from the monotonic
        clock; distribution kernels may carry either.

        Sockets themselves show the offset.  Each ``pair`` is one socket's
        newest tick stamp (wall-clock known from jiffies) and its TCP-clock
        stamp.  The kernel refreshes the TCP-clock stamp whenever it sets a
        tick stamp and at other times too, so for every socket

            wall(tick stamp) - tcp stamp  <=  offset

        with equality (to within one tick) on any socket whose last event was
        a packet.  The largest value that several sockets agree on is therefore
        the offset.
        """
        nominal = self.offs_real_ns
        known_monotonic = self.tcp_clock_monotonic
        self.tcp_offset_ns = nominal
        self.tcp_clock_source = "monotonic" if known_monotonic else "assumed monotonic"
        if not self.ticks_known:
            return
        differences = self._tcp_offset_samples(pairs, nominal)
        if known_monotonic and nominal is not None and len(differences) >= 3:
            moved = self._correct_late_anchor(differences, nominal)
            differences = [difference - moved for difference in differences]
        # the largest difference with two more within two ticks below it
        top = next(
            (
                difference
                for difference, third in zip(differences, differences[2:])
                if difference - third <= 2 * self.tick_ns
            ),
            None,
        )
        if top is None:
            vollog.debug("TCP clock: too few sockets to calibrate, assuming monotonic")
            return
        if nominal is not None and abs(top - nominal) <= 2 * self.tick_ns:
            self.tcp_clock_source = "monotonic"
            if known_monotonic and self.tick_anchor != self.PER_CPU_ANCHOR:
                self.tick_anchor = self.SOCKETS_ANCHOR  # they agree with it
            return
        if known_monotonic:
            # Sockets lie below the offset by any refresh of the TCP clock
            # that set no tick stamp (a delayed ACK): a tick counter copied
            # after the clock cannot be told from that, and is left.
            vollog.debug("TCP clock: sockets lie below it; ticks as anchored")
            return
        self.tcp_offset_ns = top
        self.tcp_clock_source = "calibrated"
        if nominal is not None:
            vollog.info(
                "TCP clock is not the monotonic clock on this kernel: it is "
                "%.3f s %s it. Calibrated from %d sockets.",
                abs(top - nominal) / NS_PER_S,
                "behind" if top >= nominal else "ahead of",
                len(differences),
            )


def _sock_common_fields(
    prefix: str, old_dport: Optional[str] = None, old_num: Optional[str] = None
) -> Dict[str, Tuple[Tuple[str, ...], str]]:
    """The members of ``struct sock_common``, which every TCP object begins
    with, under ``prefix``.  Before 3.8 the ports were members of the
    enclosing structure (``old_dport``, ``old_num``)."""

    def paths(name: str, *older: Optional[str]) -> Tuple[str, ...]:
        return (prefix + name, *(path for path in older if path))

    return {
        "family": (paths("skc_family"), "u"),
        "state": (paths("skc_state"), "u"),
        "daddr": (paths("skc_daddr"), "bytes"),
        "rcv_saddr": (paths("skc_rcv_saddr"), "bytes"),
        "dport": (paths("skc_dport", old_dport), "bytes"),  # network byte order
        "num": (paths("skc_num", old_num), "u"),  # local port, host byte order
        "v6_daddr": (paths("skc_v6_daddr"), "bytes"),
        "v6_rcv_saddr": (paths("skc_v6_rcv_saddr"), "bytes"),
        "prot": (paths("skc_prot"), "u"),
        # possible_net_t { struct net *net; } since 4.1, a bare pointer before,
        # and an empty struct without network namespaces: read the member whole.
        "net": (paths("skc_net"), "u"),
        # refcount_t since 4.11, atomic_t before
        "refcnt": (
            paths("skc_refcnt.refs.counter", prefix + "skc_refcnt.counter"),
            "s",
        ),
    }


# Members read from a full TCP socket.  tcp_sock begins with
# inet_connection_sock, which begins with inet_sock, which begins with sock,
# which begins with sock_common, so every path starts from tcp_sock.
_INET = "inet_conn.icsk_inet."
_SK = _INET + "sk."
_SKC = _SK + "__sk_common."
_TCP_SOCK_FIELDS: Dict[str, Tuple[object, ...]] = {
    **_sock_common_fields(_SKC, _INET + "inet_dport", _INET + "inet_num"),
    "flags": ((_SKC + "skc_flags", _SK + "sk_flags"), "u"),  # in sock before 4.4
    "nulls_node": (_SKC + "skc_nulls_node", "bytes"),  # only its offset is used
    # inet_sock: the bound port in network byte order.  skc_num is zeroed
    # when the port is released at close, this copy is not.
    "sport": (_INET + "inet_sport", "bytes"),
    # sock
    "prot_creator": (_SK + "sk_prot_creator", "u"),
    "socket": (_SK + "sk_socket", "u"),
    "wait_queue": (_SK + "sk_wq", "u"),  # (see SocketWaiters)
    # How many times the socket was disconnected (connect with AF_UNSPEC;
    # 6.6).  A socket made by accepting starts from its listener's count.
    "disconnects": (_SK + "sk_disconnects", "u"),
    # The longest queue of connections listen() allowed: set by listening,
    # and copied to the sockets made by accepting (see _renumbered).
    "backlog": (_SK + "sk_max_ack_backlog", "u"),
    # SOCK_BINDPORT_LOCK: bound to a port it named; a socket made by
    # accepting starts without it (see _disconnected)
    "userlocks": (_SK + "sk_userlocks", "u"),
    # the bucket of its port (inet_bind_bucket): a socket made by accepting
    # shares its listener's (see _read_bind_buckets)
    "bind_bucket": ("inet_conn.icsk_bind_hash", "u"),
    # Set only on a socket made by accepting a connection
    # (tcp_v4_syn_recv_sock): the interface (an index, never 0) and the
    # time-to-live of the packet that completed the handshake.  The kernel
    # refuses the options that would set them on a TCP socket
    # (IP_MULTICAST_IF, IP_MULTICAST_TTL).  An IPv6 socket's are in its
    # ipv6_pinfo, at pinet6 (_IPV6_ACCEPT_FIELDS).
    "mc_index": (_INET + "mc_index", "u"),
    "mc_ttl": (_INET + "mc_ttl", "u"),
    "pinet6": (_INET + "pinet6", "u"),
    # made by the kernel for its own use (sock_create_kern; 4.11), and so is
    # every connection a listener so made accepts
    "kern_sock": (_SK + "sk_kern_sock", "u"),
    # where a user of the socket keeps its own record, flags in the low bits
    # (an SMC socket's, at the TCP socket under it: see _credit_smc)
    "user_data": (_SK + "sk_user_data", "u"),
    "type": (_SK + "sk_type", "u"),
    "protocol": (_SK + "sk_protocol", "u"),
    "uid": (_SK + "sk_uid.val", "u"),
    # before 5.16 a tagged union: with its low bit set it holds class-id
    # data, not a pointer
    "cgroup": ((_SK + "sk_cgrp_data.cgroup", _SK + "sk_cgrp_data.val"), "u"),
    # inet_connection_sock
    "lrcvtime": ("inet_conn.icsk_ack.lrcvtime", "u"),
    # a listener's TCP_DEFER_ACCEPT
    "defer_accept": ("inet_conn.icsk_accept_queue.rskq_defer_accept", "u"),
    # tcp_sock: running totals, 64-bit (4.1 and later; before 3.9 a 32-bit
    # bytes_acked belongs to a retired congestion-control feature,
    # appropriate byte counting, and is no such total)
    "bytes_sent": ("bytes_sent", "u", 8),
    "bytes_acked": ("bytes_acked", "u", 8),
    "bytes_received": ("bytes_received", "u", 8),
    "bytes_retrans": ("bytes_retrans", "u", 8),
    "total_retrans": ("total_retrans", "u"),
    # chosen only in repair mode (TCP_REPAIR, from 3.5), and not cleared on
    # leaving it: a connection rebuilt that way keeps it (see _rebuilt)
    "repair_queue": ("repair_queue", "u"),
    # when a connection's first SYN was sent (tcp_connect(); a repeat sets
    # it only where it is zero): jiffies before 4.13, then TCP's clock in
    # milliseconds, or microseconds where the connection uses them
    "retrans_stamp": ("retrans_stamp", "u"),
    "tcp_usec_ts": ("tcp_usec_ts", "u"),  # 6.7
    # TCP_FASTOPEN_CONNECT (4.11): the first SYN waits for the first data
    "fastopen_connect": ("fastopen_connect", "u"),
    "segs_out": ("segs_out", "u"),
    "segs_in": ("segs_in", "u"),
    "data_segs_out": ("data_segs_out", "u"),
    "data_segs_in": ("data_segs_in", "u"),
    "lsndtime": ("lsndtime", "u"),
    "rcv_tstamp": ("rcv_tstamp", "u"),
    "tcp_mstamp": ("tcp_mstamp", "u"),
    # struct skb_mstamp in 4.12
    "tcp_mstamp_jiffies": ("tcp_mstamp.stamp_jiffies", "u"),
    "srtt_us": ("srtt_us", "u"),
    "srtt": ("srtt", "u"),  # (before 3.15: in ticks)
    "write_seq": ("write_seq", "u"),
    "snd_una": ("snd_una", "u"),
    "max_window": ("max_window", "u"),
    "rcv_nxt": ("rcv_nxt", "u"),
    "copied_seq": ("copied_seq", "u"),
    "mss_clamp": ("rx_opt.mss_clamp", "u"),
    # Set when the socket is created (tcp_init_sock and the address family's
    # init function) and never zero afterwards; see SockDecoder.foreign_ranges.
    "sync_mss": ("inet_conn.icsk_sync_mss", "u"),
    "af_ops": ("inet_conn.icsk_af_ops", "u"),
    "rto": ("inet_conn.icsk_rto", "u"),
    "mss_cache": ("mss_cache", "u"),
    "snd_ssthresh": ("snd_ssthresh", "u"),
    "snd_cwnd_clamp": ("snd_cwnd_clamp", "u"),
    "af_specific": ("af_specific", "u"),  # with TCP MD5 signatures configured
}

# Members that hold these values from the object's creation on, by kind
# (see SockDecoder.foreign_ranges):
#   a full socket: sync_mss, the address of tcp_sync_mss; af_ops and
#     af_specific, the address family's operations (OPERATION_TABLES); rto,
#     mss_cache, snd_ssthresh and snd_cwnd_clamp, never zero
#   a TIME_WAIT entry: substate, TIME_WAIT or FIN_WAIT2 (not its timer's
#     function, which 6.11 and later clear when the entry is ended early)
#   a request: rsk_ops, a kernel address (the address family's request
#     operations)
INVARIANT_MEMBERS = {
    "sock": (
        "sync_mss",
        "af_ops",
        "af_specific",
        "rto",
        "mss_cache",
        "snd_ssthresh",
        "snd_cwnd_clamp",
    ),
    "timewait": ("substate",),
    "request": ("rsk_ops",),
}
# The kernel variables some of those can hold, by member: (those every kernel
# with the member has, IPv6 built in; those it may have, Multipath TCP's).
# Where the symbol file lacks one of the first (IPv6 a module), any kernel
# address is taken.  af_ops is not among them: SMC points a listener's at a
# copy of its own.
OPERATION_TABLES = {
    "sync_mss": (("tcp_sync_mss",), ()),
    "af_specific": (
        (
            "tcp_sock_ipv4_specific",
            "tcp_sock_ipv6_specific",
            "tcp_sock_ipv6_mapped_specific",
        ),
        (),
    ),
    "rsk_ops": (
        ("tcp_request_sock_ops", "tcp6_request_sock_ops"),
        (
            "subflow_request_sock_ops",  # 5.6 to 5.8
            "mptcp_subflow_request_sock_ops",
            "mptcp_subflow_v4_request_sock_ops",
            "mptcp_subflow_v6_request_sock_ops",
        ),
    ),
}
KERNEL_ADDRESS_INVARIANTS = (*OPERATION_TABLES, "af_ops")
# What KFENCE fills the rest of an object's page with, from its start: byte
# i is 0xAA ^ (i & 7) (mm/kfence/kfence.h, 5.12 to 7.3)
KFENCE_CANARY = bytes(0xAA ^ index for index in range(8))
# The smallest page an architecture maps: the default where the kernel's
# layer does not say (16 and 64 KiB are arm64 kernel options), and a step
# that divides every page.
PAGE_SIZE = 4096

# Without these a socket cannot be recognised or named at all.
ESSENTIAL_MEMBERS = (
    "family",
    "state",
    "daddr",
    "rcv_saddr",
    "prot",
    "prot_creator",
    "dport",
    "num",
)
# ... and these besides, which the decoder checks: a socket whose part
# holding any of them lies in a reused page is not shown at all.
IDENTITY_MEMBERS = (*ESSENTIAL_MEMBERS, "type", "protocol", "net")

#: The bits of a TCP socket read per connection, and what cannot be told
#: where the symbol file gives one no place
UNPLACED_BIT_EFFECTS = {
    "fastopen_connect": "whether a connection held back its first packet for "
    "its first data (TCP_FASTOPEN_CONNECT, 4.11) cannot be read, so no opening "
    "time is called exact",
    "tcp_usec_ts": "whether a connection keeps TCP's times in microseconds "
    "(6.7) cannot be read, so a connection attempt still waiting is given no "
    "opening time",
    "kern_sock": "whether a connection was made by the kernel for its own use "
    "(4.11) cannot be read, so one held by no process shows as UNOWNED, not "
    "KERNEL",
}
# What names an object: its ports and addresses (and an IPv6 one's IPv6
# addresses, V6_MEMBERS); and, by kind, the members decode checks (against
# SockDecoder._allowed) before it looks at page shares.  A full socket's sk_prot
# can be swapped, so is not one of them.
NAME_MEMBERS = ("daddr", "rcv_saddr", "dport", "num", "sport")
V6_MEMBERS = ("v6_daddr", "v6_rcv_saddr")
CHECKED_MEMBERS = {
    "sock": ("family", "state", "prot_creator", "type", "protocol"),
    "timewait": ("family", "state", "prot"),
    "request": ("family", "state", "prot"),
}

# What accepting a connection over IPv6 sets in the socket's ipv6_pinfo
# (tcp_v6_syn_recv_sock), as mc_index and mc_ttl over IPv4 (an IPv4
# connection at an IPv6 socket has both); the hop limit is a 9-bit field
# before 6.7 (StructReader reads it so).
_IPV6_ACCEPT_FIELDS: Dict[str, Tuple[object, ...]] = {
    "mcast_oif": ("mcast_oif", "u"),
    "mcast_hops": ("mcast_hops", "u"),
}

# Before 3.13 the IPv6 addresses were not in sock_common.  An IPv6 TCP socket
# is a tcp6_sock: a tcp_sock followed by an ipv6_pinfo that holds them.
_TCP6_SOCK_FIELDS: Dict[str, Tuple[object, ...]] = {
    "v6_daddr": ("inet6.daddr", "bytes"),
    "v6_rcv_saddr": ("inet6.rcv_saddr", "bytes"),
}
# Likewise an IPv6 time-wait entry carried them in a block found through
# tw_ipv6_offset.
_TIMEWAIT6_FIELDS: Dict[str, Tuple[object, ...]] = {
    "v6_daddr": ("tw_v6_daddr", "bytes"),
    "v6_rcv_saddr": ("tw_v6_rcv_saddr", "bytes"),
}

_TIMEWAIT_FIELDS: Dict[str, Tuple[object, ...]] = {
    **_sock_common_fields("__tw_common.", "tw_dport", "tw_num"),
    "substate": ("tw_substate", "u"),
    "sport": ("tw_sport", "bytes"),
    "ipv6_offset": ("tw_ipv6_offset", "u"),  # before 3.13
    # its timer's deadline in jiffies; before 4.1 its "time to die"
    "timer": (("tw_timer.expires", "tw_ttd"), "u"),
    # TCP_TIMEWAIT_LEN, or 3.5 RTO with tcp_tw_recycle on (before 4.12; the
    # member went a little later)
    "timeout": ("tw_timeout", "u"),
    # from 6.14: the socket's last activity when the entry replaced it, in
    # milliseconds of the TCP clock (low 32 bits); moved only by the FIN that
    # ends a FIN_WAIT2 entry
    "entry_stamp": ("tw_entry_stamp", "u"),
}

# tcp_request_sock > inet_request_sock > request_sock
_REQUEST_FIELDS: Dict[str, Tuple[object, ...]] = {
    **_sock_common_fields("req.req.__req_common."),
    "rsk_ops": ("req.req.rsk_ops", "u"),
    # When the SYN-ACK was sent: microseconds of the TCP clock (u64, 4.13 and
    # later), or a 32-bit tick count (in struct skb_mstamp from 4.4 to 4.12,
    # which holds two and is not read as one number; the member itself
    # before).
    "snt_synack": ("snt_synack", "u", 8),
    "snt_synack_jiffies": (("snt_synack.stamp_jiffies", "snt_synack"), "u", 4),
    # 4.4-4.12: the stamp's other half, microseconds of local_clock (low 32
    # bits); no date, but it tells apart requests answered in one tick
    "snt_synack_us": ("snt_synack.stamp_us", "u"),
    # the sequence number its SYN-ACK carried: the accepted socket's first
    "snt_isn": ("snt_isn", "u"),
}


def sequence_gap(values: Dict[str, object], ahead: str, behind: str) -> Optional[int]:
    """Bytes between two sequence numbers, or a sequence number and a count
    of bytes since another; None if either is not known (a member in a
    reused page of a partly overwritten socket)."""
    later, earlier = values.get(ahead), values.get(behind)
    return None if later is None or earlier is None else (later - earlier) & 0xFFFFFFFF


def accepted_start(values: Dict[str, object]) -> Optional[int]:
    """The sequence number an accepted socket started from, the one its
    SYN-ACK carried (``tcp_create_openreq_child()`` sets ``snd_una`` one past
    it): ``snd_una`` less the bytes acknowledged since, less one.  None if
    either is not known."""
    gap = sequence_gap(values, "snd_una", "bytes_acked")
    return None if gap is None else (gap - 1) & 0xFFFFFFFF


def siphash24(key: bytes, data: bytes) -> int:
    """SipHash-2-4 of ``data`` under a 16-byte key (the kernel's siphash())."""
    mask = 0xFFFFFFFFFFFFFFFF
    k0, k1 = struct.unpack("<QQ", key)
    v0 = k0 ^ 0x736F6D6570736575
    v1 = k1 ^ 0x646F72616E646F6D
    v2 = k0 ^ 0x6C7967656E657261
    v3 = k1 ^ 0x7465646279746573

    def rounds(count: int) -> None:
        nonlocal v0, v1, v2, v3
        for _ in range(count):
            v0 = (v0 + v1) & mask
            v1 = ((v1 << 13) | (v1 >> 51)) & mask
            v1 ^= v0
            v0 = ((v0 << 32) | (v0 >> 32)) & mask
            v2 = (v2 + v3) & mask
            v3 = ((v3 << 16) | (v3 >> 48)) & mask
            v3 ^= v2
            v0 = (v0 + v3) & mask
            v3 = ((v3 << 21) | (v3 >> 43)) & mask
            v3 ^= v0
            v2 = (v2 + v1) & mask
            v1 = ((v1 << 17) | (v1 >> 47)) & mask
            v1 ^= v2
            v2 = ((v2 << 32) | (v2 >> 32)) & mask

    # the last word: the bytes left over, zeros, and the length's low byte
    padded = data + bytes(7 - len(data) % 8) + bytes([len(data) & 0xFF])
    for offset in range(0, len(padded), 8):
        word = int.from_bytes(padded[offset : offset + 8], "little")
        v3 ^= word
        rounds(2)
        v0 ^= word
    v2 ^= 0xFF
    rounds(4)
    return v0 ^ v1 ^ v2 ^ v3


_MD5_SHIFTS = (
    [7, 12, 17, 22] * 4 + [5, 9, 14, 20] * 4 + [4, 11, 16, 23] * 4 + [6, 10, 15, 21] * 4
)
_MD5_SINES = [
    int(abs(math.sin(index + 1)) * (1 << 32)) & 0xFFFFFFFF for index in range(64)
]


def md5_transform(state: Iterable[int], block: List[int]) -> List[int]:
    """One MD5 compression step on 32-bit words (the kernel's md5_transform())."""
    mask = 0xFFFFFFFF
    start = list(state)
    a, b, c, d = start
    for index in range(64):
        if index < 16:
            mixed, word = (b & c) | (~b & d), index
        elif index < 32:
            mixed, word = (d & b) | (~d & c), (5 * index + 1) % 16
        elif index < 48:
            mixed, word = b ^ c ^ d, (3 * index + 5) % 16
        else:
            mixed, word = c ^ (b | (~d & mask)), (7 * index) % 16
        mixed = (mixed + a + _MD5_SINES[index] + block[word]) & mask
        shift = _MD5_SHIFTS[index]
        a, d, c = d, c, b
        b = (b + ((mixed << shift | mixed >> (32 - shift)) & mask)) & mask
    return [(old + new) & mask for old, new in zip(start, (a, b, c, d))]


class IsnClock:
    """Dates the opening of a connection from its initial sequence number.

    Every TCP connection numbers its bytes from a starting value it picks
    itself, the initial sequence number.  Linux picks

        hash(local address, remote address, local port, remote port, secret)
        + wall-clock time in units of 64 ns        (all modulo 2^32)

    The secret is 16 random bytes the kernel draws once (64 bytes, and MD5
    instead of SipHash, before 4.11) and keeps in ``net_secret``, which is in
    the image.  A socket no longer stores its starting number, but it stores
    how far it has got (``snd_una``) and how many bytes that is from the
    start (``bytes_acked``), so the start is the difference.  Taking the hash
    away from it leaves the clock reading at the moment the number was
    picked: the ``connect()`` call on the side that opened the connection,
    the arrival of the first packet on the side that accepted it.

    The reading is only 32 bits of 64 ns: it repeats every 2^38 ns, 274.88
    seconds.  It says when within such a period the connection was opened, to
    64 ns, but not in which period; that takes a bound from elsewhere.
    """

    PERIOD_NS = 1 << 38

    def __init__(self, secret: bytes) -> None:
        if len(secret) not in (16, 64):
            raise ValueError("net_secret is 16 bytes (SipHash) or 64 bytes (MD5)")
        self._secret = bytes(secret)

    @classmethod
    def from_kernel(
        cls, context, vmlinux, byteorder: str, kernel_version: Optional[Tuple[int, int]]
    ) -> Optional["IsnClock"]:
        """Reads the secret; None where it is missing or was never drawn."""
        if byteorder != "little" or not vmlinux.has_symbol("net_secret"):
            return None
        size = _secret_size(vmlinux, "net_secret", kernel_version, 16, 64)
        secret = _read_symbol(context, vmlinux, "net_secret", size)
        if secret is None or not any(secret):
            return None  # drawn at the first connection; there has been none
        return cls(secret)

    def hash32(self, values: Dict[str, object]) -> Optional[int]:
        """The address-and-port part of the socket's initial sequence number."""
        inputs = _hash_inputs(values)
        if inputs is None:
            return None
        family, local, remote, sport, dport = inputs
        if len(self._secret) == 16:  # SipHash
            ports = sport + dport if family == AF_INET6 else dport + sport
            return siphash24(self._secret, local + remote + ports) & 0xFFFFFFFF
        words = struct.unpack("<16I", self._secret)
        # the kernel adds the ports as they sit in memory, read as a number
        ports = int.from_bytes(dport + sport, "little")
        if family == AF_INET6:
            remote_words = struct.unpack("<4I", remote)
            block = [(own + add) & 0xFFFFFFFF for own, add in zip(words, remote_words)]
            block += [(words[4] + ports) & 0xFFFFFFFF, *words[5:]]
            return md5_transform(struct.unpack("<4I", local), block)[0]
        state = (*struct.unpack("<2I", local + remote), ports, words[15])
        return md5_transform(state, list(words))[0]

    def phase_ns(self, values: Dict[str, object]) -> Optional[int]:
        """Wall-clock time of the opening, modulo PERIOD_NS.

        The opening side counts its SYN as one acknowledged byte and the
        accepting side does not, so the start is known to within one unit:
        64 ns.
        """
        start = sequence_gap(values, "snd_una", "bytes_acked")
        if start is None and values.get("state") == TCP_SYN_SENT:
            # Kernels before 4.1 do not count acknowledged bytes, but while
            # the first packet is unanswered there are none.
            start = values.get("snd_una")
        hashed = self.hash32(values)
        if start is None or hashed is None:
            return None
        return ((start - hashed) & 0xFFFFFFFF) << 6


def sha1_transform(state: Iterable[int], block: bytes) -> List[int]:
    """One SHA-1 compression step on a 64-byte block (the kernel's sha_transform())."""
    mask = 0xFFFFFFFF
    words = list(struct.unpack(">16I", block))
    for index in range(16, 80):
        mixed = (
            words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16]
        )
        words.append((mixed << 1 | mixed >> 31) & mask)
    start = list(state)
    a, b, c, d, e = start
    for index, word in enumerate(words):
        if index < 20:
            mixed, constant = (b & c) | (~b & d), 0x5A827999
        elif index < 40:
            mixed, constant = b ^ c ^ d, 0x6ED9EBA1
        elif index < 60:
            mixed, constant = (b & c) | (b & d) | (c & d), 0x8F1BBCDC
        else:
            mixed, constant = b ^ c ^ d, 0xCA62C1D6
        rotated = (a << 5 | a >> 27) & mask
        a, b, c, d, e = (
            (rotated + (mixed & mask) + e + constant + word) & mask,
            a,
            (b << 30 | b >> 2) & mask,
            c,
            d,
        )
    return [(old + new) & mask for old, new in zip(start, (a, b, c, d, e))]


class SynCookies:
    """Tells whether a connection was accepted from a SYN cookie.

    A listener normally remembers each connection request until its third
    packet arrives.  When its queue of such half-open requests is full (a
    flood of requests, or a queue of length zero), or when the system is set
    to do so always, it remembers nothing and instead packs what it needs
    into the sequence number it answers with:

        hash0(addresses, ports)  +  the client's own starting number
        + minute counter * 2^24
        + (hash1(addresses, ports, minute counter) + segment-size choice) mod 2^24

    When the third packet comes back carrying that number, the kernel checks
    it and creates the socket.  The minute counter is the tick counter
    divided by sixty seconds' worth of ticks; the segment size is one of four
    values (eight before 3.13).  Both hashes are keyed with secrets drawn
    once (``syncookie_secret``, ``syncookie6_secret``: SipHash from 4.11,
    one SHA-1 block before), which are in the image.

    Such a number is no clock reading (see IsnClock), so the opening time
    cannot be read from it.  It can be recognised with certainty instead:
    the socket still tells its own starting number (``snd_una`` minus
    ``bytes_acked``, minus the one the handshake took) and the client's
    (``rcv_nxt`` minus ``bytes_received``, minus one).  Taking hash0 and the
    client's number away leaves the minute counter in the top eight bits,
    and the rest, less hash1 for that minute, must be a valid segment-size
    choice: one chance in four million for a number that is not a cookie,
    and the socket's segment-size limit must then be exactly the value
    chosen.
    """

    COUNT_SHIFT = 24
    MASK = (1 << COUNT_SHIFT) - 1
    #: msstab in net/ipv4/syncookies.c and net/ipv6/syncookies.c, from 3.13 and before
    SEGMENT_SIZES = {
        AF_INET: (
            (536, 1300, 1440, 1460),
            (64, 512, 536, 1024, 1440, 1460, 4312, 8960),
        ),
        AF_INET6: (
            (1220, 1420, 1440, 8940),
            (64, 512, 536, 1220, 1420, 1440, 4400, 8940),
        ),
    }
    #: seconds per step of the counter
    STEP_SECONDS = 60
    #: how many candidates for the counter are tried at most where the time
    #: of the handshake is not known: 256 minutes apart, so about 11 days
    SEARCH_LIMIT = 64

    def __init__(
        self,
        secret4: Optional[bytes],
        secret6: Optional[bytes],
        unknown: Iterable[int] = (),
        old_table: bool = False,
    ) -> None:
        for secret in (secret4, secret6):
            if secret is not None and len(secret) not in (32, 136):
                raise ValueError(
                    "a cookie secret is two SipHash keys or two 17-word arrays"
                )
        # None: not drawn, so no cookie of the family was ever sent
        self._secrets = {AF_INET: secret4, AF_INET6: secret6}
        #: the families whose secret the image does not show
        self.unknown = frozenset(unknown)
        # IPv4's table of segment sizes before 3.13 (see SEGMENT_SIZES)
        self._old_table = old_table

    @classmethod
    def from_kernel(
        cls, context, vmlinux, byteorder: str, kernel_version: Optional[Tuple[int, int]]
    ) -> Optional["SynCookies"]:
        """Reads the secrets; None where none was drawn (they are drawn when
        the first cookie is sent) and none is unknown: one whose memory is
        not in the image, or IPv6's where IPv6 is built as a module, which
        holds it (without SYN cookies built in, neither exists)."""
        if byteorder != "little":
            return None
        secrets: List[Optional[bytes]] = []
        unknown: Set[int] = set()
        for family, name in (
            (AF_INET, "syncookie_secret"),
            (AF_INET6, "syncookie6_secret"),
        ):
            # two SipHash keys, or two SHA-1 blocks
            size = _secret_size(vmlinux, name, kernel_version, 32, 136)
            secret = _read_symbol(context, vmlinux, name, size)
            if secret is None and vmlinux.has_symbol("syncookie_secret"):
                unknown.add(family)  # (SYN cookies are built in where IPv4's is)
            secrets.append(secret if secret and any(secret) else None)
        if not (any(secrets) or unknown):
            return None
        old_table = (kernel_version or (9, 9)) < (3, 13)
        return cls(secrets[0], secrets[1], unknown, old_table)

    def unrecognisable(self, values: Dict[str, object], ticks_known: bool) -> bool:
        """Whether a socket may have been accepted from a cookie that cannot be
        recognised: the secret of the family it was hashed as is unknown, or
        was drawn but the tick count, which dates a cookie's minute, is not
        known."""
        inputs = _hash_inputs(values)
        families = self._secrets if inputs is None else (inputs[0],)
        return any(
            family in self.unknown
            or (self._secrets[family] is not None and not ticks_known)
            for family in families
        )

    def _hash(
        self, inputs: Tuple[int, bytes, bytes, bytes, bytes], count: int, which: int
    ) -> int:
        family, own, client, own_port, client_port = inputs
        secret = self._secrets[family]
        counter = struct.pack("<I", count)
        # the ports as one 32-bit word, the client's in its high half
        message = client + own + own_port + client_port + counter
        if len(secret) == 32:
            key = secret[16 * which : 16 * which + 16]
            if family == AF_INET6:
                # count, then the two ports as they sit in the packet
                message = client + own + counter + client_port + own_port
            return siphash24(key, message) & 0xFFFFFFFF
        key = secret[68 * which : 68 * which + 68]
        # the rest of the block comes from the secret, and so does the
        # starting state: its following five words (its last five for IPv4)
        fill = 64 - len(message)
        state = struct.unpack("<5I", key[fill : fill + 20])
        return sha1_transform(state, message + key[:fill])[1]

    def find(
        self, values: Dict[str, object], newest_count: int, oldest_count: int
    ) -> Optional[Tuple[int, int, float]]:
        """``(minute counter, segment size, chance)`` if the socket's starting
        number is a cookie made between the two counter values, else None.

        ``chance`` is how likely a number that is not a cookie would have
        matched somewhere in the search: its top 8 bits pick the counter
        values tried (at most one in 256 of those between the two, and at
        most SEARCH_LIMIT), and each passes the test with a chance of one in
        2^24 for every table entry that agrees with the socket's
        segment-size limit (any entry, where that limit is not known).
        """
        cookie = accepted_start(values)
        received = sequence_gap(values, "rcv_nxt", "bytes_received")
        inputs = _hash_inputs(values)
        if inputs is None or cookie is None or received is None:
            return None
        family = inputs[0]
        if self._secrets[family] is None:
            return None
        clamp = values.get("mss_clamp")
        tables = self.SEGMENT_SIZES[family][: 2 if self._old_table else 1]
        if clamp is not None and not any(clamp in table for table in tables):
            return None
        # the client's starting number: its SYN, one before the bytes received
        theirs = (received - 1) & 0xFFFFFFFF
        rest = (cookie - self._hash(inputs, 0, 0) - theirs) & 0xFFFFFFFF
        entries = sum(
            len(table) if clamp is None else table.count(clamp) for table in tables
        )
        reach = min(
            self.SEARCH_LIMIT, max(0, newest_count - max(oldest_count, 0)) // 256 + 1
        )
        chance = reach * entries / (1 << 24)
        latest = latest_not_after(rest >> self.COUNT_SHIFT, newest_count, 256)
        for count in range(latest, max(oldest_count, 0) - 1, -256)[: self.SEARCH_LIMIT]:
            choice = (rest - self._hash(inputs, count & 0xFFFFFFFF, 1)) & self.MASK
            for table in tables:
                if choice < len(table) and clamp in (None, table[choice]):
                    return count, table[choice], chance
        return None


class Reading(NamedTuple):
    """A socket's opening by the sequence-number clock set against the
    earliest thing it records (see NetFlow._opening), in nanoseconds: how
    long before the latest that record can lie the opening does, that
    latest moment (since the epoch), how long before it the opening can
    lie, whether that window rules out a whole period, and the
    connection's name."""

    gap: int
    limit: int
    allowed: int
    anchored: bool
    name: str

    @property
    def opened(self) -> int:
        return self.limit - self.gap

    @property
    def contradicts(self) -> bool:
        """The window rules out a whole period, and the opening lies
        outside it."""
        return self.anchored and self.gap > self.allowed


class SocketTimes(NamedTuple):
    """What a full socket's own stamps say (see NetFlow._socket_times)."""

    last_sent: Optional[datetime.datetime]
    last_received: Optional[datetime.datetime]
    last_ack: Optional[datetime.datetime]
    last_activity: Optional[datetime.datetime]
    established_by: Optional[datetime.datetime]
    established_exact: bool


@dataclasses.dataclass
class Flow:
    """One row: what one kernel object says about one TCP connection."""

    status: str
    kind: str  # "sock", "timewait" or "request"
    physical_offset: int
    virtual_offset: Optional[int]
    found_by: Set[str]
    family: int
    state: Optional[int]
    local_addr: str
    local_port: int
    remote_addr: str
    remote_port: int
    net_ptr: int = 0
    netns: Optional[int] = None
    owners: List[Owner] = dataclasses.field(default_factory=list)
    uid: Optional[int] = None
    cgroup: Optional[str] = None
    refcnt: Optional[int] = None
    values: Dict[str, object] = dataclasses.field(default_factory=dict)
    # The one time a TIME_WAIT entry (when the connection closed) or a
    # request (when the SYN-ACK was sent) carries.
    event_time: Optional[datetime.datetime] = None
    # For a socket: the SYN-ACK time of the request it was accepted from.
    request_time: Optional[datetime.datetime] = None
    # Found by scanning, and shown to be a copy of an object's bytes rather
    # than an object: it sits where the allocator never puts one, or it
    # duplicates another object (see fits_slab and _mark_duplicates).
    misplaced: bool = False
    # Accepted from a SYN cookie: (start of the minute it was made in,
    # segment size it stood for).  Set by _note_syn_cookies.
    syn_cookie: Optional[Tuple[Optional[datetime.datetime], int]] = None
    # For a request: the handshake of a socket that has a row of its own
    # (see NetFlow._join_requests).
    joined: bool = False
    # Held by a process but missing from the table its state puts it in
    # (see NetFlow._out_of_table).
    unhashed: bool = False

    @property
    def connection_key(self) -> Tuple:
        return (
            self.net_ptr,
            self.local_addr,
            self.local_port,
            self.remote_addr,
            self.remote_port,
        )

    def ends(self, arrow: str) -> str:
        """``local:port ARROW remote:port``, to name the connection in text."""
        return (
            f"{self.local_addr}:{self.local_port} {arrow} "
            f"{self.remote_addr}:{self.remote_port}"
        )

    @property
    def reached(self) -> bool:
        """Reached through the kernel's own tables (a descriptor, the
        established or listening hash, or a listener's queue), not only found
        by scanning."""
        return bool(self.found_by - {"scan"})

    @property
    def state_name(self) -> Optional[str]:
        if self.state is None:
            return None
        return TCP_STATES.get(self.state, f"UNKNOWN({self.state})")

    @property
    def has_peer(self) -> bool:
        """True if the socket is, or was, connected to something.

        An abortive close (``tcp_disconnect()``: SO_LINGER with a zero
        timeout, ``connect(AF_UNSPEC)``, an unaccepted connection dropped by
        its listener) zeroes the remote port but leaves the remote address.
        """
        return self.remote_port != 0 or self.remote_addr not in ("0.0.0.0", "::")

    @property
    def disconnected(self) -> bool:
        """Closed with its remote port zero: cut off by an abortive close
        (``tcp_disconnect()``, see has_peer), or never connected."""
        return self.state == TCP_CLOSE and not self.remote_port

    @property
    def has_traffic(self) -> bool:
        return any(
            self.values.get(name)
            for name in (
                "bytes_sent",
                "bytes_acked",
                "bytes_received",
                "segs_in",
                "segs_out",
            )
        )


def make_readers(
    context: interfaces.context.ContextInterface, vmlinux, byteorder: str
) -> Dict[str, Optional[StructReader]]:
    """Builds the structure readers for one kernel.

    ``tcp`` and ``timewait`` are always present (every kernel has both
    types: UnsupportedKernel where the symbol table lacks one); the others
    are None where the kernel does not have the type.
    """

    def optional(type_name: str, fields) -> Optional[StructReader]:
        try:
            return StructReader(context, vmlinux, type_name, fields, byteorder)
        except exceptions.SymbolError:
            vollog.debug("Type %s is not in the symbol table", type_name)
            return None

    try:
        tcp = StructReader(context, vmlinux, "tcp_sock", _TCP_SOCK_FIELDS, byteorder)
        timewait = StructReader(
            context, vmlinux, "inet_timewait_sock", _TIMEWAIT_FIELDS, byteorder
        )
    except exceptions.SymbolError as error:
        raise UnsupportedKernel(
            f"The symbol table has no {error.symbol_name} type: the plugin cannot "
            "read this kernel's TCP connections."
        ) from error
    return {
        "tcp": tcp,
        "timewait": timewait,
        "request": optional("tcp_request_sock", _REQUEST_FIELDS),
        "tcp6": optional("tcp6_sock", _TCP6_SOCK_FIELDS),
        "timewait6": optional("inet6_timewait_sock", _TIMEWAIT6_FIELDS),
    }


def unpack_words(data: bytes, size: int, byteorder: str) -> List[int]:
    """The ``size``-byte words of ``data``, unsigned (as read, not masked)."""
    word = ("<" if byteorder == "little" else ">") + ("Q" if size == 8 else "I")
    return [
        value for (value,) in struct.iter_unpack(word, data[: len(data) // size * size])
    ]


# Where an io_uring ring keeps its table of files, by shape (RingFiles)
_RING_FIELDS: Dict[str, Tuple[object, ...]] = {
    "nodes": ("file_table.data.nodes", "u"),  # 6.13 on
    "node_count": ("file_table.data.nr", "u"),
    "slots": ("file_table.files", "u"),  # 5.13-6.12
    "user_files": ("user_files", "u"),  # 5.1-5.4
    "file_data": ("file_data", "u"),  # 5.6-5.10
    "tables": ("file_table", "u"),  # 5.5
    "count": ("nr_user_files", "u"),
}


class PointerReader:
    """What the readers of kernel structures below share: pointer-sized
    words, read through ``read(address, size)`` (the bytes there, zeros for
    pages not in the image, and how many bytes those were) and masked as
    the framework masks addresses (``mask``, the kernel layer's)."""

    def __init__(
        self,
        context,
        vmlinux,
        byteorder: str,
        mask: int,
        read: Callable[[int, int], Tuple[bytes, int]],
    ) -> None:
        self._kernel = context, vmlinux  # (what _struct and _offset read)
        self._pointer_size = vmlinux.get_type("pointer").size
        self._byteorder, self._mask, self._read = byteorder, mask, read

    def _struct(self, type_name: str, fields: Dict[str, Tuple]) -> "StructReader":
        """A reader of these members of a kernel structure, pointers masked."""
        return StructReader(
            *self._kernel, type_name, fields, self._byteorder, self._mask
        )

    def _offset(self, type_name: str, member: Union[str, Tuple[str, ...]]) -> int:
        """member_offset in this kernel."""
        return member_offset(*self._kernel, type_name, member)

    def _words(self, address: int, count: int) -> Tuple[List[int], bool]:
        """``count`` words at ``address``, masked, and whether all were in the image."""
        data, missing = self._read(address, count * self._pointer_size)
        words = unpack_words(data, self._pointer_size, self._byteorder)
        return [self._mask & word for word in words], not missing

    def _record(
        self, reader: "StructReader", address: int
    ) -> Tuple[Dict[str, object], bool]:
        """A structure's members, and whether they were all in the image."""
        data, missing = self._read(address, reader.end())
        return reader.unpack(data), not missing


class RingFiles(PointerReader):
    """The files an io_uring ring holds as *direct descriptors*: its table
    of fixed files, which a program fills from its descriptors
    (IORING_REGISTER_FILES, 5.1) or by opening or accepting straight into a
    slot (5.15).  A file kept there needs no descriptor of its own.

    The table has had three shapes, told apart by the kernel's types
    (distributions backport newer ones):

    - one array of slots: ``user_files`` (5.1-5.4), ``file_table.files``
      (5.15-6.12);
    - an array of tables of 512 slots each, the last one shorter:
      ``file_table`` (5.5), ``file_data->table`` (5.6-5.10),
      ``file_table.files`` (5.13, 5.14);
    - an array of pointers to nodes that each hold a slot:
      ``file_table.data.nodes`` (6.13 on).

    A slot is a file's address, with flags in the bits below a pointer's
    alignment (5.13 on); an empty slot, or node pointer, is 0.

    A thread can also register a ring with itself (IORING_REGISTER_RING_FDS,
    5.18: ``task->io_uring->registered_rings``, up to 16) and then close the
    ring's descriptor, or make one that never has a descriptor
    (IORING_SETUP_REGISTERED_FD_ONLY, 6.5).
    """

    PER_TABLE = 512  # IORING_MAX_FILES_TABLE
    MOST = 1 << 20  # IORING_MAX_FIXED_FILES at its largest (5.19 on)
    REGISTERED = 16  # IO_RINGFD_REG_MAX

    def __init__(self, context, vmlinux, byteorder: str, mask: int, read) -> None:
        """Raises SymbolError where the kernel has no io_uring types."""
        super().__init__(context, vmlinux, byteorder, mask, read)
        self._ctx = self._struct("io_ring_ctx", _RING_FIELDS)
        self._count, self._via, self._node_file = "count", None, None
        self._nested = False
        if self._ctx.has("nodes"):
            self._base, self._count = "nodes", "node_count"
            self._node_file = self._offset("io_rsrc_node", "file_ptr")
        elif self._ctx.has("slots"):
            self._base = "slots"
            files = vmlinux.get_type("io_file_table").vol.members["files"][1]
            self._nested = files.vol.subtype.vol.get("object_class") is objects.Pointer
        elif self._ctx.has("user_files"):
            self._base = "user_files"
        elif self._ctx.has("file_data"):
            self._base, self._nested = "file_data", True
            self._via = self._offset("fixed_file_data", "table")
        else:
            self._base, self._nested = "tables", True
        if not (self._ctx.has(self._base) and self._ctx.has(self._count)):
            raise exceptions.SymbolError("io_ring_ctx", "", "no table of fixed files")
        # (task_struct.io_uring, and the registered rings in what it points at)
        self._registered: Optional[Tuple[int, Tuple[int, int]]] = None
        try:
            tctx = self._offset("task_struct", "io_uring")
            task = self._struct(
                "io_uring_task", {"rings": ("registered_rings", "bytes")}
            )
        except exceptions.SymbolError:
            return  # before 5.10 (no io_uring_task)
        if task.has("rings"):
            self._registered = tctx, task.span("rings")

    def files(self, ctx: int) -> Tuple[List[Tuple[int, int]], bool]:
        """``(slot, file address)`` for each file the ring whose context is
        at ``ctx`` holds, and whether its whole table could be read."""

        def member(alias: str) -> Optional[int]:
            low, high = self._ctx.span(alias, ctx)
            data, missing = self._read(low, high - low)
            return (
                None if missing else self._mask & int.from_bytes(data, self._byteorder)
            )

        count, base = member(self._count), member(self._base)
        if count is None or base is None:
            return [], False
        if not count or not base:
            return [], True  # no table
        if count > self.MOST:
            return [], False  # not a real table
        whole = True
        if self._via is not None:
            (base,), whole = self._words(base + self._via, 1)
        if self._nested:
            tables, read_whole = self._words(base, -(-count // self.PER_TABLE))
            slots: List[int] = []
            for number, table in enumerate(tables):
                part, more_whole = self._words(
                    table, min(self.PER_TABLE, count - number * self.PER_TABLE)
                )
                slots += part
                read_whole = read_whole and more_whole
        else:
            slots, read_whole = self._words(base, count)
        whole = whole and read_whole
        if self._node_file is not None:  # (a node's file in its place; none, 0)
            for number, node in enumerate(slots):
                if node:
                    (slots[number],), node_whole = self._words(
                        node + self._node_file, 1
                    )
                    whole = whole and node_whole
        flags = self._pointer_size - 1
        return [
            (number, slot & ~flags)
            for number, slot in enumerate(slots)
            if slot & ~flags
        ], whole

    def registered(self, task: int) -> Tuple[List[Tuple[int, int]], bool]:
        """``(number, ring's file address)`` for each ring the thread whose
        task_struct is at ``task`` has registered, and whether they could be
        read; none before 5.18.  The 16 of them
        (IO_RINGFD_REG_MAX) are in ``io_uring_task``, or in 5.18 and 5.19 in
        an array it points at."""
        if self._registered is None:
            return [], True
        member, (low, high) = self._registered
        (tctx,), whole = self._words(task + member, 1)
        if not whole or not tctx:
            return [], whole
        array, count = tctx + low, (high - low) // self._pointer_size
        if count == 1:  # (5.18, 5.19)
            (array,), whole = self._words(array, 1)
            count = self.REGISTERED
        rings, read_whole = self._words(array, count) if whole else ([], False)
        return [(number, ring) for number, ring in enumerate(rings) if ring], read_whole


def member_offset(
    context, vmlinux, type_name: str, member: Union[str, Tuple[str, ...]]
) -> int:
    """Where a member lies in a kernel structure (through anonymous ones;
    a member that was renamed given as a tuple of its names, newest first).
    Raises SymbolError where the kernel's symbols lack either."""
    reader = StructReader(context, vmlinux, type_name, {member: (member, "bytes")})
    if not reader.has(member):
        raise exceptions.SymbolError(type_name, "", f"no {member}")
    return reader.offset_of(member)


class UnixQueues(PointerReader):
    """The files waiting, unreceived, at a Unix socket.

    A program can send descriptors over a Unix socket (SCM_RIGHTS).  Until
    the receiver takes them, the kernel keeps their files in the message,
    and the message in the receiving socket's queue: ``sk_receive_queue``,
    a list of ``sk_buff``; a message's files are ``UNIXCB(skb).fp``, a
    ``scm_fp_list`` of up to 253, in the message's control block ``cb``.
    A file kept there needs no descriptor: the sender can close its own.
    Files sent on a connection to a listening socket before it is accepted
    wait at the new connection, whose sock is a message's ``sk`` in the
    listening socket's queue.
    """

    MOST_FILES = 253  # SCM_MAX_FD
    MOST_MESSAGES = 1 << 20

    def __init__(self, context, vmlinux, byteorder: str, mask: int, read) -> None:
        """Where the kernel's symbols lack the types of its messages,
        ``missing`` says why, and a Unix socket's files are not known."""
        super().__init__(context, vmlinux, byteorder, mask, read)
        # (sock_common's members, which every kernel has)
        self._sock = self._struct(
            "sock",
            {
                "family": ("__sk_common.skc_family", "u"),
                "state": ("__sk_common.skc_state", "u"),
                "first": ("sk_receive_queue.next", "p"),
                "count": ("sk_receive_queue.qlen", "u"),
            },
        )
        self.missing: Optional[exceptions.SymbolError] = None
        try:
            self._head = self._offset("sock", "sk_receive_queue")
            self._skb = self._struct(
                "sk_buff", {"next": ("next", "p"), "sk": ("sk", "p")}
            )
            if not (self._skb.has("next") and self._skb.has("sk")):
                raise exceptions.SymbolError("sk_buff", "", "no next or sk")
            self._files = self._offset("sk_buff", "cb") + self._offset(
                "unix_skb_parms", "fp"
            )
            self._list = self._struct("scm_fp_list", {"count": ("count", "s")})
            self._array = self._offset("scm_fp_list", "fp")
        except exceptions.SymbolError as error:
            self.missing = error

    def waiting(self, sock: int) -> Tuple[List[int], bool]:
        """The files waiting at the socket whose sock is at ``sock`` (none
        but a Unix socket's), in the order it would receive them, and
        whether all could be read.  A file that could not be read is 0, so
        that those after it keep their place; the list ends where how many
        files follow is not known."""
        head, whole = self._record(self._sock, sock)
        if not whole or head["family"] != AF_UNIX:
            return [], whole
        if self.missing is not None:
            return [], False
        queues = [(sock, head)]
        if head["state"] == TCP_LISTEN:
            # each message stands for a connection not yet accepted (its sk),
            # at which what was sent on it waits
            messages, whole = self._messages(sock, head)
            queues = []
            for _, connection in messages:
                record, read_whole = self._record(self._sock, connection)
                if not read_whole:
                    whole = False
                    break
                queues.append((connection, record))
        files: List[int] = []
        for at, record in queues:
            messages, read_whole = self._messages(at, record)
            for listed, _ in messages:
                found = self._listed(listed) if listed else []
                if found is None:
                    return files, False
                files += found
                whole = whole and 0 not in found
            if not read_whole:
                return files, False
        return files, whole

    def _messages(
        self, sock: int, head: Dict[str, object]
    ) -> Tuple[List[Tuple[int, int]], bool]:
        """``(file list, sk)`` of each message in a sock's queue (whose
        record is ``head``), first first, and whether the queue could be
        read to its end."""
        end, node = sock + self._head, head["first"]
        most = min(int(head["count"] or 0), self.MOST_MESSAGES)
        found: List[Tuple[int, int]] = []
        while node != end:
            if not node or len(found) >= most:
                return found, False  # (broken, or longer than it says)
            values, whole = self._record(self._skb, node)
            (listed,), listed_whole = self._words(node + self._files, 1)
            if not (whole and listed_whole):
                return found, False
            found.append((listed, values["sk"]))
            node = values["next"]
        return found, True

    def _listed(self, address: int) -> Optional[List[int]]:
        """The files in a message's ``scm_fp_list``, 0 for one not in the
        image; None where how many there are is not known."""
        values, whole = self._record(self._list, address)
        count = values["count"] if whole else None
        if count is None or not 0 < count <= self.MOST_FILES:
            return None
        return self._words(address + self._array, count)[0]  # (0 where missing)


class SocketMappings(PointerReader):
    """The address spaces a socket is mapped into.

    A TCP socket can be mapped into a process's memory (mmap: ``tcp_mmap``,
    4.18, for receiving without copying), and its descriptor then closed:
    the mapping holds the file, and the connection stays open.  The kernel
    keeps a file's mappings in its inode's ``i_mmap``, a tree of
    ``vm_area_struct`` (linked by ``shared.rb``), each in an address space
    (``vm_mm``); a socket's inode is in the same allocation as its
    ``struct socket`` (``socket_alloc``).
    """

    MOST = 1 << 16

    def __init__(self, context, vmlinux, byteorder: str, mask: int, read) -> None:
        """Where the kernel's symbols lack the types of its mappings,
        ``missing`` says why; none is then known."""
        super().__init__(context, vmlinux, byteorder, mask, read)
        self.missing: Optional[exceptions.SymbolError] = None
        self._root: Optional[int] = None  # (None: no TCP socket can be mapped)
        if not vmlinux.has_symbol("tcp_mmap"):
            return
        try:
            root = (
                self._offset("socket_alloc", "vfs_inode")
                - self._offset("socket_alloc", "socket")
                + self._offset("inode", "i_data")
                + self._offset("address_space", "i_mmap")
            )
            self._node = self._offset("vm_area_struct", "shared.rb")
            self._vma = self._struct(
                "vm_area_struct",
                {
                    "left": ("shared.rb.rb_left", "p"),
                    "right": ("shared.rb.rb_right", "p"),
                    "mm": ("vm_mm", "p"),
                },
            )
            if not all(self._vma.has(alias) for alias in ("left", "right", "mm")):
                raise exceptions.SymbolError(
                    "vm_area_struct", "", "no rb_left or vm_mm"
                )
        except exceptions.SymbolError as error:
            self.missing = error
        else:
            self._root = root  # (the tree's first node: rb_root's, as rb_root_cached's)

    def mms(self, socket: int) -> Tuple[List[int], bool]:
        """The address space (``mm_struct``) of each mapping of the socket
        whose ``struct socket`` is at ``socket``, and whether all could be
        read."""
        if self._root is None:
            return [], True
        (node,), whole = self._words(socket + self._root, 1)
        found: List[int] = []
        nodes, seen = [node], set()
        while nodes:
            node = nodes.pop()
            if not node:
                continue
            if node in seen or len(seen) >= self.MOST:
                return found, False  # (not a tree)
            seen.add(node)
            values, read_whole = self._record(self._vma, node - self._node)
            if not read_whole:
                return found, False
            found.append(values["mm"])
            nodes += [values["left"], values["right"]]
        return found, whole


class SocketWaiters(PointerReader):
    """The io_uring requests and the threads waiting on a socket.

    A program can close a socket's descriptor while something waits on it,
    and the socket stays open: an io_uring request (5.1) holds the socket's
    file until it completes (an accept, a receive, or a send the peer is not
    taking: from 5.19 an accept can go on taking connections, never
    completing), and a system call a thread waits in holds it until it
    returns, where another thread closed the descriptor.  Each waits in the
    socket's wait queue, ``sk_wq->wait``: a list of ``wait_queue_entry``
    (``__wait_queue`` before 4.13), whose ``func`` tells what waits and
    ``private`` which one.  A request's (``io_poll_wake``; ``io_async_wake``,
    5.7-5.19) is the request, an ``io_kiocb``, with a flag in bit 0 (6.0),
    whose ``file`` is the socket's and ``ctx`` its ring; a thread's
    (``woken_wake_function``, ``autoremove_wake_function``,
    ``default_wake_function``) is the thread's ``task_struct``.  A thread in
    poll() or select() holds the file by an entry of its own (``pollwake``),
    whose ``private`` is the call's ``poll_wqueues``, with the thread as
    ``polling_task``.  A Linux AIO poll request (io_submit, IOCB_CMD_POLL,
    4.18), which no thread waits for, holds it by one inside the request,
    an ``aio_kiocb`` (``poll.wait``, with no ``private``), whose
    ``poll.file`` is the socket's and ``ki_ctx`` its AIO context.  epoll's
    hold nothing.

    The list is read to its end, up to MOST entries: an epoll watch outlasts
    the descriptor it was made with while anything else holds the file, so a
    program can put as many entries ahead of what holds the socket as it may
    have watches (fs.epoll.max_user_watches, about 1.6 million per user with
    8 GiB of memory).
    """

    MOST = 1 << 20
    WAKE = (
        ("io_poll_wake", "ring"),
        ("io_async_wake", "ring"),
        ("aio_poll_wake", "aio"),
        ("pollwake", "poll"),
        ("woken_wake_function", "thread"),
        ("autoremove_wake_function", "thread"),
        ("default_wake_function", "thread"),
    )

    def __init__(self, context, vmlinux, byteorder: str, mask: int, read) -> None:
        """Where the kernel's symbols lack the types of a wait queue, or of
        an io_uring request, ``missing`` says why, and what waits (or which
        ring a request is in) is not known."""
        super().__init__(context, vmlinux, byteorder, mask, read)
        self._kinds = {
            mask & vmlinux.get_absolute_symbol_address(name): kind
            for name, kind in self.WAKE
            if vmlinux.has_symbol(name)
        }
        self.missing: Optional[exceptions.SymbolError] = None
        self._requests: Dict[str, StructReader] = {}
        try:
            self._head = self._offset("socket_wq", ("wait.head", "wait.task_list"))
            entry = (
                "wait_queue_entry"
                if vmlinux.has_type("wait_queue_entry")
                else "__wait_queue"
            )
            self._entry = self._struct(
                entry,
                {
                    "func": ("func", "p"),
                    "private": ("private", "p"),
                    "next": (("entry.next", "task_list.next"), "p"),
                },
            )
            if not all(self._entry.has(alias) for alias in ("func", "private", "next")):
                raise exceptions.SymbolError(entry, "", "no func, private or entry")
            kinds = set(self._kinds.values())
            for kind, request, file, ctx in (
                ("ring", "io_kiocb", "file", "ctx"),
                ("aio", "aio_kiocb", "poll.file", "ki_ctx"),
            ):
                if kind in kinds:
                    self._requests[kind] = self._struct(
                        request, {"file": (file, "p"), "ctx": (ctx, "p")}
                    )
                    if not all(map(self._requests[kind].has, ("file", "ctx"))):
                        raise exceptions.SymbolError(request, "", "no file or ctx")
            if self._requests:
                self._private_data = self._offset("file", "private_data")
            if "aio" in kinds:
                self._aio_wait = self._offset("aio_kiocb", "poll.wait")
            if "poll" in kinds:
                self._poll = self._struct(
                    "poll_wqueues", {"task": ("polling_task", "p")}
                )
                if not self._poll.has("task"):
                    raise exceptions.SymbolError("poll_wqueues", "", "no polling_task")
        except exceptions.SymbolError as error:
            self.missing = error

    def waiting(self, queue: int, socket: int) -> Tuple[List[Tuple[str, int]], bool]:
        """``("ring", ring context)`` for each io_uring request waiting on the
        socket whose ``struct socket`` is at ``socket`` and wait queue
        (``sk_wq``) at ``queue``, ``("aio", AIO context)`` for each Linux
        AIO request, ``("thread", task_struct)`` for each thread waiting in a
        call on it; and whether all could be read."""
        if self.missing is not None or not queue:
            return [], False
        end = queue + self._head
        (node,), whole = self._words(end, 1)
        found: List[Tuple[str, int]] = []
        complete = True  # (the requests' records, as the list's own)
        seen: Set[int] = set()
        while len(seen) < self.MOST:
            if not whole or not node or node in seen:
                return found, False  # (not in the image, broken, or a loop)
            if node == end:
                return found, complete
            seen.add(node)
            entry = node - self._entry.offset_of("next")
            values, whole = self._record(self._entry, entry)
            kind = self._kinds.get(values["func"])
            if kind == "thread":
                found.append((kind, values["private"]))
            elif kind == "poll":
                call, read = self._record(self._poll, values["private"])
                complete = complete and read
                if read and call["task"]:
                    found.append(("thread", call["task"]))
            elif kind in ("ring", "aio"):
                request = (
                    values["private"] & ~1 if kind == "ring" else entry - self._aio_wait
                )
                ctx, read = self._context(self._requests[kind], request, socket)
                complete = complete and read
                if ctx:
                    found.append((kind, ctx))
            node = values["next"]
        return found, False  # (more than are read)

    def _context(
        self, reader: StructReader, request: int, socket: int
    ) -> Tuple[Optional[int], bool]:
        """The ring or AIO context (``ctx``) of the request at ``request``,
        if it is the socket's (its file's ``private_data`` is ``socket``),
        and whether that could be read."""
        values, whole = self._record(reader, request)
        if not whole:
            return None, False
        (data,), whole = self._words(values["file"] + self._private_data, 1)
        return (values["ctx"] if whole and data == socket else None), whole


class AioContexts(PointerReader):
    """The Linux AIO contexts (``kioctx``, made by io_setup) a process has:
    its memory's (``task_struct.mm``) ``ioctx_table``, an array of ``nr``
    pointers, NULL where one was destroyed."""

    MOST = 1 << 20

    def __init__(self, context, vmlinux, byteorder: str, mask: int, read) -> None:
        """Raises SymbolError where the kernel's symbols lack these (a
        kernel without AIO)."""
        super().__init__(context, vmlinux, byteorder, mask, read)
        self._steps = [
            self._struct(name, {"to": (member, "p")})
            for name, member in (("task_struct", "mm"), ("mm_struct", "ioctx_table"))
        ]
        self._table = self._struct("kioctx_table", {"nr": ("nr", "u")})
        if not (all(step.has("to") for step in self._steps) and self._table.has("nr")):
            raise exceptions.SymbolError("mm_struct", "", "no ioctx_table")
        self._slots = self._offset("kioctx_table", "table")

    def of(self, task: int) -> Tuple[List[int], bool]:
        """The AIO contexts of the memory of the thread at ``task``, and
        whether they could all be read."""
        address = task
        for step in self._steps:
            values, whole = self._record(step, address)
            if not (whole and values["to"]):
                return [], whole  # (a kernel thread's mm, or no table)
            address = values["to"]
        values, whole = self._record(self._table, address)
        if not whole or values["nr"] > self.MOST:
            return [], False
        contexts, whole = self._words(address + self._slots, values["nr"])
        return [ctx for ctx in contexts if ctx], whole


class IoWorkers(PointerReader):
    """The files of the io_uring requests a worker thread runs: from 5.12
    io_uring hands a request that would block to a worker thread of the
    process (io-wq, ``iou-wrk-N``, flagged PF_IO_WORKER), whose
    ``io_worker`` (``task_struct.worker_private``; ``pf_io_worker`` before
    5.17) has the request it runs and the one it runs next (``cur_work``,
    ``next_work``: each the ``work`` inside an ``io_kiocb``, which holds
    its ``file``).  One that waits on something other than its socket (a
    splice from an empty pipe into it) holds the socket so, unseen in the
    socket's wait queue."""

    PF_IO_WORKER = 0x10

    def __init__(self, context, vmlinux, byteorder: str, mask: int, read) -> None:
        """Raises SymbolError where the kernel's symbols lack these (before
        5.12, or without io_uring)."""
        super().__init__(context, vmlinux, byteorder, mask, read)
        self._task = self._struct(
            "task_struct",
            {
                "flags": ("flags", "u"),
                "worker": (("worker_private", "pf_io_worker"), "p"),
            },
        )
        self._worker = self._struct(
            "io_worker", {"cur": ("cur_work", "p"), "next": ("next_work", "p")}
        )
        self._request = self._struct("io_kiocb", {"file": ("file", "p")})
        if not (self._task.has("worker") and self._worker.has("cur")):
            raise exceptions.SymbolError("io_worker", "", "no worker or cur_work")
        self._work = self._offset("io_kiocb", "work")

    def files(self, task: int) -> Tuple[List[int], bool]:
        """The files of the requests the thread at ``task`` runs, if it is
        an io_uring worker, and whether they could all be read."""
        values, whole = self._record(self._task, task)
        if not (whole and values["flags"] & self.PF_IO_WORKER and values["worker"]):
            return [], whole
        worker, whole = self._record(self._worker, values["worker"])
        files = []
        for work in (worker["cur"], worker["next"]) if whole else ():
            if work:
                request, read = self._record(self._request, work - self._work)
                whole = whole and read
                if read and request["file"]:
                    files.append(request["file"])
        return files, whole


class ThreadStacks(PointerReader):
    """What threads' kernel stacks hold, in the part in use: from the stack
    pointer saved when the thread last stopped (``thread.sp``; on arm64
    ``thread.cpu_context.sp``) to the top of its stack (``task_struct.stack``
    and the stack's size: the length of ``init_stack``, else the size of
    ``thread_union``).

    A thread in a system call keeps there the files and sockets the call
    works on, also one whose descriptor another thread has closed since:
    splice() from a pipe into a socket, waiting on the pipe, holds the
    socket without waiting on it (see SocketWaiters).  That part also holds
    addresses earlier calls left: of objects since freed, whose memory a
    socket may have now.  Over the sockets of 87 images whose holders are
    known, a thread of a process holding no such socket had one of a
    socket's three objects there 37 times, never two of them (its sock,
    socket and file, each in its own cache; see docs/kernel-notes.md).
    """

    def __init__(self, context, vmlinux, byteorder: str, mask: int, read) -> None:
        """Where the kernel's symbols give no stack size, or no stack or
        stack pointer of a thread, ``missing`` says so, and nothing is read."""
        super().__init__(context, vmlinux, byteorder, mask, read)
        self.size = self._stack_size(vmlinux)
        self._task = self._struct(
            "task_struct",
            {
                "stack": ("stack", "p"),
                "sp": (("thread.sp", "thread.cpu_context.sp"), "p"),
            },
        )
        self._file = self._struct("socket", {"file": ("file", "p")})
        self.missing: Optional[str] = None
        if not self.size:
            self.missing = "the size of a thread's stack"
        elif not (self._task.has("stack") and self._task.has("sp")):
            self.missing = "a thread's stack or stack pointer"

    @staticmethod
    def _stack_size(vmlinux) -> Optional[int]:
        """The length of init_stack (an array), else the size of thread_union."""
        for size in (
            lambda: vmlinux.get_symbol("init_stack").type.size,
            lambda: vmlinux.get_type("thread_union").size,
        ):
            try:
                found = size()
            except (exceptions.SymbolError, AttributeError):
                continue
            if found > 1:
                return found
        return None

    def file_of(self, socket: int) -> Optional[int]:
        """The file of the ``struct socket`` at ``socket``; None if not read."""
        values, whole = self._record(self._file, socket)
        return values["file"] if whole else None

    def in_use(self, task: int) -> Tuple[List[int], bool]:
        """The words in use on the kernel stack of the thread at ``task``,
        and whether they were all read: none for a thread whose saved stack
        pointer is not in its stack."""
        if self.missing:
            return [], False
        values, whole = self._record(self._task, task)
        stack, pointer = values["stack"], values["sp"]
        if not (whole and stack and pointer and stack <= pointer < stack + self.size):
            return [], False
        pointer -= pointer % self._pointer_size
        return self._words(pointer, (stack + self.size - pointer) // self._pointer_size)


def fits_slab(offset: int, rules: Optional[List[SlabRule]]) -> Optional[bool]:
    """Can an object at this physical offset be one the slab allocator made?

    The allocator (SLUB) takes naturally aligned blocks of pages (a "slab")
    and puts objects in them at a fixed spacing from the start.  A candidate
    found by scanning that does not sit on that grid is not an object: it is
    a copy of an object's bytes that ended up somewhere else.

    ``rules`` is a list of ``(spacing, slab sizes in bytes, left pad)`` for
    the caches the object could come from: slot i takes the bytes from i
    times the spacing, and the object starts the left pad (a red zone, on
    kernels that debug the allocator) into its slot.  Returns None when the
    geometry is not known (no rule).
    """
    if not rules:
        return None
    for spacing, slab_sizes, left_pad in rules:
        for slab_size in slab_sizes:
            slot = offset % slab_size - left_pad
            if slot >= 0 and slot % spacing == 0 and slot + spacing <= slab_size:
                return True
    return False


class UnsupportedKernel(exceptions.VolatilityException):
    """The plugin cannot read this kernel: its symbols lack TCP's structures,
    or members of them it needs (kernels older than it reads)."""


def unsupported_reason(tcp: StructReader) -> Optional[str]:
    """Names the members a kernel lacks, or None if it can be read."""
    missing = [alias for alias in ESSENTIAL_MEMBERS if not tcp.has(alias)]
    return ", ".join(missing) or None


def _within(inner: Optional[Tuple[int, int]], outer: Tuple[int, int]) -> bool:
    return inner is not None and outer[0] <= inner[0] and inner[1] <= outer[1]


def _overlap(one: Tuple[int, int], other: Tuple[int, int]) -> bool:
    return one[0] < other[1] and other[0] < one[1]


class PointerScanner(interfaces.layers.ScannerInterface):
    """Finds every place memory holds one of a few pointers, in order, as
    MultiStringScanner does, but by bytes.find: with a handful of fixed
    strings, far quicker than one regular expression over all of them.
    64-bit pointers that differ only in their low 16 bits (the entries of
    one table, such as a socket map's descriptors) are found with one
    search for the bytes they share.  Unlike the expression, it also finds
    a pointer that overlaps one found before it."""

    thread_safe = True
    _version = (1, 0, 0)
    _required_framework_version = REQUIRED_FRAMEWORK

    def __init__(self, needles: List[bytes], byteorder: str = "little") -> None:
        super().__init__()
        # (bytes searched for, where they start in a pointer, the pointers'
        # width, pointers they stand for)
        self._searches: List[Tuple[bytes, int, int, Set[bytes]]] = []
        lead = 2 if byteorder == "little" else 0
        shared: Dict[bytes, Set[bytes]] = collections.defaultdict(set)
        for needle in needles:
            if len(needle) == 8:
                shared[needle[lead : lead + 6]].add(needle)
            else:
                self._searches.append((needle, 0, len(needle), {needle}))
        for key, pointers in shared.items():
            if len(pointers) > 1:
                self._searches.append((key, lead, 8, pointers))
            else:
                self._searches.extend(
                    (pointer, 0, 8, {pointer}) for pointer in pointers
                )

    def __call__(self, data: bytes, data_offset: int) -> Iterator[Tuple[int, bytes]]:
        hits = []
        for key, lead, width, pointers in self._searches:
            at = data.find(key, lead)
            while 0 <= at - lead < self.chunk_size:
                pointer = data[at - lead : at - lead + width]
                if pointer in pointers:
                    hits.append((at - lead, pointer))
                at = data.find(key, at + 1)
        for at, pointer in sorted(hits):
            yield at + data_offset, pointer


class SockDecoder:
    """Recognises and decodes TCP socket objects from raw bytes.

    This is pure parsing.  It is handed the structure readers and the
    addresses that make an object believable (the TCP protocol descriptors and
    the known network namespaces) and never reads memory itself, so the same
    code serves objects reached through kernel tables and candidates found by
    scanning.
    """

    def __init__(
        self,
        tcp: StructReader,
        timewait: StructReader,
        request: Optional[StructReader],
        proto_addresses: Iterable[int],
        net_addresses: Iterable[int],
        is_kernel_pointer,
        tcp6: Optional[StructReader] = None,
        timewait6: Optional[StructReader] = None,
        tables: Optional[Dict[str, Set[int]]] = None,
        page_size: int = PAGE_SIZE,
    ) -> None:
        self.tcp = tcp
        self.timewait = timewait
        self.request = request
        # Before 3.13 the IPv6 addresses are not in sock_common but further
        # along in the object; only then are these readers used.  (7.0 has a
        # member of the old name again, with another meaning.)
        self.tcp6 = self._older_ipv6(tcp, tcp6)
        self.timewait6 = self._older_ipv6(timewait, timewait6)
        self.net_addresses = set(net_addresses)
        # What the members decode checks (CHECKED_MEMBERS) may hold.  sk_prot
        # can be swapped (kTLS, sockmap, MPTCP subflows), so a full socket is
        # checked by sk_prot_creator: what it is freed back to, never changed.
        protos = set(proto_addresses)
        self._allowed = {
            "family": (AF_INET, AF_INET6),
            "state": TCP_STATES,
            "type": (SOCK_STREAM,),
            "protocol": (IPPROTO_TCP,),
            "prot": protos,
            "prot_creator": protos,
        }
        self.is_kernel_pointer = is_kernel_pointer
        # OPERATION_TABLES' members: the addresses each can hold
        self.tables = tables or {}
        # where pages, and so a freed object's reused parts, begin
        self.page_size = page_size
        self.state_offset = tcp.offset_of("state")
        self.size = max(tcp.size, self.tcp6.size if self.tcp6 else 0)
        # objects decode left out because the part holding what names or
        # identifies them lies in a page that was reused or cannot be checked
        self.left_out = 0

    @staticmethod
    def _older_ipv6(
        common: Optional[StructReader], older: Optional[StructReader]
    ) -> Optional[StructReader]:
        """``older`` where the IPv6 addresses are in it and not in sock_common."""
        if older is None or common.has("v6_daddr"):
            return None
        return older if all(map(older.has, V6_MEMBERS)) else None

    @staticmethod
    def addresses(values: Dict[str, object]) -> Optional[Tuple[str, int, str, int]]:
        """(local address, local port, remote address, remote port), or None
        if a part is not known.  A closed socket's port number (num) is
        zeroed; the port in network order (sport) keeps it."""
        family = values.get("family")
        try:
            if family == AF_INET:
                local = str(ipaddress.IPv4Address(values["rcv_saddr"]))
                remote = str(ipaddress.IPv4Address(values["daddr"]))
            elif family == AF_INET6:
                local_6 = ipaddress.IPv6Address(values["v6_rcv_saddr"])
                remote_6 = ipaddress.IPv6Address(values["v6_daddr"])
                # An IPv6 socket carrying IPv4 uses ::ffff:a.b.c.d
                local = str(local_6.ipv4_mapped or local_6)
                remote = str(remote_6.ipv4_mapped or remote_6)
            else:
                return None
            remote_port = int.from_bytes(values["dport"], "big")
            local_port = int(values["num"]) or int.from_bytes(values["sport"], "big")
            return local, local_port, remote, remote_port
        except (ipaddress.AddressValueError, TypeError, KeyError):
            return None

    @staticmethod
    def counters_plausible(values: Dict[str, object]) -> bool:
        """False if a full socket's counters cannot belong together.

        A remnant found by scanning may have been partly overwritten, or be a
        copy whose two halves come from unrelated pages (a record is larger
        than half a page).  Its addresses can look fine while its counters
        are someone else's bytes.  Two properties always hold for a real
        socket: a byte count is nowhere near 2^56, and a segment carries at
        most 65535 bytes, so bytes cannot exceed segments times that.
        """
        for name in ("bytes_sent", "bytes_acked", "bytes_received", "bytes_retrans"):
            value = values.get(name)
            if value is not None and value >= 1 << 56:
                return False
        for bytes_name, segments_name in (
            ("bytes_acked", "segs_out"),
            ("bytes_received", "segs_in"),
        ):
            count, segments = values.get(bytes_name), values.get(segments_name)
            if (
                count is not None
                and segments is not None
                and count > (segments + 2) * 65536
            ):
                return False
        return True

    def _plausible(self, kind: str, values: Dict[str, object], scanned: bool) -> bool:
        """The checks an object of this kind must pass: what its checked
        members (CHECKED_MEMBERS) hold, and where its namespace pointer
        points."""
        if any(
            values.get(alias) not in self._allowed[alias]
            for alias in CHECKED_MEMBERS[kind]
        ):
            return False
        net = values.get("net")
        # A freed object may outlive its namespace, but the member must at
        # least hold a kernel address.  (Not asked of an object the kernel's
        # own tables lead to: its namespace may be one the image has lost.)
        return not (
            scanned
            and net is not None
            and net not in self.net_addresses
            and not self.is_kernel_pointer(net)
        )

    def check_tables(self, live: Iterable[Dict[str, object]]) -> None:
        """A table must hold for every object the kernel's own tables lead
        to (``live``: their values).  One that does not (a kernel's own
        variant) is given up, and any kernel address taken instead."""
        live = list(live)
        for alias, allowed in list(self.tables.items()):
            other = {values.get(alias) for values in live} - allowed - {None}
            if other:
                vollog.info(
                    "%s holds %d address(es) besides the kernel's known ones in "
                    "live objects: any kernel address is taken",
                    alias,
                    len(other),
                )
                del self.tables[alias]

    def _invariant_broken(self, alias: str, value) -> bool:
        if value is None:
            return False  # not a member in this kernel
        if alias in self.tables:
            return value not in self.tables[alias]
        if alias == "substate":
            return value not in (TCP_FIN_WAIT2, TCP_TIME_WAIT)
        if alias in KERNEL_ADDRESS_INVARIANTS:
            return not self.is_kernel_pointer(value)
        return value == 0

    def foreign_ranges(
        self,
        kind: str,
        reader: StructReader,
        values: Dict[str, object],
        page_offset: Optional[int],
    ) -> List[Tuple[int, int]]:
        """Byte ranges of an object (a full socket, a TIME_WAIT entry or a
        request; ``reader`` reads its kind) that hold something else.

        A socket record (about 2 KiB) often straddles a page boundary, and
        so may a smaller one.  Once
        every object in a slab has been freed the kernel can give the slab's
        pages back and reuse them one by one, so a freed socket's first page
        may still hold it while its second page holds anything at all, zeros
        included.  Each page's share of the object is checked against the
        members that every object of its kind fills in when it is created
        (INVARIANT_MEMBERS); a share that breaks one is not this object's.
        A share holding none of them, nor a member decode has checked
        (CHECKED_MEMBERS), cannot be checked: if it holds part of the
        object's name (its addresses or ports), that name cannot be vouched
        for, and the share counts as another's; otherwise it is kept.

        ``page_offset`` is where the object starts within its page.
        """
        if page_offset is None:
            return []
        names = self._name_ranges(kind, reader, values)
        # (an older IPv6 object's addresses lie past the structure ``reader`` reads)
        object_end = max([reader.size] + [high for _low, high in names])
        invariants = INVARIANT_MEMBERS[kind]
        ranges = []
        start, end = 0, self.page_size - page_offset % self.page_size
        while start < object_end:
            share = (start, min(end, object_end))
            held = [
                alias
                for alias in (*invariants, *CHECKED_MEMBERS[kind])
                if _within(reader.span(alias), share)
            ]
            if any(
                alias in invariants and self._invariant_broken(alias, values.get(alias))
                for alias in held
            ) or (not held and any(_overlap(name, share) for name in names)):
                ranges.append(share)
            start, end = end, end + self.page_size
        return ranges

    def _name_ranges(
        self, kind: str, reader: StructReader, values: Dict[str, object]
    ) -> List[Tuple[int, int]]:
        """Byte ranges of what names the object: its ports and addresses."""
        spans = [reader.span(alias) for alias in NAME_MEMBERS]
        if values.get("family") == AF_INET6:
            # in sock_common from 3.13, further along before
            block, start = self._older_ipv6_block(kind, values) or (reader, 0)
            spans += [block.span(alias, start) for alias in V6_MEMBERS]
        return [span for span in spans if span is not None]

    def _older_ipv6_block(
        self, kind: str, values: Dict[str, object]
    ) -> Optional[Tuple[StructReader, int]]:
        """Before 3.13, where an IPv6 object keeps its addresses: the reader
        of that part, and where it starts in the object (for a TIME_WAIT
        entry, where tw_ipv6_offset says).  None where they are in
        sock_common, and for a request."""
        if kind == "sock" and self.tcp6 is not None:
            return self.tcp6, 0
        if kind == "timewait" and self.timewait6 is not None:
            return self.timewait6, values.get("ipv6_offset") or 0
        return None

    @staticmethod
    def _blank_foreign(
        reader: StructReader, values: Dict[str, object], foreign
    ) -> bool:
        """Sets the members read from foreign ranges to None.  Returns False
        if one of them is needed to recognise or name the object."""
        if any(reader.overlaps(alias, foreign) for alias in IDENTITY_MEMBERS):
            return False
        for alias in list(values):
            if reader.overlaps(alias, foreign):
                values[alias] = None
        values["partial"] = True
        return True

    def decode(
        self,
        data: bytes,
        page_offset: Optional[int] = None,
        given: Optional[Dict[str, object]] = None,
    ) -> Optional[Tuple[str, Dict[str, object], Tuple[str, int, str, int]]]:
        """Returns ``(kind, values, addresses)`` or None if the bytes are not
        a TCP object.

        All three object kinds begin with ``struct sock_common``; its state
        byte says which structure the rest is: a TIME_WAIT entry, a
        connection request, or a full socket.

        With ``page_offset`` (where the object starts within its page), the
        parts of the object that lie in a reused page are found and their
        members set to None (see foreign_ranges); ``values["partial"]`` is
        then True.

        ``given`` are values taken in place of those the object holds: what
        a request waiting at a listener before 4.4 does not hold (see
        NetFlow._walk_request_queues).  Its operations, which it does hold,
        must then be a request's.
        """
        if self.state_offset is None or len(data) <= self.state_offset:
            return None
        state = given["state"] if given else data[self.state_offset]
        if state not in TCP_STATES:
            return None  # (as _plausible would, after reading every member)
        kind = {TCP_TIME_WAIT: "timewait", TCP_NEW_SYN_RECV: "request"}.get(
            state, "sock"
        )
        reader = self._reader(kind)
        if reader is None:
            return None
        values = reader.unpack(data)
        if given:
            values.update(given)
            if self._invariant_broken("rsk_ops", values.get("rsk_ops")):
                return None
        if not self._plausible(kind, values, scanned=page_offset is not None):
            return None
        foreign = self.foreign_ranges(kind, reader, values, page_offset)
        named = (
            not foreign or self._blank_foreign(reader, values, foreign)
        ) and self._read_older_ipv6_addresses(kind, values, data, foreign)
        addresses = self.addresses(values) if named else None
        if addresses is None:
            if page_offset is not None:
                self.left_out += 1  # what names it lay in a reused page
            return None
        return kind, values, addresses

    def needed_size(self, kind: str, family: object) -> int:
        """How many bytes an object of this kind and family takes: what must
        be in the image for it to be read whole.  (Before 3.13 an IPv6
        socket is larger, its addresses lying beyond tcp_sock; an IPv6
        TIME_WAIT entry's lie in a block of their own, which decode reads.)"""
        if kind == "sock" and family == AF_INET6 and self.tcp6 is not None:
            return self.tcp6.size
        return self._reader(kind).size

    def _reader(self, kind: str) -> Optional[StructReader]:
        return {"sock": self.tcp, "timewait": self.timewait, "request": self.request}[
            kind
        ]

    def is_not_tcp(self, data: bytes) -> bool:
        """Whether the bytes there are of an object (maybe only its start)
        show it is no TCP socket: a member read from them holds what no TCP
        socket has (a UNIX, UDP or netlink socket, for example)."""
        values = self.tcp.unpack(data)
        return any(
            values.get(alias) is not None
            and values.get(alias) not in self._allowed[alias]
            for alias in ("family", "type", "protocol", "prot_creator")
        )

    def _read_older_ipv6_addresses(
        self,
        kind: str,
        values: Dict[str, object],
        data: bytes,
        foreign: List[Tuple[int, int]],
    ) -> bool:
        """Before 3.13 an IPv6 object keeps its addresses further along in
        the same object, not in ``sock_common``: reads them there.  False if
        they lie in a reused page."""
        older = self._older_ipv6_block(kind, values)
        if values.get("family") != AF_INET6 or older is None:
            return True
        block, start = older
        if kind == "timewait" and not 0 < start < len(data):
            return True  # where the entry says its addresses are is not in it
        if any(block.overlaps(alias, foreign, start) for alias in V6_MEMBERS):
            return False
        values.update(block.unpack(data[start:]))
        return True


class NetFlow(plugins.PluginInterface, timeliner.TimeLinerInterface):
    """Per-connection TCP byte counters and last-activity times, attributed to processes."""

    _required_framework_version = REQUIRED_FRAMEWORK
    _version = (4, 10, 0)
    # (namespace, port) of the listeners that defer accepting (see _describe)
    _deferring: FrozenSet[Tuple[int, int]] = frozenset()
    # every socket a process's descriptor leads to, with its holders; the
    # holders of each io_uring ring, by context; each thread's (pid, process
    # name, thread id), by task_struct (see _walk_fd_tables)
    _held_socks: Mapping[int, List[Owner]] = types.MappingProxyType({})
    _ring_holders: Mapping[int, List[Owner]] = types.MappingProxyType({})
    _aio: Optional[Dict[int, List[Owner]]] = None  # (see _aio_holders)
    _threads: Mapping[int, Tuple[int, str, int]] = types.MappingProxyType({})
    # processes in the table of process IDs and not in the task list
    # (processes_off_the_list), whose descriptors are walked too
    off_the_list: Sequence = ()
    # the kernel layer's page size (see _setup)
    _page_size = PAGE_SIZE

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Linux kernel",
                architectures=architectures.LINUX_ARCHS,
            ),
            requirements.ListRequirement(
                name="pid",
                description="Only show connections owned by these process IDs",
                element_type=int,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="scan",
                description="Also scan physical memory for freed socket objects "
                "(closed connections)",
                optional=True,
                default=False,
            ),
            requirements.BooleanRequirement(
                name="all",
                description="Also show listeners, sockets that never had a peer, "
                "and copies of socket records found outside the socket caches",
                optional=True,
                default=False,
            ),
        ]

    # ------------------------------------------------------------------ setup

    def _setup(self) -> None:
        self._vmlinux = self.context.modules[self.config["kernel"]]
        self._kernel_layer = self.context.layers[self._vmlinux.layer_name]
        self._page_size = getattr(self._kernel_layer, "page_size", PAGE_SIZE)
        pointer = self._vmlinux.get_type("pointer")
        self._pointer_size = pointer.size
        self._byteorder = pointer.vol.data_format.byteorder
        readers = make_readers(self.context, self._vmlinux, self._byteorder)
        self._tcp = readers["tcp"]
        self._tw = readers["timewait"]
        # Before 4.13 a connection is timed by 32-bit tick stamps alone (4.12's
        # tcp_mstamp holds one more of them, and is not read as one number)
        self._ticks_only = not self._tcp.has("tcp_mstamp")
        # The bits read per socket that this kernel has, placed in the symbol
        # file or not (see _socket_bit)
        self._socket_bits = {
            alias
            for alias in UNPLACED_BIT_EFFECTS
            if self._tcp.has(alias) or alias in self._tcp.unplaced
        }
        # The descriptors TCP sockets are allocated from and freed back to.
        # Multipath TCP gives its subflows a private copy of each.
        self._proto_addresses = self._symbol_addresses(
            ["tcp_prot", "tcpv6_prot", "tcp_prot_override", "tcpv6_prot_override"]
        )
        if "tcpv6_prot" not in self._proto_addresses.values():
            # IPv6 built as a module (Raspberry Pi's kernels): not in the
            # symbol file, but on the kernel's list of protocols by name
            self._proto_addresses.update(self._registered_protos("TCPv6", "tcpv6_prot"))
        # every descriptor a TCP object can point at, with the address family
        # of the caches it allocates from
        self._tcp_protos = {
            address: AF_INET6 if "v6" in name else AF_INET
            for address, name in self._proto_addresses.items()
        }
        self._tcp_protos.update(self._sockmap_protos())
        missing = unsupported_reason(self._tcp)
        if missing:
            raise UnsupportedKernel(
                "This kernel's TCP socket structure lacks members the plugin needs "
                f"({missing}). Kernels this old are not supported."
            )
        self._warn_of_unplaced_bits(self._tcp.unplaced)
        self._netns_by_pointer = self._list_net_namespaces()
        self._decoder = SockDecoder(
            **readers,
            proto_addresses=self._tcp_protos,
            net_addresses=self._netns_by_pointer,
            is_kernel_pointer=self._is_kernel_pointer,
            tables=self._operation_tables(),
            page_size=self._page_size,
        )
        self._cgroup_cache: Dict[int, Optional[str]] = {}
        self._cgroups_named = self._default_hierarchy_used()
        self._damaged = 0
        self._slab_rules = self._slab_geometry()
        self._kfence: Optional[Tuple[int, int]] = None  # (see _scan_physical)
        # (none where the structures its subflows are found by are unknown)
        self._mptcp_proto_addresses = (
            self._symbol_addresses(["mptcp_prot", "mptcp_v6_prot"])
            if self._vmlinux.has_type("mptcp_sock")
            and self._vmlinux.has_type("mptcp_subflow_context")
            else {}
        )

    def _warn_if_ticks_wrapped(self) -> None:
        """On a machine up for longer than 32-bit tick stamps can count, such
        a stamp older than that reads as more recent than it is, and nothing
        can tell: before 4.13 a connection is timed only by them; from 4.13
        its 64-bit last-activity stamp bounds them, and one older than that
        by more than a wrap (data that stopped going one way while the
        connection stayed active) is not told apart; a 32-bit kernel (as
        3.10 to 4.0, in tw_ttd) keeps a time-wait entry's timer deadline in
        32 bits; and before 4.13 a stamp set while the copy went on beyond
        the clock's slack reads as one a wrap older."""
        clock = self._clock
        if not clock.ticks_known:
            return
        up_ticks = clock.up_ticks
        # A stamp alone is read as its latest reading up to the clock's slack
        # after the capture, a narrow deadline up to a timer's length further:
        # a reading one wrap earlier is possible that much before a full wrap.
        ahead = clock.future_slack_s * clock.hz
        timed_by = []
        if self._ticks_only and up_ticks + ahead > 1 << 32:
            timed_by.append("connections idle for about that long (before 4.13)")
        if not self._ticks_only and up_ticks > 1 << 32:
            timed_by.append(
                "data sent or received longer than that before a connection's "
                "last activity"
            )
        if (self._tw.size_of("timer") or 8) < 8 and (
            up_ticks + ahead + TW_TIMER_LONGEST_SECONDS * clock.hz > 1 << 32
        ):
            timed_by.append("time-wait entries freed about that long ago")
        # Before 4.13 a stamp further ahead than the slack counts towards the
        # copy's length only where its reading a wrap earlier precedes
        # start-up (KernelClock.observe_capture_span); else it is read so.
        span = clock.MAX_CAPTURE_SPAN_TICK_ONLY_SECONDS
        said = []
        if timed_by:
            said.append(
                f"the times of {' and of '.join(timed_by)} may be shown too recent, "
                "by whole multiples of that where read from a single tick count"
            )
        if self._ticks_only and up_ticks + span * clock.hz > 1 << 32:
            said.append(
                "the times of connections active while the image was still being "
                f"copied, more than {clock.future_slack_s:.0f} s after the kernel's "
                "clock was read, are shown that much too early, and so are their "
                "opening times: how long the copy went on cannot be measured"
            )
        if said:
            vollog.warning(
                "The machine had been up for %.1f days, about as long as the "
                "kernel's 32-bit tick stamps can count or longer (%.1f days at %d "
                "ticks a second): %s.",
                up_ticks / clock.hz / 86400,
                (1 << 32) / clock.hz / 86400,
                clock.hz,
                "; and ".join(said),
            )

    def _setup_clocks(self) -> None:
        """The kernel's clocks and the secrets behind sequence numbers: what
        dating needs, and finding does not."""
        self._clock = KernelClock(self.context, self.config["kernel"], self._byteorder)
        self._isn = IsnClock.from_kernel(
            self.context, self._vmlinux, self._byteorder, self._clock.kernel_version
        )
        if self._isn is None:
            vollog.debug("No sequence-number secret: opening times not available")
        self._cookies = SynCookies.from_kernel(
            self.context, self._vmlinux, self._byteorder, self._clock.kernel_version
        )
        self._cookie_counts: Dict[int, Optional[int]] = {}

    def _slab_geometry(self) -> Dict[Tuple[str, int], List[SlabRule]]:
        """Where objects can sit in the slabs of the TCP caches (see fits_slab).

        Read from the cache descriptors of the TCP protocol: ``proto.slab``
        for full sockets, ``twsk_prot->twsk_slab`` for time-wait entries and
        ``rsk_prot->slab`` for requests.  A slab is normally ``oo`` pages and
        falls back to ``min`` pages under memory pressure.  Only SLUB is
        understood; with another allocator the result is empty and nothing is
        ruled out.  The rules are kept per cache as _cache names it: sockets
        and time-wait entries by address family, requests by the operations
        that made them (Multipath TCP's among them).
        """
        caches: List[Tuple[Tuple[str, int], object]] = []
        # the operations that make requests: each descriptor's (IPv6's may be
        # a module's), and Multipath TCP's, which none names
        request_ops = set(self._symbol_addresses(OPERATION_TABLES["rsk_ops"][1]))
        for proto_address in self._proto_addresses:
            family = self._tcp_protos[proto_address]
            try:
                proto = self._kernel_object("proto", proto_address)
                caches.append((("sock", family), proto.slab))
                if proto.has_member("twsk_prot") and proto.twsk_prot:
                    caches.append((("timewait", family), proto.twsk_prot.twsk_slab))
                if proto.has_member("rsk_prot") and proto.rsk_prot:
                    # (as values read from an object hold it: a pointer the
                    # framework gives has only the address bits)
                    request_ops.add(
                        self._kernel_layer.canonicalize(int(proto.rsk_prot))
                    )
            except READ_ERRORS:
                continue
        for address in request_ops:
            try:
                ops = self._kernel_object("request_sock_ops", address)
                caches.append((("request", address), ops.slab))
            except READ_ERRORS:
                continue
        rules: Dict[Tuple[str, int], List[SlabRule]] = {}
        seen: Set[Tuple[Tuple[str, int], int]] = set()
        for key, pointer in caches:
            try:
                if not pointer or (key, int(pointer)) in seen:
                    continue
                seen.add((key, int(pointer)))
                rule = self._slub_rule(pointer.dereference(), self._page_size)
            except READ_ERRORS:
                continue
            if rule is not None:
                rules.setdefault(key, []).append(rule)
        return rules

    @staticmethod
    def _slub_rule(cache, page_size: int) -> Optional[SlabRule]:
        """``(object spacing, slab sizes in bytes, left padding)`` of one
        ``struct kmem_cache``; None if the allocator is not SLUB."""
        if not (cache.has_member("oo") and cache.has_member("size")):
            return None
        spacing = int(cache.size)
        orders = {int(cache.oo.x) >> 16}
        if cache.has_member("min"):
            orders.add(int(cache.min.x) >> 16)
        left_pad = int(cache.red_left_pad) if cache.has_member("red_left_pad") else 0
        if spacing <= 0 or max(orders) > 10:
            return None
        return spacing, tuple(sorted(page_size << order for order in orders)), left_pad

    def _operation_tables(self) -> Dict[str, Set[int]]:
        """The addresses each member OPERATION_TABLES names can hold, where
        the symbol file has every table it must."""
        tables = {}
        for alias, (required, optional) in OPERATION_TABLES.items():
            found = self._symbol_addresses(required + optional)
            if set(required) <= set(found.values()):
                tables[alias] = set(found)
        return tables

    def _sockmap_protos(self) -> Dict[int, int]:
        """The descriptors a socket map (BPF) puts in place of tcp_prot and
        tcpv6_prot, with their address family: the entries of
        ``tcp_bpf_prots``, IPv4's then IPv6's.  A listener in a map has one;
        every connection it accepts is allocated with it, so its
        sk_prot_creator, its time-wait entry and its requests point there."""
        total = _symbol_size(self._vmlinux, "tcp_bpf_prots")
        if not total:
            return {}
        size = self._vmlinux.get_type("proto").size
        count = total // size
        base = next(iter(self._symbol_addresses(["tcp_bpf_prots"])))
        return {
            base + index * size: AF_INET if index < count // 2 else AF_INET6
            for index in range(count)
        }

    def _registered_protos(self, name: str, symbol: str) -> Dict[int, str]:
        """The protocol descriptor named ``name`` (``proto.name``) on the
        kernel's list of them, ``proto_list``, which proto_register() adds
        each to, as ``{address: symbol}``: one of a module, which the symbol
        file does not have."""
        try:
            head = self._vmlinux.object_from_symbol("proto_list")
            protos, whole = walk_list(head, self._type_name("proto"), "node")
        except READ_ERRORS:
            protos, whole = [], False
        found: Dict[int, str] = {}
        for proto in protos:
            try:
                if utility.array_to_string(proto.name) == name:
                    found[self._kernel_layer.canonicalize(proto.vol.offset)] = symbol
            except exceptions.InvalidAddressException:
                whole = False
        if not whole and not found:
            vollog.warning(
                "The symbol file lacks %s (built as a module), and the kernel's list "
                "of protocols, where it is found instead, could not be read in full: "
                "connections of that kind may be missing.",
                symbol,
            )
        return found

    def _symbol_addresses(self, names: Iterable[str]) -> Dict[int, str]:
        """``{address: name}`` of those of these kernel symbols that exist."""
        addresses = {}
        for name in names:
            if self._vmlinux.has_symbol(name):
                address = self._vmlinux.get_absolute_symbol_address(name)
                addresses[self._kernel_layer.canonicalize(address)] = name
        return addresses

    def _list_net_namespaces(self) -> Dict[int, Optional[int]]:
        """Maps each ``struct net`` address to its namespace inode number
        (None where that cannot be read)."""
        try:
            head = self._vmlinux.object_from_symbol("net_namespace_list")
            nets, whole = walk_list(head, self._type_name("net"), "list")
        except exceptions.SymbolError as error:
            vollog.debug("Cannot list network namespaces: %s", error)
            return {}
        except exceptions.InvalidAddressException:
            nets, whole = [], False  # its head is not in the image
        result: Dict[int, Optional[int]] = {}
        for net in nets:
            address = self._kernel_layer.canonicalize(net.vol.offset)
            try:
                # read directly: framework releases before 2.4.1 lack
                # net.get_inode(); proc_inum is 3.8 to 3.18's
                inum = net.ns.inum if net.has_member("ns") else net.proc_inum
                result[address] = int(inum)
            except READ_ERRORS:
                result[address] = None
        if not whole:
            vollog.warning(
                "The kernel's list of network namespaces is broken in the image: "
                "%d namespace(s) read, those at the break missing. NetNS is N/A "
                "for connections in a missing one, and on 6.1 and later, "
                "connections in a namespace with a table of its own may be missing.",
                len(result),
            )
        return result

    # ------------------------------------------------------- object decoding

    def _kernel_object(self, type_name: str, address: int):
        """The kernel's structure of this type at a kernel address."""
        return self._vmlinux.object(
            object_type=type_name, offset=address, absolute=True
        )

    def _type_name(self, name: str) -> str:
        """A type's full name in the kernel's symbol table."""
        return self._vmlinux.symbol_table_name + constants.BANG + name

    def _read_virtual(self, address: int, size: int) -> Optional[bytes]:
        try:
            return self._kernel_layer.read(address, size)
        except exceptions.InvalidAddressException:
            return None

    def _read_pages(self, address: int, size: int) -> Tuple[bytes, int]:
        """The bytes at a kernel address, with zeros for the pages that are
        not in the image, and how many bytes those were."""
        data = self._read_virtual(address, size)
        if data is not None:
            return data, 0
        pieces = list(self._pieces(address, size))
        missing = sum(step for step, piece in pieces if piece is None)
        data = b"".join(
            bytes(step) if piece is None else piece for step, piece in pieces
        )
        return data, missing

    def _pieces(self, address: int, size: int) -> Iterator[Tuple[int, Optional[bytes]]]:
        """The bytes at a kernel address read page by page: ``(how many, the
        bytes or None if they are not in the image)``."""
        page = self._page_size
        at, end = address, address + size
        while at < end:
            step = min(end - at, page - at % page)
            yield step, self._read_virtual(at, step)
            at += step

    def _words(self, data: bytes) -> List[int]:
        """The pointer-sized words of ``data``, unsigned (as read, not masked)."""
        return unpack_words(data, self._pointer_size, self._byteorder)

    def _pointer_at(self, address: int) -> Optional[int]:
        """The pointer stored at a kernel address, masked as the framework's
        are; None if it is not in the image."""
        word = self._word_at(address)
        return None if word is None else self._norm(word)

    def _word_at(self, address: int) -> Optional[int]:
        """The pointer-sized word at a kernel address, as read (not masked);
        None if it is not in the image."""
        data = self._read_virtual(address, self._pointer_size)
        return None if data is None else self._int(data)

    def _norm(self, address: int) -> int:
        """Addresses as the framework prints them (masked to the address width).

        Pointers read from raw bytes are sign-extended, pointer objects from
        the framework are masked; comparing the two needs one form.
        """
        return address & self._kernel_layer.address_mask

    def _to_physical(self, address: int) -> Optional[int]:
        try:
            return self._kernel_layer.translate(address)[0]
        except exceptions.InvalidAddressException:
            return None

    def _is_kernel_pointer(self, value: int) -> bool:
        """True if the value is an address the kernel has mapped and that
        memory is in the image."""
        return bool(value) and self._kernel_layer.is_valid(value, 1)

    def _int(self, data: bytes) -> int:
        return int.from_bytes(data, self._byteorder)

    def _decode(
        self,
        data: bytes,
        physical: int,
        virtual: Optional[int],
        found_by: str,
        given: Optional[Dict[str, object]] = None,
    ) -> Optional[Flow]:
        """Builds a Flow from the bytes of a sock_common-based object (and
        ``given``: see SockDecoder.decode)."""
        # Only an object found by the scan alone can be freed, and only a
        # freed one can lie partly in a page that was reused; the pages of
        # one the kernel's tables lead to are all its own.
        page_offset = physical % self._decoder.page_size if found_by == "scan" else None
        decoded = self._decoder.decode(data, page_offset, given)
        if decoded is None:
            return None
        kind, values, (local_addr, local_port, remote_addr, remote_port) = decoded
        net_ptr = values.get("net") or 0
        return Flow(
            status="",
            kind=kind,
            physical_offset=physical,
            virtual_offset=virtual,
            found_by={found_by},
            family=values["family"],
            # a TIME_WAIT entry's TCP state is its substate: TIME_WAIT, or
            # FIN_WAIT2 (closed by this side, the other's close awaited), as
            # ss and /proc/net/tcp show it; not known if it lies in a reused page
            state=values.get("substate") if kind == "timewait" else values["state"],
            local_addr=local_addr,
            local_port=local_port,
            remote_addr=remote_addr,
            remote_port=remote_port,
            net_ptr=net_ptr,
            netns=self._netns_by_pointer.get(net_ptr),
            uid=values.get("uid"),  # (a full socket's only)
            refcnt=values.get("refcnt"),
            values=values,
        )

    def _event_time(self, flow: Flow) -> Optional[datetime.datetime]:
        """The one time a TIME_WAIT entry or a connection request carries."""
        values = flow.values
        if flow.kind == "timewait":
            # The timer is armed for TCP_TIMEWAIT_LEN when a TIME_WAIT entry is
            # made, and again whenever a late packet arrives for it
            # (tcp_timewait_state_process); before 4.12, with tcp_tw_recycle
            # on, first for 3.5 RTO (tw_timeout).  A FIN_WAIT2 entry's runs
            # for a time set by tcp_fin_timeout, so it does not tell when it
            # was armed; from 6.14 the entry keeps the socket's last-activity
            # stamp from when it replaced the socket (tw_entry_stamp), which
            # nothing changes after that.
            substate = values.get("substate")
            deadline = self._clock.timer_deadline(
                values.get("timer"),
                self._tw.size_of("timer") or 8,
                TW_TIMER_LONGEST_SECONDS,
            )
            if substate == TCP_FIN_WAIT2:
                # stamped no later than its timer was armed: before its deadline
                return self._clock.tcp_ms32_to_datetime(
                    values.get("entry_stamp"), deadline
                )
            if substate != TCP_TIME_WAIT:
                return None  # not known (in a page that was reused)
            armed = self._clock.timer_armed_at(deadline, TCP_TIMEWAIT_LEN_SECONDS)
            if armed is None or (
                self._tw.has("timeout")
                and values.get("timeout") != TCP_TIMEWAIT_LEN_SECONDS * self._clock.hz
            ):
                return None
            return armed
        if flow.kind == "request":
            if values.get("snt_synack_jiffies") is not None:
                return self._clock.jiffies32_to_datetime(values["snt_synack_jiffies"])
            return self._clock.tcp_us_to_datetime(values.get("snt_synack"))
        return None

    @staticmethod
    def _tick_stamps(values: Dict[str, object]) -> List[Optional[int]]:
        """A socket's three 32-bit tick stamps."""
        return [values.get(name) for name in ("lsndtime", "lrcvtime", "rcv_tstamp")]

    @staticmethod
    def _newest(
        stamps: Iterable[Optional[int]], times: Iterable[Optional[datetime.datetime]]
    ) -> Optional[datetime.datetime]:
        """The newest of the times read from some tick stamps, or None unless
        every stamp that was set (not zero) gave one: the unknown one may be
        the newest."""
        pairs = list(zip(stamps, times))
        if any(when is None and stamp != 0 for stamp, when in pairs):
            return None
        return max((when for _stamp, when in pairs if when is not None), default=None)

    def _object_at(
        self, address: int, found_by: str, given: Optional[Dict[str, object]] = None
    ) -> Tuple[Optional[Flow], bool]:
        """The TCP object at a kernel address (None if there is none there),
        and whether that is known: False when there may be one, but not all
        of it is in the image, so that it cannot be read or named.

        An object is read if all of its own bytes are in the image (as many
        as its kind and family take: a TIME_WAIT entry takes fewer than a
        full socket), and not at all otherwise: in part, it would be shown
        with values missing and no word why.
        """
        read = self._read_object(address)
        if read is None:
            return None, False
        data, physical = read
        flow = self._decode(data, physical, self._norm(address), found_by, given)
        if flow is not None:
            whole = len(data) >= self._decoder.needed_size(flow.kind, flow.family)
            return (flow if whole else None), whole
        return None, len(data) == self._decoder.size or self._decoder.is_not_tcp(data)

    def _read_object(self, address: int) -> Optional[Tuple[bytes, int]]:
        """``(bytes, physical address)`` of the object at a kernel address:
        all of it, or if it runs into a page that is not in the image, the
        part before that page.  None if its start is not in the image."""
        size = self._decoder.size
        data = self._read_virtual(address, size)
        if data is None:
            data = b""
            for _step, piece in self._pieces(address, size):
                if piece is None:
                    break
                data += piece
        physical = self._to_physical(address)
        return (data, physical) if data and physical is not None else None

    # ---------------------------------------------------------- enumeration

    def _walk_fd_tables(self) -> Dict[int, List[Owner]]:
        """Finds sockets through process descriptor tables.

        Returns ``{sock virtual address: [(pid, comm, place), ...]}`` for
        every TCP socket any process has open, in the table of any of its
        threads, or in an io_uring ring it has open or has registered (see
        ``Owner``).
        Processes that share one table (CLONE_FILES) all hold its sockets;
        the table is read once.  Also notes, for _credit_waiters, who holds
        each ring (``_ring_holders``, by ring context, at ``R~``) and whose
        each thread is (``_threads``).
        """
        owners: Dict[int, List[Owner]] = collections.defaultdict(list)
        self._ring_holders = collections.defaultdict(list)
        self._threads = {}
        self._aio = None
        self.unread_fd_pids = set()
        vmlinux = self._vmlinux
        # (raises SymbolError if the kernel's symbols lack it)
        self._socket_file_ops = vmlinux.get_absolute_symbol_address("socket_file_ops")
        self._ring_file_ops, self._rings = self._ring_reader()
        self._unix = self._unix_reader()
        file_type = vmlinux.get_type("file")
        self._file_f_op = file_type.relative_child_offset("f_op")
        self._file_private_data = file_type.relative_child_offset("private_data")
        largest = self._largest_descriptor_table()
        tables: Dict[int, Tuple[Held, bool]] = {}
        processes, self._process_list_whole = list_processes(vmlinux)
        self.off_the_list = processes_off_the_list(self, processes)
        for task in processes + self.off_the_list:
            pid = int(task.tgid)
            threads, complete = holding_threads(task)
            comm = utility.array_to_string(task.comm)
            held: Held = []
            for files in descriptor_tables(threads):
                address = int(files)
                if address not in tables:
                    try:
                        tables[address] = self._sockets_in_table(files, largest)
                    except exceptions.InvalidAddressException:
                        tables[address] = [], False
                found, whole = tables[address]
                held += found
                complete = complete and whole
            found, whole = self._sockets_in_registered_rings(threads)
            held += found
            for place, address in held:  # (a ring's context at "R~")
                holders = self._ring_holders if str(place).endswith("~") else owners
                holders[address].append((pid, comm, place))
            if not task.is_kernel_thread:
                for thread in threads:
                    self._threads[self._norm(thread.vol.offset)] = (
                        pid,
                        comm,
                        int(thread.pid),
                    )
            if not (complete and whole):
                self.unread_fd_pids.add(pid)
        return dict(owners)

    def _ring_reader(self) -> Tuple[Optional[int], Optional[RingFiles]]:
        """The operations an io_uring ring's file has, and a reader of the
        ring's table of files: (None, None) on a kernel without io_uring;
        no reader where the symbol table lacks the ring's types, and then
        what a ring holds is not known."""
        if not self._vmlinux.has_symbol("io_uring_fops"):
            return None, None
        try:
            rings = self._pointer_reader(RingFiles)
        except exceptions.SymbolError as error:
            vollog.warning(
                "The symbol table lacks the types of io_uring's rings (%s): connections a "
                "process holds only in a ring are not tied to it, and show as UNOWNED "
                "(the subflows of a Multipath TCP one as KERNEL).",
                error,
            )
            rings = None
        return self._vmlinux.get_absolute_symbol_address("io_uring_fops"), rings

    def _pointer_reader(self, reader_class):
        """A reader of kernel structures through pointers (RingFiles,
        UnixQueues, SocketMappings) for this kernel."""
        return reader_class(
            self.context,
            self._vmlinux,
            self._byteorder,
            self._kernel_layer.address_mask,
            self._read_pages,
        )

    def _unix_reader(self) -> UnixQueues:
        """The reader of the files waiting at Unix sockets; says so where the
        symbol table lacks the types of their messages."""
        queues = self._pointer_reader(UnixQueues)
        if queues.missing is not None:
            vollog.warning(
                "The symbol table lacks the types of Unix sockets' messages (%s): "
                "connections waiting in a message at a process's Unix socket are not "
                "tied to it, and show as UNOWNED (the subflows of a Multipath TCP one "
                "as KERNEL).",
                queues.missing,
            )
        return queues

    def _sockets_in_registered_rings(self, threads: list) -> Tuple[Held, bool]:
        """The sockets in the io_uring rings these threads have registered,
        each at ``"rI:S"``: slot S of the thread's registered ring I; and
        whether all could be read."""
        if self._rings is None:
            return [], True  # (no io_uring, or already warned: see _ring_reader)
        held: Held = []
        complete = True
        for thread in threads:
            rings, whole = self._rings.registered(thread.vol.offset)
            complete = complete and whole
            for number, ring in rings:
                found, whole = self._sockets_at(ring, f"r{number}")
                held += found
                complete = complete and whole
        return held, complete

    def _largest_descriptor_table(self) -> int:
        """How many descriptors a table can have: the kernel grows one up to
        the fs.nr_open setting (``sysctl_nr_open``), rounded up to a whole
        word of its bitmaps.  A setting lowered after a table grew leaves the
        table as it was, so the default, 1048576, is allowed whatever the
        setting is now."""
        setting = _read_symbol_int(
            self.context, self._vmlinux, "sysctl_nr_open", 4, self._byteorder
        )
        bits = 8 * self._pointer_size
        return max(1 << 20, -(-(setting or 0) // bits) * bits)

    def _sockets_in_table(self, files, largest: int) -> Tuple[Held, bool]:
        """The sockets a descriptor table holds, as ``(place, sock
        address)``, and whether all of the table could be read.  ``largest``
        is the most descriptors a real table can have."""
        if not files.is_readable():
            return [], False
        # (the object at the array's start: descriptor 0's file, which is
        # NULL in a process that closed it; the array is what counts)
        array = files.get_fds().vol.offset
        if not array:
            return [], True  # no descriptor array
        max_fds = files.get_max_fds()
        if max_fds > largest:
            return [], False  # not a real table
        # (read as words: most entries are empty, and a large server's table
        # has hundreds of thousands)
        data, missing = self._read_pages(array, max_fds * self._pointer_size)
        complete = not missing
        held: Held = []
        for fd_number, filp in enumerate(self._words(data)):
            if filp:
                found, read = self._sockets_at(self._norm(filp), fd_number)
                held.extend(found)
                complete = complete and read
        return held, complete

    def _sockets_at(
        self, filp: int, place: Union[int, str], within: FrozenSet[int] = frozenset()
    ) -> Tuple[Held, bool]:
        """The sockets an open file gives its holder, as ``(place, sock
        address)``, and whether the records that tell are in the image: a
        socket's own, and those of the files it holds in turn, each at its
        place within this one (see ``Owner``): the files in an io_uring
        ring's table, the files waiting at a Unix socket.  A file already
        on the way here (``within``) is not followed again."""
        f_op = self._pointer_at(filp + self._file_f_op)
        if f_op is not None and f_op == self._ring_file_ops:
            ring = self._pointer_at(filp + self._file_private_data)
            if not ring:
                return [], False
            # (the ring itself, at "R~": a request waiting in it holds what it
            # waits on; see _credit_waiters)
            held: Held = [(f"{place}~", ring)]
            if self._rings is None:
                return held, False
            files, complete = self._rings.files(ring)
            inner = [(f"{place}:{slot}", file) for slot, file in files]
        else:
            socks, complete = self._socks_of_file(filp, f_op)
            held = [(place, sock) for sock in socks]
            waiting, whole = self._unix.waiting(socks[0]) if socks else ([], True)
            complete = complete and whole
            inner = [(f"{place}<{number}", file) for number, file in enumerate(waiting)]
        within = within | {filp}
        for inner_place, file in inner:
            if file and file not in within:
                found, whole = self._sockets_at(file, inner_place, within)
                held += found
                complete = complete and whole
        return held, complete

    def _socks_of_file(self, filp: int, f_op: Optional[int]) -> Tuple[List[int], bool]:
        """The socks behind an open file whose operations are ``f_op``, and
        whether the records that tell are in the image: none unless the file
        is a socket; else its sock, and for a Multipath TCP socket the plain
        TCP sockets ("subflows") that carry its traffic.

        A socket file has ``socket_file_ops`` as its operations, and its
        ``private_data`` is its ``struct socket``, whose ``sk`` is the sock.
        """
        if f_op != self._socket_file_ops:
            return [], f_op is not None
        socket_pointer = self._pointer_at(filp + self._file_private_data)
        if not socket_pointer:
            return [], socket_pointer is not None
        try:
            sock_pointer = int(self._kernel_object("socket", socket_pointer).sk)
        except READ_ERRORS:
            return [], False
        if not sock_pointer:
            return [], True
        try:
            subflows, whole = self._mptcp_subflows(sock_pointer)
        except READ_ERRORS:
            subflows, whole = [], False
        return [sock_pointer, *subflows], whole

    def _mptcp_subflows(self, sock_pointer: int) -> Tuple[List[int], bool]:
        """TCP sockets behind a Multipath TCP socket (none for anything else),
        and whether its list of them could be read whole.

        Raises a read error when the list's head is not in the image (an
        unreadable socket is left to the decoder, which reports it).
        """
        if not self._mptcp_proto_addresses:
            return [], True
        # Recognised by its protocol descriptor: the protocol number (262)
        # does not fit the 8-bit member that vendor backports to kernels
        # before 5.6 still have.
        prot_offset = self._tcp.offset_of("prot")
        if self._word_at(sock_pointer + prot_offset) not in self._mptcp_proto_addresses:
            return [], True
        msk = self._kernel_object("mptcp_sock", sock_pointer)
        context_type = self._type_name("mptcp_subflow_context")
        contexts, whole = walk_list(msk.conn_list, context_type, "node")
        pointers = [int(context.tcp_sock) for context in contexts]
        return [pointer for pointer in pointers if pointer], whole

    def _hashinfo_addresses(self, gaps: Dict[str, int]) -> List[int]:
        """The global TCP hash tables, plus any per-namespace ones (>= 6.1).
        A namespace whose record cannot be read is counted in ``gaps``."""
        addresses: List[int] = []
        if self._vmlinux.has_symbol("tcp_hashinfo"):
            addresses.append(
                self._norm(self._vmlinux.get_absolute_symbol_address("tcp_hashinfo"))
            )
        try:
            ipv4_type = self._vmlinux.get_type("netns_ipv4")
        except exceptions.SymbolError:
            return addresses
        if not ipv4_type.has_member("tcp_death_row"):
            return addresses
        for net_address in self._netns_by_pointer:
            try:
                net = self._kernel_object("net", net_address)
                death_row = net.ipv4.tcp_death_row
                if hasattr(death_row, "dereference"):  # a pointer on 5.17-6.0
                    death_row = death_row.dereference()
                if death_row.has_member("hashinfo"):
                    address = self._norm(int(death_row.hashinfo))
                    if address and address not in addresses:
                        addresses.append(address)
            except exceptions.InvalidAddressException:
                gaps["network namespace(s)"] += 1
        return addresses

    def _walk_established_hash(self, gaps: Dict[str, int]) -> Iterator[int]:
        """Yields the address of every object in the established hash (ehash).

        ehash holds full sockets, TIME_WAIT entries and (since 4.4) connection
        requests (before, see _walk_request_queues).  Parts that are not in
        the image are counted in ``gaps`` (see _report_table_gaps).
        """
        try:
            bucket_size = self._vmlinux.get_type("inet_ehash_bucket").size
        except exceptions.SymbolError:
            gaps["table(s)"] += 1
            return
        for hashinfo_address in self._hashinfo_addresses(gaps):
            try:
                hashinfo = self._kernel_object("inet_hashinfo", hashinfo_address)
                table = int(hashinfo.ehash)
                bucket_count = int(hashinfo.ehash_mask) + 1
            except exceptions.InvalidAddressException:
                gaps["table(s)"] += 1
                continue
            yield from self._walk_table(table, bucket_count, bucket_size, gaps)

    def _walk_listening_hash(self, gaps: Dict[str, int]) -> Iterator[int]:
        """Yields the address of every listener in the listening hash.

        Until 5.19 every listener is in ``listening_hash``, 32 buckets inside
        ``tcp_hashinfo`` (from 4.17 in ``lhash2`` too, through another
        member); from 5.19, and in Red Hat's 5.14 and Ubuntu's later 5.15,
        only in ``lhash2``, which it points to.  A namespace's own
        ``inet_hashinfo`` (6.1) is a copy of the global one with an ehash of
        its own, so shares its ``lhash2``.  A bucket is a lock (from 4.16
        with a count), then the head of a chain through ``skc_node`` or, at
        the same place, ``skc_nulls_node``.
        """
        try:
            bucket_size = self._vmlinux.get_type("inet_listen_hashbucket").size
            head = member_offset(
                self.context,
                self._vmlinux,
                "inet_listen_hashbucket",
                ("nulls_head", "head"),
            )
            address = self._vmlinux.get_absolute_symbol_address("tcp_hashinfo")
        except exceptions.SymbolError:
            gaps["table(s)"] += 1
            return
        try:
            hashinfo = self._kernel_object("inet_hashinfo", self._norm(address))
            if hashinfo.has_member("listening_hash"):
                table = hashinfo.listening_hash.vol.offset
                bucket_count = hashinfo.listening_hash.vol.count
            else:
                table = int(hashinfo.lhash2)
                bucket_count = int(hashinfo.lhash2_mask) + 1
        except exceptions.InvalidAddressException:
            gaps["table(s)"] += 1
            return
        yield from self._walk_table(table, bucket_count, bucket_size, gaps, head)

    def _walk_request_queues(
        self, listeners: Iterable[Flow], gaps: Dict[str, int]
    ) -> Iterator[Tuple[int, Dict[str, object]]]:
        """Yields the address of every connection request waiting at one of
        ``listeners`` before 4.4, with the values it does not hold itself
        (see SockDecoder.decode).

        Before 4.4 a listener keeps its requests in a table of its own
        (``listen_sock.syn_table``, chained through ``dl_next``), not in
        ehash, and does not set their family, state, protocol or namespace
        (4.1 sets the state; from 4.4 a request holds all four, as its
        listener's).  An IPv6 listener takes IPv4 requests too, which have
        IPv4's operations.
        """
        try:
            table_at, link, ops_at = (
                member_offset(self.context, self._vmlinux, type_name, member)
                for type_name, member in (
                    ("listen_sock", "syn_table"),
                    ("request_sock", "dl_next"),
                    ("request_sock", "rsk_ops"),
                )
            )
        except exceptions.SymbolError:
            return  # 4.4 and later
        ipv4_ops = self._symbol_addresses(("tcp_request_sock_ops",))
        for listener in listeners:
            try:
                icsk = self._kernel_object(
                    "inet_connection_sock", listener.virtual_offset
                )
                queue = int(icsk.icsk_accept_queue.listen_opt)
                if not queue:
                    continue
                count = int(self._kernel_object("listen_sock", queue).nr_table_entries)
            except exceptions.InvalidAddressException:
                gaps["table(s)"] += 1
                continue
            for address in self._walk_table(
                queue + table_at, count, self._pointer_size, gaps, link=link
            ):
                ipv4 = self._word_at(address + ops_at) in ipv4_ops
                yield address, {
                    "family": AF_INET if ipv4 else listener.family,
                    "state": TCP_NEW_SYN_RECV,
                    "prot": listener.values.get("prot"),
                    "net": listener.values.get("net"),
                    "refcnt": None,
                }

    def _walk_table(
        self,
        table: int,
        bucket_count: int,
        bucket_size: int,
        gaps: Dict[str, int],
        head: Optional[int] = None,
        link: Optional[int] = None,
    ) -> Iterator[int]:
        """Yields the address of every object in a hash table of sockets.

        A chain runs through ``skc_nulls_node`` (or ``skc_node``, at the same
        place), each pointer to that member of the next object, and ends in
        NULL or in an odd "nulls" value; given ``link``, where in an object
        its pointer to the next lies, each pointer is to the next object
        itself.  ``head`` is where in a bucket its chain's head is (None:
        every word is one)."""
        nulls_node = self._tcp.offset_of("nulls_node")
        into, link = (nulls_node, nulls_node) if link is None else (0, link)
        if link is None:
            return
        if not table or bucket_count <= 0 or bucket_count > (1 << 26):
            gaps["table(s)"] += 1  # not a real table
            return
        seen: Set[int] = set()
        for node in self._bucket_heads(table, bucket_count, bucket_size, gaps, head):
            hops = 0
            while node and not node & 1 and hops < 100000:
                address = self._norm(node - into)
                if address in seen:
                    break
                seen.add(address)
                yield address
                node = self._word_at(node - into + link)
                if node is None:
                    gaps["chain(s) broken off"] += 1
                    break
                hops += 1

    @staticmethod
    def _report_table_gaps(gaps: Dict[str, int]) -> None:
        """Says what of the tables of connections and listeners could not be
        read."""
        if gaps:
            vollog.warning(
                "Parts of the kernel's tables of connections and listeners could not "
                "be read from the image (%s). Those that no process holds, such as "
                "TIME_WAIT, HALFOPEN, PENDING, ORPHAN and KERNEL ones, may be "
                "missing. --scan finds those still in memory, but shows the live "
                "ones as UNLINKED.",
                ", ".join(f"{count} {what}" for what, count in gaps.items()),
            )

    def _bucket_heads(
        self,
        table: int,
        bucket_count: int,
        bucket_size: int,
        gaps: Dict[str, int],
        head: Optional[int] = None,
    ) -> Iterator[int]:
        """Yields the non-empty chain heads of a hash table, and counts the
        buckets that cannot be read in ``gaps``.

        The table has one bucket per possible hash value (a million on a large
        server) and nearly all are empty, so it is read in blocks rather than
        one bucket at a time.  An established hash's bucket is one chain head,
        or two before 3.13, when time-wait entries had a chain of their own;
        a listening hash's has a lock before its one head, at ``head``.
        """
        size = self._pointer_size
        first, step = (0, 1) if head is None else (head // size, bucket_size // size)
        block = 4096
        for start in range(0, bucket_count, block):
            count = min(block, bucket_count - start)
            data, missing = self._read_pages(
                table + start * bucket_size, count * bucket_size
            )
            if missing:
                # (about as many, where a bucket can span pages: some of a
                # listening hash's)
                gaps["bucket(s)"] += missing // bucket_size
            for node in self._words(data)[first::step]:
                if node and not node & 1:
                    yield node

    def _scan_physical(
        self, known_physical: Set[int], known_virtual: Iterable[int]
    ) -> Iterator[Flow]:
        """Finds socket objects anywhere in physical memory.

        Every TCP socket, TIME_WAIT entry and request stores the address of
        ``tcp_prot`` (or ``tcpv6_prot``) in ``skc_prot``, and full sockets
        store it again in ``sk_prot_creator``.  Neither is cleared on free.
        """
        if not (self._kernel_layer.dependencies and self._tcp_protos):
            return
        memory_layer = self.context.layers[self._kernel_layer.dependencies[0]]
        needles = [
            address.to_bytes(self._pointer_size, self._byteorder)
            for address in self._tcp_protos
        ]
        offsets = (self._tcp.offset_of("prot"), self._tcp.offset_of("prot_creator"))
        direct_map_offset = self._direct_map_offset(known_virtual)
        self._kfence = self._kfence_pool(direct_map_offset)
        tried = set(known_physical)  # (and every base tried since)
        for hit, _needle in memory_layer.scan(
            self.context,
            PointerScanner(needles, self._byteorder),
            progress_callback=self._progress_callback,
        ):
            for offset in offsets:  # (both essential)
                base = hit - offset
                if base < 0 or base % self._pointer_size or base in tried:
                    continue
                tried.add(base)
                try:
                    data = memory_layer.read(base, self._decoder.size, pad=True)
                except exceptions.InvalidAddressException:
                    continue
                virtual = (
                    None
                    if direct_map_offset is None
                    else self._norm(base + direct_map_offset)
                )
                flow = self._decode(data, base, virtual, "scan")
                if flow is None:
                    continue
                if flow.kind == "sock" and not SockDecoder.counters_plausible(
                    flow.values
                ):
                    self._damaged += 1
                    continue
                flow.misplaced = self._placed(flow, base) is False
                yield flow

    def _direct_map_offset(self, known_virtual: Iterable[int]) -> Optional[int]:
        """Difference between a slab object's virtual and physical address.

        The kernel maps all of physical memory at one fixed offset (the
        "direct map"), and slab objects live there.  Rather than rely on
        per-architecture symbols, measure the offset on objects we already
        hold: live sockets, or the slab cache descriptor of the TCP protocol.
        """
        candidates = list(known_virtual)
        for proto_address in self._proto_addresses:
            try:
                proto = self._kernel_object("proto", proto_address)
                candidates.append(int(proto.slab))
            except READ_ERRORS:
                continue
        votes: Dict[int, int] = collections.Counter()
        for address in candidates[:64]:
            physical = self._to_physical(address) if address else None
            if physical is not None:
                votes[self._norm(address) - physical] += 1
        return max(votes, key=votes.get) if votes else None

    # --------------------------------------------------------- attribution

    def _default_hierarchy_used(self) -> bool:
        """Whether the default (v2) cgroup hierarchy holds more than its root.
        A system that uses only cgroup v1 never mounts it: every socket then
        points at that root, which says nothing about where its process ran.
        False where it cannot be read."""
        try:
            root = self._vmlinux.object_from_symbol("cgrp_dfl_root")
            return not root.has_member("nr_cgrps") or root.nr_cgrps.counter > 1
        except READ_ERRORS:
            return False

    def _cgroup_path(self, values: Dict[str, object]) -> Optional[str]:
        """Path of the cgroup (v2) the socket was created in.

        This survives in freed sockets, so a closed connection can still be
        tied to a systemd unit or a container.  Not known on a system that
        uses only cgroup v1 (see _default_hierarchy_used).
        """
        if not self._cgroups_named:
            return None
        pointer = values.get("cgroup")
        # (low bit set: class-id data, not a pointer; see _TCP_SOCK_FIELDS)
        if not pointer or pointer & 1 or not self._is_kernel_pointer(pointer):
            return None
        pointer = self._norm(pointer)
        if pointer not in self._cgroup_cache:
            try:
                path = self._walk_cgroup(pointer)
            except READ_ERRORS:
                path = None
            self._cgroup_cache[pointer] = path
        return self._cgroup_cache[pointer]

    def _walk_cgroup(self, pointer: int) -> Optional[str]:
        """Names a cgroup by walking its directory entries up to the root.

        A freed socket may point at a cgroup that has been removed since.  Its
        memory, and that of its directory entries, can then belong to
        something else, so every step is checked both ways: a cgroup points
        back at itself through its embedded state, and each directory entry's
        private pointer leads to a cgroup whose directory entry it is.
        """
        names: List[str] = []
        cgroup_address = pointer
        for _ in range(64):
            cgroup = self._kernel_object("cgroup", cgroup_address)
            if self._norm(int(cgroup.self.cgroup)) != cgroup_address:
                return None
            node = cgroup.kn
            if not (node and node.is_readable()):
                return None
            if self._norm(int(node.priv)) != cgroup_address:
                return None  # the directory entry is no longer this cgroup's
            # renamed to __parent in 6.15
            parent = getattr(
                node, "__parent" if node.has_member("__parent") else "parent"
            )
            if not parent:
                return "/" + "/".join(reversed(names))  # the root has no name
            names.append(utility.pointer_to_string(node.name, 255))
            if not parent.is_readable():
                return None
            cgroup_address = self._norm(int(parent.priv))
            if not cgroup_address:
                return None
        return None

    # -------------------------------------------------------------- driver

    def collect(self) -> List[Flow]:
        """Finds every TCP connection object and classifies it."""
        self._setup()
        self._setup_clocks()
        flows = self._find_flows()
        self._check_slab_rules(flows)
        self._mark_copies_of_held(flows)
        self._mark_duplicates(flows)
        self._report_found(flows)
        self._calibrate_clock(flows)
        # (after the calibration, which settles the clock's slack: see
        # observe_capture_span)
        self._warn_if_ticks_wrapped()
        self._describe(flows)
        self._report_rebuilt(flows)
        self._report_disconnected(flows)
        self._report_unhashed(flows)
        self._note_syn_cookies(flows)
        self._note_clock_changes(flows)
        return flows

    def owned_sockets(self) -> List[Flow]:
        """The TCP sockets processes hold open, with their owners and
        counters, neither classified nor dated (what linux.procio adds up).
        Afterwards ``unread_fd_pids`` holds the processes whose descriptor
        tables, open files or sockets could not be read in full: what they
        hold is not known."""
        self._setup()
        flows = self._owned_flows()
        self._add_hashed_and_credit(flows)
        return [flow for flow in flows.values() if flow.owners]

    def _add_hashed_and_credit(self, flows: Dict[int, Flow]) -> None:
        """Adds the objects in the kernel's tables to ``flows``, and credits
        the live sockets no descriptor leads to: to the holder of an SMC
        socket over one, a mapping of one, or what waits on one or is in a
        call on it."""
        self._add_hashed(flows)
        self._credit_smc(flows)
        self._credit_mappings(flows)
        self._credit_waiters(flows)
        self._credit_threads(flows)

    def _owned_flows(self) -> Dict[int, Flow]:
        """Objects reached through a process's descriptor, by physical address."""
        flows: Dict[int, Flow] = {}
        self._unread_sockets: Set[int] = set()
        self._held_socks = self._walk_fd_tables()
        for address, owner_list in self._held_socks.items():
            flow, known = self._object_at(address, "fd")
            if not known:  # a socket that may be TCP
                self._unread_sockets.add(address)
                self.unread_fd_pids.update(pid for pid, _comm, _fd in owner_list)
            elif flow is not None:
                flow.owners = sorted(set(owner_list), key=owner_order)
                flows[flow.physical_offset] = flow
        if self.unread_fd_pids:
            vollog.warning(
                "What %d process(es) hold could not be read in full from the image "
                "(PID %s). Connections they hold may be missing, or shown without "
                "them as owner and so with a wrong status (UNOWNED, KERNEL, "
                "ORPHAN, PENDING, or with --scan UNLINKED).",
                len(self.unread_fd_pids),
                pid_list(self.unread_fd_pids),
            )
        return flows

    def _find_flows(self) -> List[Flow]:
        """Every object reached through a descriptor, the established or
        listening hash or a listener's queue, and with --scan every one found
        in physical memory, each once."""
        try:
            flows = self._owned_flows()
        except exceptions.SymbolError as error:
            vollog.warning(
                "Connections could not be tied to processes (%s): none has an "
                "owner, so open ones show as UNOWNED, KERNEL, ORPHAN or PENDING.",
                error,
            )
            flows = {}
        else:
            warn_of_processes_off_the_list(self.off_the_list)
            if not self._process_list_whole:
                vollog.warning(
                    "Some processes could not be read from the image (the kernel's "
                    "list of processes is broken, or a process's record is not all "
                    "there). They are missing, and connections they hold are shown "
                    "without them as owner, and so with a wrong status (UNOWNED, "
                    "KERNEL, ORPHAN, PENDING, or with --scan UNLINKED)."
                )
        self._add_hashed_and_credit(flows)  # (live sockets only: before the scan)
        self._read_ipv6_accept(flows.values())
        self._read_bind_buckets(flows.values())
        if self.config.get("scan"):
            self._decoder.check_tables(flow.values for flow in flows.values())
            known_virtual = [
                flow.virtual_offset for flow in flows.values() if flow.virtual_offset
            ]
            for flow in self._scan_physical(set(flows), known_virtual):
                flows[flow.physical_offset] = flow
        return list(flows.values())

    def _add_hashed(self, flows: Dict[int, Flow]) -> None:
        """Adds the objects in the kernel's tables of connections and of
        listeners (the established and listening hashes, and before 4.4 each
        listener's queue of requests) to ``flows``, by physical address."""
        gaps: Dict[str, int] = collections.Counter()
        unread_requests = 0

        def add(address, found_by, what, given=None):
            nonlocal unread_requests
            if address in self._unread_sockets:
                return  # already reported, with the processes that hold it
            physical = self._to_physical(address)
            if physical is not None and physical in flows:
                flows[physical].found_by.add(found_by)
                return
            flow, known = self._object_at(address, found_by, given)
            if not known:
                gaps[what + " not all in the image"] += 1
            elif flow is not None:
                flows[flow.physical_offset] = flow
            elif given:
                unread_requests += 1  # (the kernel's own, so a request)
            else:  # (the kernel's own, so TCP, but its members say otherwise)
                gaps[what + " not read as TCP"] += 1

        for address in self._walk_established_hash(gaps):
            add(address, "ehash", "connection(s)")
        for address in self._walk_listening_hash(gaps):
            add(address, "lhash", "listener(s)")
        listeners = [flow for flow in flows.values() if self._listener(flow)]
        for address, given in self._walk_request_queues(listeners, gaps):
            add(address, "synq", "request(s)", given)
        self._report_table_gaps(gaps)
        if not gaps:  # (else it may be in a part not read)
            for flow in flows.values():
                flow.unhashed = self._out_of_table(flow)
        if unread_requests:
            vollog.warning(
                "%d connection request(s) waiting at listeners could not be read, "
                "and are not shown (before 3.13 a request does not begin as a "
                "socket does, and the plugin does not read one).",
                unread_requests,
            )

    def _credit_smc(self, flows: Dict[int, Flow]) -> None:
        """Credits the TCP listener under an SMC listener (``AF_SMC``) to
        whoever holds the SMC socket.  An SMC socket listens through a TCP
        socket the kernel makes for it (so marked as the kernel's own),
        which keeps the SMC socket's address in ``sk_user_data``.  (Once an
        SMC connection's data goes over TCP, the kernel moves its descriptor
        to the TCP socket under it, which is then found as any other.)"""
        for flow in flows.values():
            smc = self._norm((flow.values.get("user_data") or 0) & ~7)  # (flag bits)
            if flow.owners or smc not in self._held_socks:
                continue
            start, end = self._decoder.tcp.span("family")
            family = self._read_virtual(smc + start, end - start)
            if family is not None and self._int(family) == AF_SMC:
                flow.owners = sorted(set(self._held_socks[smc]), key=owner_order)

    def _credit_mappings(self, flows: Dict[int, Flow]) -> None:
        """Credits each socket in ``flows`` (live ones) that is mapped into
        a process's memory to that process, at "mem"; says so where whether
        one is mapped cannot be read."""
        sockets = [
            (flow, self._norm(flow.values["socket"]))
            for flow in flows.values()
            if flow.kind == "sock" and flow.values.get("socket")
        ]
        if not sockets:
            return
        mappings = self._mapping_reader()
        holders: Optional[Dict[int, List[Tuple[int, str]]]] = None
        unknown: List[Flow] = []
        for flow, socket in sockets:
            mms, whole = mappings.mms(socket)
            if not whole:
                unknown.append(flow)
            if not mms:
                continue
            if holders is None:
                holders = self._address_space_holders()  # (read once, if needed)
            mapped = {(pid, comm, "mem") for mm in mms for pid, comm in holders[mm]}
            flow.owners = sorted(set(flow.owners) | mapped, key=owner_order)
        if unknown:
            vollog.warning(
                "Whether %d connection(s) are mapped into a process's memory could not "
                "be read from the image: a process holding one only so is not named, "
                "and the connection may show as UNOWNED. %s",
                len(unknown),
                examples(unknown, lambda flow: flow.ends("->")),
            )

    def _mapping_reader(self) -> SocketMappings:
        """The reader of sockets' memory mappings; says so where the symbol
        table lacks their types."""
        mappings = self._pointer_reader(SocketMappings)
        if mappings.missing is not None:
            vollog.warning(
                "The symbol table lacks the types of memory mappings (%s): connections "
                "a process holds only in a mapping of its memory are not tied to it, "
                "and show as UNOWNED.",
                mappings.missing,
            )
        return mappings

    def _address_space_holders(self) -> Dict[int, List[Tuple[int, str]]]:
        """``{mm_struct address: [(pid, process name), ...]}``: the
        processes whose memory each address space is (more than one where a
        process was made with CLONE_VM but not CLONE_THREAD).  Not a kernel
        thread's: one that borrows a process's address space holds none."""
        holders: Dict[int, List[Tuple[int, str]]] = collections.defaultdict(list)
        for task in list_processes(self._vmlinux)[0]:
            if task.mm and not task.is_kernel_thread:
                holders[self._norm(int(task.mm))].append(
                    (int(task.tgid), utility.array_to_string(task.comm))
                )
        return holders

    def _credit_waiters(self, flows: Dict[int, Flow]) -> None:
        """Credits each live socket in ``flows`` that no process otherwise
        holds (not the kernel's own) to the processes whose io_uring request,
        Linux AIO request or thread waits on it (see SocketWaiters): at
        ``R~`` for a request waiting in the ring at R, ``aio~`` for one in an
        AIO context, ``~T`` for thread T waiting in a call.  Says so where
        what waits on one cannot be read."""
        unowned = self._unowned(flows)
        if not (unowned and self._threads):
            return  # (no thread known: the processes could not be read, as warned)
        waiters = self._pointer_reader(SocketWaiters)
        unknown: List[Flow] = []
        for flow in unowned:
            found, whole = waiters.waiting(
                self._norm(flow.values.get("wait_queue") or 0),
                self._norm(flow.values["socket"]),
            )
            owners: Set[Owner] = set()
            for kind, address in found:
                if kind == "ring":
                    owners.update(self._ring_holders.get(address, ()))
                elif kind == "aio":
                    holders = self._aio_holders().get(address)
                    whole = whole and bool(holders)  # (its process not read)
                    owners.update(holders or ())
                elif address in self._threads:
                    pid, comm, thread = self._threads[address]
                    owners.add((pid, comm, f"~{thread}"))
            flow.owners = sorted(owners, key=owner_order)
            if not whole:
                unknown.append(flow)
        if unknown:
            vollog.warning(
                "What waits on %d socket(s) that no process otherwise holds could not "
                "be read from the image%s: a process holding one only through an "
                "io_uring or AIO request or a system call waiting on it is not named, and "
                "the socket shows as UNOWNED. %s",
                len(unknown),
                (
                    f" (the symbol table lacks {waiters.missing})"
                    if waiters.missing
                    else ""
                ),
                examples(unknown, lambda flow: flow.ends("->")),
            )

    def _aio_holders(self) -> Mapping[int, List[Owner]]:
        """The processes that have each Linux AIO context (by address), at
        ``aio~`` (see AioContexts); read when first asked."""
        if self._aio is None:
            self._aio = collections.defaultdict(list)
            try:
                reader = self._pointer_reader(AioContexts)
            except exceptions.SymbolError:
                return self._aio  # (none known: those sockets are reported as not read)
            for task, (pid, comm, _thread) in self._threads.items():
                for ctx in reader.of(task)[0]:
                    if (pid, comm, "aio~") not in self._aio[ctx]:
                        self._aio[ctx].append((pid, comm, "aio~"))
        return self._aio

    @staticmethod
    def _unowned(flows: Dict[int, Flow]) -> List[Flow]:
        """The live sockets in ``flows`` no process holds, but for the
        kernel's own."""
        return [
            flow
            for flow in flows.values()
            if flow.kind == "sock"
            and flow.values.get("socket")
            and not flow.owners
            and not flow.values.get("kern_sock")
        ]

    def _credit_threads(self, flows: Dict[int, Flow]) -> None:
        """Credits each live socket that no process holds, nor anything
        waiting on it (after _credit_waiters), to the threads in a call on
        it that wait on something else: an io_uring worker thread running a
        request on it (see IoWorkers), at ``~T``; else a thread whose kernel
        stack holds two of its sock, socket and file in the part in use
        (see ThreadStacks: a file also with the flags a call keeps in its
        low bits, struct fd), at ``~T?``, most likely in a call on it."""
        unowned = self._unowned(flows)
        if not (unowned and self._threads):
            return
        stacks = self._pointer_reader(ThreadStacks)
        try:
            workers: Optional[IoWorkers] = self._pointer_reader(IoWorkers)
        except exceptions.SymbolError:
            workers = None  # (no io_uring worker threads before 5.12)
        if stacks.missing and not workers:
            return
        kinds: Dict[int, Tuple[int, str]] = {}  # (by address: which socket, what)
        for number, flow in enumerate(unowned):
            socket = self._norm(flow.values["socket"])
            kinds[self._norm(flow.virtual_offset)] = number, "sock"
            kinds[socket] = number, "socket"
            file = stacks.file_of(socket)
            if file:
                kinds[file] = number, "file"
        holders: Dict[int, Set[Owner]] = collections.defaultdict(set)
        for task, (pid, comm, thread) in self._threads.items():
            exact = {
                kinds[file][0]
                for file in (workers.files(task)[0] if workers else ())
                if kinds.get(file, (-1, ""))[1] == "file"
            }
            seen: Dict[int, Set[str]] = collections.defaultdict(set)
            for word in stacks.in_use(task)[0]:
                number, what = kinds.get(word & ~3, (-1, ""))
                if what == "file" or (what and not word & 3):  # (flags: a file's only)
                    seen[number].add(what)
            for number in exact:
                holders[number].add((pid, comm, f"~{thread}"))
            for number, what in seen.items():
                if len(what) >= 2 and number not in exact:
                    holders[number].add((pid, comm, f"~{thread}?"))
        for number, flow in enumerate(unowned):
            flow.owners = sorted(holders.get(number, ()), key=owner_order)

    def _read_ipv6_accept(self, flows: Iterable[Flow]) -> None:
        """Reads into each live IPv6 socket's values what accepting leaves
        in its ipv6_pinfo (_IPV6_ACCEPT_FIELDS), where the IPv4 part holds
        no such mark (see _accepted).  Left out where it is not all in the
        image."""
        wanted = [
            flow
            for flow in flows
            if flow.kind == "sock"
            and flow.values.get("mc_index") == 0
            and flow.values.get("pinet6")
            and flow.family == AF_INET6
        ]
        if not wanted:
            return
        reader = StructReader(
            self.context,
            self._vmlinux,
            "ipv6_pinfo",
            _IPV6_ACCEPT_FIELDS,
            self._byteorder,
        )
        for flow in wanted:
            data, missing = self._read_pages(
                self._norm(flow.values["pinet6"]), reader.end()
            )
            if not missing:
                flow.values.update(reader.unpack(data))

    def _read_bind_buckets(self, flows: Iterable[Flow]) -> None:
        """Reads into each live socket made by accepting whether connect
        chose its port (``port_by_connect``): connect makes the bucket of a
        port it chooses with fastreuse -1, where a socket made by accepting
        shares its listener's, whose fastreuse binding set to 0 or 1 (see
        _disconnected).  A listener bound to a port in a bucket connect made
        leaves it at -1 (where both set SO_REUSEADDR): a bucket a listener
        holds is no sign.  Left out where the bucket is not in the image."""
        flows = list(flows)
        listening = {
            self._norm(flow.values["bind_bucket"])
            for flow in flows
            if flow.values.get("bind_bucket") and flow.state == TCP_LISTEN
        }
        wanted = [
            flow
            for flow in flows
            if flow.kind == "sock"
            and flow.values.get("bind_bucket")
            and flow.reached
            and self._accept_mark(flow)[0]
        ]
        if not wanted:
            return
        reader = StructReader(
            self.context,
            self._vmlinux,
            "inet_bind_bucket",
            {"fastreuse": ("fastreuse", "s")},
            self._byteorder,
        )
        chosen: Dict[int, Optional[bool]] = {}  # (a listener's children share one)
        for flow in wanted:
            bucket = self._norm(flow.values["bind_bucket"])
            if bucket not in chosen:
                data, missing = self._read_pages(bucket, reader.end())
                chosen[bucket] = (
                    None
                    if missing
                    else reader.unpack(data)["fastreuse"] == -1
                    and bucket not in listening
                )
            flow.values["port_by_connect"] = chosen[bucket]

    def _kfence_pool(
        self, direct_map_offset: Optional[int]
    ) -> Optional[Tuple[int, int]]:
        """Physical bounds of the KFENCE pool; None where there is none (not
        built in, or off since start-up) or the direct map is not measured.
        KFENCE hands out a sample of all allocations from its pool, each in
        a page of its own (every second page, from the third), at its start
        or its end: off the slab grid, but objects, not copies.  The pool is
        one block of the direct map, whose offset the scan measures; its
        pages are not translated, since KFENCE unmaps all but those of
        objects in use.  How many objects it holds is a build setting: the
        length of kfence_metadata where that is an array (up to 6.5), else
        the number of its records (_count_kfence_records)."""
        if direct_map_offset is None:
            return None
        try:
            pool = int(self._vmlinux.object_from_symbol("__kfence_pool"))
            records = self._vmlinux.object_from_symbol("kfence_metadata")
            size = self._vmlinux.get_type("kfence_metadata").size
        except READ_ERRORS:
            return None
        if not pool:
            return None
        if isinstance(records, objects.Array):
            count = len(records)
        else:
            count = self._count_kfence_records(int(records), size, pool)
        if not count:
            return None
        start = pool - direct_map_offset
        vollog.debug("KFENCE pool: %d objects at %#x", count, start)
        return start, start + (count + 1) * 2 * self._page_size

    def _count_kfence_records(self, first: int, size: int, pool: int) -> int:
        """How many records of KFENCE objects lie from ``first`` on: the
        i-th holds the address of its object, in page 2 + 2i of the pool.
        Records the image lacks are passed over, as many in a row as one
        page holds the addresses of; the count ends at a record that breaks
        the rule, or at more missing than that."""
        page = self._page_size
        count = missing = 0
        for index in range(1 << 16):
            try:
                record = self._kernel_object("kfence_metadata", first + index * size)
                address = self._norm(int(record.addr))
            except READ_ERRORS:
                missing += 1
                if missing > page // size + 1:
                    break
                continue
            if (address - pool) // page != 2 + 2 * index:
                break
            count, missing = index + 1, 0
        return count

    def _placed(self, flow: Flow, physical: int) -> Optional[bool]:
        """Whether the allocator can have put an object of this kind at this
        physical address: on its slab grid (fits_slab), or where KFENCE puts
        one (_kfence_object_at).  None where the grid is not known."""
        if self._kfence_object_at(physical):
            return True
        return fits_slab(physical, self._slab_rules.get(self._cache(flow)))

    def _kfence_object_at(self, physical: int) -> bool:
        """Whether KFENCE put an object here: in a page of its pool that
        holds one, at the page's start, or at its end, after the canary
        KFENCE fills the page's start with when it hands the object out.
        Read from the page itself, which keeps it however the page was used
        after (a record of where the object is would be read at another
        moment of the capture)."""
        if self._kfence is None:
            return False
        start, end = self._kfence
        page, within = divmod(physical - start, self._page_size)
        if not (start <= physical < end and page >= 2 and page % 2 == 0):
            return False
        memory = self.context.layers[self._kernel_layer.dependencies[0]]
        before = memory.read(physical - within, within, pad=True)
        return before == (KFENCE_CANARY * (within // 8 + 1))[:within]

    def _cache(self, flow: Flow) -> Tuple[str, int]:
        """Which of the TCP caches an object came from: its kind, and the
        address family of the descriptor that allocated it.  A socket that
        IPV6_ADDRFORM turned to IPv4 stays in IPv6's cache, as does its
        TIME_WAIT entry; their descriptor (sk_prot_creator, tw_prot) says
        so.  A request comes from the cache of the operations that made it,
        rsk_ops (IPv4's for an IPv4 request to an IPv6 listener, whose
        family it takes; Multipath TCP's own): for a request the second
        value is their address."""
        if flow.kind == "request":
            return flow.kind, flow.values.get("rsk_ops")
        creator = flow.values.get("prot_creator" if flow.kind == "sock" else "prot")
        return flow.kind, self._tcp_protos.get(creator, flow.family)

    def _check_slab_rules(self, flows: List[Flow]) -> None:
        """The grid rule must hold for every object the kernel's own tables
        lead to.  If it does not (an allocator variant not understood), it is
        dropped rather than trusted."""
        by_cache: Dict[Tuple[str, int], List[Flow]] = collections.defaultdict(list)
        for flow in flows:
            by_cache[self._cache(flow)].append(flow)
        for cache in self._slab_rules:
            same = by_cache.get(cache, [])
            reached = [flow for flow in same if flow.reached]
            off_grid = [
                flow
                for flow in reached
                if self._placed(flow, flow.physical_offset) is False
            ]
            if len(off_grid) > max(1, len(reached) // 20):
                vollog.info(
                    "Slab layout rule for %s objects does not fit this kernel "
                    "(%d of %d live objects off the grid); not applied",
                    cache[0],
                    len(off_grid),
                    len(reached),
                )
                self._slab_rules[cache] = []
                for flow in same:
                    flow.misplaced = False

    def _report_found(self, flows: List[Flow]) -> None:
        partial = sum(1 for flow in flows if flow.values.get("partial"))
        if partial:
            vollog.warning(
                "%d socket object(s) were partly overwritten: a page holding part of "
                "each had been reused, or is not in the image. The values from that "
                "part are shown as not available.",
                partial,
            )
        if self._decoder.left_out:
            vollog.warning(
                "%d more socket object(s) found by the scan were left out: the part "
                "of each holding its addresses or ports had been reused, is not in "
                "the image, or holds nothing that could be checked.",
                self._decoder.left_out,
            )
        if self._damaged:
            vollog.warning(
                "%d more socket object(s) found by the scan were left out for "
                "counters that cannot belong together: partly overwritten, or "
                "pieced together from unrelated pages; or a connection that "
                "sent or received more than 2^32 segments (about 6 TB), whose "
                "32-bit segment count started again from zero.",
                self._damaged,
            )
        copies = sum(1 for flow in flows if flow.misplaced)
        if copies:
            vollog.info(
                "%d copies of socket objects found outside the socket caches (hidden; "
                "--all shows them). Usual cause: the memory image was written to the "
                "machine's own disk while being taken.",
                copies,
            )

    def _calibrate_clock(self, flows: List[Flow]) -> None:
        """How long the copy ran on after the clock was read decides how far
        ahead of that clock a stamp may be, so it is settled first; it is
        measured again once the TCP clock's offset is known exactly."""
        clock = self._clock
        # (each object once: copies of one agree with each other by nature)
        sockets = [flow for flow in flows if flow.kind == "sock" and not flow.misplaced]
        reached = [
            (self._tick_stamps(flow.values), flow.values.get("tcp_mstamp"))
            for flow in sockets
            if flow.reached
        ]
        clock.observe_capture_span(reached)
        clock.calibrate_tcp_clock(
            (
                clock.newest_tick_stamp(self._tick_stamps(flow.values)),
                flow.values.get("tcp_mstamp"),
            )
            for flow in sockets
        )
        clock.report_tick_skew()
        clock.observe_capture_span(reached)
        self._report_calibration()

    def _report_calibration(self) -> None:
        """Says what the calibration left unsettled, and (at info level)
        what the clock was as copied."""
        clock = self._clock
        if clock.capture_span_ns >= 10 * NS_PER_S:
            vollog.warning(
                "Copying this image went on for at least %.0f s after the kernel's "
                "clock was read: the newest connection activity is that much later. "
                "Each connection is shown as it was when its own memory was copied, "
                "so rows are not all from the same moment.",
                clock.capture_span_ns / NS_PER_S,
            )
        if clock.ticks_known and not clock.ticks_checked:
            vollog.warning(
                "Nothing in this image ties the kernel's tick counter to its "
                "clock: no CPU's record shows it idle, and the connections do not "
                "settle it (they can from 4.20). If the image was copied from a "
                "running machine, the two may have been copied at different "
                "moments (up to 0.5 s apart measured), and every time read from a "
                "tick stamp, and on 4.13 to 4.19 from TCP's clock, which is "
                "measured against them, is off by that; none is called exact, "
                "and an opening found from one can be a whole period (%.2f s) "
                "off.",
                IsnClock.PERIOD_NS / NS_PER_S,
            )
        if (
            not self._ticks_only
            and clock.tcp_offset_ns is not None
            and not clock.tcp_clock_settled
        ):
            vollog.warning(
                "Which clock TCP's microsecond stamps count in is not known: on "
                "4.13 to 4.19 it is the scheduler clock, which drifts from the "
                "steady clock, and too few connections agree to measure it (or "
                "the tick count is missing). Times read from it (Last Activity, "
                "when a request was answered, how long the copy ran on) are taken "
                "as the steady clock's, off by that drift, and none is called "
                "exact."
            )
        if clock.tcp_offset_ns is None and clock.wall_ns is not None:
            vollog.warning(
                "The kernel's offset between its steady clock and the wall clock "
                "(offs_real) could not be read from the image, nor worked out from "
                "the connections: the times read from TCP's microsecond clock (Last "
                "Activity on 4.13 and later, and when a request was answered) are "
                "shown as N/A."
            )
        now = _ns_datetime(clock.wall_ns)  # (of the last tick before the capture)
        vollog.info(
            "Kernel clock as copied: %s (tick rate %s Hz, ticks anchored by %s, "
            "TCP clock %s, newest connection activity %.1f s later, wall clock "
            "set %s times since the start, %s s spent suspended)",
            now.isoformat() if now else "unknown",
            clock.hz,
            clock.tick_anchor,
            clock.tcp_clock_source,
            clock.capture_span_ns / NS_PER_S,
            "?" if clock.clock_set_count is None else clock.clock_set_count,
            (
                "?"
                if clock.suspended_ns is None
                else round(clock.suspended_ns / NS_PER_S, 1)
            ),
        )

    def _describe(self, flows: List[Flow]) -> None:
        """Status, cgroup and the times that need no sequence numbers."""
        for flow in flows:
            flow.status = self._classify(flow)
            if flow.kind == "sock":
                flow.cgroup = self._cgroup_path(flow.values)
            else:
                flow.event_time = self._event_time(flow)
        self._join_requests(flows)
        # (namespace, port) of the listeners that defer accepting until data
        # arrives (TCP_DEFER_ACCEPT)
        self._deferring = frozenset(
            (flow.net_ptr, flow.local_port)
            for flow in flows
            if self._listener(flow) and flow.values.get("defer_accept")
        )

    @staticmethod
    def _listener(flow: Flow) -> bool:
        return flow.kind == "sock" and flow.state == TCP_LISTEN

    @staticmethod
    def _out_of_table(flow: Flow) -> bool:
        """Whether a socket a process holds is missing from the table its
        state puts it in: the listening hash for a listener, the established
        hash in every other state but CLOSE.  ss, netstat and /proc/net/tcp
        list sockets from those tables, and a rootkit hides one by taking it
        out.  (Not said where its namespace, and so its table, is not known.)"""
        if flow.kind != "sock" or flow.state in (TCP_CLOSE, None) or flow.netns is None:
            return False
        return ("lhash" if flow.state == TCP_LISTEN else "ehash") not in flow.found_by

    @staticmethod
    def _join_requests(flows: List[Flow]) -> None:
        """An accepted connection starts life as a request, whose record often
        outlives it and holds the moment the handshake was answered.  A
        request is the socket's own only if its SYN-ACK carried the socket's
        first sequence number: an earlier connection on the same address
        pair (a client reusing its port) leaves a request of its own.

        The socket's own request is the same connection, so it gets no row
        of its own (_wanted).  Until the connection is accepted the kernel
        keeps it in the listener's queue of accepted connections, which is
        not walked: it is in a table, and has the socket's status.  A copy
        of a socket (COPY) is not the connection, and leaves the request
        its row.
        """
        requests: Dict[Tuple, List[Flow]] = collections.defaultdict(list)
        for flow in flows:
            if flow.kind == "request" and flow.values.get("snt_isn") is not None:
                requests[flow.connection_key, flow.values["snt_isn"]].append(flow)
        for flow in flows:
            if flow.kind != "sock" or flow.status == STATUS_COPY:
                continue
            own = requests.get((flow.connection_key, accepted_start(flow.values)), [])
            flow.request_time = next(
                (request.event_time for request in own if request.event_time), None
            )
            for request in own:
                request.joined = True
                if request.status == STATUS_UNLINKED:
                    request.status = flow.status

    def _mark_copies_of_held(self, flows: List[Flow]) -> None:
        """Marks scanned sockets that name as theirs the struct socket of a
        socket reached through the tables.  A socket a file holds is the
        ``sk`` of its struct socket (its ``sk_socket``), so a byte copy of it
        names a struct socket that holds another.  The subflows of a
        Multipath TCP connection share its struct socket, whose ``sk`` is the
        connection's own socket, not a TCP one: a copy of one is found as a
        socket naming the struct socket a reached one names, with its
        addresses and ports (the subflows have their own), as is a copy whose
        struct socket is not in the image.

        A released struct socket names no sock (inet_release), and the kernel
        has by then taken every sock off it (sock_orphan; a Multipath TCP
        connection's subflows, __mptcp_close): a sock still naming it is a
        copy made before the release, of a connection since closed."""
        reached = {flow.physical_offset for flow in flows if flow.reached}
        named = {
            (flow.values.get("socket"), flow.kind, flow.connection_key)
            for flow in flows
            if flow.reached
        }
        # (copies of one socket name the same struct socket: read each once;
        # 0 where it was released, None where it is not in the image)
        holders: Dict[int, Optional[int]] = {}
        for flow in flows:
            socket_pointer = flow.values.get("socket")
            if flow.reached or flow.misplaced or not socket_pointer:
                continue
            if (socket_pointer, flow.kind, flow.connection_key) in named:
                flow.misplaced = True
                continue
            if socket_pointer not in holders:
                try:
                    sk = int(self._kernel_object("socket", socket_pointer).sk)
                    holder = self._to_physical(sk) if sk else 0
                except READ_ERRORS:
                    holder = None  # left to the other rules
                holders[socket_pointer] = holder
            holder = holders[socket_pointer]
            if holder == 0 or (holder in reached and holder != flow.physical_offset):
                flow.misplaced = True

    @staticmethod
    def _mark_duplicates(flows: List[Flow]) -> None:
        """Marks scanned objects that can only be copies of another object.

        The layout rule (fits_slab) removes almost all byte copies, but about
        one in a few hundred lands on the grid by chance.  Two more rules need
        no knowledge of the allocator:

        * a connection the established hash holds cannot have a second object
          there: the kernel does not allow two with the same addresses and
          ports in one namespace, and holds every referenced one (a socket
          past LISTEN and before CLOSE, a time-wait entry, a request).
          Listeners (SO_REUSEPORT) and closed or unbound sockets can share
          their addresses and ports: a copy of one a file holds is found by
          its struct socket (_mark_copies_of_held);
        * two scanned objects that agree in identity, counters and every time
          stamp are one object seen twice.
        """

        unhashed = (TCP_LISTEN, TCP_CLOSE, None)

        def hashed(flow: Flow) -> bool:
            return flow.kind != "sock" or flow.state not in unhashed

        live = {
            (flow.kind, flow.connection_key)
            for flow in flows
            if flow.reached and hashed(flow)
        }
        seen: Set[Tuple] = set()
        content = (
            "bytes_acked",
            "bytes_received",
            "segs_in",
            "segs_out",
            "lsndtime",
            "lrcvtime",
            "rcv_tstamp",
            "tcp_mstamp",
            "tcp_mstamp_jiffies",
            "timer",
            "snt_synack",
            "snt_synack_jiffies",
            "snt_synack_us",
        )
        for flow in flows:
            if flow.reached or flow.misplaced:
                continue
            identity = (flow.kind, flow.connection_key)
            if flow.refcnt and hashed(flow) and identity in live:
                flow.misplaced = True
                continue
            if not (flow.has_peer or flow.has_traffic):
                continue  # anonymous sockets all look alike
            fingerprint = (
                identity,
                flow.state,
                flow.refcnt,
                tuple(flow.values.get(name) for name in content),
            )
            if fingerprint in seen:
                flow.misplaced = True
            seen.add(fingerprint)

    @staticmethod
    def _classify(flow: Flow) -> str:
        if not flow.reached:
            if flow.misplaced:
                # Right contents, impossible place: not a kernel object but a
                # copy of one (file cache, swap, or the memory image itself
                # when it was written to the same machine's disk).
                return STATUS_COPY
            # The kernel frees any of the three kinds only once its last
            # reference is gone; with references left it is allocated but in
            # no table walked.  (A count in a reused or missing page
            # leaves that open: shown as UNLINKED, to be looked at.)
            return STATUS_FREED if flow.refcnt == 0 else STATUS_UNLINKED
        if flow.unhashed:
            return STATUS_UNLINKED  # (held, but in no table: see _out_of_table)
        if flow.kind == "timewait":
            return STATUS_TIMEWAIT
        if flow.kind == "request":
            return STATUS_SYNRECV
        if flow.owners:
            return STATUS_OPEN
        if flow.values.get("socket"):
            # (where the bit cannot be read, or before 4.11, one the kernel
            # made is UNOWNED: held by no process, as it is)
            return STATUS_KERNEL if flow.values.get("kern_sock") else STATUS_UNOWNED
        dead = (flow.values.get("flags") or 0) >> SOCK_DEAD_BIT & 1
        return STATUS_ORPHAN if dead else STATUS_PENDING

    def _wanted(self, flow: Flow) -> bool:
        pid_filter = self.config.get("pid")
        if pid_filter and not any(pid in pid_filter for pid, _comm, _fd in flow.owners):
            return False
        if self.config.get("all") or flow.unhashed:
            return True  # (out of its table, even a listener: see _out_of_table)
        if flow.status == STATUS_COPY:
            return False  # a duplicate of something already listed, or stale
        if flow.joined:
            return False  # the handshake of a connection listed in its own row
        if flow.state == TCP_LISTEN:
            return False
        if flow.kind == "sock" and not flow.has_peer and not flow.has_traffic:
            return False  # never connected (new, bound-only, kernel control sockets)
        return True

    def _handshake_limit_ns(self, retransmissions: Optional[int]) -> int:
        """The longest a handshake can have taken, given how many packets the
        socket has ever sent twice; a whole period where that is no limit.

        An unanswered opening packet is sent again after one second (three
        before 3.1, and where the version is not known), each wait twice the
        last, up to 120 s (TCP_RTO_MAX); from 6.5 the first waits of a
        connection's own opening packet may stay at one second
        (tcp_syn_linear_timeouts), which only shortens it.  Every repeat is
        counted, so with n repeats the answer came before the next was due.
        A timer runs up to an eighth of its length late (the granularity of
        the timer wheel, from 4.8), so a seventh is added to each wait, and
        two seconds.  Repeats of data are counted too, which only lengthens
        the limit; with the count unknown there is none.
        """
        if retransmissions is None:
            return IsnClock.PERIOD_NS
        first = 3 if (self._clock.kernel_version or (0, 0)) < (3, 1) else 1
        waits = 0
        for repeat in range(retransmissions + 1):
            waits += min(first << repeat, 120)
            if waits * NS_PER_S > IsnClock.PERIOD_NS:
                break  # a whole period: no limit (the clamp below)
        return min(waits * 8 * NS_PER_S // 7 + 2 * NS_PER_S, IsnClock.PERIOD_NS)

    @staticmethod
    def _warn_of_unplaced_bits(unplaced: Set[str]) -> None:
        """Says which bits of the TCP socket the symbol file gives no place,
        and what cannot be told for want of them."""
        if not unplaced:
            return
        vollog.warning(
            "The symbol table gives no place to the bits of the kernel's TCP "
            "socket (%s), as dwarf2json 0.7.0 writes some kernels' bit fields: "
            "%s.",
            ", ".join(sorted(unplaced)),
            "; ".join(
                UNPLACED_BIT_EFFECTS.get(alias, alias + " is taken as absent")
                for alias in sorted(unplaced)
            ),
        )

    def _socket_bit(self, flow: Flow, alias: str) -> Optional[bool]:
        """One of the socket's bits (UNPLACED_BIT_EFFECTS): False where this
        kernel has no such bit, None where it has one that cannot be read
        (its page missing, or no place for it in the symbol file)."""
        if alias not in self._socket_bits:
            return False
        value = flow.values.get(alias)
        return None if value is None else bool(value)

    #: From the choice of a connection's number to its first opening packet
    #: (tcp_v4_connect() to tcp_connect()): no wait on the network, at most
    #: one for memory.
    SYN_DELAY_NS = 100_000_000
    #: The longest an opening packet is repeated for while it can be sent:
    #: 255 repeats of the longest wait, far less than 32-bit tick stamps take
    #: to wrap.  (One the machine itself keeps dropping, its queue full, is
    #: repeated without end where attempts are counted, not timed, as in
    #: 4.19; an attempt older than this is given no opening.)
    SYN_GIVE_UP_NS = 255 * 120 * NS_PER_S

    def _first_attempt(self, flow: Flow) -> Optional[Tuple[int, int, bool]]:
        """When a socket waiting for the answer to its opening packet sent
        the first one, in wall-clock nanoseconds; how far that can be off
        either way; and whether it is sure enough to rule out a whole period.

        tcp_connect() keeps it in retrans_stamp, and a repeat sets that only
        where it is zero.  Before 4.13 it is a tick count, read as its latest
        reading: one a wrap off would be older than any attempt lasts, and
        none is given.  From 4.13 it is TCP's clock in milliseconds, of which
        32 bits are kept, read back from the socket's last attempt
        (tcp_mstamp); in microseconds where the connection uses them
        (tcp_usec_ts, 6.7), which repeat every 71.6 minutes, so an attempt
        that old is not ruled out.  None where which of the two it is
        cannot be read.
        """
        clock = self._clock
        stamp = flow.values.get("retrans_stamp")
        if self._ticks_only:
            first = clock.jiffies32_to_datetime(stamp)
            if first is None:
                return None
            first_ns = _datetime_ns(first)
            oldest = self.SYN_GIVE_UP_NS + clock.future_slack_s * NS_PER_S
            if clock.wall_ns - first_ns > oldest:
                return None
            return first_ns, clock.stamp_margin_ns, clock.ticks_checked
        last = flow.values.get("tcp_mstamp")
        error = clock.tcp_error_ns
        usec = self._socket_bit(flow, "tcp_usec_ts")
        if not stamp or not last or error is None or usec is None:
            return None
        unit_us = 1 if usec else 1000
        first_us = latest_not_after(stamp, last // unit_us, 1 << 32) * unit_us
        first_ns = clock.tcp_us_to_wall_ns(first_us)
        if first_ns is None:
            return None
        # (rounded down to its unit)
        return first_ns, error + unit_us * 1000, unit_us == 1000

    #: Connections whose opening disagrees with the clock in the same way,
    #: to this width, were opened under the same earlier setting of the clock.
    CLOCK_CHANGE_WINDOW_NS = 1_500_000_000

    def _opening(self, flow: Flow, times: SocketTimes) -> Optional[Reading]:
        """The sequence-number clock's reading for one socket: the opening is
        the last moment with the right phase that is not after the earliest
        thing the socket records.

        A socket still waiting for the answer to its opening packet is set
        against its first (see _first_attempt), sent just after the number
        was chosen.  None for a socket whose number may be a SYN cookie (see
        _may_be_cookie), which is no reading of the clock.
        """
        clock = self._clock
        if (
            self._isn is None
            or flow.kind != "sock"
            or flow.state == TCP_LISTEN
            or not flow.remote_port
            or clock.wall_ns is None
            or self._may_be_cookie(flow)
            or self._rebuilt(flow)  # (its numbers go on, its counters began again)
            or self._renumbered(flow)
        ):
            return None
        phase = self._isn.phase_ns(flow.values)
        if phase is None:
            return None
        retransmissions = flow.values.get("total_retrans")
        error = clock.tcp_error_ns
        if flow.state == TCP_SYN_SENT:
            first = self._first_attempt(flow)
            if first is None:
                return None
            record_ns, off_ns, anchored = first
            allowed = 2 * off_ns + self.SYN_DELAY_NS
            record = "first attempt"
        elif times.established_by is not None:
            record_ns = _datetime_ns(times.established_by)
            off_ns = clock.stamp_margin_ns
            allowed = self._handshake_limit_ns(retransmissions)
            anchored = times.established_exact
            record = "handshake"
        elif times.last_activity is not None and error is not None:
            # The last attempt of a handshake that never finished, where that
            # is all the socket records: lsndtime, set when a connection is
            # established, reads zero (not merely unknown).  The microsecond
            # clock may be off by its error either way.
            record_ns = _datetime_ns(times.last_activity)
            off_ns = error + clock.stamp_margin_ns
            allowed = self._handshake_limit_ns(retransmissions) + 2 * error
            anchored = flow.values.get("lsndtime") == 0
            record = "last attempt"
        else:
            return None
        # A connection opened with TCP_FASTOPEN_CONNECT sends its first packet
        # with its first data, any time after the number was chosen.
        deferrable = self._socket_bit(flow, "fastopen_connect") is not False
        # (one moment of the phase in the window, or it says nothing)
        anchored = anchored and allowed < IsnClock.PERIOD_NS and not deferrable
        limit_ns = record_ns + off_ns
        gap = limit_ns - latest_not_after(phase, limit_ns, IsnClock.PERIOD_NS)
        name = flow.ends(">")
        vollog.debug(
            "opening of %s [%s]: %.6f s before its %s, %s resent, limit %.0f s, %s",
            name,
            flow.state_name,
            (gap - off_ns) / NS_PER_S,
            record,
            retransmissions,
            allowed / NS_PER_S,
            "anchored" if anchored else "not anchored",
        )
        return Reading(gap, limit_ns, allowed, anchored, name)

    def _opened(
        self, flow: Flow, times: SocketTimes
    ) -> Tuple[Optional[datetime.datetime], bool]:
        """When this end started the connection, from the sequence-number
        clock (see _opening), and whether a whole period earlier is ruled out.

        The number holds the wall clock as it read then, the record the
        present setting.  A setting since then by about a whole number of
        periods (to within the window) shows no contradiction; and one back
        by more than lies between the two can make the opening later than
        the moment given (see _note_clock_changes).  Start-up is therefore
        no bound: it is in the present setting.

        Where the opening lies before its record by more than the window
        allows, the two contradict each other and no time is given: the
        number was not taken from the clock (a reused address pair
        continues the old numbering, SYN cookies encode something else), or
        the wall clock has been set since (see _note_clock_changes).
        """
        reading = self._opening(flow, times)
        if reading is None or reading.contradicts:
            return None, False
        return _ns_datetime(reading.opened), reading.anchored

    @classmethod
    def _accepted(cls, flow: Flow) -> Tuple[Optional[bool], Optional[int]]:
        """Whether this machine accepted the connection a socket holds (its
        far end opened it) and, if so, the time-to-live (over IPv6, the hop
        limit) that the packet completing the handshake arrived with.

        Accepting marks the new socket with that packet's interface and
        TTL; nothing else sets them on a TCP socket (_TCP_SOCK_FIELDS).
        Not known where they cannot be read; for a connection rebuilt with
        TCP_REPAIR, made on a new socket; nor for a socket made by
        accepting and disconnected since (_disconnected), which its program
        may have connected elsewhere."""
        index, ttl = cls._accept_mark(flow)
        if index is None or cls._rebuilt(flow) or cls._disconnected(flow):
            return None, None
        return bool(index), ttl if index else None

    @staticmethod
    def _accept_mark(flow: Flow) -> Tuple[Optional[int], Optional[int]]:
        """The interface and TTL accepting set (both 0 or a default where
        the socket was not made so): an IPv6 socket's own, unless it holds
        an IPv4 connection, which marks its IPv4 part."""
        values = flow.values
        if flow.family == AF_INET6 and values.get("mc_index") == 0:
            return values.get("mcast_oif"), values.get("mcast_hops")
        return values.get("mc_index"), values.get("mc_ttl")

    @classmethod
    def _disconnected(cls, flow: Flow) -> bool:
        """Whether a socket made by accepting has been disconnected since
        (connect with AF_UNSPEC): a program can so connect a socket it
        accepted to anywhere, and the socket keeps the marks of accepting.
        Known on any kernel where it then connected from a port connect
        chose (_read_bind_buckets) or bound a port it named
        (SOCK_BINDPORT_LOCK, which accepting clears), the port of a socket
        made by accepting being its listener's; and from 6.6 by its count
        of disconnects, which starts from its listener's, so that one whose
        listener was disconnected before it listened cannot be told apart.
        Before 6.6 one bound to a port bind chose (port 0) is not known."""
        values = flow.values
        return bool(
            cls._accept_mark(flow)[0]
            and (
                values.get("disconnects")
                or values.get("port_by_connect")
                or (values.get("userlocks") or 0) & SOCK_BINDPORT_LOCK
            )
        )

    def _report_disconnected(self, flows: Iterable[Flow]) -> None:
        disconnected = [
            flow
            for flow in flows
            if flow.kind == "sock"
            and flow.reached
            and flow.remote_port
            and self._disconnected(flow)
        ]
        if disconnected:
            vollog.warning(
                "%d connection(s) are held by sockets made by accepting a connection "
                "and disconnected since (connect with AF_UNSPEC), or whose listener "
                "was before it listened: %s. A program can so connect a socket it "
                "accepted to anywhere, and the socket keeps the marks of accepting. "
                "Whether this machine accepted these connections is not given.",
                len(disconnected),
                examples(disconnected, lambda flow: flow.ends(">")),
            )

    @staticmethod
    def _rebuilt(flow: Flow) -> bool:
        """Whether a live socket was rebuilt with TCP_REPAIR: its repair
        queue, which a program can choose only in repair mode and which
        leaving it does not clear, is not zero.  Checkpoint/restore tools
        (CRIU) move a connection so; a program run as root can so start a
        connection's counters again without its far side noticing.  Only a
        socket the kernel still links counts: a freed record's bytes may be
        anything."""
        return (
            flow.kind == "sock"
            and flow.reached
            and bool(flow.values.get("repair_queue"))
        )

    @classmethod
    def _renumbered(cls, flow: Flow) -> bool:
        """Whether a socket's sequence numbers may go on from an earlier
        connection, not from the clock: disconnecting (connect with
        AF_UNSPEC) leaves the next number at the last one sent and the
        largest window past it (at 2 for a socket never connected), and
        connecting again takes a new one only where that is 0.  Known from
        6.6, by the count of disconnects (a socket made by accepting starts
        from its listener's); and on any kernel for one that listened first:
        a backlog, where it neither listens nor was made by accepting; and
        for one made by accepting, as far as _disconnected tells.  Before
        6.6 one that was connected first is not known so (docs/reference.md,
        Opened By)."""
        values = flow.values
        return (
            bool(values.get("disconnects"))
            or cls._disconnected(flow)
            or (bool(values.get("backlog")) and cls._accept_mark(flow)[0] == 0)
        )

    def _report_rebuilt(self, flows: Iterable[Flow]) -> None:
        rebuilt = [flow for flow in flows if self._rebuilt(flow)]
        if rebuilt:
            vollog.warning(
                "%d connection(s) were rebuilt with TCP_REPAIR: %s. Checkpoint/restore "
                "tools (CRIU) move a connection so, and a program run as root can so "
                "start a connection's counters again without its far side noticing. "
                "Their byte and segment counts begin at the rebuild, and their "
                "handshake is the rebuild's: each connection is older, and may have "
                "carried more. No opening time is given for them.",
                len(rebuilt),
                examples(rebuilt, lambda flow: flow.ends(">")),
            )

    @staticmethod
    def _report_unhashed(flows: Iterable[Flow]) -> None:
        hidden = [flow for flow in flows if flow.unhashed]
        if hidden:
            vollog.warning(
                "%d socket(s) that processes hold are missing from the kernel's "
                "table of connections or of listeners, where their state puts "
                "them: %s. ss, netstat and /proc/net/tcp list sockets from those "
                "tables, so do not show them, as when a rootkit hides a connection "
                "or a listening port. They are shown as UNLINKED. (An image taken "
                "while the machine ran can also catch a socket as it enters or "
                "leaves its table.)",
                len(hidden),
                examples(hidden, lambda flow: f"{flow.ends('>')} ({flow.state_name})"),
            )

    def _may_be_cookie(self, flow: Flow) -> bool:
        """Whether the socket's initial sequence number may be a SYN cookie,
        not a reading of the sequence-number clock: it is one; or it is any
        but an unanswered attempt, it could not be recognised as one
        (SynCookies.unrecognisable), and its namespace has accepted
        connections from cookies, or its count of them cannot be read."""
        if flow.syn_cookie is not None:
            return True
        return (
            flow.state != TCP_SYN_SENT
            and self._cookies is not None
            and self._cookies.unrecognisable(flow.values, self._clock.ticks_known)
            and self._cookies_received(flow.net_ptr) != 0
        )

    def _cookies_received(self, net_pointer: int) -> Optional[int]:
        """How many connections the namespace at ``net_pointer`` accepted
        from a SYN cookie: the kernel's count (SyncookiesRecv), summed over
        its per-CPU copies.  None where it cannot be read whole, and for a
        namespace not on the kernel's list (a freed socket's may be gone,
        its memory reused)."""
        if net_pointer in self._cookie_counts:
            return self._cookie_counts[net_pointer]
        count: Optional[int] = None
        bases = self._clock.per_cpu_bases
        if bases and None not in bases and net_pointer in self._netns_by_pointer:
            try:
                net = self._kernel_object("net", net_pointer)
                stats = net.mib.net_statistics
                # (an array of per-CPU copies in older kernels: 3.10's has one)
                copies = stats if isinstance(stats, objects.Array) else [stats]
                pointers = [int(copy) for copy in copies]
            except READ_ERRORS:
                pointers = []
            # struct linux_mib is its array of unsigned longs, one per counter
            size = self._pointer_size
            at = LINUX_MIB_SYNCOOKIESRECV * size
            mask = (1 << (8 * size)) - 1
            words = [
                self._read_virtual((pointer + base + at) & mask, size)
                for pointer in pointers
                for base in bases
            ]
            if pointers and all(pointers) and None not in words:
                count = sum(map(self._int, words))
        self._cookie_counts[net_pointer] = count
        return count

    def _note_syn_cookies(self, flows: List[Flow]) -> None:
        """Marks the sockets that were accepted from a SYN cookie (see
        SynCookies) and says so: their sequence numbers are no clock
        readings, and they show that a listener's queue was overflowing.

        The cookie holds the minute it was made in, as a count of minutes of
        the tick counter modulo 256.  Where the time of the handshake is
        known, that leaves one candidate: the kernel honours a cookie for two
        minutes (four before 3.13).  Elsewhere the candidates back to the
        start of the machine are tried, newest first, up to
        SynCookies.SEARCH_LIMIT of them, and only for sockets on a port
        that a listener in the image holds: every candidate tried is another
        chance for an ordinary socket to match by accident.
        """
        if self._cookies is None or not self._clock.ticks_known:
            return
        listening = {
            (flow.net_ptr, flow.local_port) for flow in flows if self._listener(flow)
        }
        found: List[Flow] = []
        chances: List[float] = []  # of those matched by the minute alone
        for flow in flows:
            match = self._match_syn_cookie(flow, listening)
            if match is None or flow.status == STATUS_COPY:
                continue
            found.append(flow)
            anchored, chance = match
            if not anchored:
                chances.append(chance)
        if found:
            self._report_syn_cookies(found, chances)

    def _match_syn_cookie(
        self, flow: Flow, listening: Set[Tuple[int, int]]
    ) -> Optional[Tuple[bool, float]]:
        """Tries one socket and sets ``flow.syn_cookie`` if it is one.

        Returns ``(anchored, chance)``: whether the time of the handshake
        confirmed the minute, and the chance that an ordinary socket would
        have matched as well; None if it is no cookie or was not tried.
        """
        if (
            flow.kind != "sock"
            or flow.state in (TCP_LISTEN, TCP_SYN_SENT)
            or not flow.remote_port
        ):
            return None
        clock = self._clock
        times = self._socket_times(flow)
        anchored = bool(times.established_exact and times.established_by)
        if not anchored and (flow.net_ptr, flow.local_port) not in listening:
            return None
        bound = times.established_by or times.last_activity
        if bound is not None:
            ticks = clock.datetime_to_jiffies(bound)  # (known: see _note_syn_cookies)
        else:
            ticks = clock.jiffies_64 + clock.capture_span_ns // clock.tick_ns
        step = SynCookies.STEP_SECONDS * clock.hz
        first_count = clock.initial_jiffies(clock.hz) // step
        # a tick stamp's margin (KernelClock.stamp_margin_ns), in ticks
        newest = (ticks + clock.stamp_margin_ns // clock.tick_ns) // step
        oldest = max(first_count, newest - 5) if anchored else first_count
        match = self._cookies.find(flow.values, newest, oldest)
        if match is None:
            return None
        count, segment_size, chance = match
        flow.syn_cookie = (clock.jiffies_to_datetime(count * step), segment_size)
        vollog.debug(
            "SYN cookie: %s made in the minute from %s, segment size %d, %s",
            flow.ends("<"),
            self._cookie_minute(flow),
            segment_size,
            (
                "confirmed by the time of the handshake"
                if anchored
                else f"chance of a coincidence {chance:.1g}"
            ),
        )
        return anchored, chance

    @staticmethod
    def _cookie_minute(flow: Flow) -> str:
        minute = flow.syn_cookie[0] if flow.syn_cookie else None
        return minute.isoformat() if minute else "?"

    def _report_syn_cookies(self, found: List[Flow], chances: List[float]) -> None:
        found.sort(key=lambda flow: (flow.syn_cookie[0] or _EPOCH, flow.local_port))
        ports = collections.Counter(flow.local_port for flow in found)
        vollog.warning(
            "%d connection(s) were accepted from a SYN cookie: when the first "
            "packet of each arrived, the listener's queue of half-open "
            "connections was full (many requests at once, or a queue of length "
            "zero), or this system uses cookies always. The sequence number of "
            "such a connection holds the minute of that packet and no finer "
            "time, so no opening time is given for it. By local port: %s. %s%s",
            len(found),
            ", ".join(f"{port} ({count})" for port, count in sorted(ports.items())),
            examples(
                found,
                lambda flow: f"{flow.ends('<')} in the minute from "
                f"{self._cookie_minute(flow)}",
            ),
            (
                f" For {len(chances)} of them the time of the handshake is not "
                "known and only the minute was matched, which an ordinary "
                "connection does by accident with a chance of at most 1 in "
                f"{1 / max(chances):,.0f} each."
                if chances
                else ""
            ),
        )

    def _handshake_readings(
        self, flows: Iterable[Flow]
    ) -> Tuple[List[Reading], List[Reading]]:
        """The opening from the sequence number set against the handshake
        (or an attempt of one), for every socket whose record is that
        (see _opened).

        Returns ``(off, agreeing)``: those whose opening lies longer before
        the record than its window allows (the ones _opened gives no time
        for), smallest gap first; and the others.
        """
        off: List[Reading] = []
        agreeing: List[Reading] = []
        for flow in flows:
            if flow.kind != "sock" or flow.status == STATUS_COPY:
                continue
            reading = self._opening(flow, self._socket_times(flow))
            if reading is not None and reading.anchored:
                (off if reading.contradicts else agreeing).append(reading)
        off.sort()
        return off, agreeing

    def _note_clock_changes(self, flows: Iterable[Flow]) -> None:
        """Finds connections opened under an earlier setting of the wall clock.

        The sequence-number clock is the wall clock as it read when the
        connection was opened.  Every other time here is a count of ticks or
        microseconds since the machine started, turned into a date with the
        wall clock's present setting.  The two agree unless the setting
        changed in between: the clock was set (by hand, or by a time service
        correcting a large error), or the machine was suspended, during which
        the counts stand still and the wall clock does not.  Then every
        connection opened before the change is off by the same amount, which
        is the size of the change modulo 274.88 s.
        """
        suspended = self._clock.suspended_ns or 0
        if suspended >= NS_PER_S:
            vollog.warning(
                "This machine has been suspended for %.0f s in total since it "
                "started. The kernel's counters stand still during suspension, "
                "so whatever happened before a suspension is dated later than it "
                "happened, by the time spent suspended since then (at most "
                "%.0f s). Times after the last resume are not affected.",
                suspended / NS_PER_S,
                suspended / NS_PER_S,
            )
        if self._isn is None:
            return
        off, agreeing = self._handshake_readings(flows)
        while True:
            start, end = self._densest_run(off)
            if end - start < 3:
                break
            self._report_clock_change(off[start:end], agreeing)
            off = off[:start] + off[end:]
        if off:
            # too few to tell a change of the clock from a number that was
            # never taken from it
            self._report_contradictions(off)

    @classmethod
    def _densest_run(cls, off: List[Reading]) -> Tuple[int, int]:
        """Where in ``off`` (sorted by gap) the largest group of readings lies
        whose gaps are within CLOCK_CHANGE_WINDOW_NS of each other: ``(start,
        end)``, the first such group if several are as large."""
        best = (0, 0)
        end = 0
        for start, item in enumerate(off):
            while (
                end < len(off) and off[end].gap - item.gap <= cls.CLOCK_CHANGE_WINDOW_NS
            ):
                end += 1
            if end - start > best[1] - best[0]:
                best = (start, end)
        return best

    def _clock_settings_note(self) -> str:
        """What a warning about a change of the clock adds from the kernel's
        count of its settings."""
        counted = self._clock.clock_set_count
        if counted is None:
            return ""
        return (
            f" The kernel has counted {counted} settings of its clock since it "
            "started; start-up alone makes several (each change of clock "
            "source counts), and so does each resume from suspension."
        )

    def _report_clock_change(
        self, best: List[Reading], agreeing: List[Reading]
    ) -> None:
        """Says when and by how much the clock was set, if it was, for a
        group of sockets opened before (see _note_clock_changes).

        Each record lies up to twice the stamp margin before its limit, so
        a change D before a handshake that took t gives D + t, to within
        that, for the gap.  So D lies between the largest gap less its
        handshake's length and the smallest gap; each socket was opened
        before the change and at most its handshake's length before its
        record; and a socket that agrees was opened after the change unless
        its gap could also be the change plus its own handshake.
        """
        period, window = IsnClock.PERIOD_NS, self.CLOCK_CHANGE_WINDOW_NS
        margin = 2 * self._clock.stamp_margin_ns
        suspended = self._clock.suspended_ns or 0
        least = max(0, max(item.gap - item.allowed for item in best) - margin)
        most = min(item.gap for item in best)
        after = max(item.limit - item.allowed - margin for item in best)
        later = [
            item.limit
            for item in agreeing
            if item.limit > after
            and (item.gap - least) % period > most - least + item.allowed + margin
        ]
        cause = (
            " This matches the %.0f s the machine spent suspended."
            % (suspended / NS_PER_S)
            if suspended
            and (suspended - least + window) % period <= most - least + 2 * window
            else ""
        )
        vollog.warning(
            "The opening times of %d connection(s) lie the same amount too "
            "long before their handshakes or first packets. Most likely the "
            "wall clock was set after they were opened: it has since been "
            "moved forward by "
            "between %.3f and %.3f s, or back by between %.3f and %.3f s, or "
            "either plus a multiple of %.3f s.%s The change came after %s%s. "
            "(Otherwise their sequence numbers continue those of earlier "
            "connections on the same address pairs: ports reused at a steady "
            "pace, each within a minute of a connection this side closed; or, "
            "for attempts still waiting, their first packets were held up after "
            "the numbers were chosen, as when the machine is short of memory.)%s "
            "No opening time is given for these connections, and the other "
            "times of anything that old are in terms of the present setting, "
            "not of the clock as it read then.",
            len(best),
            least / NS_PER_S,
            most / NS_PER_S,
            (period - most) / NS_PER_S,
            (period - least) / NS_PER_S,
            period / NS_PER_S,
            cause,
            _ns_datetime(after).isoformat(),
            f" and before {_ns_datetime(min(later)).isoformat()}" if later else "",
            self._clock_settings_note(),
        )

    def _report_contradictions(self, off: List[Reading]) -> None:
        margin = self._clock.stamp_margin_ns
        vollog.warning(
            "The opening time of %d connection(s) contradicts the time of "
            "its handshake or first packet: %s. Either the wall clock was set "
            "after they were opened (forward by up to that much, or back by at least "
            "%.3f s less that much), or their sequence numbers were not taken "
            "from the clock (a reused address pair, a restored connection), or, "
            "for an attempt still waiting, its first packet was held up after the "
            "number was chosen (as when the machine is short of memory).%s "
            "No opening time is given for them.",
            len(off),
            examples(
                off,
                lambda item: f"{item.name} by {(item.gap - margin) / NS_PER_S:.3f} s",
            ),
            IsnClock.PERIOD_NS / NS_PER_S,
            self._clock_settings_note(),
        )

    @staticmethod
    def _nothing_sent_since_handshake(values: Dict[str, object]) -> bool:
        """From the byte and segment counts alone (kernels that do not count
        data segments): has this socket sent nothing since its handshake?

        Nothing may be waiting for acknowledgement (``write_seq`` equals
        ``snd_una``), and the acknowledged bytes must be the handshake's
        alone: none on the accepting side, one (its SYN) on the opening
        side.  One byte acknowledged could also be one byte of data sent by
        an accepting socket; the opening side is told apart by its segment
        counts: one segment received (the SYN-ACK) and two sent apart from
        repeats of the SYN (the SYN and the ACK).  An accepting socket that
        sent a byte has sent one segment apart from repeats.
        """
        write_seq, snd_una = values.get("write_seq"), values.get("snd_una")
        if write_seq is None or write_seq != snd_una:
            return False
        acked = values.get("bytes_acked")
        if acked == 0:
            return True
        segs_in, segs_out = values.get("segs_in"), values.get("segs_out")
        repeats = values.get("total_retrans")
        return (
            acked == 1
            and segs_in == 1
            and segs_out is not None
            and repeats is not None
            and segs_out - repeats == 2
        )

    def _socket_times(self, flow: Flow) -> SocketTimes:
        """What a socket's own stamps say: when data last went each way, when
        anything last happened, and when the connection was established."""
        values = flow.values
        clock = self._clock
        # The 64-bit stamp of the last activity bounds the 32-bit ones.  Where
        # it is missing (in a reused page) they are dated only when start-up
        # rules out an earlier reading; before 4.13, which keeps none, the
        # most recent reading is taken (see _warn_if_ticks_wrapped).
        idle = clock.tcp_us_age(values.get("tcp_mstamp"))
        # A socket waiting for the answer to its opening packet has set none
        # of its tick stamps; any it holds are an earlier connection's (the
        # same socket connected again after connect(AF_UNSPEC)).  (Only data
        # sent with the opening packet, TCP Fast Open, sets one: not told
        # apart, and not given.)
        ticks = self._tick_stamps({} if flow.state == TCP_SYN_SENT else values)
        dated = [
            clock.jiffies32_to_datetime(stamp, idle, self._ticks_only)
            for stamp in ticks
        ]
        last_sent, last_received = dated[:2]  # (and the last ack: see SocketTimes)
        if self._ticks_only:
            # Before 4.13, which keeps no last-activity stamp: the newest of
            # the three events.  (From 4.13 the kernel refreshes that stamp
            # where it moves none of these, as on a keepalive or a read: one
            # unknown is not made up.)
            last_activity = self._newest(ticks, dated)
        else:
            last_activity = clock.tcp_us_to_datetime(values.get("tcp_mstamp"))
        exact = self._handshake_stamps(flow, last_sent, last_received)
        established_by = min(exact or filter(None, dated), default=None)
        established_exact = bool(exact)
        if (
            flow.request_time is not None
            and (self._ticks_only or clock.tcp_error_ns == 0)
            and (
                established_by is None
                or flow.request_time <= established_by + datetime.timedelta(seconds=1)
            )
        ):
            # The request this socket was accepted from is still in memory.
            # Its time is a tick stamp's before 4.13, and from 4.20 the
            # monotonic clock's; on 4.13 to 4.19 the scheduler clock's, which
            # drifts (see KernelClock.tcp_error_ns): the handshake's own stamps
            # are kept there.
            established_by = flow.request_time
            established_exact = not self._ticks_only or clock.tick_time_exact(
                flow.request_time
            )
        return SocketTimes(*dated, last_activity, established_by, established_exact)

    def _handshake_stamps(
        self,
        flow: Flow,
        last_sent: Optional[datetime.datetime],
        last_received: Optional[datetime.datetime],
    ) -> List[datetime.datetime]:
        """Those of a socket's two stamps that mark the moment of its
        handshake, to the tick.

        A direction with no data segments has a stamp that was never moved
        after the handshake set it.  (The receiving stamp is set at the
        handshake only from 4.11 on; before, it stays zero until data
        arrives, except where the handshake's last ACK was delayed.)  It
        marks the moment only where its time is exact
        (KernelClock.tick_time_exact; see _warn_if_ticks_wrapped); otherwise
        it bounds it.

        None qualify where a listener defers accepting (TCP_DEFER_ACCEPT):
        it makes the socket, and so sets both stamps, only when data comes or
        its wait runs out.  None qualify after an abortive close either
        (tcp_disconnect(): SO_LINGER 0, connect(AF_UNSPEC)): it wipes the
        counters (from 5.6 the data segments too) and the remote port, and
        keeps the stamps, so the counters say nothing of what was sent.
        """
        if (
            flow.disconnected
            or (flow.net_ptr, flow.local_port) in self._deferring
            or self._rebuilt(flow)  # (its handshake is the rebuild's)
        ):
            return []
        values = flow.values
        data_in, data_out = values.get("data_segs_in"), values.get("data_segs_out")
        # 4.1 to 4.5, and Red Hat's 3.10, count bytes but not data segments
        nothing_in = (
            data_in == 0 if data_in is not None else values.get("bytes_received") == 0
        )
        nothing_out = (
            data_out == 0
            if data_out is not None
            else self._nothing_sent_since_handshake(values)
        )
        return [
            stamp
            for stamp, untouched in (
                (last_received, nothing_in),
                (last_sent, nothing_out),
            )
            if stamp and untouched and self._clock.tick_time_exact(stamp)
        ]

    def _rtt_ms(self, values: Dict[str, object]) -> Optional[float]:
        """The smoothed round-trip time as TCP_INFO gives it: ``srtt_us`` is
        eight times it in microseconds, before 3.15 ``srtt`` eight times it
        in ticks.  Either is 0 only until a round trip is measured
        (tcp_rtt_estimator keeps at least 1): None then."""
        scaled = values.get("srtt_us")
        if scaled is None and values.get("srtt") and self._clock.hz:
            scaled = values["srtt"] * 1_000_000 // self._clock.hz  # jiffies_to_usecs
        return round((scaled >> 3) / 1000, 3) if scaled else None

    @staticmethod
    def _unacked(flow: Flow) -> Optional[int]:
        """Sent or queued and not yet acknowledged, as ss shows it (Send-Q):
        ``write_seq - snd_una``, where this side's SYN and FIN count one each,
        as in ``bytes_acked``.  An abortive close (``tcp_disconnect()``)
        drops what was outstanding and moves ``write_seq`` on by the largest
        window the other side offered (``max_window``, kept) and 2; taken
        off, what is left is what was outstanding when the connection was
        cut off.  None where less than that lies between the two (no such
        move)."""
        gap = sequence_gap(flow.values, "write_seq", "snd_una")
        if not gap or not flow.disconnected:
            return gap
        window = flow.values.get("max_window")
        if window is None or window + 2 > gap:
            return None
        return gap - window - 2

    def _socket_columns(self, flow: Flow) -> Dict[str, object]:
        """The columns only a full socket has values for."""
        values = flow.values
        times = self._socket_times(flow)
        opened, opened_exact = self._opened(flow, times)
        columns = {name: values.get(alias) for name, alias in _COUNTER_COLUMNS}
        columns.update(
            {
                "Last Data Sent": times.last_sent,
                "Last Data Received": times.last_received,
                "Last Ack Received": times.last_ack,
                "Last Activity": times.last_activity,
                "Established By": times.established_by,
                "Established Exact": times.established_exact,
                "Opened By": opened,
                "Opened Exact": opened_exact,
                "RTT ms": self._rtt_ms(values),
                "Unacked Bytes": self._unacked(flow),
                # as ss shows it (Recv-Q): the other side's FIN counts one until
                # the program reads the end of the stream, as in bytes_received
                "Unread Bytes": sequence_gap(values, "rcv_nxt", "copied_seq"),
            }
        )
        if flow.state != TCP_LISTEN and flow.remote_port:
            columns["Accepted"], columns["Peer TTL"] = self._accepted(flow)
        return columns

    def _columns(self, flow: Flow) -> Dict[str, object]:
        """One output row by column name.  A column left out does not apply to
        this kind of object; a column holding None applies but is not known."""
        owners = ",".join(
            f"{pid}/{escaped_name(comm)}/{fd}" for pid, comm, fd in flow.owners
        )
        columns: Dict[str, object] = {
            "Status": flow.status,
            "NetNS": flow.netns,
            "Owners": owners or None,
            "UID": flow.uid,
            "Cgroup": flow.cgroup or None,
            "Family": "IPv6" if flow.family == AF_INET6 else "IPv4",
            "Local Addr": flow.local_addr,
            "Local Port": flow.local_port,
            "Remote Addr": flow.remote_addr,
            "Remote Port": flow.remote_port,
            "State": flow.state_name,
            "Last Activity": flow.event_time,
            "Established Exact": False,
            "Opened Exact": False,
            "Found By": ",".join(sorted(flow.found_by)),
            "Sock Offset": (
                format_hints.Hex(flow.virtual_offset) if flow.virtual_offset else None
            ),
        }
        if flow.kind == "sock":
            columns.update(self._socket_columns(flow))
        return columns

    def _row(self, flow: Flow) -> Tuple:
        columns = self._columns(flow)

        def cell(name: str) -> object:
            if name not in columns:
                return renderers.NotApplicableValue()
            value = columns[name]
            return renderers.NotAvailableValue() if value is None else value

        return tuple(cell(name) for name, _type in self.COLUMNS)

    COLUMNS = [
        ("Status", str),
        ("NetNS", int),
        ("Owners", str),
        ("UID", int),
        ("Cgroup", str),
        ("Family", str),
        ("Local Addr", str),
        ("Local Port", int),
        ("Remote Addr", str),
        ("Remote Port", int),
        ("State", str),
        ("Accepted", bool),
        ("Peer TTL", int),
        *((name, int) for name, _alias in _COUNTER_COLUMNS),
        ("Last Data Sent", datetime.datetime),
        ("Last Data Received", datetime.datetime),
        ("Last Ack Received", datetime.datetime),
        ("Last Activity", datetime.datetime),
        ("Established By", datetime.datetime),
        ("Established Exact", bool),
        ("Opened By", datetime.datetime),
        ("Opened Exact", bool),
        ("RTT ms", float),
        ("Unacked Bytes", int),
        ("Unread Bytes", int),
        ("Found By", str),
        ("Sock Offset", format_hints.Hex),
    ]

    def _sorted_flows(self) -> List[Flow]:
        try:
            collected = self.collect()
        except UnsupportedKernel as error:
            vollog.error("%s", error)
            return []
        flows = [flow for flow in collected if self._wanted(flow)]

        def volume(flow: Flow) -> int:
            return max(
                flow.values.get("bytes_acked") or 0,
                flow.values.get("bytes_received") or 0,
            )

        flows.sort(key=lambda flow: (_STATUS_ORDER.index(flow.status), -volume(flow)))
        return flows

    def _generator(self):
        for flow in self._sorted_flows():
            yield (0, self._row(flow))

    def generate_timeline(self):
        """Dated events for ``timeliner``: one item per connection object.

        Created is the moment this end opened the connection (from its
        initial sequence number, where that settles the moment; otherwise
        the establishment time when it is known exactly, and for a request
        the moment the handshake was answered), Modified the last time data
        moved in either direction (where both directions' times are known, or
        unset), Changed the last activity of any kind (for a closed
        connection, its end).
        """
        event = timeliner.TimeLinerType
        period = f"{IsnClock.PERIOD_NS / NS_PER_S:.3f}s"
        for flow in self._sorted_flows():
            columns = self._columns(flow)

            def shown(name: str) -> object:
                value = columns.get(name)
                return "N/A" if value is None else value

            sock = f"{flow.virtual_offset:#x}" if flow.virtual_offset else "N/A"
            description = (
                f"TCP {flow.ends('->')} "
                f"[{flow.status}/{flow.state_name or 'N/A'}] "
                f"acked={shown('Bytes Acked')} "
                f"received={shown('Bytes Received')} owners={shown('Owners')} "
                f"sock={sock}"
            )
            events = {}
            if flow.kind == "request":
                events[event.CREATED] = columns.get("Last Activity")
            elif flow.kind == "timewait":
                events[event.CHANGED] = columns.get("Last Activity")
            else:
                opened = columns.get("Opened By")
                if opened is not None and columns["Opened Exact"]:
                    events[event.CREATED] = opened
                elif columns["Established Exact"]:
                    events[event.CREATED] = columns.get("Established By")
                elif opened is not None:
                    # known to the microsecond, but not which period
                    description += (
                        f" opened={opened.isoformat()}"
                        f"-or-whole-periods-of-{period}-earlier"
                    )
                if flow.syn_cookie is not None and flow.syn_cookie[0] is not None:
                    description += (
                        " accepted-from-syn-cookie-of-the-minute-from="
                        + self._cookie_minute(flow)
                    )
                events[event.MODIFIED] = self._newest(
                    self._tick_stamps(flow.values)[:2],
                    (columns["Last Data Sent"], columns["Last Data Received"]),
                )
                events[event.CHANGED] = columns.get("Last Activity")
            for event_type, value in events.items():
                if value is not None:
                    yield (description, event_type, value)

    def run(self):
        return renderers.TreeGrid(self.COLUMNS, self._generator())
