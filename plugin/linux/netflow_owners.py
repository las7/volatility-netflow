# This file is Copyright 2026 The volatility-netflow authors and licensed under the
# Volatility Software License 1.0, which is available at
# https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Which processes hold a socket (for linux.netflow and linux.procio).

* ``walk_list``, ``list_threads`` and ``list_processes`` read the kernel's
  lists from both ends, and say when part of one could not be read;
* ``RingFiles``, ``UnixQueues``, ``SocketMappings``, ``SocketWaiters``,
  ``AioContexts``, ``IoWorkers`` and ``ThreadStacks`` read what holds a
  socket besides a descriptor;
* ``OwnerFinder`` is the part of linux.netflow that uses them.
"""

import collections
import datetime
import re
import types
from typing import (
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)
from urllib import parse

from volatility3.framework import exceptions, objects
from volatility3.framework.interfaces import plugins
from volatility3.framework.objects import utility
from volatility3.plugins.linux.netflow_sockets import (
    AF_SMC,
    AF_UNIX,
    Flow,
    KernelMemory,
    Owner,
    READ_ERRORS,
    StructReader,
    TCP_LISTEN,
    member_offset,
    read_symbol_int,
    symbol_size,
    unpack_words,
    vollog,
)
from volatility3.plugins.linux.netflow_clocks import kernel_ns, ns_datetime


def walk_list(head, symbol_type: str, member: str) -> Tuple[list, bool]:
    """The entries of a kernel list (``struct list_head``), and whether the list
    could be read whole.

    The framework's walk ends quietly at an entry that is not in the image, so
    the list is walked both ways, as linux.pslist does: only the entries at a
    break are lost.  It was read whole if either walk came back to the head.
    Raises InvalidAddressException when the head is not in the image."""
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


# what a process holds: (place, sock address), and each ring as (place "R~",
# ring context)
Held = List[Tuple[Union[int, str], int]]


def owner_order(owner: Owner) -> Tuple[int, str, List[Tuple[str, int]]]:
    """Owners by process, then place: "mem" and "aio~" (no number) first,
    then descriptors by number, what each holds in turn after it, then
    registered rings by number, then waiting threads."""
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
            else parse.quote(character, safe="")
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


def descriptor_tables(threads: list) -> Dict[int, object]:
    """The tables of open files these threads hold, by address, in order.
    Threads share one table unless one was made without CLONE_FILES or has
    unshared it since.  None for a thread that has exited."""
    return {int(thread.files): thread.files for thread in threads if thread.files}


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
        # (by where its record lies: a rootkit can write another's ID in it)
        seen = {task.vol.offset for task in listed}
        found = []
        for task in table(context, config_path).get_tasks():
            if task.pid == task.tgid and task.vol.offset not in seen:
                seen.add(task.vol.offset)
                found.append(task)
    except (ImportError, exceptions.VolatilityException, *READ_ERRORS) as error:
        vollog.debug("The table of process IDs could not be read: %s", error)
        return []
    return readable_tasks(found)[0]


def warn_of_processes_off_the_list(processes: list) -> None:
    """Says which processes processes_off_the_list found, if any."""
    if processes:
        vollog.warning(
            "%d process(es) are in the kernel's table of process IDs but not in its "
            "list of processes (PID %s). They are shown like any other, but "
            "linux.pslist does not list them. A rootkit can hide a process so, but "
            "an image copied from a running machine can also catch one starting or "
            "ending.",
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
            return ns_datetime(boot_ns + kernel_ns(process.member(name)))
    return None


def pid_list(pids: Iterable[int]) -> str:
    """Process IDs for a warning: the first ten, in order."""
    pids = sorted(pids)
    return ", ".join(map(str, pids[:10])) + (", ..." if len(pids) > 10 else "")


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

    # what this kernel's symbols lack, where a reader does without it
    missing: Union[None, str, exceptions.SymbolError] = None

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
        self._set_up(vmlinux)

    def _set_up(self, vmlinux) -> None:
        """Finds where the members a subclass reads lie in this kernel."""
        raise NotImplementedError

    def _struct(
        self, type_name: str, fields: Dict[str, Tuple], lacking: str = ""
    ) -> "StructReader":
        """A reader of these members of a kernel structure, pointers masked.
        Given ``lacking``, raises SymbolError saying it unless the kernel has
        every member."""
        reader = StructReader(
            *self._kernel, type_name, fields, self._byteorder, self._mask
        )
        if lacking and not all(map(reader.has, fields)):
            raise exceptions.SymbolError(type_name, "", lacking)
        return reader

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
    """The files an io_uring ring holds as *direct descriptors*, which need no
    descriptor of their own, and the rings a thread has registered with itself.

    A ring's table has had three shapes, told apart by the kernel's types: an
    array of slots, an array of tables of 512 slots, and (6.13) an array of
    pointers to nodes that each hold one.  A slot is a file's address, with flags
    in its low bits; an empty one is 0.  See docs/kernel-notes.md, 3.1."""

    PER_TABLE = 512  # IORING_MAX_FILES_TABLE
    MOST = 1 << 20  # IORING_MAX_FIXED_FILES at its largest (5.19 on)
    REGISTERED = 16  # IO_RINGFD_REG_MAX

    def _set_up(self, vmlinux) -> None:
        """Raises SymbolError where the kernel has no io_uring types."""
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
        read; none before 5.18.  They are in ``io_uring_task``, or in 5.18
        and 5.19 in an array it points at."""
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


class UnixQueues(PointerReader):
    """The files waiting, unreceived, at a Unix socket.

    A descriptor sent over one (SCM_RIGHTS) is a file in a message
    (``UNIXCB(skb).fp``) in the receiving socket's ``sk_receive_queue`` until the
    receiver takes it, and needs no descriptor meanwhile.  What is sent on a
    connection not yet accepted waits at that connection, whose sock is a
    message's ``sk`` in the listening socket's queue (docs/kernel-notes.md,
    3.1)."""

    MOST_FILES = 253  # SCM_MAX_FD
    MOST_MESSAGES = 1 << 20

    def _set_up(self, vmlinux) -> None:
        """Where the kernel's symbols lack the types of its messages,
        ``missing`` says why, and a Unix socket's files are not known."""
        # (members every kernel has, so not checked)
        self._sock = self._struct(
            "sock",
            {
                "family": ("__sk_common.skc_family", "u"),
                "state": ("__sk_common.skc_state", "u"),
                "first": ("sk_receive_queue.next", "p"),
                "count": ("sk_receive_queue.qlen", "u"),
            },
        )
        try:
            self._head = self._offset("sock", "sk_receive_queue")
            self._skb = self._struct(
                "sk_buff", {"next": ("next", "p"), "sk": ("sk", "p")}, "no next or sk"
            )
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

    def _set_up(self, vmlinux) -> None:
        """Where the kernel's symbols lack the types of its mappings,
        ``missing`` says why; none is then known."""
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
                "no rb_left or vm_mm",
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
    """The io_uring requests, AIO requests and threads waiting on a socket, which
    hold it open once its descriptor is closed.

    Each has an entry in the socket's wait queue (``sk_wq->wait``), whose ``func``
    tells what waits and ``private`` which one:

    - a ring's request (``io_poll_wake``; ``io_async_wake``, 5.7-5.19): an
      ``io_kiocb``, with a flag in bit 0 (6.0), whose ``ctx`` is its ring;
    - a thread in a call: its ``task_struct``;
    - a thread in poll() or select() (``pollwake``): the call's
      ``poll_wqueues``, whose ``polling_task`` is the thread;
    - an AIO poll request (4.18): the entry lies inside the ``aio_kiocb``, whose
      ``ki_ctx`` is its context.

    epoll's hold nothing, and outlast their descriptors, so a program can put as
    many ahead as it may have watches: the list is read up to MOST entries."""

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

    def _set_up(self, vmlinux) -> None:
        """Where the kernel's symbols lack the types of a wait queue, or of
        an io_uring request, ``missing`` says why, and what waits (or which
        ring a request is in) is not known."""
        self._kinds = {
            self._mask & vmlinux.get_absolute_symbol_address(name): kind
            for name, kind in self.WAKE
            if vmlinux.has_symbol(name)
        }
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
                "no func, private or entry",
            )
            kinds = set(self._kinds.values())
            for kind, request, file, ctx in (
                ("ring", "io_kiocb", "file", "ctx"),
                ("aio", "aio_kiocb", "poll.file", "ki_ctx"),
            ):
                if kind in kinds:
                    self._requests[kind] = self._struct(
                        request,
                        {"file": (file, "p"), "ctx": (ctx, "p")},
                        "no file or ctx",
                    )
            if self._requests:
                self._private_data = self._offset("file", "private_data")
            if "aio" in kinds:
                self._aio_wait = self._offset("aio_kiocb", "poll.wait")
            if "poll" in kinds:
                self._poll = self._struct(
                    "poll_wqueues", {"task": ("polling_task", "p")}, "no polling_task"
                )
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

    def _set_up(self, vmlinux) -> None:
        """Raises SymbolError where the kernel's symbols lack these (a
        kernel without AIO)."""
        self._steps = [
            self._struct(name, {"to": (member, "p")}, "no ioctx_table")
            for name, member in (("task_struct", "mm"), ("mm_struct", "ioctx_table"))
        ]
        self._table = self._struct(
            "kioctx_table", {"nr": ("nr", "u")}, "no ioctx_table"
        )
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

    def _set_up(self, vmlinux) -> None:
        """Raises SymbolError where the kernel's symbols lack these (before
        5.12, or without io_uring)."""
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
    ``thread.cpu_context.sp``) to the top.

    A call keeps there the files and sockets it works on, also one it does not
    wait on: splice() from an empty pipe into a socket.  Addresses that earlier
    calls left are there too, so one of a socket's three objects (sock, socket,
    file) proves nothing, and two are required (docs/kernel-notes.md, 6)."""

    def _set_up(self, vmlinux) -> None:
        """Where the kernel's symbols give no stack size, or no stack or
        stack pointer of a thread, ``missing`` says so, and nothing is read."""
        self.size = self._stack_size(vmlinux)
        self._task = self._struct(
            "task_struct",
            {
                "stack": ("stack", "p"),
                "sp": (("thread.sp", "thread.cpu_context.sp"), "p"),
            },
        )
        self._file = self._struct("socket", {"file": ("file", "p")})
        if not self.size:
            self.missing = "the size of a thread's stack"
        elif not (self._task.has("stack") and self._task.has("sp")):
            self.missing = "a thread's stack or stack pointer"

    @staticmethod
    def _stack_size(vmlinux) -> Optional[int]:
        """The length of init_stack (an array), else the size of thread_union."""
        sizes = [symbol_size(vmlinux, "init_stack")]
        if vmlinux.has_type("thread_union"):
            sizes.append(vmlinux.get_type("thread_union").size)
        return next((size for size in sizes if size and size > 1), None)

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


class OwnerFinder(KernelMemory):
    """The part of NetFlow that says which processes hold each socket."""

    # every socket a process's descriptor leads to, with its holders; the
    # holders of each io_uring ring, by context; each thread's (pid, process
    # name, thread id), by task_struct (see _walk_fd_tables)
    _held_socks: Mapping[int, List[Owner]] = types.MappingProxyType({})

    _ring_holders: Mapping[int, List[Owner]] = types.MappingProxyType({})

    _threads: Mapping[int, Tuple[int, str, int]] = types.MappingProxyType({})

    # protocol descriptors of Multipath TCP sockets, by address
    _mptcp_proto_addresses: Mapping[int, int] = types.MappingProxyType({})

    # processes in the table of process IDs and not in the task list
    # (processes_off_the_list), whose descriptors are walked too
    off_the_list: Sequence = ()

    def _walk_fd_tables(self) -> Dict[int, List[Owner]]:
        """Finds sockets through process descriptor tables.

        Returns ``{sock virtual address: [(pid, comm, place), ...]}`` for
        every TCP socket any process has open, in the table of any of its
        threads, or in an io_uring ring it has open or has registered (see
        ``Owner``).
        Processes that share one table (CLONE_FILES) all hold its sockets;
        the table is read once.  Also notes, for _credit_waiters and
        _credit_threads, who holds each ring (``_ring_holders``, by ring
        context, at ``R~``) and whose each thread is (``_threads``).
        """
        owners: Dict[int, List[Owner]] = collections.defaultdict(list)
        self._ring_holders = collections.defaultdict(list)
        self._threads = {}
        self.unread_fd_pids = set()
        self._set_up_file_reading()
        largest = self._largest_descriptor_table()
        tables: Dict[int, Tuple[Held, bool]] = {}
        processes, self._process_list_whole = list_processes(self._vmlinux)
        self.off_the_list = processes_off_the_list(self, processes)
        for task in processes + self.off_the_list:
            pid = int(task.tgid)
            threads, complete = holding_threads(task)
            comm = utility.array_to_string(task.comm)
            held: Held = []
            for address, files in descriptor_tables(threads).items():
                if address not in tables:
                    tables[address] = self._sockets_in_table(files, largest)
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
                    address = self._norm(thread.vol.offset)
                    self._threads[address] = pid, comm, int(thread.pid)
            if not (complete and whole):
                self.unread_fd_pids.add(pid)
        return dict(owners)

    def _set_up_file_reading(self) -> None:
        """Finds what _sockets_at recognises open files by and reads them
        with.  Raises SymbolError if the symbols lack ``socket_file_ops``."""
        vmlinux = self._vmlinux
        self._socket_file_ops = vmlinux.get_absolute_symbol_address("socket_file_ops")
        self._ring_file_ops, self._rings = self._ring_reader()
        self._unix = self._unix_reader()
        file_type = vmlinux.get_type("file")
        self._file_f_op = file_type.relative_child_offset("f_op")
        self._file_private_data = file_type.relative_child_offset("private_data")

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
                "The symbol table lacks the types of io_uring's rings (%s). "
                "Connections a process holds only in a ring show as UNOWNED, with no "
                "owner (Multipath TCP subflows as KERNEL).",
                error,
            )
            rings = None
        return self._vmlinux.get_absolute_symbol_address("io_uring_fops"), rings

    def _pointer_reader(self, reader_class):
        """A reader of kernel structures through pointers (a PointerReader
        subclass) for this kernel."""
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
                "The symbol table lacks the types of Unix sockets' messages (%s). "
                "Connections waiting in a message at a process's Unix socket show as "
                "UNOWNED, with no owner (Multipath TCP subflows as KERNEL).",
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
                found, whole = self._sockets_at(ring, f"r{number}", set())
                held += found
                complete = complete and whole
        return held, complete

    def _largest_descriptor_table(self) -> int:
        """How many descriptors a table can have: the kernel grows one up to
        the fs.nr_open setting (``sysctl_nr_open``), rounded up to a whole
        word of its bitmaps.  A setting lowered after a table grew leaves the
        table as it was, so the default, 1048576, is allowed whatever the
        setting is now."""
        setting = read_symbol_int(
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
        try:
            # (the object at the array's start: descriptor 0's file, which is
            # NULL in a process that closed it; the array is what counts)
            array = files.get_fds().vol.offset
            if not array:
                return [], True  # no descriptor array
            max_fds = files.get_max_fds()
        except exceptions.InvalidAddressException:
            return [], False
        if max_fds > largest:
            return [], False  # not a real table
        # (read as words, page by page: most entries are empty, a large server's
        # table has hundreds of thousands, and a damaged one can claim any size)
        held: Held = []
        complete, first, followed = True, 0, set()
        for step, piece in self._pieces(array, max_fds * self._pointer_size):
            complete = complete and piece is not None
            for slot, filp in enumerate(self._words(piece or b"")):
                if filp:
                    found, read = self._sockets_at(
                        self._norm(filp), first + slot, followed
                    )
                    held.extend(found)
                    complete = complete and read
            first += step // self._pointer_size
        return held, complete

    def _sockets_at(
        self, filp: int, place: Union[int, str], followed: Set[int]
    ) -> Tuple[Held, bool]:
        """The sockets an open file gives its holder, as ``(place, sock
        address)``, and whether the records that tell are in the image: a
        socket's own, and those of the files it holds in turn, each at its
        place within this one (see ``Owner``).  Files can hold each other in
        loops, and in more ways than can be listed, so what one holds is
        listed once: not again for a file in ``followed``, where the files
        looked into are added."""
        held: Held = []
        complete = True
        waiting = [(place, filp)]
        while waiting:
            place, filp = waiting.pop()
            own, inner, whole = self._open_file(filp, place, filp not in followed)
            followed.add(filp)
            held += own
            complete = complete and whole
            waiting += reversed(inner)
        return held, complete

    def _open_file(
        self, filp: int, place: Union[int, str], follow: bool
    ) -> Tuple[Held, List[Tuple[str, int]], bool]:
        """What one open file at ``place`` gives its holder; if ``follow``,
        the files it holds in turn, as ``(place, file)``: those in an io_uring
        ring's table, or waiting at a Unix socket; and whether all of that
        could be read."""
        f_op = self._pointer_at(filp + self._file_f_op)
        if f_op is not None and f_op == self._ring_file_ops:
            ring = self._pointer_at(filp + self._file_private_data)
            if not ring:
                return [], [], False
            # (the ring itself, at "R~": a request waiting in it holds what it
            # waits on; see _credit_waiters)
            held: Held = [(f"{place}~", ring)]
            if not follow or self._rings is None:
                return held, [], not follow
            files, whole = self._rings.files(ring)
            return (
                held,
                [(f"{place}:{slot}", file) for slot, file in files if file],
                whole,
            )
        socks, whole = self._socks_of_file(filp, f_op)
        held = [(place, sock) for sock in socks]
        if not follow or not socks:
            return held, [], whole
        files, read = self._unix.waiting(socks[0])
        inner = [
            (f"{place}<{number}", file) for number, file in enumerate(files) if file
        ]
        return held, inner, whole and read

    def _socks_of_file(self, filp: int, f_op: Optional[int]) -> Tuple[List[int], bool]:
        """The socks behind an open file whose operations are ``f_op``, and
        whether the records that tell are in the image: none unless the file
        is a socket; else its sock, and for a Multipath TCP socket the plain
        TCP sockets ("subflows") that carry its traffic."""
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
                "them as owner, so a status of UNOWNED, KERNEL, ORPHAN, PENDING or "
                "(with --scan) UNLINKED may be wrong.",
                len(self.unread_fd_pids),
                pid_list(self.unread_fd_pids),
            )
        return flows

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
            start, end = self._tcp.span("family")
            family = self._read_virtual(smc + start, end - start)
            if family is not None and self._int(family) == AF_SMC:
                flow.owners = sorted(set(self._held_socks[smc]), key=owner_order)

    def _credit_mappings(self, flows: Dict[int, Flow]) -> None:
        """Credits each socket in ``flows`` (live ones) that is mapped into
        a process's memory to that process, at "mem"; says so where whether
        one is mapped cannot be read."""
        sockets = self._live_sockets(flows)
        if not sockets:
            return
        mappings = self._mapping_reader()
        holders: Optional[Dict[int, List[Tuple[int, str]]]] = None
        unknown: List[Flow] = []
        for flow in sockets:
            mms, whole = mappings.mms(self._norm(flow.values["socket"]))
            if not whole:
                unknown.append(flow)
            if not mms:
                continue
            if holders is None:
                holders = self._address_space_holders()  # (read once, if needed)
            mapped = {(pid, comm, "mem") for mm in mms for pid, comm in holders[mm]}
            flow.owners = sorted(set(flow.owners) | mapped, key=owner_order)
            if whole and not all(holders[mm] for mm in mms):
                unknown.append(flow)  # (by a process that was not read)
        if unknown:
            vollog.warning(
                "Whether %d connection(s) are mapped into a process's memory could not "
                "be read from the image: %s. One shown as UNOWNED may be held by a "
                "process through such a mapping alone.",
                len(unknown),
                examples(unknown, lambda flow: flow.ends("->")),
            )

    def _mapping_reader(self) -> SocketMappings:
        """The reader of sockets' memory mappings; says so where the symbol
        table lacks their types."""
        mappings = self._pointer_reader(SocketMappings)
        if mappings.missing is not None:
            vollog.warning(
                "The symbol table lacks the types of memory mappings (%s). "
                "Connections a process holds only in a mapping of its memory show as "
                "UNOWNED, with no owner.",
                mappings.missing,
            )
        return mappings

    def _address_space_holders(self) -> Dict[int, List[Tuple[int, str]]]:
        """``{mm_struct address: [(pid, process name), ...]}``: the
        processes whose memory each address space is (more than one where a
        process was made with CLONE_VM but not CLONE_THREAD), the processes
        off the task list too.  Not a kernel thread's: one that borrows a
        process's address space holds none."""
        holders: Dict[int, List[Tuple[int, str]]] = collections.defaultdict(list)
        for task in list_processes(self._vmlinux)[0] + list(self.off_the_list):
            if task.is_kernel_thread:
                continue
            # (a first thread that has exited has no memory; the others do)
            mm = task.mm or next((t.mm for t in holding_threads(task)[0] if t.mm), None)
            if mm:
                holders[self._norm(int(mm))].append(
                    (int(task.tgid), utility.array_to_string(task.comm))
                )
        return holders

    def _credit_waiters(self, flows: Dict[int, Flow]) -> None:
        """Credits each live socket in ``flows`` that no process otherwise
        holds (of the kernel's own, only subflows of a Multipath TCP socket,
        which share its wait queue) to the processes whose io_uring request,
        Linux AIO request or thread waits on it (see SocketWaiters): at
        ``R~`` for a request waiting in the ring at R, ``aio~`` for one in an
        AIO context, ``~T`` for thread T waiting in a call.  Says so where
        what waits on one cannot be read."""
        unowned = self._unowned(flows) + self._unheld_subflows(flows)
        if not (unowned and self._threads):
            return  # (no thread known: the processes could not be read, as warned)
        waiters = self._pointer_reader(SocketWaiters)
        aio_holders: Optional[Dict[int, List[Owner]]] = None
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
                    if aio_holders is None:
                        aio_holders = self._aio_holders()  # (read once, if needed)
                    holders = aio_holders.get(address)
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
                "be read from the image%s: %s. They show as UNOWNED, but a process may "
                "still hold one through an io_uring or AIO request, or a system call "
                "waiting on it.",
                len(unknown),
                (
                    f" (the symbol table lacks {waiters.missing})"
                    if waiters.missing
                    else ""
                ),
                examples(unknown, lambda flow: flow.ends("->")),
            )

    def _aio_holders(self) -> Dict[int, List[Owner]]:
        """The processes that have each Linux AIO context (by address), at
        ``aio~`` (see AioContexts)."""
        holders: Dict[int, List[Owner]] = collections.defaultdict(list)
        try:
            reader = self._pointer_reader(AioContexts)
        except exceptions.SymbolError:
            return holders  # (none known: those sockets are reported as not read)
        for task, (pid, comm, _thread) in self._threads.items():
            for ctx in reader.of(task)[0]:
                holders[ctx].append((pid, comm, "aio~"))
        return holders

    @staticmethod
    def _live_sockets(flows: Dict[int, Flow]) -> List[Flow]:
        """The sockets in ``flows`` that have a ``struct socket``."""
        return [
            flow
            for flow in flows.values()
            if flow.kind == "sock" and flow.values.get("socket")
        ]

    def _unowned(self, flows: Dict[int, Flow]) -> List[Flow]:
        """The live sockets in ``flows`` no process holds, but for the
        kernel's own."""
        return [
            flow
            for flow in self._live_sockets(flows)
            if not flow.owners and not flow.values.get("kern_sock")
        ]

    def _unheld_subflows(self, flows: Dict[int, Flow]) -> List[Flow]:
        """The live sockets in ``flows`` no process holds that the kernel made
        as subflows of a Multipath TCP socket: theirs is its struct socket."""

        def shares_mptcp_socket(flow: Flow) -> bool:
            try:
                sk = int(self._kernel_object("socket", flow.values["socket"]).sk)
            except READ_ERRORS:
                return False
            prot = self._word_at(sk + self._tcp.offset_of("prot")) if sk else None
            return prot in self._mptcp_proto_addresses

        return [
            flow
            for flow in (
                self._live_sockets(flows) if self._mptcp_proto_addresses else ()
            )
            if flow.values.get("kern_sock")
            and not flow.owners
            and shares_mptcp_socket(flow)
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
            seen: Dict[int, Set[str]] = collections.defaultdict(set)
            for word in stacks.in_use(task)[0]:
                number, what = kinds.get(word & ~3, (-1, ""))
                if what == "file" or (what and not word & 3):  # (flags: a file's only)
                    seen[number].add(what)
            places = {
                number: f"~{thread}?"
                for number, parts in seen.items()
                if len(parts) >= 2
            }
            for file in workers.files(task)[0] if workers else ():
                number, what = kinds.get(file, (-1, ""))
                if what == "file":
                    places[number] = f"~{thread}"  # (its request: no guess)
            for number, place in places.items():
                holders[number].add((pid, comm, place))
        for number, flow in enumerate(unowned):
            flow.owners = sorted(holders.get(number, ()), key=owner_order)
