# This file is Copyright 2026 The volatility-netflow authors and licensed under the
# Volatility Software License 1.0, which is available at
# https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Per-process I/O totals from Linux memory (what ``/proc/<pid>/io`` shows).

The kernel keeps a small ledger per thread (``task_struct.ioac``) of how much
it has read and written, and when a thread exits or a finished child process
is collected by its parent, that ledger is added to the parent process's
``signal_struct.ioac``.  A shell, a web server or a cron daemon therefore
still carries the totals of commands that have long since exited.
"""

import datetime
import logging
from typing import Dict, List, Optional, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.constants import architectures
from volatility3.framework.interfaces import plugins
from volatility3.framework.objects import utility
from volatility3.plugins.linux import netflow, netflow_clocks, netflow_owners, pslist

vollog = logging.getLogger(__name__)

# Members of ``struct task_io_accounting`` and their column names.
IOAC_COLUMNS = (
    ("rchar", "RChar"),
    ("wchar", "WChar"),
    ("syscr", "SysCR"),
    ("syscw", "SysCW"),
    ("read_bytes", "Read Bytes"),
    ("write_bytes", "Write Bytes"),
    ("cancelled_write_bytes", "Cancelled Write Bytes"),
)
IOAC_FIELDS = tuple(name for name, _label in IOAC_COLUMNS)
# The part done by exited threads and children, shown on its own.
EXITED_FIELDS = ("rchar", "wchar", "read_bytes", "write_bytes")


def reason(error: Exception) -> str:
    """An error as a reader can use it (the framework's read errors carry no
    text of their own)."""
    if isinstance(error, exceptions.InvalidAddressException):
        return (
            f"{error.layer_name} address {error.invalid_address:#x} is not in the image"
        )
    return str(error) or type(error).__name__


def _plus(total: Optional[int], value: Optional[int]) -> Optional[int]:
    """A running sum that stays unknown (None) once one part is unknown."""
    return None if total is None or value is None else total + value


COLUMNS = [
    ("PID", int),
    ("PPID", int),
    ("COMM", str),
    ("Zombie", bool),
    ("Start Time", datetime.datetime),
    ("Threads", int),
    *((label, int) for _name, label in IOAC_COLUMNS),
    *(
        ("Exited " + label, int)
        for name, label in IOAC_COLUMNS
        if name in EXITED_FIELDS
    ),
    ("TCP Sockets", int),
    ("TCP Bytes Acked", int),
    ("TCP Bytes Received", int),
]

# {pid: (TCP sockets, bytes acked, bytes received)}; None: not known
SocketTotals = Dict[int, Tuple[Optional[int], Optional[int], Optional[int]]]


class ProcIO(plugins.PluginInterface):
    """Per-process read/write totals, including those inherited from exited children."""

    # 2.26: the first framework with pslist 4, which the requirement below names
    _required_framework_version = (2, 26, 0)
    _version = (1, 2, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Linux kernel",
                architectures=architectures.LINUX_ARCHS,
            ),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(4, 0, 0)
            ),
            requirements.VersionRequirement(
                name="netflow", component=netflow.NetFlow, version=(4, 0, 0)
            ),
            requirements.ListRequirement(
                name="pid",
                description="Show only these process IDs",
                element_type=int,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="no_sockets",
                description="Leave out the TCP columns (shown as N/A), and do not "
                "read the sockets",
                optional=True,
                default=False,
            ),
        ]

    @staticmethod
    def read_ioac(
        ioac: interfaces.objects.ObjectInterface,
    ) -> Dict[str, Optional[int]]:
        """Reads a ``struct task_io_accounting``.

        ``rchar``/``wchar``/``syscr``/``syscw`` exist only with
        CONFIG_TASK_XACCT, ``read_bytes``/``write_bytes`` only with
        CONFIG_TASK_IO_ACCOUNTING.  Missing members read as None: the kernel
        does not count them, which is not the same as counting zero.
        """
        return {
            name: int(getattr(ioac, name)) if ioac.has_member(name) else None
            for name in IOAC_FIELDS
        }

    @classmethod
    def process_io(
        cls, task: interfaces.objects.ObjectInterface
    ) -> Tuple[Dict[str, Optional[int]], Dict[str, Optional[int]], Optional[int]]:
        """Totals for one process (thread group).

        Returns ``(total, exited, thread count)`` where ``total`` is what
        ``/proc/<pid>/io`` prints: the ledgers of every thread in the
        process's list (one that has exited stays there until the kernel
        lets it go) plus ``signal->ioac``.  ``exited`` is the
        ``signal->ioac`` part on its own: I/O done by threads that have
        exited and by child processes that finished and were waited for.
        What cannot be read is None: an unreadable thread list or thread
        leaves ``exited`` known and the rest not.
        """
        unknown: Dict[str, Optional[int]] = dict.fromkeys(IOAC_FIELDS)
        if not task.has_member("ioac"):
            return unknown, dict(unknown), None
        try:
            exited: Dict[str, Optional[int]] = (
                cls.read_ioac(task.signal.ioac)
                if task.signal.has_member("ioac")
                else dict.fromkeys(IOAC_FIELDS, 0)
            )
        except exceptions.InvalidAddressException:
            return unknown, dict(unknown), None
        total = dict(exited)
        try:
            threads, whole = netflow_owners.list_threads(task)
            if not whole:
                return unknown, exited, None
            for thread in threads:
                for name, value in cls.read_ioac(thread.ioac).items():
                    total[name] = _plus(total[name], value)
        except exceptions.InvalidAddressException:
            return unknown, exited, None
        return total, exited, len(threads)

    def _socket_totals(self) -> SocketTotals:
        """``{pid: (socket count, bytes acked, bytes received)}`` for the TCP
        sockets each process holds open, but those found only on a thread's
        kernel stack (``~T?``: perhaps left there by an earlier call).  A
        byte total is None unless every one of the sockets has the counter
        (kernels before 4.1 have none)."""
        totals: Dict[int, List[Optional[int]]] = {}
        finder = netflow.NetFlow(
            self.context, self.config_path, self._progress_callback
        )
        for flow in finder.owned_sockets():
            if flow.kind != "sock":
                continue
            for pid in {
                pid for pid, _comm, place in flow.owners if "?" not in str(place)
            }:
                entry = totals.setdefault(pid, [0, 0, 0])
                entry[0] += 1
                entry[1] = _plus(entry[1], flow.values.get("bytes_acked"))
                entry[2] = _plus(entry[2], flow.values.get("bytes_received"))
        result: SocketTotals = {pid: tuple(entry) for pid, entry in totals.items()}
        for pid in finder.unread_fd_pids:
            result[pid] = (None, None, None)  # its sockets could not be listed
        return result

    def _generator(self):
        """A row for each process, then warnings of what is missing."""
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid"))
        socket_totals: SocketTotals = {}
        # what a process not in those holds: not known, or (once counted) none
        other_sockets = (None, None, None)
        if not self.config.get("no_sockets"):
            try:
                socket_totals, other_sockets = self._socket_totals(), (0, 0, 0)
            except exceptions.VolatilityException as error:
                vollog.warning(
                    "TCP totals are not available (shown as N/A): %s", reason(error)
                )

        unknown_start: List[int] = []
        unread_io: List[int] = []
        unknown_parent: List[int] = []
        vmlinux = self.context.modules[self.config["kernel"]]
        boot_ns = netflow_clocks.KernelClock(
            self.context, vmlinux, ticks=False
        ).boot_wall_ns
        processes, whole = netflow_owners.list_processes(vmlinux)
        off_the_list = netflow_owners.processes_off_the_list(self, processes)
        if netflow_owners.zombie_state(vmlinux) is None:
            vollog.warning(
                "Zombies (exited processes not yet collected by their parent) are "
                "not listed: the kernel's names for task states are not in its "
                "symbols or the image."
            )
        for task in processes + off_the_list:
            if filter_func(task):
                continue
            total, exited, threads = self.process_io(task)
            pid = int(task.tgid)
            if threads is None and task.has_member("ioac"):
                unread_io.append(pid)
            parent = task.real_parent
            ppid = int(parent.tgid) if parent and parent.is_readable() else None
            if ppid is None:
                unknown_parent.append(pid)
            start_time = netflow_owners.process_start(task, boot_ns)
            if start_time is None:
                unknown_start.append(pid)
            row = (
                pid,
                ppid,
                utility.array_to_string(task.comm),
                netflow_owners.has_exited(task),
                start_time,
                threads,
                *(total[name] for name in IOAC_FIELDS),
                *(exited[name] for name in EXITED_FIELDS),
                *socket_totals.get(pid, other_sockets),
            )
            yield (
                0,
                tuple(
                    renderers.NotAvailableValue() if value is None else value
                    for value in row
                ),
            )
        netflow_owners.warn_of_processes_off_the_list(off_the_list)
        if not whole:
            vollog.warning(
                "Some processes could not be read from the image, and are not "
                "listed. linux.psscan may find them."
            )
        self._report_unread(unknown_parent, unread_io, unknown_start, boot_ns)

    @staticmethod
    def _report_unread(
        unknown_parent: List[int],
        unread_io: List[int],
        unknown_start: List[int],
        boot_ns: Optional[int],
    ) -> None:
        """Names the processes (by PID) shown with something N/A that every
        process has."""
        if unknown_parent:
            vollog.warning(
                "The parents of %d process(es) could not be read from the image "
                "(PID %s): their PPID is shown as N/A.",
                len(unknown_parent),
                netflow_owners.pid_list(unknown_parent),
            )
        if unread_io:
            vollog.warning(
                "The I/O records of %d process(es) could not be read in full from "
                "the image (PID %s): their thread count and I/O totals are shown "
                "as N/A.",
                len(unread_io),
                netflow_owners.pid_list(unread_io),
            )
        if unknown_start:
            vollog.warning(
                "The start times of %d process(es) could not be worked out (PID %s; "
                "shown as N/A): %s",
                len(unknown_start),
                netflow_owners.pid_list(unknown_start),
                (
                    "the kernel's clock could not be read from the image"
                    if boot_ns is None
                    else "their records hold no start time that can be a date"
                ),
            )

    def run(self):
        return renderers.TreeGrid(COLUMNS, self._generator())
