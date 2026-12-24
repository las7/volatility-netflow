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

This file is the plugin: it runs the steps, says what became of each object
(status) and prints one row for each.  The steps are in the files beside it:

* ``netflow_sockets``: what a TCP socket looks like in memory;
* ``netflow_owners``: which processes hold one;
* ``netflow_search``: the kernel's tables, and the scan;
* ``netflow_dating``: when a connection was opened, established and last used;
* ``netflow_clocks``: the kernel's clocks, and what a sequence number says.
"""

import collections
import datetime
from typing import Dict, Iterable, List, Optional, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.constants import architectures
from volatility3.framework.configuration import requirements
from volatility3.framework.interfaces import plugins
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins import timeliner
from volatility3.plugins.linux.netflow_sockets import (
    AF_INET,
    AF_INET6,
    Flow,
    IPV6_ACCEPT_FIELDS,
    PAGE_SIZE,
    READ_ERRORS,
    REQUIRED_FRAMEWORK,
    SOCK_DEAD_BIT,
    STATUS_COPY,
    STATUS_FREED,
    STATUS_KERNEL,
    STATUS_OPEN,
    STATUS_ORPHAN,
    STATUS_PENDING,
    STATUS_SYNRECV,
    STATUS_TIMEWAIT,
    STATUS_UNLINKED,
    STATUS_UNOWNED,
    SockDecoder,
    tick_stamps,
    TCP_LISTEN,
    UNPLACED_BIT_EFFECTS,
    UnsupportedKernel,
    accepted_start,
    make_readers,
    sequence_gap,
    unsupported_reason,
    vollog,
)
from volatility3.plugins.linux.netflow_clocks import IsnClock, NS_PER_S
from volatility3.plugins.linux.netflow_owners import (
    OwnerFinder,
    escaped_name,
    examples,
    warn_of_processes_off_the_list,
)
from volatility3.plugins.linux.netflow_search import SocketSearch
from volatility3.plugins.linux.netflow_dating import Dating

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


class NetFlow(
    OwnerFinder,
    SocketSearch,
    Dating,
    plugins.PluginInterface,
    timeliner.TimeLinerInterface,
):
    """Per-connection TCP byte counters and last-activity times, attributed to processes."""

    _required_framework_version = REQUIRED_FRAMEWORK
    _version = (4, 10, 0)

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

    def _read_ipv6_accept(self, flows: Iterable[Flow]) -> None:
        """Reads into each live IPv6 socket's values what accepting leaves
        in its ipv6_pinfo (IPV6_ACCEPT_FIELDS), where the IPv4 part holds
        no such mark (see Flow.accepted).  Left out where it is not all in the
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
        reader = self._struct_reader("ipv6_pinfo", IPV6_ACCEPT_FIELDS)
        for flow in wanted:
            flow.values.update(self._record(reader, flow.values["pinet6"]) or {})

    def _read_bind_buckets(self, flows: Iterable[Flow]) -> None:
        """Reads into each live socket made by accepting whether connect chose
        its port (``port_by_connect``): connect makes the bucket of a port it
        chooses with fastreuse -1, where a socket made by accepting shares its
        listener's, whose fastreuse binding set to 0 or 1 (see
        Flow.disconnected_since_accept).  A listener bound to a port in a bucket
        connect made leaves it at -1 (where both set SO_REUSEADDR): a bucket a
        listener holds is no sign.  Left out where the bucket is not in the
        image."""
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
            and flow.accept_mark[0]
        ]
        if not wanted:
            return
        reader = self._struct_reader(
            "inet_bind_bucket", {"fastreuse": ("fastreuse", "s")}
        )
        chosen: Dict[int, Optional[bool]] = {}  # (a listener's children share one)
        for flow in wanted:
            bucket = self._norm(flow.values["bind_bucket"])
            if bucket not in chosen:
                record = self._record(reader, bucket)
                chosen[bucket] = (
                    None
                    if record is None
                    else record["fastreuse"] == -1 and bucket not in listening
                )
            flow.values["port_by_connect"] = chosen[bucket]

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
            if flow.listening and flow.values.get("defer_accept")
        )

    @staticmethod
    def _join_requests(flows: List[Flow]) -> None:
        """Joins each accepted connection to the request it was accepted from, whose
        record often outlives it and holds the moment the handshake was answered.

        A request is the socket's own if its SYN-ACK carried the socket's first
        sequence number (a client that reuses its port leaves others).  It then gets
        no row of its own (_wanted), and takes the socket's status: the kernel keeps
        it in a queue that is not walked.  A copy of a socket (COPY) takes none."""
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
            return STATUS_UNLINKED  # (held, but in no table: see Flow.out_of_table)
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
            return True  # (out of its table, even a listener: see Flow.out_of_table)
        if flow.status == STATUS_COPY:
            return False  # a duplicate of something already listed, or stale
        if flow.joined:
            return False  # the handshake of a connection listed in its own row
        if flow.state == TCP_LISTEN:
            return False
        if flow.kind == "sock" and not flow.has_peer and not flow.has_traffic:
            return False  # never connected (new, bound-only, kernel control sockets)
        return True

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
                "Unacked Bytes": flow.unacked,
                # as ss shows it (Recv-Q): the other side's FIN counts one until
                # the program reads the end of the stream, as in bytes_received
                "Unread Bytes": sequence_gap(values, "rcv_nxt", "copied_seq"),
            }
        )
        if flow.state != TCP_LISTEN and flow.remote_port:
            columns["Accepted"], columns["Peer TTL"] = flow.accepted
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
                        + flow.cookie_minute
                    )
                events[event.MODIFIED] = self._newest(
                    tick_stamps(flow.values)[:2],
                    (columns["Last Data Sent"], columns["Last Data Received"]),
                )
                events[event.CHANGED] = columns.get("Last Activity")
            for event_type, value in events.items():
                if value is not None:
                    yield (description, event_type, value)

    def run(self):
        return renderers.TreeGrid(self.COLUMNS, self._generator())
