# This file is Copyright 2026 The volatility-netflow authors and licensed under the
# Volatility Software License 1.0, which is available at
# https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""What a TCP socket looks like in a Linux kernel's memory (for linux.netflow).

* ``StructReader`` reads structure members by name, in whichever place the
  kernel version keeps them;
* ``SockDecoder`` recognises a TCP object in raw bytes and reads it;
* ``Flow`` is one row: what one kernel object says about one connection;
* ``KernelMemory`` holds the reads the parts of linux.netflow share.
"""

import dataclasses
import datetime
import ipaddress
import logging
import struct
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple, Union

from volatility3 import framework
from volatility3.framework import constants, exceptions, interfaces
from volatility3.framework.objects import templates

# (one name for every part of the plugin: its warnings are linux.netflow's)
vollog = logging.getLogger("volatility3.plugins.linux.netflow")

#: The first framework release with everything linux.netflow uses (2.11:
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

V4_MAPPED = bytes(10) + b"\xff\xff"  # first 12 bytes of ::ffff:a.b.c.d

SOCK_DEAD_BIT = 0  # enum sock_flags { SOCK_DEAD, ... }
SOCK_BINDPORT_LOCK = 8  # sk_userlocks: bound to a port it named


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


# What reading a kernel object can raise: its memory is not in the image, or
# this kernel's symbols lack the type or member.
READ_ERRORS = (
    exceptions.InvalidAddressException,
    exceptions.SymbolError,
    AttributeError,
)


# (pid, process name, place): the place is a descriptor's number; "rI" for
# the ring a thread of the process registered as ring I; "mem" for a socket
# mapped into the process's memory (as lsof's "mem"); then, for what an
# open file holds in turn, ":S" for slot S of an io_uring ring's table of
# files, "<I" for the I-th file waiting in a message at a Unix socket
# ("7:3" is slot 3 of the ring at descriptor 7, "r0:2" slot 2 of registered
# ring 0, "5<1:0" slot 0 of a ring that waits, second, at descriptor 5);
# "R~" for a request waiting in the ring at R, "aio~" for a Linux AIO
# request of the process, "~T" for thread T waiting in a system call or (an
# io_uring worker) running a request, "~T?" for a thread whose kernel stack
# holds the socket (see OwnerFinder._credit_waiters and _credit_threads)
Owner = Tuple[int, str, Union[int, str]]


def symbol_size(vmlinux, name: str) -> Optional[int]:
    """Size of a kernel variable's type, where the symbol file records it."""
    try:
        # (an unresolved type template raises SymbolError on .size, None
        # AttributeError)
        return vmlinux.get_symbol(name).type.size
    except READ_ERRORS:
        return None


def read_symbol_int(
    context, vmlinux, name: str, size: int, byteorder: str, signed: bool = False
) -> Optional[int]:
    """A kernel variable as an integer; None as for ``read_symbol``."""
    raw = read_symbol(context, vmlinux, name, size)
    return None if raw is None else int.from_bytes(raw, byteorder, signed=signed)


def read_symbol(context, vmlinux, name: str, size: Optional[int]) -> Optional[bytes]:
    """``size`` bytes of a kernel variable.  None if the size is not known,
    the kernel has no such variable, or its memory is not in the image."""
    if not size or not vmlinux.has_symbol(name):
        return None
    try:
        layer = context.layers[vmlinux.layer_name]
        return layer.read(vmlinux.get_absolute_symbol_address(name), size)
    except READ_ERRORS:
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
    # and copied to the sockets made by accepting (see renumbered).
    "backlog": (_SK + "sk_max_ack_backlog", "u"),
    # SOCK_BINDPORT_LOCK: bound to a port it named; a socket made by
    # accepting starts without it (see disconnected_since_accept)
    "userlocks": (_SK + "sk_userlocks", "u"),
    # the bucket of its port (inet_bind_bucket): a socket made by accepting
    # shares its listener's (see _read_bind_buckets)
    "bind_bucket": ("inet_conn.icsk_bind_hash", "u"),
    # Set only on a socket made by accepting a connection
    # (tcp_v4_syn_recv_sock): the interface (an index, never 0) and the
    # time-to-live of the packet that completed the handshake.  The kernel
    # refuses the options that would set them on a TCP socket
    # (IP_MULTICAST_IF, IP_MULTICAST_TTL).  An IPv6 socket's are in its
    # ipv6_pinfo, at pinet6 (IPV6_ACCEPT_FIELDS).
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
    # leaving it: a connection rebuilt that way keeps it (see rebuilt)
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
IPV6_ACCEPT_FIELDS: Dict[str, Tuple[object, ...]] = {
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


def tick_stamps(values: Dict[str, object]) -> List[Optional[int]]:
    """A socket's three 32-bit tick stamps."""
    return [values.get(name) for name in ("lsndtime", "lrcvtime", "rcv_tstamp")]


def accepted_start(values: Dict[str, object]) -> Optional[int]:
    """The sequence number an accepted socket started from, the one its
    SYN-ACK carried (``tcp_create_openreq_child()`` sets ``snd_una`` one past
    it): ``snd_una`` less the bytes acknowledged since, less one.  None if
    either is not known."""
    gap = sequence_gap(values, "snd_una", "bytes_acked")
    return None if gap is None else (gap - 1) & 0xFFFFFFFF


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
    # (see out_of_table).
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

    @property
    def listening(self) -> bool:
        return self.kind == "sock" and self.state == TCP_LISTEN

    @property
    def out_of_table(self) -> bool:
        """Whether a socket a process holds is missing from the table its
        state puts it in: the listening hash for a listener, the established
        hash in every other state but CLOSE.  ss, netstat and /proc/net/tcp
        list sockets from those tables, and a rootkit hides one by taking it
        out.  (Not said where its namespace, and so its table, is not known.)"""
        if self.kind != "sock" or self.state in (TCP_CLOSE, None) or self.netns is None:
            return False
        return ("lhash" if self.state == TCP_LISTEN else "ehash") not in self.found_by

    @property
    def accept_mark(self) -> Tuple[Optional[int], Optional[int]]:
        """The interface and TTL accepting set (both 0 or a default where
        the socket was not made so): an IPv6 socket's own, unless it holds
        an IPv4 connection, which marks its IPv4 part."""
        values = self.values
        if self.family == AF_INET6 and values.get("mc_index") == 0:
            return values.get("mcast_oif"), values.get("mcast_hops")
        return values.get("mc_index"), values.get("mc_ttl")

    @property
    def disconnected_since_accept(self) -> bool:
        """Whether a socket made by accepting has been disconnected since
        (connect with AF_UNSPEC): a program can so connect a socket it
        accepted to anywhere, and the socket keeps the marks of accepting.
        Known on any kernel where it then connected from a port connect
        chose (NetFlow._read_bind_buckets) or bound a port it named
        (SOCK_BINDPORT_LOCK, which accepting clears), the port of a socket
        made by accepting being its listener's; and from 6.6 by its count
        of disconnects, which starts from its listener's, so that one whose
        listener was disconnected before it listened cannot be told apart.
        Before 6.6 one bound to a port bind chose (port 0) is not known."""
        values = self.values
        return bool(
            self.accept_mark[0]
            and (
                values.get("disconnects")
                or values.get("port_by_connect")
                or (values.get("userlocks") or 0) & SOCK_BINDPORT_LOCK
            )
        )

    @property
    def rebuilt(self) -> bool:
        """Whether a live socket was rebuilt with TCP_REPAIR: its repair
        queue, which a program can choose only in repair mode and which
        leaving it does not clear, is not zero.  Checkpoint/restore tools
        (CRIU) move a connection so; a program run as root can so start a
        connection's counters again without its far side noticing.  Only a
        socket the kernel still links counts: a freed record's bytes may be
        anything."""
        return (
            self.kind == "sock"
            and self.reached
            and bool(self.values.get("repair_queue"))
        )

    @property
    def renumbered(self) -> bool:
        """Whether a socket's sequence numbers may go on from an earlier
        connection, not from the clock: disconnecting (connect with
        AF_UNSPEC) leaves the next number at the last one sent and the
        largest window past it (at 2 for a socket never connected), and
        connecting again takes a new one only where that is 0.  Known from
        6.6, by the count of disconnects (a socket made by accepting starts
        from its listener's); and on any kernel for one that listened first:
        a backlog, where it neither listens nor was made by accepting; and
        for one made by accepting, as far as disconnected_since_accept
        tells.  Before 6.6 one that was connected first is not known so
        (docs/reference.md, Opened By)."""
        values = self.values
        return (
            bool(values.get("disconnects"))
            or self.disconnected_since_accept
            or (bool(values.get("backlog")) and self.accept_mark[0] == 0)
        )

    @property
    def accepted(self) -> Tuple[Optional[bool], Optional[int]]:
        """Whether this machine accepted the connection a socket holds (its
        far end opened it) and, if so, the time-to-live (over IPv6, the hop
        limit) that the packet completing the handshake arrived with.

        Accepting marks the new socket with that packet's interface and
        TTL; nothing else sets them on a TCP socket (_TCP_SOCK_FIELDS).
        Not known where they cannot be read; for a connection rebuilt with
        TCP_REPAIR, made on a new socket; nor for one disconnected since
        it was accepted, which its program may have connected elsewhere."""
        index, ttl = self.accept_mark
        if index is None or self.rebuilt or self.disconnected_since_accept:
            return None, None
        return bool(index), ttl if index else None

    @property
    def unacked(self) -> Optional[int]:
        """Sent or queued and not yet acknowledged, as ss shows it (Send-Q):
        ``write_seq - snd_una``, where this side's SYN and FIN count one each,
        as in ``bytes_acked``.  An abortive close (``tcp_disconnect()``)
        drops what was outstanding and moves ``write_seq`` on by the largest
        window the other side offered (``max_window``, kept) and 2; taken
        off, what is left is what was outstanding when the connection was
        cut off.  None where less than that lies between the two (no such
        move)."""
        gap = sequence_gap(self.values, "write_seq", "snd_una")
        if not gap or not self.disconnected:
            return gap
        window = self.values.get("max_window")
        if window is None or window + 2 > gap:
            return None
        return gap - window - 2

    @property
    def cookie_minute(self) -> str:
        minute = self.syn_cookie[0] if self.syn_cookie else None
        return minute.isoformat() if minute else "?"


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
        common: StructReader, older: Optional[StructReader]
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
        """Byte ranges of an object (``reader`` reads its kind) that hold something
        else: the kernel reuses a freed slab's pages one by one, so an object that
        crosses a page boundary can be half overwritten.

        Each page's share is checked against the members every object of its kind
        fills in when it is created (INVARIANT_MEMBERS).  One that breaks any is not
        this object's.  One that holds none, nor any that decode has checked
        (CHECKED_MEMBERS), counts as another's if it holds part of the object's
        addresses or ports, and is kept otherwise (docs/kernel-notes.md, 5.2b).

        ``page_offset`` is where the object starts within its page."""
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
        """Returns ``(kind, values, addresses)``, or None if the bytes are not a TCP
        object.  The state byte in ``struct sock_common``, which all three kinds
        begin with, says which kind it is.

        With ``page_offset`` (where the object starts within its page), members in a
        reused page are set to None (see foreign_ranges) and ``values["partial"]`` is
        True.  ``given`` are values taken in place of the object's own: what a
        request waiting at a listener before 4.4 does not hold (see
        SocketSearch._walk_request_queues)."""
        if len(data) <= self.state_offset:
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


class KernelMemory:
    """The reads of kernel memory that the parts of NetFlow share.

    A plugin object has ``context``; NetFlow._setup() sets the rest: the
    kernel module and layer (``_vmlinux``, ``_kernel_layer``), the sizes and
    byte order, and the decoder of TCP objects (``_decoder``)."""

    # the kernel layer's page size (see _setup)
    _page_size = PAGE_SIZE

    def _symbol_addresses(self, names: Iterable[str]) -> Dict[int, str]:
        """``{address: name}`` of those of these kernel symbols that exist."""
        addresses = {}
        for name in names:
            if self._vmlinux.has_symbol(name):
                address = self._vmlinux.get_absolute_symbol_address(name)
                addresses[self._kernel_layer.canonicalize(address)] = name
        return addresses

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

    def _struct_reader(self, type_name: str, fields: Dict[str, Tuple]) -> StructReader:
        """A reader of these members of one of the kernel's structures."""
        return StructReader(
            self.context, self._vmlinux, type_name, fields, self._byteorder
        )

    def _record(
        self, reader: StructReader, address: int
    ) -> Optional[Dict[str, object]]:
        """The members of the structure at a kernel address; None unless all
        of them are in the image."""
        data, missing = self._read_pages(self._norm(address), reader.end())
        return None if missing else reader.unpack(data)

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
