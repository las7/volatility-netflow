# This file is Copyright 2026 The volatility-netflow authors and licensed under the
# Volatility Software License 1.0, which is available at
# https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Finding TCP objects no process leads to (for linux.netflow).

``SocketSearch`` walks the kernel's tables of connections and listeners, and
with ``--scan`` searches physical memory for objects freed but not yet
overwritten.  It also tells an object from a copy of one.
"""

import collections
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

from volatility3.framework import exceptions, interfaces, objects
from volatility3.framework.objects import utility
from volatility3.plugins.linux.netflow_sockets import (
    AF_INET,
    AF_INET6,
    Flow,
    KernelMemory,
    OPERATION_TABLES,
    READ_ERRORS,
    REQUIRED_FRAMEWORK,
    SockDecoder,
    TCP_CLOSE,
    TCP_LISTEN,
    TCP_NEW_SYN_RECV,
    member_offset,
    symbol_size,
    vollog,
)
from volatility3.plugins.linux.netflow_owners import walk_list

# a slab cache's layout: (spacing, slab sizes in bytes, left pad); see fits_slab
SlabRule = Tuple[int, Tuple[int, ...], int]


# What KFENCE fills the rest of an object's page with, from its start: byte
# i is 0xAA ^ (i & 7) (mm/kfence/kfence.h, 5.12 to 7.3)
KFENCE_CANARY = bytes(0xAA ^ index for index in range(8))


def fits_slab(offset: int, rules: Optional[List[SlabRule]]) -> Optional[bool]:
    """Can an object at this physical offset be one the slab allocator made?

    SLUB puts objects at a fixed spacing in naturally aligned blocks of pages; a
    candidate off that grid is a copy of an object's bytes.  ``rules`` is a list
    of ``(spacing, slab sizes in bytes, left pad)`` for the caches it could come
    from: slot i starts at i times the spacing, and the object the left pad (a
    red zone, on kernels that debug the allocator) into it.  None where the
    geometry is not known (no rule)."""
    if not rules:
        return None
    for spacing, slab_sizes, left_pad in rules:
        for slab_size in slab_sizes:
            slot = offset % slab_size - left_pad
            if slot >= 0 and slot % spacing == 0 and slot + spacing <= slab_size:
                return True
    return False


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


class SocketSearch(KernelMemory):
    """The part of NetFlow that finds TCP objects in the kernel's tables and in
    physical memory, and tells them from copies."""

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
        total = symbol_size(self._vmlinux, "tcp_bpf_prots")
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
        its protocol (``tcp_prot``, ``tcpv6_prot`` or a replacement of one:
        _tcp_protos) in ``skc_prot``, and full sockets store it again in
        ``sk_prot_creator``.  Neither is cleared on free.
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
            # (skc_prot is all a TIME_WAIT entry or request has; a full
            # socket's can have been swapped, its sk_prot_creator not)
            for offset in offsets:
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
        listeners = [flow for flow in flows.values() if flow.listening]
        for address, given in self._walk_request_queues(listeners, gaps):
            add(address, "synq", "request(s)", given)
        self._report_table_gaps(gaps)
        if not gaps:  # (else it may be in a part not read)
            for flow in flows.values():
                flow.unhashed = flow.out_of_table
        if unread_requests:
            vollog.warning(
                "%d connection request(s) waiting at listeners could not be read, "
                "and are not shown (before 3.13 a request does not begin as a "
                "socket does, and the plugin does not read one).",
                unread_requests,
            )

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
        """The grid rule must hold for the objects the kernel's own tables
        lead to, all but one in twenty.  If it does not (an allocator variant
        not understood), it is dropped rather than trusted."""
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

    def _mark_copies_of_held(self, flows: List[Flow]) -> None:
        """Marks scanned sockets that name as theirs the struct socket of a socket
        reached through the tables: that names one ``sk``, so another naming it is a
        copy.  The subflows of a Multipath TCP connection share one, so a copy of a
        subflow is told by its addresses and ports.  A released struct socket names
        no sock, and none names it: a sock that does is a copy made before the
        release (docs/kernel-notes.md, 5.2a)."""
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
        """Marks scanned objects that can only be copies of another object, for the
        few in a thousand that land on the allocator's grid by chance (fits_slab):

        * one with the addresses and ports of a connection the established hash
          holds, which holds every referenced one, and no two alike (listeners and
          closed sockets can share theirs: see _mark_copies_of_held);
        * one that agrees with another scanned one in identity, counters and every
          time stamp."""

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
