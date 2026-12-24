# This file is Copyright 2026 The volatility-netflow authors and licensed under the
# Volatility Software License 1.0, which is available at
# https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""When a connection was opened, established and last used (for linux.netflow).

``Dating`` reads each connection's stamps and sequence numbers against the
clocks of ``netflow_clocks``, and warns where they do not agree.
"""

import collections
import datetime
from typing import Dict, FrozenSet, Iterable, List, NamedTuple, Optional, Set, Tuple

from volatility3.framework import objects
from volatility3.plugins.linux.netflow_sockets import (
    Flow,
    KernelMemory,
    READ_ERRORS,
    STATUS_COPY,
    TCP_FIN_WAIT2,
    TCP_LISTEN,
    TCP_SYN_SENT,
    TCP_TIME_WAIT,
    UNPLACED_BIT_EFFECTS,
    sequence_gap,
    tick_stamps,
    vollog,
)
from volatility3.plugins.linux.netflow_clocks import (
    EPOCH,
    IsnClock,
    KernelClock,
    NS_PER_S,
    SynCookies,
    datetime_ns,
    latest_not_after,
    ns_datetime,
)
from volatility3.plugins.linux.netflow_owners import examples

TCP_TIMEWAIT_LEN_SECONDS = 60  # include/net/tcp.h: TCP_TIMEWAIT_LEN (60*HZ)
# The longest a time-wait entry's timer is armed for with the default
# settings: a FIN_WAIT2 one's runs for tcp_fin_time(), tcp_fin_timeout (60 s)
# or 3.5 retransmission timeouts, which are at most 120 s each.
TW_TIMER_LONGEST_SECONDS = 420


#: SyncookiesRecv, connections accepted from a SYN cookie: its place among
#: the kernel's counters (include/uapi/linux/snmp.h; /proc/net/netstat prints
#: them in that order, so it does not change)
LINUX_MIB_SYNCOOKIESRECV = 2


class Reading(NamedTuple):
    """A socket's opening by the sequence-number clock set against the
    earliest thing it records (see Dating._opening), in nanoseconds: how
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
    """What a full socket's own stamps say (see Dating._socket_times)."""

    last_sent: Optional[datetime.datetime]
    last_received: Optional[datetime.datetime]
    last_ack: Optional[datetime.datetime]
    last_activity: Optional[datetime.datetime]
    established_by: Optional[datetime.datetime]
    established_exact: bool


class Dating(KernelMemory):
    """The part of NetFlow that dates connections, and says which side opened
    each."""

    # (namespace, port) of the listeners that defer accepting (see _describe)
    _deferring: FrozenSet[Tuple[int, int]] = frozenset()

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
        self._clock = KernelClock(self.context, self._vmlinux, self._byteorder)
        self._isn = IsnClock.from_kernel(
            self.context, self._vmlinux, self._byteorder, self._clock.kernel_version
        )
        if self._isn is None:
            vollog.debug("No sequence-number secret: opening times not available")
        self._cookies = SynCookies.from_kernel(
            self.context, self._vmlinux, self._byteorder, self._clock.kernel_version
        )
        self._cookie_counts: Dict[int, Optional[int]] = {}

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

    def _calibrate_clock(self, flows: List[Flow]) -> None:
        """How long the copy ran on after the clock was read decides how far
        ahead of that clock a stamp may be, so it is settled first; it is
        measured again once the TCP clock's offset is known exactly."""
        clock = self._clock
        # (each object once: copies of one agree with each other by nature)
        sockets = [flow for flow in flows if flow.kind == "sock" and not flow.misplaced]
        reached = [
            (tick_stamps(flow.values), flow.values.get("tcp_mstamp"))
            for flow in sockets
            if flow.reached
        ]
        clock.observe_capture_span(reached)
        clock.calibrate_tcp_clock(
            (
                clock.newest_tick_stamp(tick_stamps(flow.values)),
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
        now = ns_datetime(clock.wall_ns)  # (of the last tick before the capture)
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

    def _handshake_limit_ns(self, retransmissions: Optional[int]) -> int:
        """The longest a handshake can have taken, given how many packets the
        socket has ever sent twice; a whole period where that is no limit.

        With n repeats the answer came before the next was due: after one second
        (three before 3.1, or where the version is not known), each wait twice the
        last, up to TCP_RTO_MAX.  A seventh is added to each wait and two seconds to
        all, for timers that fire late (docs/kernel-notes.md, 4.8)."""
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
        """When a socket waiting for the answer to its opening packet sent the
        first one, in wall-clock nanoseconds; how far that can be off either way; and
        whether it is sure enough to rule out a whole period.

        tcp_connect() keeps it in retrans_stamp: a tick count before 4.13, then
        TCP's clock in milliseconds, or in microseconds where the connection uses
        them (tcp_usec_ts, 6.7), whose 32 bits repeat every 71.6 minutes.  None where
        which of the two it is cannot be read."""
        clock = self._clock
        stamp = flow.values.get("retrans_stamp")
        if self._ticks_only:
            first = clock.jiffies32_to_datetime(stamp)
            if first is None:
                return None
            first_ns = datetime_ns(first)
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
            or flow.rebuilt  # (its numbers go on, its counters began again)
            or flow.renumbered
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
            record_ns = datetime_ns(times.established_by)
            off_ns = clock.stamp_margin_ns
            allowed = self._handshake_limit_ns(retransmissions)
            anchored = times.established_exact
            record = "handshake"
        elif times.last_activity is not None and error is not None:
            # The last attempt of a handshake that never finished, where that
            # is all the socket records: lsndtime, set when a connection is
            # established, reads zero (not merely unknown).  The microsecond
            # clock may be off by its error either way.
            record_ns = datetime_ns(times.last_activity)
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
        """When this end started the connection, from the sequence-number clock
        (see _opening), and whether a whole period earlier is ruled out.

        No time is given where the opening lies before the socket's earliest record
        by more than the window allows: the number was not taken from the clock, or
        the wall clock has been set since (see _note_clock_changes).  A setting by
        about a whole number of periods shows no such contradiction."""
        reading = self._opening(flow, times)
        if reading is None or reading.contradicts:
            return None, False
        return ns_datetime(reading.opened), reading.anchored

    def _report_disconnected(self, flows: Iterable[Flow]) -> None:
        disconnected = [
            flow
            for flow in flows
            if flow.kind == "sock"
            and flow.reached
            and flow.remote_port
            and flow.disconnected_since_accept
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

    def _report_rebuilt(self, flows: Iterable[Flow]) -> None:
        rebuilt = [flow for flow in flows if flow.rebuilt]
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
                self._word_at((pointer + base + at) & mask)
                for pointer in pointers
                for base in bases
            ]
            if pointers and all(pointers) and None not in words:
                count = sum(words)
        self._cookie_counts[net_pointer] = count
        return count

    def _note_syn_cookies(self, flows: List[Flow]) -> None:
        """Marks the sockets that were accepted from a SYN cookie (see SynCookies)
        and says so.

        A cookie holds the low 8 bits of a count of minutes.  Where the time of the
        handshake is known, that leaves one candidate.  Elsewhere the candidates back
        to start-up are tried, up to SynCookies.SEARCH_LIMIT, and only for sockets on
        a port a listener in the image holds: each one tried is another chance of a
        match by accident."""
        if self._cookies is None or not self._clock.ticks_known:
            return
        listening = {
            (flow.net_ptr, flow.local_port) for flow in flows if flow.listening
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
            flow.cookie_minute,
            segment_size,
            (
                "confirmed by the time of the handshake"
                if anchored
                else f"chance of a coincidence {chance:.1g}"
            ),
        )
        return anchored, chance

    def _report_syn_cookies(self, found: List[Flow], chances: List[float]) -> None:
        found.sort(key=lambda flow: (flow.syn_cookie[0] or EPOCH, flow.local_port))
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
                f"{flow.cookie_minute}",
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
        (or an attempt of one), for every socket whose record is that and
        whose window rules out a whole period (Reading.anchored; see _opened).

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

        The sequence number holds the wall clock as it read at the opening; every
        other time is a count since start-up, dated with the present setting.  Where
        the clock was set, or the machine slept, in between, every connection opened
        before is off by the same amount, modulo 274.88 s (docs/kernel-notes.md,
        4.9)."""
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
            ns_datetime(after).isoformat(),
            f" and before {ns_datetime(min(later)).isoformat()}" if later else "",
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
        """From the byte and segment counts alone (kernels that do not count data
        segments): has this socket sent nothing since its handshake?

        Nothing may wait to be acknowledged, and what was acknowledged must be the
        handshake's: no byte on the accepting side, one (the SYN) on the opening
        side, which is told from an accepting socket that sent one byte by its
        segments: one received, and two sent apart from repeats."""
        if sequence_gap(values, "write_seq", "snd_una") != 0:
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
        ticks = tick_stamps({} if flow.state == TCP_SYN_SENT else values)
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
        """Those of a socket's two stamps that mark the moment of its handshake, to
        the tick: a direction that carried no data has a stamp the handshake set last
        (the receiving one only from 4.11), where its time is exact
        (KernelClock.tick_time_exact).

        None where a listener defers accepting (TCP_DEFER_ACCEPT), which makes the
        socket only when data comes, nor after an abortive close, which wipes the
        counters and keeps the stamps (docs/kernel-notes.md, 4.1 and 5.3)."""
        if (
            flow.disconnected
            or (flow.net_ptr, flow.local_port) in self._deferring
            or flow.rebuilt  # (its handshake is the rebuild's)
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
