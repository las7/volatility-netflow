# This file is Copyright 2026 The volatility-netflow authors and licensed under the
# Volatility Software License 1.0, which is available at
# https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""The kernel's clocks (for linux.netflow and linux.procio).

* ``KernelClock`` turns the kernel's tick counts and clock stamps into dates;
* ``IsnClock`` and ``SynCookies`` say what a connection's initial sequence
  number holds: when it was opened, or that it came from a SYN cookie.
"""

import collections
import datetime
import math
import re
import struct
from typing import Dict, Iterable, List, Optional, Set, Tuple

from volatility3.framework import exceptions, interfaces
from volatility3.plugins.linux.netflow_sockets import (
    AF_INET,
    AF_INET6,
    READ_ERRORS,
    TCP_SYN_SENT,
    V4_MAPPED,
    accepted_start,
    read_symbol,
    read_symbol_int,
    sequence_gap,
    symbol_size,
    vollog,
)

EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
NS_PER_S = 1_000_000_000


def kernel_ns(value) -> int:
    """A kernel time in nanoseconds: a ``struct timespec`` (or timespec64),
    a ktime_t (a plain s64 since 4.10, a union { s64 tv64; } before) or a
    count."""
    if hasattr(value, "tv_sec"):
        return int(value.tv_sec) * NS_PER_S + int(value.tv_nsec)
    return int(value.tv64) if hasattr(value, "tv64") else int(value)


def _per_cpu_bases(context, vmlinux, byteorder: str) -> Optional[List[Optional[int]]]:
    """What each CPU adds to a per-CPU address to reach its own copy
    (``__per_cpu_offset``, for the ``nr_cpu_ids`` CPUs the kernel may use;
    None for one whose entry is not in the image).  None where the kernel
    has no such array or the number of CPUs is not known."""
    if not vmlinux.has_symbol("__per_cpu_offset"):
        return None
    size = vmlinux.get_type("pointer").size
    if vmlinux.has_symbol("nr_cpu_ids"):
        cpus = read_symbol_int(context, vmlinux, "nr_cpu_ids", 4, byteorder) or 0
    else:
        # the constant NR_CPUS (CONFIG_FORCE_NR_CPUS, 6.2): the array's length
        cpus = (symbol_size(vmlinux, "__per_cpu_offset") or 0) // size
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


def _read_secret(
    context,
    vmlinux,
    name: str,
    kernel_version: Optional[Tuple[int, int]],
    siphash: int,
    older: int,
) -> Optional[bytes]:
    """One of the kernel's hash secrets: SipHash keys from 4.11, an older
    hash's before (net/core/secure_seq.c and syncookies.c changed together).
    Its size is taken from the symbol file where it records one of the two,
    else from the kernel version; None if neither says, or as for
    read_symbol."""
    size = symbol_size(vmlinux, name)
    if size not in (siphash, older):
        size = None
        if kernel_version is not None:
            size = siphash if kernel_version >= (4, 11) else older
    return read_symbol(context, vmlinux, name, size)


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
    if family == AF_INET6 and remote_6 and not remote_6.startswith(V4_MAPPED):
        if not local_6:
            return None
        return AF_INET6, local_6, remote_6, local_port, remote_port
    if family not in (AF_INET, AF_INET6):
        return None
    local, remote = values.get("rcv_saddr"), values.get("daddr")
    if not local or not remote:
        return None
    return AF_INET, local, remote, local_port, remote_port


def datetime_ns(when: datetime.datetime) -> int:
    """A date as nanoseconds since 1970, to the microsecond."""
    return ((when - EPOCH) // datetime.timedelta(microseconds=1)) * 1000


def latest_not_after(value: int, limit: int, period: int) -> int:
    """What a counter read when it held ``value`` modulo ``period``, given
    that this was no later than ``limit``: the latest such reading.  The
    kernel keeps many counters only in part (the low 32 bits of the tick
    count, the 2^38 ns period of a sequence number's clock)."""
    return limit - (limit - value) % period


def ns_datetime(nanoseconds: Optional[int]) -> Optional[datetime.datetime]:
    """Nanoseconds since 1970 as a date, to the microsecond (the inverse of
    datetime_ns); None for no time or one that cannot be a date."""
    if nanoseconds is None or nanoseconds <= 0:
        return None
    try:
        return datetime.datetime.fromtimestamp(
            nanoseconds // 1000 / 1_000_000, tz=datetime.timezone.utc
        )
    except (OverflowError, OSError, ValueError):
        return None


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
        vmlinux,
        byteorder: str = "little",
        ticks: bool = True,
    ) -> None:
        """Reads the clocks; with ``ticks`` False, the wall clock alone (no
        tick count or rate, and no warnings: what linux.procio needs)."""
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
        jiffies = read_symbol_int(context, vmlinux, "jiffies_64", 8, byteorder)
        if jiffies is None:
            jiffies = read_symbol_int(context, vmlinux, "jiffies", 8, byteorder)
        self.jiffies_64 = jiffies
        self.hz = self._infer_hz(vmlinux, context, byteorder)
        self.tcp_offset_ns = self.offs_real_ns
        self.apply_cpu_tick_records(
            self._cpu_tick_records(vmlinux, context, self.per_cpu_bases),
            vmlinux.get_type("pointer").size,
            # monotonic time of one tick boundary
            read_symbol_int(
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

        Returns ``(read base, monotonic base)`` as member names: the part holding
        ``xtime_nsec`` and ``shift`` ("" for the timekeeper itself), and the member
        with the monotonic time of the last update ("" where it is derived from
        ``wall_to_monotonic``).  ``("xtime", "")`` stands for 3.5's timespec, None
        for the global variables before it (docs/kernel-notes.md, 4.2)."""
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
            self.mono_ns = kernel_ns(getattr(read_base, mono_name)) + frac_ns
        else:
            # wall_to_monotonic is minus the wall-clock time of boot
            self.mono_ns = self.wall_ns + kernel_ns(timekeeper.wall_to_monotonic)
        self.offs_real_ns = kernel_ns(timekeeper.offs_real)

    def _set_from_timespecs(self, xtime, wall_to_monotonic) -> None:
        """Wall clock as a timespec plus the (negative) offset to monotonic."""
        self.wall_ns = kernel_ns(xtime)
        to_mono = kernel_ns(wall_to_monotonic)
        self.mono_ns = self.wall_ns + to_mono
        self.offs_real_ns = -to_mono

    @staticmethod
    def _read_suspended(vmlinux, timekeeper) -> Optional[int]:
        """Total time the machine has spent suspended since it started.

        The kernel keeps it as the difference between the clock that counts
        suspended time (CLOCK_BOOTTIME) and the one that does not
        (CLOCK_MONOTONIC): ``offs_boot`` from 3.5, ``total_sleep_time``
        (inside the timekeeper, or a variable of its own) before.
        """
        try:
            if timekeeper is not None and timekeeper.has_member("offs_boot"):
                value = kernel_ns(timekeeper.offs_boot)
            elif timekeeper is not None and timekeeper.has_member("total_sleep_time"):
                value = kernel_ns(timekeeper.total_sleep_time)
            elif vmlinux.has_symbol("total_sleep_time"):
                value = kernel_ns(vmlinux.object_from_symbol("total_sleep_time"))
            else:
                return None
        except (exceptions.VolatilityException, AttributeError, TypeError):
            return None
        # more than fifty years is not a reading
        return value if 0 <= value < 50 * 365 * 86400 * NS_PER_S else None

    @staticmethod
    def _kernel_version(vmlinux, context) -> Optional[Tuple[int, int]]:
        """(major, minor) from the kernel's banner string."""
        banner = read_symbol(context, vmlinux, "linux_banner", 64)
        if banner is None:
            return None
        match = re.match(rb"Linux version (\d+)\.(\d+)", banner)
        return (int(match.group(1)), int(match.group(2))) if match else None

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

    def _infer_hz(self, vmlinux, context, byteorder: str) -> Optional[int]:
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
        recorded = read_symbol_int(context, vmlinux, "tick_nsec", size, byteorder) or 0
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

        ``sockets`` are the tick stamps and the TCP-clock stamp of sockets reached
        through the kernel's own tables.  In an image copied from a running machine
        some are newer than the clock: the furthest becomes ``capture_span_ns`` (a
        lower bound), and the look-ahead window is widened to cover it, so that such
        a stamp is not taken for one that wrapped (docs/kernel-notes.md, 4.7)."""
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

        The stamp alone gives an age modulo 2^32 ticks (49.7 days at HZ=1000); zero
        means "never set".  With ``minimum_age``, the age of a later-or-equal event
        known from a 64-bit clock, whole wraps are added until the stamp is no
        younger.  Without it, the most recent reading up to the clock's slack after
        the capture is taken; or, with ``latest`` False, only a reading no other can
        stand for (_only_reading_of).  One older than start-up is unknown."""
        ticks = self._ticks_back(stamp, minimum_age, latest)
        if ticks is None or self.wall_ns is None:
            return None
        return ns_datetime(self._wall_ns_ticks_ago(ticks))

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
        return ns_datetime(self._wall_ns_ticks_ago(self.jiffies_64 - stamp))

    def _wall_ns_ticks_ago(self, ticks: int) -> int:
        """Wall-clock time of the tick count ``ticks`` before the captured one."""
        return self.wall_ns - self._ns_back(ticks)

    def datetime_to_jiffies(self, when: Optional[datetime.datetime]) -> Optional[int]:
        """The full-width tick count at a moment (inverse of jiffies_to_datetime)."""
        if when is None or not self.ticks_known:
            return None
        behind_ns = self.wall_ns + self.tick_skew_ns - datetime_ns(when)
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
        for longer than a wrap (see Dating._warn_if_ticks_wrapped).  A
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
                entered = kernel_ns(record.idle_entrytime)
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

        An idle CPU's record says in which tick a known monotonic time fell; ticks
        all begin on one grid (``grid_ns`` is any boundary), so it fixes when every
        tick began, also in an image whose tick counter and clock were copied at
        different moments.  Sets ``tick_skew_ns``: the monotonic time at which the
        captured tick began, less the timekeeper's (docs/kernel-notes.md, 4.5)."""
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
        return ns_datetime(self.tcp_us_to_wall_ns(microseconds))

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
        """Moves the tick anchor back where sockets show it late; returns how far.

        With TCP's clock the monotonic one, no socket's ``wall(tick stamp) - tcp
        stamp`` can pass the clock's offset (calibrate_tcp_clock).  Three sockets
        past it show every tick dated late by at least that much.  The per-CPU
        anchor lies on the grid of ticks, and moves by whole ones
        (docs/kernel-notes.md, 4.5)."""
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
        """Works out which clock TCP's microsecond stamps count in: the monotonic
        one since 4.20, the scheduler's, which drifts from it, from 4.13 to 4.19.

        Each ``pair`` is one socket's newest tick stamp and its TCP-clock stamp.  The
        kernel refreshes the second whenever it sets the first, so ``wall(tick
        stamp) - tcp stamp`` is never more than the clock's offset, and equals it (to
        a tick) where the last event was a packet.  The largest value several sockets
        agree on is the offset (docs/kernel-notes.md, 4.4)."""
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

    Linux makes that number of a keyed hash of the addresses and ports plus the
    wall clock in units of 64 ns.  The key (``net_secret``) is in the image, and
    a socket still tells its first number (``snd_una`` less ``bytes_acked``), so
    the hash can be taken away.  What is left is the wall clock when the number
    was picked, modulo 2^38 ns (274.88 s): which period it was takes a bound from
    elsewhere.  See docs/kernel-notes.md, 4.8."""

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
        if byteorder != "little":
            return None
        secret = _read_secret(context, vmlinux, "net_secret", kernel_version, 16, 64)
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

    A listener whose queue of half-open requests is full answers with a sequence
    number that holds what it would have remembered: a count of minutes and a
    choice of segment size, under two keyed hashes whose keys are in the image.
    Such a number is no clock reading (see IsnClock).  It is recognised by taking
    the hashes away: what is left must be a valid choice, equal to the socket's
    segment-size limit.  See docs/kernel-notes.md, 4.10."""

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
            secret = _read_secret(context, vmlinux, name, kernel_version, 32, 136)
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
