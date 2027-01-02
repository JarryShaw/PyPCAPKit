# -*- coding: utf-8 -*-
"""Tests for the helpers in :mod:`tests._support`.

They are pinned here for one reason: they are *machinery* the rest of the
suite leans on, so a fault in one reports itself as a failure in whichever test
happened to be running rather than as a fault in the helper. The module opens
with :func:`~tests._support.close_extractor`; :func:`~tests._support.time_limit`
is covered by :class:`TimeLimitTests`, :func:`~tests._support.load_source` by
:class:`LoadSourceTests`, :func:`~tests._support.retry_reaped_tshark` by
:class:`RetryReapedTsharkTests`, and :func:`~tests._support.stand_in_reason` by
:class:`StandInReasonTests` at the end.

:func:`~tests._support.close_extractor` is teardown machinery: nearly every
runtime and integration test hands it an extractor from ``addCleanup`` or a
``finally`` block. Teardown code is exactly the code whose bugs stay invisible
-- a leak leaks silently, and a teardown that raises reports itself as a failure
in whichever test happened to be running rather than as a fault in the helper.
So the contract is pinned here rather than left to be inferred from the call
sites, as the ways it could rot:

* both resources are released, not just the input file
  (:class:`ClosesBothTests`) -- a helper closing ``_ifile`` alone leaks the
  engine's :class:`pcap.pcap` handle on every abandoned extractor;
* one broken resource cannot strand the other
  (:class:`IndependenceTests`);
* nothing it is handed in teardown makes it raise
  (:class:`ToleranceTests`), while a :exc:`KeyboardInterrupt` still gets
  through (:class:`PropagationTests`).

The module-isolation helpers are pinned here too, for the same reason and with
more cause: :class:`SnapshotRestoreTests` and
:class:`StandInsDoNotOutliveTheirTestTests` cover
:func:`~tests._support.isolate_modules` and the snapshot/restore pair beneath it,
which exist because issue #660 -- a run of failures in :mod:`tests.project`,
visible only in some collection orders -- was a stand-in module left bound in
:data:`sys.modules` by a test that had finished.

:class:`LoadedModulesDoNotOutliveTheirTestTests` and
:class:`ArrangedRestoreTests` are the same story one helper along, and are issue
#674: :func:`~tests._support.load_module` and
:func:`~tests._support.bootstrap_core_modules` left *bare stub packages* bound
over ``pcapkit``, ``pcapkit.corekit`` and ``pcapkit.utilities``, so the next test
to walk ``pcapkit.__all__`` saw a library that declared no exports. Three
failures in :mod:`tests.project.test_public_api`, again only in some orders.

Both of those run their polluting cases through :class:`unittest.TestResult`
rather than letting :mod:`pytest` run them, and that is load-bearing rather than
stylistic: :func:`tests.conftest.restore_module_table` repairs the region after
every test, so under :mod:`pytest` the assertions pass whether or not the helper
under test was ever fixed. A suite-wide net that hides one helper's bug hides the
next one too, which is why the helpers are pinned against the bare runner.

This module is unit-tier: it drives the helper with stand-ins rather than real
extractors, so it reads no sample capture and needs no engine installed.

"""
from __future__ import annotations

import contextlib
import gc
import hashlib
import importlib
import importlib.util
import logging
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import types
import typing
import unittest
import urllib.error
import weakref
from typing import TYPE_CHECKING
from unittest import mock

from tests import _tiers
from tests._support import (MAX_TIMEOUT, PCAPNG_GENERATOR, TIMEOUT_SCALE_ENV,
                            bootstrap_core_modules, close_extractor, ensure_package,
                            install_fake_protocol_module, isolate_modules, load_source,
                            purge_modules, restore_modules, restore_modules_after,
                            retry_reaped_tshark, scale_timeout, skip_if_stand_in,
                            snapshot_modules, stand_in_reason, time_limit, upstream_digests)
from tests._tiers import ROOT

if TYPE_CHECKING:
    from typing import Iterator

#: Test tier (#1958): branches on the running interpreter's version or implementation.
__tier__ = 'ALL'

#: Seconds a :class:`TimeLimitTests` body spins waiting for the deadline before it
#: gives up and fails by name: ten times the one-second deadline those tests arm,
#: so a deadline that fires at all, its repeat included, lands well inside it.
SPIN_LIMIT = 10.0

#: Seconds a stalled :class:`TimeLimitTests` body sleeps before its ``try``: past
#: the one-second deadline, so an alarm armed as the ``with`` was entered comes due
#: in it (#1902).
STALL = 1.5

#: :func:`signal.alarm` itself, for :meth:`TimeLimitTests.spin` to reach while
#: :meth:`TimeLimitTests.held_deadline` stands in for the name.
#: ``None`` where there is no :func:`signal.alarm`, as on Windows, whose cases skip (#2102).
_ALARM = getattr(signal, 'alarm', None)


class Closeable:
    """A stand-in for a resource that records having been closed.

    Args:
        error: Exception to raise from :meth:`close`, or :data:`None` to close
            cleanly. A resource that raises on close is the half-constructed
            engine case, and is why the helper guards each call.

    """

    def __init__(self, error: 'BaseException | None' = None) -> None:
        self.error = error
        self.calls = 0

    def close(self) -> None:
        self.calls += 1
        if self.error is not None:
            raise self.error


class Extractor:
    """A stand-in exposing the two private attributes the helper reads."""

    def __init__(self, ifile: 'object' = None, exeng: 'object' = None) -> None:
        self._ifile = ifile
        self._exeng = exeng


class ClosesBothTests(unittest.TestCase):
    """The engine is closed as well as the input file."""

    def test_closes_the_input_file_and_the_engine(self) -> None:
        stream, engine = Closeable(), Closeable()

        close_extractor(Extractor(stream, engine))

        self.assertEqual(stream.calls, 1)
        # The regression this guards: closing the stream alone leaves the
        # engine's OS-level handle open for the rest of the process.
        self.assertEqual(engine.calls, 1)


class IndependenceTests(unittest.TestCase):
    """Neither resource can prevent the other from being released."""

    def test_engine_is_closed_even_when_the_stream_close_fails(self) -> None:
        stream, engine = Closeable(OSError('stream is already gone')), Closeable()

        close_extractor(Extractor(stream, engine))

        self.assertEqual(engine.calls, 1)

    def test_stream_is_closed_even_when_the_engine_close_fails(self) -> None:
        stream, engine = Closeable(), Closeable(AttributeError('_extmp'))

        close_extractor(Extractor(stream, engine))

        self.assertEqual(stream.calls, 1)


class ToleranceTests(unittest.TestCase):
    """Nothing teardown can hand the helper makes it raise.

    Each case below is reached in practice: an extractor whose ``__init__``
    failed before assigning ``_exeng``, a test double that is neither, and an
    engine whose ``close`` raises because its handle was never opened.

    """

    def test_absent_attributes_are_ignored(self) -> None:
        close_extractor(object())

    def test_none_valued_attributes_are_ignored(self) -> None:
        close_extractor(Extractor(None, None))

    def test_half_constructed_extractor_without_an_engine(self) -> None:
        stream = Closeable()

        # ``_exeng`` is assigned only once the engine has been selected, so an
        # extractor that raised before that point has no such attribute at all.
        class Partial:
            def __init__(self) -> None:
                self._ifile = stream

        close_extractor(Partial())

        self.assertEqual(stream.calls, 1)

    def test_non_callable_close_attribute_is_ignored(self) -> None:
        class NotReallyCloseable:
            close = 'not a method'

        close_extractor(Extractor(NotReallyCloseable(), NotReallyCloseable()))

    def test_both_closes_raising_is_still_swallowed(self) -> None:
        stream = Closeable(OSError('stream'))
        engine = Closeable(RuntimeError('engine'))

        close_extractor(Extractor(stream, engine))

        self.assertEqual(stream.calls, 1)
        self.assertEqual(engine.calls, 1)

    def test_a_close_lookup_that_raises_is_ignored(self) -> None:
        """Reaching ``close`` at all can fail, and that is tolerated too.

        ``close`` need not be a plain method: as a property, or resolved through
        ``__getattr__``, the *lookup* raises rather than the call. Guarding only
        the call would let that escape and mask the real failure.

        """
        class HostileLookup:
            @property
            def close(self) -> 'object':
                raise RuntimeError('lookup')

        engine = Closeable()

        close_extractor(Extractor(HostileLookup(), engine))

        # And the engine is still closed: one unreachable resource must not
        # strand the other, exactly as when the call itself raises.
        self.assertEqual(engine.calls, 1)


class PropagationTests(unittest.TestCase):
    """What the helper deliberately does *not* swallow."""

    def test_base_exception_is_not_swallowed(self) -> None:
        """A :exc:`KeyboardInterrupt` during teardown still ends the run.

        The helper catches :exc:`Exception`, not :exc:`BaseException`, so
        interrupting a suite mid-teardown is not quietly absorbed by a cleanup
        helper.

        """
        with self.assertRaises(KeyboardInterrupt):
            close_extractor(Extractor(Closeable(KeyboardInterrupt()), Closeable()))


@unittest.skipUnless(hasattr(signal, 'SIGALRM'), 'signal.alarm is unavailable, as on Windows (#2102)')
class TimeLimitTests(unittest.TestCase):
    """A deadline that arrives, and an enclosing one that survives.

    A process has one pending alarm, so arming a deadline cancels whatever was
    already scheduled. The helper reads what it displaced and puts it back; these
    pin that, because an enclosing deadline going missing is invisible until the
    run it should have bounded hangs instead.

    A deadline that has fired repeats until the ``with`` is left (#1892), since its
    first raise can be dropped before the body sees it; these pin that the repeat
    gets through and that it never outlives the block. Every body that waits for
    the deadline here gives up after :data:`SPIN_LIMIT` and fails by name, so a
    deadline that never gets through fails this test in seconds rather than
    hanging the worker until pytest-timeout's backstop ends it.

    A body that drops the first raise has to have it land inside the ``try``, or
    the finaliser, that drops it (#1902). So it runs under :meth:`held_deadline`,
    and the deadline is armed only once :meth:`spin` is called from in there.
    Armed as the ``with`` is entered, it counts down through everything before
    that ``try``, and a runner stalled there for the whole second gets the raise
    outside it. A body that only needs a raise to land somewhere in it takes the
    deadline as armed.

    """

    #: Seconds ``time_limit`` asked :func:`signal.alarm` for as it was entered under
    #: :meth:`held_deadline`, or ``0``.
    deadline = 0

    #: Seconds :meth:`held_deadline` held back and :meth:`spin` has not yet armed.
    held = 0

    @contextlib.contextmanager
    def held_deadline(self) -> 'Iterator[None]':
        """Hold the deadline's arm back for :meth:`spin`, and check it was armed there.

        Within the block, the first non-zero :func:`signal.alarm` is ``time_limit``
        arming its deadline. It is recorded in :attr:`deadline` and cancels what
        was pending, as arming does, but nothing is armed until :meth:`spin` arms
        it. Every other call reaches the alarm, so the deadline's repeats, its
        cancel and the restoring of an enclosing alarm are real.

        """
        self.deadline = self.held = 0

        def alarm(seconds: int) -> int:
            if seconds and not self.deadline:
                self.deadline = self.held = seconds
                return _ALARM(0)
            return _ALARM(seconds)

        with mock.patch.object(signal, 'alarm', alarm):
            yield
        self.assertEqual((self.deadline, self.held), (1, 0),
                         'the one-second deadline was not held back and then armed by spin')

    def spin(self, until: float) -> None:
        """Busy-wait in pure Python until :func:`time.monotonic` reaches ``until``.

        The stand-in for a hang, but a bounded one. Pure Python, so the deadline's
        signal is delivered inside it, between bytecodes. A deadline
        :meth:`held_deadline` holds is armed first, so its first raise lands in
        here, wherever the caller is.

        """
        if self.held:
            seconds, self.held = self.held, 0
            _ALARM(seconds)
        while time.monotonic() < until:
            pass

    def hang(self, until: float) -> None:
        """:meth:`spin`, then fail: the deadline should have interrupted it first."""
        self.spin(until)
        self.fail(f'time_limit did not interrupt the body within {SPIN_LIMIT:g}s')

    def setUp(self) -> None:
        # Whatever a test leaves behind, the next one starts from nothing pending
        # and from a handler this class owns rather than the helper's.
        self.handled = []  # type: list[int]
        previous = signal.signal(signal.SIGALRM, lambda signum, frame: self.handled.append(signum))
        self.addCleanup(signal.signal, signal.SIGALRM, previous)
        self.addCleanup(signal.alarm, 0)

        # A scale set for the whole run (#1058) would stretch every deadline
        # below, so each test starts unscaled and sets its own when it wants one.
        environ = mock.patch.dict(os.environ)
        environ.start()
        self.addCleanup(environ.stop)
        os.environ.pop(TIMEOUT_SCALE_ENV, None)

    def test_the_deadline_fires_on_a_body_that_overruns(self) -> None:
        """The point of the helper, pinned so the rest cannot be met by disarming."""
        with self.assertRaises(TimeoutError):
            with time_limit(1):
                self.hang(time.monotonic() + SPIN_LIMIT)

    def test_an_enclosing_alarm_is_restored(self) -> None:
        """An outer deadline keeps counting down across the ``with``.

        Without the fix, the helper cancels the pending alarm on the way out and
        never re-arms it, so an outer ``signal.alarm(30)`` reads back as ``0``
        afterwards: the enclosing deadline is gone, silently.

        """
        own_handler = signal.getsignal(signal.SIGALRM)

        signal.alarm(30)
        with time_limit(5):
            pass

        # Reading the remaining seconds cancels the alarm, which is the cleanup
        # this test wanted anyway.
        remaining = signal.alarm(0)

        self.assertGreater(remaining, 0)
        self.assertLessEqual(remaining, 30)
        self.assertIs(signal.getsignal(signal.SIGALRM), own_handler)
        self.assertEqual(self.handled, [])

    def test_an_enclosing_alarm_that_expired_in_the_body_is_re_armed(self) -> None:
        """An outer deadline overtaken by the body is honoured late, not dropped.

        The body holds the process past the moment the outer alarm was due, so it
        cannot be delivered on time. The helper re-arms it for a second rather than
        cancelling it, since cancelling is how an outer timeout goes missing
        altogether.

        """
        signal.alarm(1)
        with time_limit(5):
            time.sleep(1.2)

        remaining = signal.alarm(0)

        self.assertGreaterEqual(remaining, 1)
        self.assertEqual(self.handled, [])

    def test_nothing_is_re_armed_when_nothing_was_pending(self) -> None:
        """The common case: no enclosing deadline, nothing left behind."""
        with time_limit(5):
            pass

        self.assertEqual(signal.alarm(0), 0)

    def test_the_default_deadline_is_thirty_seconds(self) -> None:
        """Five seconds expired on a loaded CI runner over a millisecond body (#1058)."""
        with time_limit():
            # Reading the pending alarm cancels it; the helper's own cancel on the
            # way out is then a no-op.
            armed = signal.alarm(0)

        self.assertIn(armed, (29, 30))

    def test_the_environment_scales_the_armed_deadline(self) -> None:
        """:data:`TIMEOUT_SCALE_ENV` stretches what is armed, not just what is reported."""
        os.environ[TIMEOUT_SCALE_ENV] = '3'
        with time_limit(2):
            armed = signal.alarm(0)

        self.assertIn(armed, (5, 6))

    def test_the_timeout_message_names_the_scaled_deadline(self) -> None:
        """The seconds reported are the seconds that were allowed."""
        os.environ[TIMEOUT_SCALE_ENV] = '0.5'
        with self.assertRaisesRegex(TimeoutError, r'within 1s'):
            with time_limit(2):
                self.hang(time.monotonic() + SPIN_LIMIT)

    def test_a_scaled_deadline_rounds_up_to_whole_seconds(self) -> None:
        """An alarm counts whole seconds, and a deadline of zero is no deadline."""
        for raw, seconds, expected in (('', 5, 5), ('1', 30, 30), ('1.5', 5, 8),
                                       ('0.01', 5, 1), (' 2 ', 10, 20)):
            with self.subTest(scale=raw, seconds=seconds):
                os.environ[TIMEOUT_SCALE_ENV] = raw
                self.assertEqual(scale_timeout(seconds), expected)

    def test_a_malformed_scale_is_refused_before_anything_is_armed(self) -> None:
        """Ignoring it would undo a scale CI asked for; zero would disarm the guard."""
        own_handler = signal.getsignal(signal.SIGALRM)
        for raw in ('0', '-1', 'nan', 'inf', 'fast'):
            with self.subTest(scale=raw):
                os.environ[TIMEOUT_SCALE_ENV] = raw
                with self.assertRaisesRegex(ValueError, TIMEOUT_SCALE_ENV):
                    with time_limit(5):
                        self.fail('the body ran under a malformed scale')

                self.assertIs(signal.getsignal(signal.SIGALRM), own_handler)
                self.assertEqual(signal.alarm(0), 0)

    def test_an_oversized_scale_is_refused_and_leaks_no_handler(self) -> None:
        """A scale past a day is refused, not handed to ``signal.alarm``.

        Without the refusal, ``1e9`` reaches :func:`signal.alarm` as an int past
        its C ``int``, which raises :exc:`OverflowError` after the helper's handler
        is installed and before anything would restore it, so the handler leaks
        into every test that runs afterwards. ``1e308`` overflows the float
        product itself.

        """
        own_handler = signal.getsignal(signal.SIGALRM)
        self.assertEqual(scale_timeout(MAX_TIMEOUT), MAX_TIMEOUT)
        for raw in ('1e9', '1e308', '2881'):
            with self.subTest(scale=raw):
                os.environ[TIMEOUT_SCALE_ENV] = raw
                with self.assertRaisesRegex(ValueError, 'ceiling'):
                    with time_limit(30):
                        self.fail('the body ran under an oversized scale')

                self.assertIs(signal.getsignal(signal.SIGALRM), own_handler)
                self.assertEqual(signal.alarm(0), 0)

    def test_a_failure_while_arming_restores_the_handler_and_the_enclosing_alarm(self) -> None:
        """Whatever ``signal.alarm`` raises, the handler and an outer deadline survive."""
        own_handler = signal.getsignal(signal.SIGALRM)
        real_alarm = signal.alarm

        def alarm(seconds: int) -> int:
            if seconds == 7:
                raise OverflowError('arming failed')
            return real_alarm(seconds)

        real_alarm(30)
        with mock.patch.object(signal, 'alarm', side_effect=alarm):
            with self.assertRaises(OverflowError):
                with time_limit(7):
                    self.fail('the body ran without a deadline')

        self.assertIs(signal.getsignal(signal.SIGALRM), own_handler)
        self.assertIn(real_alarm(0), range(28, 31))

    def assert_nothing_left_behind(self, own_handler: 'object') -> None:
        """No alarm pending, this class's handler back, and nothing delivered to it."""
        self.assertIs(signal.getsignal(signal.SIGALRM), own_handler)
        self.assertEqual(signal.alarm(0), 0)
        self.assertEqual(self.handled, [])

    def test_each_raise_re_arms_the_alarm_for_one_second(self) -> None:
        """The handler re-arms before it raises, so a dropped raise has a successor."""
        with time_limit(5):
            expire = signal.getsignal(signal.SIGALRM)
            with self.assertRaisesRegex(TimeoutError, r'within 5s'):
                expire(signal.SIGALRM, None)
            self.assertEqual(signal.alarm(0), 1)

    @unittest.skipUnless(sys.implementation.name == 'cpython',
                         'needs a finaliser run on the last reference, and sys.unraisablehook')
    def test_a_raise_a_finaliser_drops_is_raised_again(self) -> None:
        """#1892: the first raise lands in a finaliser and is lost; the repeat is not.

        A finaliser cannot raise: what escapes one goes to
        :func:`sys.unraisablehook` and the code that dropped the last reference
        carries on. So the body below outlives its deadline unless the deadline
        tries again.

        """
        own_handler = signal.getsignal(signal.SIGALRM)
        end = time.monotonic() + SPIN_LIMIT
        dropped = []  # type: list[type]
        spin = self.spin

        class Finalised:  # pylint: disable=too-few-public-methods
            """Holds the body in its finaliser until the deadline lands there."""

            def __del__(self) -> None:
                spin(end)

        with mock.patch.object(sys, 'unraisablehook',
                               lambda unraisable: dropped.append(unraisable.exc_type)), \
                self.held_deadline():
            with self.assertRaisesRegex(TimeoutError, r'within 1s'):
                with time_limit(1):
                    held = Finalised()
                    del held
                    self.hang(end)

        self.assertEqual(dropped, [TimeoutError])
        self.assert_nothing_left_behind(own_handler)

    def test_a_raise_an_except_oserror_drops_is_raised_again(self) -> None:
        """#1892: :exc:`TimeoutError` is an :exc:`OSError`, so a handler for one drops it.

        :meth:`pcapkit.foundation.extraction.Extractor.__del__` guards its close
        with exactly that clause, so the first raise is caught there and the body
        carries on, as it does below.

        """
        own_handler = signal.getsignal(signal.SIGALRM)
        end = time.monotonic() + SPIN_LIMIT
        dropped = []  # type: list[type]

        with self.held_deadline(), self.assertRaisesRegex(TimeoutError, r'within 1s'):
            with time_limit(1):
                try:
                    self.hang(end)
                except OSError as exc:
                    dropped.append(type(exc))
                self.hang(end)

        self.assertEqual(dropped, [TimeoutError])
        self.assert_nothing_left_behind(own_handler)

    def test_a_stall_before_the_try_still_leaves_a_raise_to_drop(self) -> None:
        """#1902: a runner stalled past the deadline before the body's ``try`` changes nothing.

        Armed as the ``with`` is entered, the deadline would come due in the
        stall, before the ``try`` meant to drop its first raise, and that raise
        would go straight through with none dropped. :meth:`held_deadline` arms
        it from :meth:`spin` instead, inside the ``try``.

        """
        own_handler = signal.getsignal(signal.SIGALRM)
        dropped = []  # type: list[type]

        with self.held_deadline(), self.assertRaisesRegex(TimeoutError, r'within 1s'):
            with time_limit(1):
                time.sleep(STALL)
                end = time.monotonic() + SPIN_LIMIT
                try:
                    self.hang(end)
                except OSError as exc:
                    dropped.append(type(exc))
                self.hang(end)

        self.assertEqual(dropped, [TimeoutError])
        self.assert_nothing_left_behind(own_handler)

    def test_the_repeat_never_outlives_the_block(self) -> None:
        """Left normally, by timeout, or by another exception, nothing stays armed.

        Each exit is taken while a repeat is pending: the first raise is caught in
        the body, as a dropped one would be, so the alarm the handler re-armed is
        still due when the ``with`` is left.

        """
        own_handler = signal.getsignal(signal.SIGALRM)
        for how, expected in (('normally', None), ('by timeout', TimeoutError),
                              ('by another exception', LookupError)):
            with self.subTest(exit=how):
                end = time.monotonic() + SPIN_LIMIT
                raised = None
                with self.held_deadline():
                    try:
                        with time_limit(1):
                            with contextlib.suppress(TimeoutError):
                                self.hang(end)
                            if expected is TimeoutError:
                                self.hang(end)
                            elif expected is LookupError:
                                raise LookupError(how)
                    except (TimeoutError, LookupError) as exc:
                        raised = type(exc)

                self.assertIs(raised, expected)
                self.assert_nothing_left_behind(own_handler)

    @unittest.skipIf(sys.implementation.name == 'graalpy',
                     "GraalPy's signal dispatcher thread picks the handler after os.kill returns, "
                     'so the signal can reach the handler restored after the block (#4522, #2084)')
    def test_a_repeat_due_as_the_block_is_left_does_nothing(self) -> None:
        """A deadline landing while the way out runs neither raises nor re-arms.

        The signal is sent from inside the cancel, while ``time_limit``'s own
        handler is still installed: the point a repeat already due would land.
        Raised there, it would escape the ``with`` and leave that handler and a
        fresh repeat behind it.

        That needs the signal delivered before the handler is put back, as CPython
        and PyPy deliver it. GraalPy picks the handler later, on its VM's
        dispatcher thread, so the signal can reach this class's handler once it is
        back (#4522).

        """
        own_handler = signal.getsignal(signal.SIGALRM)
        real_alarm = signal.alarm
        sent = []  # type: list[int]

        def alarm(seconds: int) -> int:
            if seconds == 0:
                sent.append(signal.SIGALRM)
                os.kill(os.getpid(), signal.SIGALRM)
            return real_alarm(seconds)

        with mock.patch.object(signal, 'alarm', side_effect=alarm):
            with time_limit(5):
                pass

        self.assertEqual(sent, [signal.SIGALRM])
        self.assert_nothing_left_behind(own_handler)

    @unittest.skipUnless(hasattr(signal, 'pthread_sigmask'),
                         'signal.pthread_sigmask is unavailable')
    def test_a_repeat_still_pending_as_the_block_is_left_is_discarded(self) -> None:
        """A deadline fired but not yet delivered by the way out is never delivered.

        GraalPy delivers a signal asynchronously, so one that fired just before the
        cancel can still be pending once the previous handler is back -- under
        pytest that is ``SIG_DFL``, and it ends the worker (#2084). Blocking the
        signal stands in for that delay here: it is sent from inside the cancel and
        stays pending until the ``with`` has been left, and this class's handler
        must not then receive it.

        """
        own_handler = signal.getsignal(signal.SIGALRM)
        real_alarm = signal.alarm
        sent = []  # type: list[int]

        def alarm(seconds: int) -> int:
            if seconds == 0 and not sent:
                sent.append(signal.SIGALRM)
                signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGALRM})
                signal.pthread_kill(threading.get_ident(), signal.SIGALRM)
            return real_alarm(seconds)

        try:
            with mock.patch.object(signal, 'alarm', side_effect=alarm):
                with time_limit(5):
                    pass
        finally:
            # Unblocked, a signal still pending is delivered before this returns.
            signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGALRM})

        self.assertEqual(sent, [signal.SIGALRM])
        self.assert_nothing_left_behind(own_handler)

    def test_an_enclosing_alarm_survives_a_deadline_that_repeated(self) -> None:
        """An outer deadline comes back, less the body's seconds, after a repeat."""
        own_handler = signal.getsignal(signal.SIGALRM)
        end = time.monotonic() + SPIN_LIMIT

        signal.alarm(30)
        with self.held_deadline(), self.assertRaisesRegex(TimeoutError, r'within 1s'):
            with time_limit(1):
                with contextlib.suppress(TimeoutError):
                    self.hang(end)
                self.hang(end)

        # The body ran for the deadline and its repeat at least, and for less than
        # :data:`SPIN_LIMIT`, or it would have failed rather than timed out.
        self.assertIn(signal.alarm(0), range(30 - int(SPIN_LIMIT), 29))
        self.assertIs(signal.getsignal(signal.SIGALRM), own_handler)
        self.assertEqual(self.handled, [])


class SnapshotRestoreTests(unittest.TestCase):
    """:func:`~tests._support.restore_modules` is an exact inverse.

    Three ways a test can leave the table different, and the restore has to undo
    all three: a name it added, a name it dropped, and a name it rebound to
    something else. The third is the one issue #660 turned on -- a stand-in bound
    over ``pcapkit.protocols.protocol`` is a rebind, and a restore that only
    removed additions would leave it in place.

    Every name used here is under ``pcapkit.`` so the helpers match it,
    and every one is removed again on teardown whatever the assertions do.

    """

    ADDED = 'pcapkit.__support_probe_added'
    REBOUND = 'pcapkit.__support_probe_rebound'
    DROPPED = 'pcapkit.__support_probe_dropped'

    def setUp(self) -> None:
        self.addCleanup(self._forget_probes)
        self.original = types.ModuleType(self.REBOUND)
        self.dropped = types.ModuleType(self.DROPPED)
        sys.modules[self.REBOUND] = self.original
        sys.modules[self.DROPPED] = self.dropped

    def _forget_probes(self) -> None:
        for name in (self.ADDED, self.REBOUND, self.DROPPED):
            sys.modules.pop(name, None)

    def test_restore_undoes_an_addition_a_drop_and_a_rebind(self) -> None:
        snapshot = snapshot_modules(['pcapkit'])

        sys.modules[self.ADDED] = types.ModuleType(self.ADDED)
        sys.modules[self.REBOUND] = types.ModuleType(self.REBOUND)
        del sys.modules[self.DROPPED]

        restore_modules(snapshot, ['pcapkit'])

        self.assertNotIn(self.ADDED, sys.modules)
        self.assertIs(sys.modules[self.REBOUND], self.original)
        self.assertIs(sys.modules[self.DROPPED], self.dropped)

    def test_the_snapshot_is_the_whole_pcapkit_region_and_nothing_else(self) -> None:
        snapshot = snapshot_modules(['pcapkit'])

        self.assertIn(self.REBOUND, snapshot)
        self.assertTrue(all(name == 'pcapkit' or name.startswith('pcapkit.')
                            for name in snapshot),
                        'snapshot_modules captured a name outside the prefixes it was given')
        # A prefix match is on dotted components, not on the string: a
        # differently-named top-level package that merely starts with the same
        # letters is a different package and must not be swept up.
        sibling = 'pcapkit_not_ours'
        sys.modules[sibling] = types.ModuleType(sibling)
        self.addCleanup(sys.modules.pop, sibling, None)

        self.assertNotIn(sibling, snapshot_modules(['pcapkit']))

        restore_modules(snapshot_modules(['pcapkit']), ['pcapkit'])
        self.assertIn(sibling, sys.modules)


class ParentAttributeRestoreTests(unittest.TestCase):
    """:func:`~tests._support.restore_modules` puts a sub-package prefix back on its parent.

    Importing ``parent.child`` binds ``child`` on ``parent`` as well as in
    :data:`sys.modules`. When only ``parent.child`` is isolated, ``parent`` stays
    imported, so restoring the table alone left ``parent.child`` on the generation
    imported inside the region, and ``import parent.child as m`` then returned it
    (#2646). A synthetic parent keeps this independent of what :mod:`pcapkit` holds.

    """

    PARENT = '_support_probe_parent'
    CHILD = '_support_probe_parent.child'

    def setUp(self) -> None:
        self.addCleanup(self._forget_probes)
        self.parent = types.ModuleType(self.PARENT)
        self.original = types.ModuleType(self.CHILD)
        sys.modules[self.PARENT] = self.parent
        sys.modules[self.CHILD] = self.original
        self.parent.child = self.original

    def _forget_probes(self) -> None:
        for name in (self.CHILD, self.PARENT):
            sys.modules.pop(name, None)

    def _reimport_in_the_region(self) -> None:
        """Bind another generation of the child, as an import inside the region does."""
        generation = types.ModuleType(self.CHILD)
        sys.modules[self.CHILD] = generation
        self.parent.child = generation

    def test_a_rebound_child_is_bound_to_its_original_again(self) -> None:
        snapshot = snapshot_modules([self.CHILD])
        self._reimport_in_the_region()

        restore_modules(snapshot, [self.CHILD])

        self.assertIs(sys.modules[self.CHILD], self.original)
        self.assertIs(self.parent.child, self.original)

    def test_a_child_absent_before_is_not_left_on_its_parent(self) -> None:
        del sys.modules[self.CHILD]
        del self.parent.child
        snapshot = snapshot_modules([self.CHILD])
        self._reimport_in_the_region()

        restore_modules(snapshot, [self.CHILD])

        self.assertNotIn(self.CHILD, sys.modules)
        self.assertFalse(hasattr(self.parent, 'child'))

    def test_a_name_the_parent_defines_for_itself_is_left_alone(self) -> None:
        snapshot = snapshot_modules([self.CHILD])
        self._reimport_in_the_region()
        own = self.parent.child = object()

        restore_modules(snapshot, [self.CHILD])

        self.assertIs(self.parent.child, own)


@unittest.skipUnless(hasattr(typing, '_cleanups'), 'this typing lists no cache clears')
class TypingCachesReleasedTests(unittest.TestCase):
    """A purge and a restore let go of the classes :mod:`typing` has subscribed.

    :mod:`typing` caches an alias such as ``Optional[C]``, so without a clear a
    purged generation of :mod:`pcapkit` stays reachable through any cached alias
    naming one of its classes, and the live generations grow from module to module
    of a plain-unittest leg (#2750). A throwaway class stands in for one, and the
    prefix matches nothing, so no real module is purged.

    """

    PREFIX = 'pcapkit.__support_probe_typing'

    def _subscribe(self) -> 'weakref.ref[type]':
        """A weak reference to a class that only :mod:`typing`'s cache holds."""
        probe = type('Probe', (), {})
        alias = typing.Optional[probe]
        del alias
        ref = weakref.ref(probe)
        del probe
        gc.collect()
        self.assertIsNotNone(ref(), 'typing did not cache the alias, so this case proves nothing')
        return ref

    def test_a_purge_releases_a_subscribed_class(self) -> None:
        ref = self._subscribe()

        purge_modules([self.PREFIX])
        gc.collect()

        self.assertIsNone(ref())

    def test_a_restore_releases_a_subscribed_class(self) -> None:
        ref = self._subscribe()

        restore_modules(snapshot_modules([self.PREFIX]), [self.PREFIX])
        gc.collect()

        self.assertIsNone(ref())


class StandInsDoNotOutliveTheirTestTests(unittest.TestCase):
    """A test that installs a stand-in leaves :data:`sys.modules` as it found it.

    The regression test for issue #660, and written the way it is on purpose.
    The real polluting test case is *run* here, through
    :class:`unittest.TestResult`, exactly as a runner would run it -- so what is
    measured is the test case's own isolation and nothing else. Going through
    :mod:`pytest` instead would prove nothing about it, because
    :func:`tests.conftest.restore_module_table` would clean up after it either
    way and the assertion would pass whether or not the test case had been
    fixed.

    Without the fix this fails on any ordering, on the fake ``ProtocolBase`` and
    the stub ``pcapkit`` that ``ProtoChainTests.setUp`` leaves behind.

    """

    def setUp(self) -> None:
        # This test case re-imports pcapkit into a table it then compares, so it
        # gets the same isolation it is asserting about.
        isolate_modules(self)

    def _run_and_diff(self, case: 'unittest.TestCase') -> 'unittest.TestResult':
        """Run ``case`` and assert it changed no ``pcapkit.*`` binding."""
        before = snapshot_modules(['pcapkit'])

        result = unittest.TestResult()
        case.run(result)

        after = snapshot_modules(['pcapkit'])

        _assert_module_table_unchanged(self, before, after)
        return result

    def test_protochain_leaves_no_fake_protocol_module_behind(self) -> None:
        from tests.corekit.test_protochain import ProtoChainTests

        case = ProtoChainTests(sorted(_method_names(ProtoChainTests))[0])

        result = self._run_and_diff(case)

        # Asserted after the isolation check, so a genuine failure in that test
        # case is reported as its own failure rather than as a leak here.
        self.assertEqual((len(result.failures), len(result.errors)), (0, 0),
                         f'the borrowed test case did not pass: '
                         f'{result.failures or result.errors}')

    def test_the_real_protocol_base_still_subscripts_afterwards(self) -> None:
        """The failure mode itself, rather than the table it came from.

        The :class:`Frame` class statement in
        :mod:`pcapkit.protocols.misc.pcap.frame.protocol` is what raised
        ``TypeError: type 'ProtocolBase' is not subscriptable``, so importing it
        after the polluting test case has run is the most direct statement of
        what #660 was.

        """
        from tests.corekit.test_protochain import ProtoChainTests

        case = ProtoChainTests(sorted(_method_names(ProtoChainTests))[0])
        case.run(unittest.TestResult())

        frame = importlib.import_module('pcapkit.protocols.misc.pcap.frame.protocol')
        protocol = importlib.import_module('pcapkit.protocols.protocol')

        self.assertTrue(hasattr(frame, 'Frame'))
        self.assertIsNotNone(getattr(protocol.ProtocolBase, '__class_getitem__', None),
                             'pcapkit.protocols.protocol.ProtocolBase is not the real '
                             'generic class -- a stand-in is still bound over it (#660)')

    def test_installing_a_stand_in_without_isolation_is_refused(self) -> None:
        """The other half: the mistake cannot be made quietly again.

        A future test file that calls the installer without arranging its removal
        gets a :exc:`RuntimeError` naming the fix, in its own ``setUp``, instead
        of a green run that breaks a different directory.

        """
        class Unisolated(unittest.TestCase):
            def runTest(self) -> None:
                pass

        with self.assertRaises(RuntimeError) as caught:
            install_fake_protocol_module(Unisolated())

        self.assertIn('isolate_modules', str(caught.exception))


class LoadedModulesDoNotOutliveTheirTestTests(unittest.TestCase):
    """A test that *loads* modules leaves :data:`sys.modules` as it found it.

    The regression test for issue #674, and the sibling of
    :class:`StandInsDoNotOutliveTheirTestTests` above: the same shape over a
    different helper. :func:`~tests._support.load_module` writes to
    :data:`sys.modules` twice over -- the module it was asked for, and a bare stub
    package for each parent of that module's dotted name, via
    :func:`~tests._support.ensure_package` -- and without the fix neither write is
    taken back off again.

    What that cost: ``pcapkit``, ``pcapkit.corekit`` and ``pcapkit.utilities``
    stayed bound to stubs carrying nothing but a ``__path__``, so the next test to
    walk ``pcapkit.__all__`` found no exports and reported the library as
    declaring none. Measured on ``b34f132f6``, where each module passes alone::

        $ python -m unittest tests.corekit.test_multidict tests.project.test_public_api
        FAILED (failures=3)

    Run through :class:`unittest.TestResult` rather than :mod:`pytest`, for the
    reason the sibling class gives and with more force here:
    :func:`tests.conftest.restore_module_table` repairs the region after every
    test, so under :mod:`pytest` these assertions pass whether or not the helper
    was ever fixed. That guard (#662) is why the two-file :mod:`pytest` repro
    quoted in #674 passes under :mod:`pytest`, and it is not a substitute
    for the helper putting its own writes back -- the stdlib runner reads no
    ``conftest.py`` at all, and a suite-wide net that hides a helper's bug also
    hides the next one.

    The polluting cases are *borrowed* rather than written here, so what is pinned
    is the behaviour of call sites the suite has. Every one of them
    leaks without the fix, and none of them looks wrong.

    """

    #: Borrowed test cases, as ``module`` / ``class`` pairs. The ``corekit``
    #: multidict and io cases and the exceptions/warnings case reach the loaders
    #: through :func:`~tests._support.bootstrap_core_modules`; the
    #: ``test_module`` and ``test_compat`` cases call
    #: :func:`~tests._support.load_module` on its own. Both routes install stubs,
    #: so both are pinned -- a fix to the former alone would leave
    #: :mod:`tests.utilities.test_compat` leaking.
    BORROWED = (
        ('tests.corekit.test_multidict', 'MultiDictTests'),
        ('tests.corekit.test_io', 'SeekableReaderTests'),
        ('tests.utilities.test_exceptions_warnings', 'ExceptionsWarningsTests'),
        ('tests.corekit.test_module', 'ModuleDescriptorTests'),
        ('tests.utilities.test_compat', 'CompatTests'),
    )

    def setUp(self) -> None:
        # This test case compares a table it also re-imports pcapkit into, so it
        # gets the same isolation it is asserting about.
        isolate_modules(self)

    def test_borrowed_loaders_leave_the_module_table_as_they_found_it(self) -> None:
        """Every borrowed case, one subtest each, so one leak names itself."""
        for module_name, class_name in self.BORROWED:
            with self.subTest(case=f'{module_name}.{class_name}'):
                case_class = getattr(importlib.import_module(module_name), class_name)
                # One method is enough and is deliberately the first by name:
                # every one of these classes does its loading in ``setUp``, so the
                # body of the method chosen is beside the point, and running all of
                # them would drag in whatever else they happen to exercise.
                case = case_class(sorted(_method_names(case_class))[0])

                before = snapshot_modules(['pcapkit'])
                result = unittest.TestResult()
                case.run(result)
                after = snapshot_modules(['pcapkit'])

                _assert_module_table_unchanged(self, before, after)

                # Asserted after the leak check, so a genuine failure in the
                # borrowed case is reported as its own failure rather than as a
                # leak here.
                self.assertEqual((len(result.failures), len(result.errors)), (0, 0),
                                 f'the borrowed test case did not pass: '
                                 f'{result.failures or result.errors}')

    def test_the_stub_packages_are_absent_again_afterwards(self) -> None:
        """The failure mode itself, rather than the table it came from.

        The three names in question did not exist before the test ran, so
        ``assertNotIn`` is the whole assertion -- and it is the one a restore
        written as ``sys.modules.update(snapshot)`` would pass the other two
        directions of while still failing this one.

        """
        # Defined here rather than at module scope so that neither runner collects
        # it as a test of its own: :mod:`pytest` instantiates every
        # ``unittest.TestCase`` subclass it finds in a module, underscore or not.
        saw_stubs = []  # type: list[bool]

        class Bootstrapping(unittest.TestCase):
            def runTest(self) -> None:
                purge_modules(['pcapkit'])
                bootstrap_core_modules()
                # Recorded rather than asserted, so that the *absence* assertions
                # below cannot pass by the stubs never having been bound at all.
                saw_stubs.append(all(name in sys.modules for name in
                                     ('pcapkit', 'pcapkit.corekit', 'pcapkit.utilities')))

        result = unittest.TestResult()
        Bootstrapping().run(result)

        self.assertEqual((len(result.failures), len(result.errors)), (0, 0),
                         f'the probe did not pass: {result.failures or result.errors}')
        self.assertEqual(saw_stubs, [True],
                         'the probe never saw the stub packages it was meant to install, '
                         'so its teardown had nothing to put back and this proves nothing')
        for name in ('pcapkit', 'pcapkit.corekit', 'pcapkit.utilities'):
            with self.subTest(name=name):
                self.assertNotIn(
                    name, sys.modules,
                    f'{name} did not exist before the probe ran and must not exist '
                    f'after it; a bare stub left here is #674')


class ArrangedRestoreTests(unittest.TestCase):
    """The guards and the bookkeeping around :func:`~tests._support.restore_modules_after`.

    What has to hold for the #674 fix to be more than a patch on the call
    sites it touched: the snapshot kept is the earliest one, the test found on the
    stack is the running one rather than any object that happens to be called
    ``self``, a loader that cannot find a test to restore for refuses rather than
    proceeding, and :func:`~tests._support.ensure_package` refuses to bind a stub
    for a test that has arranged nothing.

    """

    PROBE = 'pcapkit.__support_probe_arranged'

    def setUp(self) -> None:
        isolate_modules(self)
        self.addCleanup(sys.modules.pop, self.PROBE, None)

    def test_the_first_snapshot_is_the_one_kept(self) -> None:
        """Repeated calls register one restore, to the table before any load.

        :func:`~tests._support.bootstrap_core_modules` announces itself and then
        makes a run of :func:`~tests._support.load_module` calls, each of which
        announces itself too. Re-snapshotting on the later calls would capture a
        table that already held the earlier loads, and restoring to *that* would
        leave them bound -- which is #674 with more steps.

        """
        probe = _bare_case()

        restore_modules_after(probe)
        sys.modules[self.PROBE] = types.ModuleType(self.PROBE)
        restore_modules_after(probe)

        probe.doCleanups()

        self.assertNotIn(self.PROBE, sys.modules,
                         'the second call re-snapshotted, so the restore put back a '
                         'module that was added after the first snapshot was taken')

    def test_a_loader_with_no_test_case_on_the_stack_is_refused(self) -> None:
        """A loader that cannot find a test to restore for raises, not loads.

        Called on a fresh thread on purpose: the helper finds the nearest
        :class:`~unittest.TestCase` on the stack, and *this* method's frame has
        one, so a call made here would legitimately find it and succeed. A new
        thread is the cheapest stack with no test on it, and it stands in for the
        real cases -- a ``setUpClass``, or a module-level call.

        """
        outcome = []  # type: list[BaseException | None]

        def attempt() -> None:
            try:
                bootstrap_core_modules()
            except BaseException as exc:  # pylint: disable=broad-except
                outcome.append(exc)
            else:
                outcome.append(None)

        thread = threading.Thread(target=attempt)
        thread.start()
        thread.join()

        self.assertEqual(len(outcome), 1)
        self.assertIsInstance(
            outcome[0], RuntimeError,
            'bootstrap_core_modules() found no test to restore for and loaded the '
            'modules anyway; the stubs it installed have nothing to take them off')
        self.assertIn('#674', str(outcome[0]))
        self.assertIn('test=self', str(outcome[0]),
                      'the error has to name the way out, or the next author has to '
                      'read tests/_support.py to find it')

    def test_an_idle_test_case_in_a_local_named_self_is_not_used(self) -> None:
        """A local called ``self`` is not proof that the frame is a method call.

        A *free function* taking a parameter it happens to name ``self`` presents
        the same frame as a method does. Handed some other, already-finished
        :class:`~unittest.TestCase`, it would win the walk on the name alone --
        and a cleanup registered on a test that has already finished is never run,
        so the stubs outlive the test exactly as in #674 but with no error to show
        for it. Measured without the :func:`~tests._support._is_running_test`
        check: names left bound, silently.

        Contrived, and deliberately so: no call site in the suite looks like this,
        which is the point. The heuristic has to be sound for the call sites
        nobody has written yet, since a wrong answer here is silent by
        construction.

        """
        class Stranger(unittest.TestCase):
            def runTest(self) -> None:  # pragma: no cover  # only ever run once, below
                pass

        stranger = Stranger()
        # Run and finish it, so it is a genuinely idle instance rather than one
        # that has merely never started.
        stranger.run(unittest.TestResult())

        # The unused ``self`` is the whole point: it is what puts a TestCase in a
        # frame local of that name without the frame being a method call.
        def free_function(self: 'unittest.TestCase') -> 'dict[str, object]':  # pylint: disable=unused-argument
            """Not a method, whatever the parameter is called."""
            return bootstrap_core_modules()

        class Victim(unittest.TestCase):
            def runTest(self) -> None:
                free_function(stranger)

        before = snapshot_modules(['pcapkit'])
        result = unittest.TestResult()
        Victim().run(result)
        after = snapshot_modules(['pcapkit'])

        self.assertEqual((len(result.failures), len(result.errors)), (0, 0),
                         f'the probe did not pass: {result.failures or result.errors}')
        _assert_module_table_unchanged(self, before, after)
        self.assertFalse(
            getattr(stranger, '_cleanups', None),
            'the restore was registered on the finished test case the free function '
            'was handed, where nothing will ever run it')

    def test_binding_a_stub_without_an_arranged_restore_is_refused(self) -> None:
        """The other half: the mistake cannot be made quietly again.

        Mirrors
        :meth:`StandInsDoNotOutliveTheirTestTests.test_installing_a_stand_in_without_isolation_is_refused`
        for the stub packages. Run as a borrowed case rather than called directly,
        because the guard reads the *running* test's bookkeeping and this method's
        own test is isolated -- calling it from here would satisfy the guard and
        assert nothing.

        """
        class UnarrangedStub(unittest.TestCase):
            def runTest(self) -> None:
                # The path is never read -- ``ensure_package`` only stores
                # ``str(path)`` on the stub's ``__path__`` -- and the guard fires
                # before the stub is built at all.
                ensure_package('pcapkit.__support_probe_unarranged',
                               pathlib.Path('/nonexistent'))

        result = unittest.TestResult()
        UnarrangedStub().run(result)

        self.assertEqual(len(result.errors), 1,
                         'ensure_package() bound a bare stub over a real pcapkit name '
                         'for a test that had arranged nothing to put sys.modules back')
        self.assertIn('RuntimeError', result.errors[0][1])
        self.assertIn('restore_modules_after', result.errors[0][1],
                      'the error has to name the helper that fixes it')


def _bare_case() -> 'unittest.TestCase':
    """A :class:`~unittest.TestCase` instance that is not being run.

    Somewhere for :meth:`~unittest.TestCase.addCleanup` to put a cleanup that the
    caller then runs itself with :meth:`~unittest.TestCase.doCleanups`.

    """
    class Bare(unittest.TestCase):
        def runTest(self) -> None:  # pragma: no cover  # never run
            pass

    return Bare()


def _assert_module_table_unchanged(test: 'unittest.TestCase',
                                   before: 'dict[str, types.ModuleType]',
                                   after: 'dict[str, types.ModuleType]') -> None:
    """Assert ``after`` is the ``pcapkit`` region ``before`` was, exactly.

    All three directions, because a restore that gets two of them right is still
    a leak, and the two issues this guards turned on different ones:

    * a name that was **added** has to be gone again. Absence is the direction a
      ``dict.update`` of the snapshot silently gets wrong, and it is the whole of
      issue #674 -- ``pcapkit`` did not exist before the test ran and was a bare
      stub package carrying nothing but a ``__path__`` after it;
    * a name that was **dropped** has to be back;
    * a name that was **rebound** has to point at the object it pointed at
      before, which is the direction issue #660 turned on.

    Args:
        test: The test to report through, for its assertion methods.
        before: Snapshot taken before the borrowed test case ran.
        after: Snapshot taken after it finished *and its cleanups had run* --
            :meth:`unittest.TestCase.run` does both, which is what makes the
            comparison a statement about the case's teardown rather than about
            its body.

    """
    test.assertEqual(
        sorted(set(after) - set(before)), [],
        'the test left new pcapkit entries in sys.modules; whatever imports '
        'pcapkit next inherits them -- a bare stub package here is #674, a '
        'stand-in module is #660')
    test.assertEqual(
        sorted(set(before) - set(after)), [],
        'the test dropped pcapkit entries from sys.modules and did not put them back')
    test.assertEqual(
        sorted(name for name in before if before[name] is not after.get(name)), [],
        'the test rebound a pcapkit name to a different module object and left it '
        'rebound; a non-generic ProtocolBase stand-in left this way makes every '
        'later `class X(Protocol[...])` raise TypeError (#660)')


def _method_names(case_class: type) -> 'list[str]':
    """Test-method names on ``case_class``, however many it happens to have.

    Read off the class rather than hard-coded, so that renaming or adding a test
    in the borrowed module does not break this one.

    """
    return [name for name in dir(case_class)
            if name.startswith('test') and callable(getattr(case_class, name))]


class LoadSourceTests(unittest.TestCase):
    """:func:`~tests._support.load_source`, which the generator and ``util/`` tests load scripts with.

    The probe script records, as it runs, its ``__name__`` and what :data:`sys.modules`
    binds under it.

    """

    #: The module name every case loads the probe under.
    NAME = '_pcapkit_load_source_probe'

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory(prefix='pcapkit-load-source-')
        self.addCleanup(temp.cleanup)
        self.script = pathlib.Path(temp.name) / 'probe.py'
        self.script.write_text('import sys\nNAME = __name__\nBOUND = sys.modules.get(__name__)\n',
                               encoding='utf-8')
        self.addCleanup(sys.modules.pop, self.NAME, None)

    def test_register_binds_the_module_before_it_runs(self) -> None:
        module = load_source(self.script, self.NAME, register=True)
        self.assertIs(sys.modules.get(self.NAME), module)
        self.assertIs(module.BOUND, module)

    def test_without_register_sys_modules_is_left_alone(self) -> None:
        module = load_source(self.script, self.NAME)
        self.assertNotIn(self.NAME, sys.modules)
        self.assertIsNone(module.BOUND)

    def test_each_call_runs_the_script_into_a_fresh_module(self) -> None:
        for register in (False, True):
            with self.subTest(register=register):
                first = load_source(self.script, self.NAME, register=register)
                first.MARK = True
                second = load_source(self.script, self.NAME, register=register)
                self.assertIsNot(first, second)
                self.assertFalse(hasattr(second, 'MARK'))
                if register:
                    self.assertIs(sys.modules.get(self.NAME), second)

    def test_the_script_runs_under_the_name_and_path_given(self) -> None:
        module = load_source(self.script, self.NAME)
        self.assertEqual((module.__name__, module.NAME), (self.NAME, self.NAME))
        self.assertEqual(pathlib.Path(module.__file__), self.script)

    def test_a_missing_script_raises(self) -> None:
        with self.assertRaises(FileNotFoundError):
            load_source(self.script.with_name('missing.py'), self.NAME)

    def test_the_pin_rule_follows_a_call_by_its_name(self) -> None:
        """#1954: the script a project pin passes counts towards whether it varies."""
        self.assertIn('load_source', _tiers._RUNNING_CALLS,
                      "project-pin reach depends on tests._tiers following 'load_source'")
        probe = self.script.with_name('test_probe.py')
        probe.write_text('from tests._support import load_source\n'
                         'def load(name):\n    return load_source(f"util/{name}.py", name)\n',
                         encoding='utf-8')
        self.assertTrue(_tiers.varies_by_interpreter(probe),
                        'a computed script name passed to load_source must count as importing pcapkit')


class TSharkCrashException(Exception):
    """A stand-in for pyshark's, which :func:`~tests._support.retry_reaped_tshark` matches by name."""


#: The pid every stand-in crash names.
CRASHED_PID = 4242


def crash(pid: int = CRASHED_PID) -> TSharkCrashException:
    """The error pyshark 0.6 raises for a tshark reported to have exited with ``255``."""
    return TSharkCrashException(f'TShark (pid {pid}) seems to have crashed (retcode: 255).')


def lose(pid: int = CRASHED_PID) -> None:
    """Log what ``SafeChildWatcher`` logs for a child something else reaped first."""
    logging.getLogger('asyncio').warning(
        'Unknown child process pid %d, will report returncode 255', pid)


class LostCapture:
    """A stand-in pyshark capture whose close raises for a tshark asyncio lost."""

    def __init__(self) -> None:
        self._running_processes = {object()}

    def close(self) -> None:
        lose()
        raise crash()


#: A child interpreter that loses a real exit status to a competing ``waitpid``,
#: under the ``SafeChildWatcher`` pyshark 0.6 installs, and then reruns clean.
#: ``argv[1]`` is the checkout. It prints the result and the warnings raised.
LOST_STATUS_CHILD = '''\
import asyncio, os, sys, warnings
sys.path.insert(0, sys.argv[1])
from tests._support import retry_reaped_tshark

class TSharkCrashException(Exception):
    pass

warnings.simplefilter('ignore', DeprecationWarning)
loop = asyncio.new_event_loop()
asyncio.set_event_loop(loop)
asyncio.set_child_watcher(asyncio.SafeChildWatcher())
asyncio.get_child_watcher().attach_loop(loop)
reapers = [os.waitpid]

def attempt():
    child = loop.run_until_complete(asyncio.create_subprocess_exec(sys.executable, '-c', 'pass'))
    if reapers:
        reapers.pop()(child.pid, 0)
    code = loop.run_until_complete(child.wait())
    if code:
        raise TSharkCrashException(f'TShark (pid {child.pid}) seems to have crashed (retcode: {code}).')
    return code

with warnings.catch_warnings(record=True) as caught:
    warnings.simplefilter('always', RuntimeWarning)
    print(retry_reaped_tshark(attempt), [str(item.message) for item in caught])
'''

#: Why the :data:`LOST_STATUS_CHILD` case skips GraalPy (#2715): GraalPy 25.4's
#: :func:`signal.set_wakeup_fd` is a stub that writes nothing, so asyncio's loop never
#: wakes for ``SIGCHLD`` and the child waits on ``child.wait()`` until it is killed.
#: The record that case matches is CPython's, which the CPython legs cover.
SKIP_LOST_STATUS_ON_GRAALPY = ("GraalPy's signal.set_wakeup_fd is a stub, so asyncio never "
                               'dispatches SIGCHLD to its child watcher (#2715)')


class RetryReapedTsharkTests(unittest.TestCase):
    """:func:`~tests._support.retry_reaped_tshark` reruns a lost exit status, once (#2620).

    A ``TSharkCrashException`` is rerun only when asyncio logged its pid as lost
    during the attempt; a second loss still raises, and a crash with no such record,
    a record for another pid, or any other error is never rerun. The crashed
    capture is left nothing to close, and CPython's own record is recognised.

    """

    def setUp(self) -> None:
        watchers = logging.getLogger('asyncio')
        handlers = list(watchers.handlers)
        # the helper's handler is attached for one attempt only
        self.addCleanup(lambda: self.assertEqual(watchers.handlers, handlers))
        # keep the stand-in records out of real logs, where they would read as a real loss
        self.addCleanup(setattr, watchers, 'propagate', watchers.propagate)
        watchers.propagate = False

    def test_a_lost_exit_status_is_rerun_once(self) -> None:
        calls = []  # type: list[None]

        def attempt() -> str:
            calls.append(None)
            if len(calls) == 1:
                lose()
                raise crash()
            return 'rerun'

        with self.assertWarnsRegex(RuntimeWarning, rf'pid {CRASHED_PID}\).*retrying once'):
            self.assertEqual(retry_reaped_tshark(attempt), 'rerun')
        self.assertEqual(len(calls), 2)

    def test_a_second_loss_still_fails(self) -> None:
        calls = []  # type: list[None]

        def attempt() -> None:
            calls.append(None)
            lose()
            raise crash()

        with self.assertWarns(RuntimeWarning), self.assertRaises(TSharkCrashException):
            retry_reaped_tshark(attempt)
        self.assertEqual(len(calls), 2)

    def test_a_crash_asyncio_did_not_lose_is_not_rerun(self) -> None:
        # tshark's own crash leaves no record; a record for another pid is not this crash
        for lost in (None, CRASHED_PID + 1):
            with self.subTest(lost=lost):
                calls = []  # type: list[None]

                def attempt() -> None:
                    calls.append(None)
                    if lost is not None:
                        lose(lost)
                    raise crash()

                with self.assertRaises(TSharkCrashException):
                    retry_reaped_tshark(attempt)
                self.assertEqual(len(calls), 1)

    def test_another_error_is_not_rerun(self) -> None:
        calls = []  # type: list[None]

        def attempt() -> None:
            calls.append(None)
            lose()
            raise ValueError(f'(pid {CRASHED_PID})')

        with self.assertRaises(ValueError):
            retry_reaped_tshark(attempt)
        self.assertEqual(len(calls), 1)

    def test_the_lost_capture_is_left_nothing_to_close(self) -> None:
        captures = []  # type: list[LostCapture]

        def attempt() -> None:
            captures.append(LostCapture())
            if len(captures) == 1:
                captures[0].close()

        with self.assertWarns(RuntimeWarning):
            retry_reaped_tshark(attempt)
        # so its __del__ does not raise the crash again in a later test
        self.assertEqual(captures[0]._running_processes, set())
        self.assertEqual(len(captures[1]._running_processes), 1)

    @unittest.skipUnless(os.name == 'posix' and sys.version_info < (3, 14),
                         "asyncio's SafeChildWatcher, which pyshark 0.6 installs, is POSIX-only "
                         'and removed in Python 3.14')
    @unittest.skipIf(sys.implementation.name == 'graalpy', SKIP_LOST_STATUS_ON_GRAALPY)
    def test_cpython_reporting_a_lost_exit_status_is_recognised(self) -> None:
        """The record CPython itself logs is the one matched, under a real reaper."""
        child = subprocess.run([sys.executable, '-c', LOST_STATUS_CHILD, str(ROOT)],
                               capture_output=True, text=True, timeout=scale_timeout(120), check=False)
        self.assertEqual(child.returncode, 0, child.stderr)
        result, _, raised = child.stdout.strip().partition(' ')
        self.assertEqual(result, '0', child.stdout)
        self.assertRegex(raised, r'pid \d+\).*retrying once', child.stdout)


class StandInReasonTests(unittest.TestCase):
    """:func:`~tests._support.stand_in_reason` tells upstream bytes from a stand-in.

    Issue #1478: when the download of ``many_interfaces.pcapng`` failed, the
    generator wrote a 24-frame stand-in and three integration assertions pinned
    to upstream's 64 frames went red. The digest the generator already pins is
    what tells the two apart, so that is what is tested here -- with the real
    generator and a simulated failed download, not only with a fake table.

    """

    def setUp(self) -> None:
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def write(self, name: str, data: bytes) -> str:
        path = self.tmp / name
        path.write_bytes(data)
        return str(path)

    def test_digest_table_covers_both_downloads_and_leaves_sys_path_alone(self) -> None:
        upstream_digests.cache_clear()
        before = list(sys.path)
        digests = upstream_digests()
        self.assertEqual(sys.path, before)
        self.assertEqual(sorted(digests), ['dhcp_big_endian.pcapng', 'many_interfaces.pcapng'])
        for digest in digests.values():
            self.assertRegex(digest, r'^[0-9a-f]{64}$')

    def test_pinned_bytes_are_upstream(self) -> None:
        path = self.write('many_interfaces.pcapng', b'upstream')
        table = {'many_interfaces.pcapng': hashlib.sha256(b'upstream').hexdigest()}
        with mock.patch('tests._support.upstream_digests', return_value=table):
            self.assertIsNone(stand_in_reason(path))
            skip_if_stand_in(self, path)  # does not skip

    def test_other_bytes_are_a_stand_in(self) -> None:
        path = self.write('many_interfaces.pcapng', b'synthesised')
        table = {'many_interfaces.pcapng': hashlib.sha256(b'upstream').hexdigest()}
        with mock.patch('tests._support.upstream_digests', return_value=table):
            reason = stand_in_reason(path)
            self.assertIsNotNone(reason)
            self.assertIn('many_interfaces.pcapng is a synthesised stand-in', reason)
            with self.assertRaises(unittest.SkipTest):
                skip_if_stand_in(self, path)

    def test_a_capture_that_is_never_downloaded_is_never_a_stand_in(self) -> None:
        path = self.write('profile.pcapng', b'anything')
        self.assertIsNone(stand_in_reason(path))

    def test_failed_download_writes_a_capture_reported_as_a_stand_in(self) -> None:
        spec = importlib.util.spec_from_file_location('_pcapng_generator_1478', PCAPNG_GENERATOR)
        assert spec is not None and spec.loader is not None
        generator = importlib.util.module_from_spec(spec)
        before = list(sys.path)
        self.addCleanup(sys.path.__setitem__, slice(None), before)
        spec.loader.exec_module(generator)

        fixtures = {fixture.name: fixture for fixture in generator.FIXTURES}
        unreachable = urllib.error.URLError('simulated outage (#1478)')
        for name in upstream_digests():
            with self.subTest(name=name):
                path = self.tmp / name
                with mock.patch.object(generator, '_download', side_effect=unreachable), \
                        mock.patch('builtins.print'):
                    data, origin = generator._materialise(fixtures[name], path)
                self.assertEqual(origin, 'synthesised (download unavailable)')
                path.write_bytes(data)
                self.assertIsNotNone(stand_in_reason(str(path)))


if __name__ == '__main__':
    unittest.main()
