from __future__ import annotations

import abc
import collections.abc
import contextlib
import functools
import gc
import hashlib
import importlib.util
import inspect
import logging
import math
import os
import pathlib
import re
import signal
import subprocess  # nosec: B404
import sys
import textwrap
import threading
import time
import types
import typing
import unittest
import warnings
from typing import Callable, Iterable, Iterator, Optional, TypeVar

from tests._tiers import (ROOT, SAMPLE_ROOT, REGENERATE_SAMPLES_CMD,
                          GeneratedFixtureInUnitTierError, check_unit_tier_read)


#: Environment variable multiplying every :func:`time_limit` deadline. Unset, the
#: deadlines apply as written; a CI job on a slow or oversubscribed runner can set
#: it above ``1`` to stretch all of them at once rather than editing each call site.
TIMEOUT_SCALE_ENV = 'PCAPKIT_TEST_TIMEOUT_SCALE'

#: Longest deadline :func:`scale_timeout` hands out: one day. A hang guard longer
#: than that guards nothing, and the ceiling keeps the value far inside the C
#: ``int`` :func:`signal.alarm` takes -- ``2**31 - 1`` on Linux, measured, past
#: which it raises :exc:`OverflowError` instead of arming anything.
MAX_TIMEOUT = 86400


def scale_timeout(seconds: float) -> int:
    """Stretch a hang-guard deadline by :data:`TIMEOUT_SCALE_ENV`.

    Read on every call, not once at import, so that a test can set the variable
    for itself. A value that is not a positive finite number is refused rather than
    ignored: falling back to ``1`` would quietly undo a scale CI asked for, and a
    zero would disarm the guard altogether. A scale stretching the deadline past
    :data:`MAX_TIMEOUT` is refused the same way.

    Args:
        seconds: The deadline as written at the call site.

    Returns:
        Whole seconds, at least one -- :func:`signal.alarm` counts in whole
        seconds, and an alarm of zero is no alarm at all.

    Raises:
        ValueError: If :data:`TIMEOUT_SCALE_ENV` is set to anything other than a
            positive finite number, or to one that scales ``seconds`` past
            :data:`MAX_TIMEOUT`.

    """
    raw = os.environ.get(TIMEOUT_SCALE_ENV, '').strip()
    try:
        scale = float(raw) if raw else 1.0
    except ValueError:
        scale = math.nan
    if not (math.isfinite(scale) and scale > 0):
        raise ValueError(f'{TIMEOUT_SCALE_ENV} must be a positive number, not {raw!r}')
    # Compared before rounding: the product of two finite floats can still be
    # infinite, and ``math.ceil`` raises on that rather than returning.
    scaled = seconds * scale
    if not scaled <= MAX_TIMEOUT:
        raise ValueError(f'{TIMEOUT_SCALE_ENV}={raw!r} stretches a {seconds}s deadline '
                         f'past the {MAX_TIMEOUT}s ceiling')
    return max(1, math.ceil(scaled))


@contextlib.contextmanager
def time_limit(seconds: int = 30) -> Iterator[None]:
    """Fail the calling test if its body has not finished in ``seconds`` seconds.

    A parser defect that degenerates into a loop making no progress -- GitHub
    issue #431 is one -- offers a test nothing to assert on: the call under test
    never returns. A test written for it without a deadline does not fail,
    it *wedges*, taking the rest of the run with it, so the deadline is as much a
    part of the regression test as the assertion is.

    :func:`signal.alarm` is what interrupts the body, rather than a watchdog
    thread: the loops this guards are pure Python and hold the GIL for the whole
    of an iteration, so nothing in another thread gets to run and stop them,
    whereas a signal is delivered between bytecodes. That also rules out
    :data:`signal.SIGTERM` from an outer :program:`timeout`, which such a loop
    likewise never gets around to handling.

    Once the deadline has passed, the :exc:`TimeoutError` repeats every second
    until the body has left the ``with`` (#1892): each raise re-arms the alarm for
    one more second before it is raised. One raise is not enough, because it can
    be lost before it reaches the body. Raised inside a finaliser, it goes to
    :func:`sys.unraisablehook` and is dropped; an ``except OSError`` drops it too,
    :exc:`TimeoutError` being one, and that is exactly what
    :meth:`Extractor.__del__ <pcapkit.foundation.extraction.Extractor.__del__>`
    catches. With a single alarm the body then runs on until pytest-timeout's
    backstop ends the whole :program:`pytest-xdist` worker, with no traceback --
    what the option generator's own one-shot deadline did (#1889). The repeat
    stops on the way out, whichever way the body leaves.

    One window stays open, and pure Python cannot close it: a deadline that comes
    due after the body has ended but before the generator resumes, inside
    :meth:`contextlib._GeneratorContextManager.__exit__`, raises
    :exc:`TimeoutError` into the caller before the way out has run. The repeat
    then keeps firing until that exception is released, since its traceback holds
    the generator whose ``finally`` would stop it.

    GraalPy leaves a second window open (#4522). Its VM takes a signal from the
    kernel at once but picks the Python handler later, on a dispatcher thread, so
    a deadline taken just before the way out can reach the handler put back after
    it. A restored ``SIG_DFL`` drops it, but a restored Python handler receives
    it: an enclosing ``time_limit`` then raises early. GraalPy has no call that
    waits for that thread: no :func:`signal.sigpending` or
    :func:`signal.pthread_sigmask`, and a :func:`signal.set_wakeup_fd` that does
    nothing.

    There is only ever one pending alarm per process, so arming this one cancels
    whatever was already scheduled -- an enclosing ``time_limit``, or a deadline the
    test runner set for itself. Both the handler and that pending alarm are put back
    on the way out, the alarm with the seconds spent in the body deducted, so an
    enclosing deadline keeps counting down across the ``with`` rather than being
    silently dropped.

    An enclosing deadline whose moment falls inside the body is not delivered on
    time, and the reason is this helper rather than the body: arming an alarm
    *replaces* the pending one, so the enclosing deadline was already cancelled
    before the body began and there was nothing left to fire when it came due. It
    is re-armed for one second on the way out rather than dropped -- honouring it
    late is the lesser wrong, and dropping it is how an enclosing timeout goes
    missing altogether. That one-second floor covers every case where the body ran
    for longer than the enclosing deadline had left.

    The deadline is wall-clock, so it measures the runner as much as the body: five
    seconds over a body of single-digit milliseconds has expired on a loaded 4-core
    CI runner under :program:`pytest-xdist` (#1058). Hence the 30-second default --
    several thousand times a working body, and still a fast failure next to a run
    that never ends -- and :func:`scale_timeout` for a runner slower than that.

    Args:
        seconds: Whole seconds to allow the body, before
            :data:`TIMEOUT_SCALE_ENV` is applied. :func:`signal.alarm` counts in
            whole seconds, so this cannot usefully be fractional.

    Yields:
        Nothing. The deadline applies to the body of the ``with`` statement.

    Raises:
        TimeoutError: If the body has not finished within ``seconds`` seconds,
            as scaled -- and again each second after that, until it has.
        ValueError: If :data:`TIMEOUT_SCALE_ENV` is malformed; see
            :func:`scale_timeout`.

    """
    # An interval timer is a POSIX facility, and the deadline is the whole point
    # of this helper: silently running the body without one would restore exactly
    # the wedged run it exists to prevent, so the test is skipped instead.
    if not hasattr(signal, 'SIGALRM'):
        raise unittest.SkipTest('signal.alarm is unavailable on this platform')

    # Before the handler is swapped, so a malformed scale leaves nothing to undo.
    seconds = scale_timeout(seconds)

    # Set as the first statement on the way out: from then on a repeat already
    # due does nothing, so it cannot interrupt the restoring below or re-arm
    # itself past the ``with``. A plain store, not a call, so that a repeat
    # landing right at the way out has no extra place to be delivered.
    leaving = False

    def expire(signum: int, frame: object) -> None:  # pylint: disable=unused-argument
        if leaving:
            return
        # Re-armed before raising, so a raise that never reaches the body is
        # followed by another one (#1892).
        signal.alarm(1)
        raise TimeoutError(f'did not finish within {seconds}s')

    previous_handler = signal.signal(signal.SIGALRM, expire)

    # Armed inside the ``try``, so that anything raised while arming still puts
    # the previous handler back on the way out rather than leaking ``expire``.
    armed = False
    pending = 0
    started = time.monotonic()
    try:
        # NOTE: ``signal.alarm`` returns the seconds left on the alarm it replaces
        # (zero if none), the only record of an enclosing deadline, so it is kept.
        pending = signal.alarm(seconds)
        armed = True
        started = time.monotonic()
        yield
    finally:
        leaving = True
        # Cancel first -- the deadline, or the repeat it has re-armed -- so that
        # an alarm which fires between here and the handler being restored cannot
        # be delivered to whatever handler was installed before, and so that the
        # alarm re-armed below belongs to that handler rather than to ``expire``.
        # Only if arming happened, though: a failed ``signal.alarm`` replaced
        # nothing, so an enclosing deadline is still pending as it was, and
        # cancelling it here would drop it unrecorded.
        if armed:
            signal.alarm(0)
        # Cancelling does not withdraw an alarm that has fired but is not yet
        # delivered, which on GraalPy it can still be: delivered once the previous
        # handler is back -- ``SIG_DFL``, under pytest -- it ends the worker
        # (#2084). Ignoring the signal discards one the kernel still holds, but
        # one GraalPy's VM has already taken can outlast both calls (#4522): see
        # the docstring.
        signal.signal(signal.SIGALRM, signal.SIG_IGN)
        signal.signal(signal.SIGALRM, previous_handler)
        if pending:
            left = pending - (time.monotonic() - started)
            signal.alarm(max(1, math.ceil(left)))


def sample_path(name: str) -> str:
    """Resolve a sample capture file name to its absolute path.

    The sample captures live in :file:`examples/captures/` under the repository
    root. Tests go through this helper rather than spelling that directory out,
    so that the location is recorded in exactly one place and so that the suite
    does not depend on the working directory :program:`pytest` was invoked from.

    Going through one helper is also what makes the tier rule enforceable: this
    is the single door onto :file:`examples/captures/`, so it is where a
    unit-tier module reading a *generated* capture can be stopped. See
    :mod:`tests._tiers` for the rule and why breaking it is otherwise invisible
    until CI runs on a fresh checkout.

    Args:
        name: Bare file name of the capture, e.g. ``'arp.pcap'`` -- not a path,
            and in particular not ``'sample/arp.pcap'``.

    Returns:
        Absolute path to the capture as a :obj:`str`, ready to be handed to
        :func:`pcapkit.interface.extract` as its ``fin`` argument.
        :obj:`str` rather than :class:`pathlib.Path` is deliberate:
        :meth:`Extractor.make_name <pcapkit.foundation.extraction.Extractor.make_name>`
        branches on ``isinstance(fin, str)`` and treats anything else as an
        already-open binary IO object.

    Raises:
        GeneratedFixtureInUnitTierError: If a unit-tier module asked for a
            capture git does not track, and the call site does not handle the
            capture being absent. Raised whether or not the file is on disk, so
            the mistake surfaces on the machine that made it rather than on the
            next fresh checkout.
        FileNotFoundError: If the capture is not present. Most of the samples
            are generated rather than committed to the repository, so a fresh
            clone has to build them first.

    """
    # Where the call came from, which is what decides its tier. Read out of the
    # calling frame rather than passed in, so that no test has to declare its own
    # tier and none can get the declaration wrong. Both locals are dropped again
    # straight away: a frame reachable from a local keeps the whole chain alive
    # once a traceback references this frame, and this function raises.
    frame = inspect.currentframe()
    caller = frame.f_back if frame is not None else None
    try:
        module_path = caller.f_globals.get('__file__') if caller is not None else None
        lineno = caller.f_lineno if caller is not None else None
    finally:
        del frame, caller

    problem = check_unit_tier_read(name, module_path, lineno)
    if problem is not None:
        raise GeneratedFixtureInUnitTierError(problem)

    path = SAMPLE_ROOT / name
    if not path.is_file():
        raise FileNotFoundError(
            f'sample capture {name!r} not found at {path} -- most of the sample '
            f'captures are generated, not committed; regenerate them by running '
            f'{REGENERATE_SAMPLES_CMD!r} from {ROOT}'
        )
    return str(path)


#: The generator that downloads the upstream PCAP-NG captures, and pins the
#: SHA-256 of the exact bytes each download must have.
PCAPNG_GENERATOR = ROOT / 'examples' / 'generators' / 'pcapng.py'


@functools.lru_cache(maxsize=None)
def upstream_digests() -> 'dict[str, str]':
    """The pinned SHA-256 of every capture :file:`pcapng.py` downloads, by name.

    Read out of the generator's own ``FIXTURES`` table, so the digest lives in
    one place. The module is executed by path under a private name -- the
    directory is not a package -- and imports nothing of :mod:`pcapkit` at the
    top level, so this is cheap and safe from the unit tier.

    """
    spec = importlib.util.spec_from_file_location('_pcapng_generator', PCAPNG_GENERATOR)
    if spec is None or spec.loader is None:
        raise RuntimeError(f'Unable to load {PCAPNG_GENERATOR}')
    module = importlib.util.module_from_spec(spec)
    saved = list(sys.path)
    try:
        spec.loader.exec_module(module)
    finally:
        # The generator puts the tree root on sys.path for its own sake (#1343).
        sys.path[:] = saved
    return {fixture.name: fixture.sha256 for fixture in module.FIXTURES
            if fixture.sha256 is not None}


def stand_in_reason(path: str) -> 'Optional[str]':
    """Say why ``path`` is not the upstream capture, or :data:`None` if it is.

    When a download fails, :file:`examples/generators/pcapng.py` writes a
    synthesised stand-in under the upstream name rather than failing (#1478).
    The stand-in parses, but its block inventory and options differ, so an
    assertion pinned to the upstream bytes has to skip on it rather than fail.
    The pinned digest already tells the two apart, so no marker file is needed
    and none can fall out of step with the bytes on disk.

    Args:
        path: A capture, as returned by :func:`sample_path`.

    Returns:
        A skip reason, or :data:`None` if ``path`` holds the pinned upstream bytes
        or is not a downloaded capture at all.

    """
    name = pathlib.Path(path).name
    expected = upstream_digests().get(name)
    if expected is None:
        return None
    digest = hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
    if digest == expected:
        return None
    return (f'{name} is a synthesised stand-in, not the upstream capture this test is '
            f'pinned to (SHA-256 {digest[:12]}..., expected {expected[:12]}...); its '
            f'download most likely failed -- re-run {REGENERATE_SAMPLES_CMD!r} with '
            f'network access')


def skip_if_stand_in(test: 'unittest.TestCase', path: str) -> None:
    """Skip ``test`` -- or its current subtest -- if ``path`` is a stand-in.

    See :func:`stand_in_reason`. Call it only ahead of assertions pinned to the
    upstream bytes; whatever a stand-in also satisfies should stay unguarded.

    """
    reason = stand_in_reason(path)
    if reason is not None:
        test.skipTest(reason)


#: The constraints file every CI job installing Scapy reads through
#: ``PIP_CONSTRAINT`` (#3404), pinning the release the ``scapy`` Mimic Mode rows
#: follow. It is not in the sdist, which prunes :file:`.github`.
CONSTRAINTS = ROOT / '.github' / 'constraints.txt'


def pinned_series(name: str) -> 'Optional[str]':
    """The series :data:`CONSTRAINTS` pins ``name`` to, ``'2.8'`` for ``scapy==2.8.*``.

    :data:`None` where the file is missing or pins ``name`` to no series.

    """
    try:
        text = CONSTRAINTS.read_text(encoding='utf-8')
    except FileNotFoundError:
        return None
    match = re.search(rf'(?m)^{re.escape(name)}==(?P<series>\d+(?:\.\d+)*)\.\*$', text)
    return None if match is None else match['series']


def skip_unless_pinned(test: 'unittest.TestCase', name: str, version: str) -> None:
    """Skip ``test`` unless ``version`` of ``name`` is a release of its :func:`pinned_series`.

    For a test held to what that release does, which another release may not.

    """
    series = pinned_series(name)
    if series is None or version.split('.')[:series.count('.') + 1] != series.split('.'):
        test.skipTest(f'{name} {version} is not of the {series}.* series CI pins in '
                      f'{CONSTRAINTS.relative_to(ROOT)}')


#: Whether Scapy is installed. A spec lookup, so importing this module imports no Scapy.
HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: Whether dpkt is installed, by a spec lookup as :data:`HAS_SCAPY` is.
HAS_DPKT = importlib.util.find_spec('dpkt') is not None

#: Every value of ``PCAPKIT_MIMIC``, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')

#: An RSA ``AlgorithmIdentifier`` (RFC 3279 section 2.3.1), the first field of :func:`spki_key`.
RSA_ALGORITHM = bytes.fromhex('300d06092a864886f70d0101010500')


def spki_key(size: int = 20, length: 'Optional[bytes]' = None) -> bytes:
    """A ``SubjectPublicKeyInfo`` (RFC 5280 section 4.1) whose contents take ``size`` octets.

    The CGA Parameters public key of RFC 3972 section 3, shaped as both readers check it (#4156):
    :data:`RSA_ALGORITHM`, then a BIT STRING whose octets count up from zero to fill the rest, each
    of a DER length, so a test that changes each octet sees varied ones (#2684). The SEQUENCE's own
    length octets are ``length``, or the DER ones.

    """
    rest = size - len(RSA_ALGORITHM)
    head = b'\x03' + (bytes([rest - 2]) if rest - 2 < 0x80 else b'\x81' + bytes([rest - 3]))
    contents = RSA_ALGORITHM + head + bytes(index % 0x100 for index in range(rest - len(head)))
    assert len(contents) == size and rest - 2 != 0x80, size
    if length is None:
        length = bytes([size]) if size < 0x80 else b'\x81' + bytes([size])
    return b'\x30' + length + contents

#: Every value of ``PCAPKIT_MIMIC`` but ``scapy``.
OTHERS = (None, 'wireshark', 'dpkt')

#: What a parse of an item whose Length disagrees with its fields warns.
WARNED = 'has an option whose Length disagrees with its fields: '


@contextlib.contextmanager
def mimic(value: 'Optional[str]') -> 'Iterator[None]':
    """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``.

    The patch reaches the :mod:`pcapkit.utilities.config` imported at the call, so
    after :func:`reimport_once_per_class` it is the class's own import that it sets.

    """
    from unittest import mock

    from pcapkit.utilities import config

    with mock.patch.object(config, 'MIMIC', value):
        yield


@contextlib.contextmanager
def collect_protocol_warnings() -> 'Iterator[list[str]]':
    """Collect the :class:`~pcapkit.utilities.warnings.ProtocolWarning` messages the block issues.

    The list fills once the block ends without raising. The category is imported at
    the call, as :func:`mimic` imports the config, so after
    :func:`reimport_once_per_class` it is the class's own import that it matches.

    """
    from pcapkit.utilities.warnings import ProtocolWarning

    messages = []  # type: list[str]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        yield messages
    messages.extend(str(item.message) for item in caught if issubclass(item.category, ProtocolWarning))


@contextlib.contextmanager
def trailer_warns(test: 'unittest.TestCase', warns: 'bool' = True) -> 'Iterator[None]':
    """Assert the block reports a :class:`~pcapkit.utilities.warnings.TrailerWarning`, or none.

    Other warnings are reported again as the block ends, so a filter the test runs
    under still sees them (#4323).

    """
    from pcapkit.utilities.warnings import TrailerWarning

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always', TrailerWarning)
        yield
    found = [str(item.message) for item in caught if issubclass(item.category, TrailerWarning)]
    for item in caught:
        if not issubclass(item.category, TrailerWarning):
            warnings.warn_explicit(item.message, item.category, item.filename, item.lineno)
    test.assertEqual(bool(found), warns, found)


@contextlib.contextmanager
def collect_warnings() -> 'Iterator[list[str]]':
    """Collect the messages of every warning the block issues, of any category.

    The list fills once the block ends without raising.

    """
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        messages = []  # type: list[str]
        yield messages
    messages.extend(str(item.message) for item in caught)


@contextlib.contextmanager
def collect_logs_and_warnings() -> 'Iterator[list[str]]':
    """Collect what the block reports: each record of the ``pcapkit`` logger as
    ``<LEVEL>: <message>``, then each warning as ``warned: <message>``.

    The logger is taken over for the block by
    :func:`~tests.utilities._harness.capture`, so it keeps a record of any level and
    prints none. The list fills once the block ends without raising.

    """
    from pcapkit.utilities.logging import logger
    from tests.utilities._harness import capture

    messages = []  # type: list[str]
    with capture(logger) as logs, warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        yield messages
    messages.extend(f'{level}: {text}' for level, text in logs.messages)
    messages.extend(f'warned: {item.message}' for item in caught)


@contextlib.contextmanager
def collect_logged_and_caught() -> 'Iterator[tuple[list[str], list[warnings.WarningMessage]]]':
    """Collect what the block reports, apart: the ``pcapkit`` logger's records as
    :class:`~tests.protocols._rebuild.Logged` writes them, as they arrive, and the
    warnings as raised."""
    from tests.protocols._rebuild import Logged

    with Logged() as handler, warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        yield handler.messages, caught


class _Recorder(logging.Handler):
    """A handler that keeps the records instead of formatting them."""

    def __init__(self) -> None:
        super().__init__()
        self.records = []  # type: list[logging.LogRecord]

    def emit(self, record: 'logging.LogRecord') -> None:
        self.records.append(record)


@contextlib.contextmanager
def assert_no_logs(test: 'unittest.TestCase', name: 'str', level: 'int') -> 'Iterator[None]':
    """:meth:`unittest.TestCase.assertNoLogs`, which is 3.10+, on every supported Python.

    Takes ``name`` over as that method does -- its own handler only, ``level`` as
    the threshold, no propagation -- and fails if the block logged anything.

    """
    logger = logging.getLogger(name)
    recorder = _Recorder()
    handlers, threshold, propagate = logger.handlers[:], logger.level, logger.propagate
    logger.handlers = [recorder]
    logger.setLevel(level)
    logger.propagate = False
    try:
        yield
    finally:
        logger.handlers = handlers
        logger.setLevel(threshold)
        logger.propagate = propagate
    test.assertEqual([(record.levelname, record.getMessage()) for record in recorder.records], [],
                     f'unexpected logs on {name!r}')


def ensure_package(name: str, path: pathlib.Path) -> types.ModuleType:
    """Make ``name`` importable as a package, with a bare stub if it is not.

    :func:`load_module` executes one module of the package from source without
    importing the package, so :mod:`importlib` has no parent package to resolve
    the module's name against. This supplies one: a :class:`~types.ModuleType`
    carrying nothing but a ``__path__``, which is the least that makes
    ``pcapkit.corekit.multidict`` a resolvable name.

    That stub is a stand-in over a real module name, and everything
    :func:`isolate_modules` says about those applies to it. It is *emptier* than
    the real package rather than differently-shaped, which is what made issue
    #674 so quiet: a test left a bare ``pcapkit`` bound, and the next test to
    walk ``pcapkit.__all__`` found no exports and reported the library as having
    declared none, rather than failing on anything that looked like pollution.

    Nothing is installed when the name already resolves -- a warm real package is
    returned untouched, so a caller cannot shadow it by accident.

    Args:
        name: Dotted package name, e.g. ``'pcapkit.corekit'``.
        path: Directory the package's ``__path__`` should point at.

    Returns:
        Whatever ``name`` now resolves to: the real package if it was already
        imported, otherwise the stub just installed.

    Raises:
        RuntimeError: If a stub would have to be installed and nothing has
            arranged for :data:`sys.modules` to be put back. See
            :func:`restore_modules_after`.

    """
    module = sys.modules.get(name)
    if module is None:
        # Checked only on the path that writes to ``sys.modules``: a
        # caller handed a name that already resolves has nothing to put back, and
        # failing it would be a complaint about pollution that is not happening.
        _require_arranged_restore('ensure_package')

        module = types.ModuleType(name)
        module.__path__ = [str(path)]
        module.__package__ = name
        sys.modules[name] = module
    return module


def load_module(module_name: str, relative_path: str,
                test: 'Optional[unittest.TestCase]' = None):
    """Execute one module of :mod:`pcapkit` from source, without importing the package.

    This is how the unit tier tests a single module against cheap stand-ins
    instead of pulling the whole library in: the file is executed under its real
    dotted name, with :func:`ensure_package` supplying stub parents for whatever
    that name needs.

    Both halves of that write to :data:`sys.modules` -- the stub parents, and
    ``module_name`` itself -- so both are taken back off again when ``test``
    finishes, via :func:`restore_modules_after`. Without that, a test module
    leaves a bare ``pcapkit`` bound for whatever runs next (issue #674).

    Args:
        module_name: Dotted name to execute the file under, e.g.
            ``'pcapkit.corekit.multidict'``.
        relative_path: Path to the source file, relative to the repository root.
        test: The running test, whose teardown puts :data:`sys.modules` back.
            Found from the calling frames when omitted, which is what lets the
            call sites stay as they are; pass it explicitly from a classmethod or
            any other frame that has no ``self``.

    Returns:
        The executed module object.

    Raises:
        RuntimeError: If ``test`` is :data:`None` and no running test could be
            found, or if the file cannot be loaded.

    """
    # The return value is what ``bootstrap_core_modules`` passes down; here there
    # is nothing below to pass it to, so only the arranging matters.
    _arrange_module_restore(test, 'load_module')

    parts = module_name.split('.')
    for index in range(1, len(parts)):
        package_name = '.'.join(parts[:index])
        package_path = ROOT.joinpath(*parts[:index])
        ensure_package(package_name, package_path)

    spec = importlib.util.spec_from_file_location(module_name, ROOT / relative_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f'Unable to load module {module_name!r} from {relative_path!r}')

    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def load_source(path: pathlib.Path, name: str, *, register: bool = False) -> types.ModuleType:
    """Execute a script of :file:`util/` or :file:`examples/generators/` by path.

    Neither directory is a package, and their module names are too generic to put
    on :data:`sys.path`, so the file runs under a ``name`` of the caller's. Each
    call runs it afresh, and :data:`sys.path` is left as the script leaves it.

    :func:`tests._tiers.varies_by_interpreter` reads a call by this name as running
    its arguments, so the script a caller passes still decides whether the caller
    is a project pin (#1954). Nothing in this module calls it: an argument passed
    here would count for every caller.

    Args:
        path: The script.
        name: The module's ``__name__``.
        register: Bind the module in :data:`sys.modules` as ``name`` before it
            runs, and leave it bound.

    Returns:
        The executed module.

    Raises:
        RuntimeError: If no loader handles ``path``.

    """
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:  # pragma: no cover
        raise RuntimeError(f'cannot load {name!r} from {path}')
    module = importlib.util.module_from_spec(spec)
    if register:
        sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def write_module(directory: pathlib.Path, name: str, source: str) -> pathlib.Path:
    """Write ``source`` to ``directory/name`` and return the path.

    The tier guard's audit and the dependency-gate scan read modules off disk by
    path and do not import them, so a throwaway file in a temporary directory is
    enough to drive them -- and keeps a deliberately-wrong ``sample_path`` call or
    gate out of a module :program:`pytest` collects, which would trip the very
    guard under test.

    The leading newline of the triple-quoted literal is stripped as well as the
    indentation, so that the line numbers the assertions quote are the ones a
    reader counts off the literal.

    """
    path = directory / name
    path.write_text(textwrap.dedent(source).lstrip('\n'), encoding='utf-8')
    return path


def bootstrap_core_modules(test: 'Optional[unittest.TestCase]' = None) -> dict[str, object]:
    """Execute the core :mod:`pcapkit` modules from source, in dependency order.

    The modules the unit tier needs before it can test anything else, each
    loaded by :func:`load_module` and so each restored when ``test`` finishes.
    The restore is arranged here as well as in :func:`load_module`, and
    deliberately: :func:`restore_modules_after` registers one cleanup per test
    however many times it is called, so the snapshot kept is the one taken here,
    before the first of those loads wrote anything.

    Args:
        test: The running test. Found from the calling frames when omitted, as in
            :func:`load_module` -- including through an intermediate helper that
            has no ``self`` of its own, which is how
            :func:`tests.utilities._harness.bootstrap` reaches this.

    Returns:
        The loaded modules, keyed by their bare names.

    Raises:
        RuntimeError: If ``test`` is :data:`None` and no running test could be
            found.

    """
    test = _arrange_module_restore(test, 'bootstrap_core_modules')

    load_module('pcapkit.utilities.logging', 'pcapkit/utilities/logging.py', test)
    compat = load_module('pcapkit.utilities.compat', 'pcapkit/utilities/compat.py', test)
    exceptions = load_module('pcapkit.utilities.exceptions',
                             'pcapkit/utilities/exceptions.py', test)
    warnings = load_module('pcapkit.utilities.warnings', 'pcapkit/utilities/warnings.py', test)
    multidict = load_module('pcapkit.corekit.multidict', 'pcapkit/corekit/multidict.py', test)
    decorators = load_module('pcapkit.corekit.decorators',
                             'pcapkit/corekit/decorators.py', test)
    protochain = load_module('pcapkit.corekit.protochain',
                             'pcapkit/corekit/protochain.py', test)
    return {
        'compat': compat,
        'exceptions': exceptions,
        'warnings': warnings,
        'multidict': multidict,
        'decorators': decorators,
        'protochain': protochain,
    }


def install_fake_protocol_module(test: 'unittest.TestCase') -> type:
    """Bind a non-generic ``ProtocolBase`` stand-in over the real one.

    The stand-in shares the real class's :attr:`~type.__name__` but is *not*
    :class:`~typing.Generic`, so every ``class X(Protocol[...])`` in the package
    raises :exc:`TypeError` while it is installed. That is the point -- the
    tests using it are unit-testing :mod:`pcapkit.corekit.protochain` against a
    cheap stand-in rather than importing the library -- but it also means the
    stand-in surviving the test that installed it breaks every later test that
    imports :mod:`pcapkit`. See :func:`isolate_modules` for the mechanism and
    issue #660 for what it looked like when it was missing.

    Args:
        test: The running test. Must already be under :func:`isolate_modules`,
            which is what puts :data:`sys.modules` back afterwards. Required
            rather than optional so that a future caller cannot install the
            stand-in without arranging for its removal -- the mistake is a
            :exc:`TypeError` at the call rather than a run of unrelated failures
            in another directory.

    Returns:
        The stand-in class, to subclass in the test.

    Raises:
        RuntimeError: If ``test`` is not under :func:`isolate_modules`.

    """
    require_module_isolation(test, 'install_fake_protocol_module')

    ensure_package('pcapkit.protocols', ROOT / 'pcapkit' / 'protocols')

    protocol_module = types.ModuleType('pcapkit.protocols.protocol')

    class ProtocolBase:
        alias = 'PROTOCOL'

        @classmethod
        def id(cls) -> tuple[str, ...]:
            return (cls.__name__,)

        @classmethod
        def expand_comp(cls, value) -> tuple[object, ...]:
            if isinstance(value, cls):
                return (type(value), value.alias.upper(), *(name.upper() for name in type(value).id()))
            if isinstance(value, type) and issubclass(value, cls):
                return (value, value.__name__.upper(), *(name.upper() for name in value.id()))
            if isinstance(value, str):
                return (value.upper(),)
            return (value,)

    protocol_module.ProtocolBase = ProtocolBase
    sys.modules['pcapkit.protocols.protocol'] = protocol_module
    return ProtocolBase


def install_fake_payload_protocols(test: 'unittest.TestCase', raw_cls: type,
                                   null_cls: type) -> None:
    """Bind ``Raw`` and ``NoPayload`` stand-ins over the real payload protocols.

    Args:
        test: The running test, for the same reason as in
            :func:`install_fake_protocol_module` -- these two names are on the
            import path of most of the package, so leaving stand-ins bound to
            them poisons every later test that imports :mod:`pcapkit`.
        raw_cls: Stand-in to bind as ``pcapkit.protocols.misc.raw.protocol.Raw``.
        null_cls: Stand-in to bind as
            ``pcapkit.protocols.misc.no_payload.protocol.NoPayload``.

    Raises:
        RuntimeError: If ``test`` is not under :func:`isolate_modules`.

    """
    require_module_isolation(test, 'install_fake_payload_protocols')

    ensure_package('pcapkit.protocols.misc', ROOT / 'pcapkit' / 'protocols' / 'misc')

    raw_module = types.ModuleType('pcapkit.protocols.misc.raw.protocol')
    raw_module.Raw = raw_cls
    sys.modules['pcapkit.protocols.misc.raw.protocol'] = raw_module

    null_module = types.ModuleType('pcapkit.protocols.misc.no_payload.protocol')
    null_module.NoPayload = null_cls
    sys.modules['pcapkit.protocols.misc.no_payload.protocol'] = null_module


def install_hook_sentinels(test: 'unittest.TestCase') -> 'tuple[Callable[..., None], Callable[[object], None]]':
    """Install stand-ins for :data:`sys.excepthook` and :data:`threading.excepthook`.

    A loud error outside development mode installs :mod:`pcapkit`'s own hooks, so
    a test asserting that an operation left both hooks alone compares them with
    these stand-ins by identity. A cleanup on ``test`` puts back the hooks found here,
    so neither the stand-ins nor a hook the test installed outlives it. Call it
    after importing :mod:`pcapkit`, whose import installs tbtrim's hooks over
    whatever is there (#2637).

    Args:
        test: The running test, which the restore is registered on.

    Returns:
        The stand-ins, as ``(sys hook, threading hook)``: the first hands its
        arguments to :data:`sys.__excepthook__`, and the second does nothing.

    """
    saved = sys.excepthook, threading.excepthook

    def restore() -> None:
        sys.excepthook, threading.excepthook = saved

    test.addCleanup(restore)

    def sentinel(*args: 'object') -> None:
        sys.__excepthook__(*args)  # type: ignore[arg-type]

    def thread_sentinel(args: 'object') -> None:  # pylint: disable=unused-argument
        pass

    sys.excepthook, threading.excepthook = sentinel, thread_sentinel
    return sentinel, thread_sentinel


def _reset_abc_caches() -> None:
    """Clear the stdlib ABC instance-check caches.

    :func:`purge_modules` drops :mod:`pcapkit` from :data:`sys.modules` so the
    next test re-imports it fresh, but the :mod:`collections.abc` ABCs are
    never purged. Each re-import rebuilds pcapkit's ``Mapping`` subclasses
    (``Info``, ``Schema``, ``ContextRegistry``, ``ProtocolContext``, …) as new
    class objects, and their creation churns the C-level ``_abc_impl`` caches
    on the shared ABCs. Those caches then hold stale answers keyed on immortal
    built-ins -- so ``isinstance({}, collections.abc.Mapping)`` can return
    :data:`False`, or ``isinstance({}, Schema)`` :data:`True`, until the cache
    token happens to advance. The effect is order-dependent and invisible when
    a test file runs alone, which is why it only ever bit the full suite.

    :func:`abc._reset_caches` is a CPython internal (present on both the C
    ``_abc`` and pure-python ``_py_abc`` backends); if a future runtime drops
    it this degrades to skipping the reset, which is occasionally flaky,
    rather than erroring.
    """
    reset = getattr(abc, '_reset_caches', None)
    if reset is None:  # pragma: no cover
        return
    for obj in vars(collections.abc).values():
        if isinstance(obj, type) and hasattr(obj, '_abc_impl'):
            reset(obj)


def _clear_typing_caches() -> None:
    """Empty the :mod:`typing` subscription caches.

    Each import of :mod:`pcapkit` subscribes generics with its own classes --
    ``Protocol[...]`` at class creation, ``Optional[...]`` when
    :func:`typing.get_type_hints` resolves an ``Info`` annotation -- and
    :mod:`typing` caches those aliases where no purge reaches. An entry naming a
    purged class keeps its generation reachable, and through that generation's
    ``_previous_excepthook`` the generation whose hook it saved. So in one
    plain-unittest process the live generations grow from module to module, and
    with them the heap and the cost of every negative
    :class:`collections.abc.Mapping` subclass check, which walks the subclasses of
    them all (#2750).

    ``typing._cleanups`` holds each cache's ``cache_clear``, which CPython's own
    test runner calls before each test module. A runtime without it skips the
    clear rather than erroring, as :func:`_reset_abc_caches` does.

    """
    for clear in getattr(typing, '_cleanups', ()):
        clear()


#: Default :data:`sys.modules` prefixes the isolation helpers below cover, and
#: the ones :func:`tests.conftest.restore_module_table` puts back after every
#: test. Only the package under test: a test that imports a third-party module
#: for the first time is not polluting anything, and dropping, say, ``scapy``
#: from :data:`sys.modules` between tests would cost a re-import for no gain.
ISOLATED_PREFIXES = ('pcapkit',)

#: Attribute :func:`isolate_modules` sets on the test it is given, and that
#: :func:`require_module_isolation` looks for. Private by name because nothing
#: outside this module should read it.
_ISOLATION_FLAG = '_pcapkit_module_isolation'

#: Attribute :func:`restore_modules_after` sets on the test it is given, so that
#: several helpers arranging a restore for one test register exactly one cleanup.
#:
#: Deliberately *not* the same flag as :data:`_ISOLATION_FLAG`, because the two
#: mean different things and the stand-in installers depend on the difference.
#: This one promises only that the region will be put back; isolation promises
#: that *and* that the region was purged on the way in, which is what makes a
#: stand-in stand in for nothing left over from an earlier test.
_RESTORE_FLAG = '_pcapkit_module_restore'


def _under_prefix(name: str, prefixes: 'tuple[str, ...]') -> bool:
    """Whether ``name`` is one of ``prefixes`` or a submodule of one."""
    return any(name == prefix or name.startswith(prefix + '.') for prefix in prefixes)


def snapshot_modules(prefixes: Iterable[str] = ISOLATED_PREFIXES) -> 'dict[str, types.ModuleType]':
    """The :data:`sys.modules` entries currently under ``prefixes``.

    Args:
        prefixes: Module-name prefixes to capture, matched as in
            :func:`purge_modules`.

    Returns:
        A new mapping of name to module object. The *objects* are shared with
        :data:`sys.modules`, which is what makes :func:`restore_modules` a
        restore rather than a re-import: putting the same object back leaves
        every class it holds identical, so an ``isinstance`` check against a
        class captured before the test still answers the same afterwards.

    """
    prefixes = tuple(prefixes)
    return {name: module for name, module in list(sys.modules.items())
            if _under_prefix(name, prefixes)}


def restore_modules(snapshot: 'dict[str, types.ModuleType]',
                    prefixes: Iterable[str] = ISOLATED_PREFIXES) -> None:
    """Put the ``prefixes`` region of :data:`sys.modules` back to ``snapshot``.

    The inverse of :func:`snapshot_modules` over the *bindings*, and exact in
    both directions: a name the test added is removed, a name it dropped is put
    back, and a name it rebound is bound to what it held before. Nothing outside
    ``prefixes`` is touched, bar the attribute a prefix is bound to on its parent
    package, which :func:`_rebind_parent_attributes` puts back.

    Bindings are the whole of it, though, and the limit is worth stating. This
    restores which module object a name refers to; it does not restore the
    *contents* of a module object. A test that reaches into an already-imported
    module and mutates it in place -- adding an entry to a registry dict, say --
    rebinds nothing, so there is nothing here to undo and the mutation outlives
    the test. Isolating against that needs a purge, so that the next import
    rebuilds the module from source, which is what the callers of
    :func:`purge_modules` are doing. Issue #660 was a rebinding, which is why
    this is the right shape for it.

    Args:
        snapshot: The mapping :func:`snapshot_modules` returned.
        prefixes: The prefixes it was taken over. Passing a wider set than was
            snapshotted would delete modules that were never captured, so the
            two calls have to agree -- which is why :func:`isolate_modules`
            makes both of them rather than leaving it to the caller.

    """
    prefixes = tuple(prefixes)
    for name in list(sys.modules):
        if _under_prefix(name, prefixes) and name not in snapshot:
            sys.modules.pop(name, None)
    for name, module in snapshot.items():
        sys.modules[name] = module
    _rebind_parent_attributes(prefixes)
    # For the same reason :func:`purge_modules` does it: whatever the test
    # imported while the region was purged built a second set of ``Mapping``
    # subclasses and churned the shared ABC caches, and those stale answers
    # outlive the modules that caused them.
    _reset_abc_caches()
    _clear_typing_caches()


def _rebind_parent_attributes(prefixes: 'tuple[str, ...]') -> None:
    """Bind each prefix on its parent package to the module :data:`sys.modules` holds.

    Importing ``a.b`` binds ``b`` on ``a`` as well as in :data:`sys.modules`, and
    ``import a.b as m`` reads that attribute first. A prefix whose parent lies outside
    the region, ``pcapkit.vendor`` under ``pcapkit``, would keep the generation
    imported inside it after the table is restored (#2646). A prefix with no parent,
    as ``pcapkit`` itself, has nothing to rebind.

    """
    for prefix in prefixes:
        parent_name, _, child = prefix.rpartition('.')
        parent = sys.modules.get(parent_name) if parent_name else None
        if parent is None or _under_prefix(parent_name, prefixes):
            continue
        current = getattr(parent, child, None)
        if current is not None and not isinstance(current, types.ModuleType):
            continue  # the parent's own name shadows the submodule; not ours to undo
        held = sys.modules.get(prefix)
        if held is not None:
            setattr(parent, child, held)
        elif current is not None:
            delattr(parent, child)


#: Returned by :func:`_is_running_test` when a runtime has no ``_outcome`` at all,
#: so that "cannot tell" is distinguishable from "not running". Any object that is
#: not :data:`None` would do; a named sentinel says why.
_NO_OUTCOME = object()


def _is_running_test(test: 'unittest.TestCase') -> bool:
    """Whether ``test`` is between the start and the end of its own ``run()``.

    :meth:`unittest.TestCase.run` assigns ``_outcome`` before ``setUp`` and clears
    it to :data:`None` in a ``finally``, so it is set throughout every phase a
    loader can be reached from -- ``setUp``, the test method, ``tearDown``, and a
    cleanup -- and unset on an instance that has never run or has finished.
    Measured on CPython 3.10 through 3.14, in all four phases and both idle
    states.

    Private, but deliberately so rather than reluctantly: there is no public way
    to ask a :class:`~unittest.TestCase` whether it is running, and the
    alternative -- inspecting whether the frame is really a method call on the
    candidate -- rejects a decorated test method, whose frame belongs to the
    undecorated function while the class attribute is the wrapper. A false
    rejection breaks a working test; this check cannot produce one.

    ``_outcome`` is assigned in ``TestCase.__init__``, so its *absence* means a
    runtime that has dropped it rather than a test that is idle. That case answers
    :data:`True`, degrading to the unchecked behaviour instead of rejecting every
    candidate and taking the suite down.

    Args:
        test: The candidate found on the stack.

    Returns:
        Whether it is the running test, as far as can be told.

    """
    return getattr(test, '_outcome', _NO_OUTCOME) is not None


def _running_test_case() -> 'Optional[unittest.TestCase]':
    """The nearest *running* :class:`~unittest.TestCase` on the stack above the caller.

    Read out of the calling frames rather than passed in, for the reason
    :func:`sample_path` reads the caller's module path that way: a helper that
    has to be *handed* the running test is a helper every call site can forget to
    hand it to, and forgetting is silent. Issue #674 is the bill for that --
    :func:`bootstrap_core_modules` and :func:`load_module` left stub ``pcapkit``
    entries in :data:`sys.modules` at call sites none of which looked
    wrong, and the resulting failures landed in a different directory.

    The *nearest* enclosing ``self`` wins, and that is the right one rather than
    merely the cheapest to find. Tests run one at a time, so ordinarily the only
    :class:`~unittest.TestCase` on the stack is the running one; where there are
    two, :mod:`tests.test_support_helpers` is why -- it runs a borrowed test case
    inside one of its own -- and it is the borrowed, inner test whose teardown
    should do the restoring.

    A local named ``self`` is not proof of a method call, though, and that gap is
    why :func:`_is_running_test` is consulted rather than the name alone. A *free
    function* taking a parameter it happens to call ``self`` presents exactly the
    same frame, so one handed some other, finished :class:`~unittest.TestCase`
    would otherwise win the walk -- and a cleanup registered on a test that has
    already finished is never run, which is the original leak with an extra step
    and no error to show for it. Measured without the check: a ten-name leak,
    silently. Skipping the idle candidate lets the walk continue to the method
    frame above, which is the running test.

    Returns:
        The running test, or :data:`None` when the caller is not inside a running
        :class:`~unittest.TestCase` method at all: a ``setUpClass`` or other
        classmethod, a module-level call, a plain :mod:`pytest` function, or a
        runtime without frame support. Callers turn that into a
        :exc:`RuntimeError` naming the fix, rather than skipping the restore and
        reintroducing #674.

    """
    frame = inspect.currentframe()
    try:
        # This function's own frame is never the answer, so start at its caller.
        frame = frame.f_back if frame is not None else None
        while frame is not None:
            # ``f_locals`` is a plain dict up to 3.12 and a ``FrameLocalsProxy``
            # from 3.13 (PEP 667); both answer ``get``.
            candidate = frame.f_locals.get('self')
            if isinstance(candidate, unittest.TestCase) and _is_running_test(candidate):
                return candidate
            frame = frame.f_back
        return None
    finally:
        # A frame held by a local keeps its whole chain alive the moment a
        # traceback references this one, and the callers of this function raise.
        del frame


def restore_modules_after(test: 'unittest.TestCase',
                          prefixes: Iterable[str] = ISOLATED_PREFIXES) -> None:
    """Snapshot the ``prefixes`` region now, and put it back when ``test`` ends.

    :func:`isolate_modules` without the purge, and the right shape for a test
    that *loads* modules rather than standing something in for one. The loaders
    write to :data:`sys.modules` twice over -- the module asked for, and a bare
    stub package per parent of its name -- and those writes are all this has to
    take back off. Purging on the way in as well would be wrong here: a caller
    that has already purged for its own reasons would find the state it set up
    restored out from under it mid-test.

    Exact in both directions, because :func:`restore_modules` is. Absence is the
    direction a ``dict.update`` of the snapshot would silently get wrong, and it
    is the direction issue #674 was: ``pcapkit``, ``pcapkit.corekit``
    and ``pcapkit.utilities`` did not exist before
    :func:`bootstrap_core_modules` ran, so they must not exist after it.

    Registered **once per test** however many times this is called, and the
    snapshot kept is the first one -- the only one taken before any of the loads
    wrote anything. That is what lets :func:`bootstrap_core_modules` announce
    itself and then make a run of :func:`load_module` calls without registering
    a cleanup per call, each to a successively more polluted snapshot.

    Registered with :meth:`~unittest.TestCase.addCleanup` rather than done in a
    ``tearDown``, for the reasons :func:`isolate_modules` gives: it runs even
    when ``setUp`` raises part-way through loading, and no subclass can forget to
    call ``super``.

    Args:
        test: The running test, or anything else exposing
            :meth:`~unittest.TestCase.addCleanup`.
        prefixes: Module-name prefixes to cover, matched as in
            :func:`purge_modules`.

    """
    if getattr(test, _RESTORE_FLAG, False):
        return

    snapshot = snapshot_modules(prefixes)
    setattr(test, _RESTORE_FLAG, True)
    test.addCleanup(_release_module_restore, test, snapshot, tuple(prefixes))


def _release_module_restore(test: 'unittest.TestCase',
                            snapshot: 'dict[str, types.ModuleType]',
                            prefixes: 'tuple[str, ...]') -> None:
    """Restore ``snapshot``, and let ``test`` arrange a fresh restore again."""
    try:
        restore_modules(snapshot, prefixes)
    finally:
        setattr(test, _RESTORE_FLAG, False)


def _arrange_module_restore(test: 'Optional[unittest.TestCase]',
                            helper: str) -> 'unittest.TestCase':
    """Resolve the test a loader should restore for, and arrange the restore.

    Args:
        test: What the caller was given, which is :data:`None` whenever the call
            site did not name a test -- the usual case.
        helper: Name of the calling helper, for the error message.

    Returns:
        The test the restore was arranged on, to pass down to nested loaders so
        they neither repeat the stack walk nor find a different answer.

    Raises:
        RuntimeError: If no running test could be found.

    """
    if test is None:
        test = _running_test_case()
    if test is None:
        raise RuntimeError(
            f'{helper}() could not find the running unittest.TestCase to put '
            f'sys.modules back for, so the stub packages it installs would outlive '
            f'this test and break whatever imports pcapkit next -- see issue #674. '
            f'Pass the test explicitly, {helper}(..., test=self), from a '
            f'classmethod or any other frame with no `self` of its own.'
        )
    restore_modules_after(test)
    return test


def _require_arranged_restore(helper: str) -> None:
    """Refuse to install a stub for a test that has not arranged its removal.

    The counterpart of :func:`require_module_isolation` for the loaders, and
    separate from it because the two guard different promises: a stand-in needs
    the region purged *and* restored, whereas a stub parent package only needs
    restoring.

    Either promise satisfies this. :func:`isolate_modules` makes both, so a test
    under isolation passes without also arranging a second restore.

    Args:
        helper: Name of the calling helper, for the error message.

    Raises:
        RuntimeError: If the running test has arranged neither, or if there is no
            running test to have arranged anything.

    """
    test = _running_test_case()
    if test is not None and (getattr(test, _RESTORE_FLAG, False)
                             or getattr(test, _ISOLATION_FLAG, False)):
        return

    where = type(test).__name__ if test is not None else 'the calling code'
    raise RuntimeError(
        f'{helper}() is about to bind a bare stub package over a real pcapkit '
        f'module name, but {where} has arranged nothing to put sys.modules back '
        f'-- the stub would outlive this test and whatever imports pcapkit next '
        f'would see a package with no exports. Call '
        f'tests._support.restore_modules_after(self), or '
        f'tests._support.isolate_modules(self) if a stand-in is also being bound. '
        f'See issue #674.'
    )


def isolate_modules(test: 'unittest.TestCase',
                    prefixes: Iterable[str] = ISOLATED_PREFIXES) -> None:
    """Purge ``prefixes`` for the duration of ``test``, and restore them after.

    This is :func:`purge_modules` with the other half attached, and it is what
    every test that stands something in for a real module wants instead. The
    difference is the whole of issue #660: purging on the way *in* protects the
    test that does it and nothing else, so a test that replaces
    ``pcapkit.protocols.protocol`` with a stand-in and then finishes leaves that
    stand-in bound for whatever runs next. Tests in
    :mod:`tests.project.test_public_api` and
    :mod:`tests.project.test_documentation_claims` failed with ``TypeError: type
    'ProtocolBase' is not subscriptable`` on exactly that, and only when the
    file that installed the stand-in happened to run before them.

    Restoring on the way *out* makes the order irrelevant, which is the only
    fix worth having here: the failure was hidden for as long as it was because
    some *other* test's purge usually healed the state before anything noticed,
    so any fix that leaves the healing accidental -- moving a file so it sorts
    elsewhere, relying on a sibling to purge -- leaves the defect in place and
    merely re-hides it.

    Registered with :meth:`~unittest.TestCase.addCleanup` rather than done in a
    ``tearDown``, so it also runs when ``setUp`` itself raises part-way through
    installing the stand-ins, and so a subclass cannot forget to call ``super``.

    A test under isolation needs no separate :func:`restore_modules_after`, and
    this says so by setting that helper's flag as well: the one restore
    registered here already covers every write the loaders go on to make, and to
    a snapshot taken *earlier* than one of theirs would have been. A second,
    narrower restore nested inside it would be redundant rather than wrong, but
    the first thing a reader would have to work out is which of the two won.

    Args:
        test: The running test, or anything else exposing
            :meth:`~unittest.TestCase.addCleanup`.
        prefixes: Module-name prefixes to isolate.

    """
    snapshot = snapshot_modules(prefixes)
    setattr(test, _ISOLATION_FLAG, True)
    setattr(test, _RESTORE_FLAG, True)
    # Registered *before* the purge, so the restore still happens if the purge
    # itself raises half-way through the table.
    test.addCleanup(_release_module_isolation, test, snapshot, tuple(prefixes))
    purge_modules(prefixes)


def _release_module_isolation(test: 'unittest.TestCase',
                              snapshot: 'dict[str, types.ModuleType]',
                              prefixes: 'tuple[str, ...]') -> None:
    """Restore ``snapshot`` and mark ``test`` as no longer isolated."""
    try:
        restore_modules(snapshot, prefixes)
    finally:
        # Both flags, since ``isolate_modules`` set both. Cleared in a ``finally``
        # so that a failing restore does not leave the test looking isolated to
        # whatever runs next on the same instance.
        setattr(test, _ISOLATION_FLAG, False)
        setattr(test, _RESTORE_FLAG, False)


def require_module_isolation(test: 'unittest.TestCase', helper: str) -> None:
    """Refuse to install a stand-in for a test that has not arranged its removal.

    Args:
        test: The test the caller was handed.
        helper: Name of the calling helper, for the error message.

    Raises:
        RuntimeError: If ``test`` never called :func:`isolate_modules`, or has
            already released its isolation.

    """
    if not getattr(test, _ISOLATION_FLAG, False):
        raise RuntimeError(
            f'{helper}() needs {type(test).__name__} to be under '
            f'tests._support.isolate_modules(self) first -- otherwise the stand-in it '
            f'binds outlives this test and breaks whatever imports pcapkit next. '
            f'Call isolate_modules(self) in setUp instead of purge_modules([...]); '
            f'see issue #660.'
        )


def purge_modules(prefixes: Iterable[str]) -> None:
    """Drop every :data:`sys.modules` entry under ``prefixes``.

    Purging only, with nothing put back: a test calling this protects *itself*
    from what ran before it and makes no promise to what runs after. That is
    enough for the majority of callers, which purge so that the next ``import
    pcapkit`` re-runs the package from source and then import nothing unusual --
    a re-imported real module is not pollution.

    Purge-only is deliberate and stays that way, which is worth stating because
    the asymmetry reads like an oversight. Dropping a real module is almost never a
    change another test can observe: the next one that wants it imports it again and
    gets an *equivalent* thing from the same source. Binding something *else* over
    the name is what cannot be undone by re-importing, so restoration is owed by the
    helpers that bind, not by this one. Making every call site pay for a restore none
    of them needs would also cost a re-import each, which
    :func:`tests.conftest.pytest_sessionstart` exists to avoid.

    "Equivalent" rather than "identical", and the gap is not hypothetical: a module
    that mints a singleton at import time hands back a **fresh** one afterwards, so
    ``is`` against an object captured before the purge fails.
    :mod:`pcapkit.corekit.sentinels` is the case in point -- :data:`NULL`,
    :data:`NO_VALUE`, :data:`NO_DEFAULT` and ``ABSENT`` are module-level instances,
    and ``tests.corekit.test_sentinel_exports_unit.SentinelExportTests`` asserts
    identity against them. What keeps that test green is therefore *not* this
    function's asymmetry being harmless; it is
    :func:`tests.conftest.restore_module_table` putting the region back around every
    test. Take the two together rather than reading the paragraph above as a promise
    that a purge leaves no trace -- under a runner that loads no ``conftest``, it
    does. Measured on ``b337cdbc2``: ``python -m unittest discover -s tests/corekit``
    fails that class's identity subtests, because ``test_module`` sorts first
    and purges, while the same file alone passes and :program:`pytest` -- the
    supported runner, and what :file:`.github/workflows/unit-tests.yml` invokes --
    passes either way.

    It is *not* enough for a test that binds anything over a real module name.
    Use :func:`isolate_modules` for a stand-in, which snapshots first and restores
    on teardown; the loaders arrange :func:`restore_modules_after` for themselves,
    so a caller that purges and then calls :func:`load_module` or
    :func:`bootstrap_core_modules` is already covered (issue #674).

    Args:
        prefixes: Module-name prefixes. A name matches when it equals a prefix
            or begins with the prefix followed by a dot, so ``'pcapkit'`` takes
            ``pcapkit`` and ``pcapkit.corekit.protochain`` but not
            ``pcapkit_extra``.

    """
    for name in list(sys.modules):
        if _under_prefix(name, tuple(prefixes)):
            sys.modules.pop(name, None)
    _reset_abc_caches()
    _clear_typing_caches()


#: Class attribute :func:`reimport_once_per_class` keeps a class's own import in.
_CLASS_IMPORT = '_pcapkit_class_import'


def reimport_once_per_class(test: 'unittest.TestCase', restore: bool = False) -> None:
    """Give ``test``'s class one fresh :mod:`pcapkit` import, shared by its tests.

    GitHub issue #1065. A class calls this from ``setUp`` only when it needs its
    own import of :mod:`pcapkit`; a class that needs none calls nothing and runs
    on the session import under :program:`pytest`, or under plain :mod:`unittest`
    on whatever import is current. The helper is the per-class form of a per-test
    :func:`purge_modules`, under which every test re-imports the package -- about
    0.67s and 329 modules each, some 85% of the suite's serial time. The first
    test of the class purges, and the class keeps what its tests import; every
    later test has that import put back in :data:`sys.modules`. So a class gets a
    private import, which its own tests may mutate, and lets go of it when the
    class finishes. Nothing is imported here: a class that only loads modules by
    path, or never imports :mod:`pcapkit` at all, keeps an empty region.

    A purge in ``setUpClass`` would not do this under :program:`pytest`.
    :func:`tests.conftest.restore_module_table` swaps the region back to its
    session-wide pin before every test, so such a class would run on the session
    import, as a class without this call does. The restore puts back that
    import's entries in :data:`sys.modules`, not the state of its module objects,
    which every such class shares -- the cross-class leakage a private import
    rules out.

    Under plain :mod:`unittest`, unless ``restore`` is set, the import is also
    left in place after the class finishes, as a per-test purge leaves the last
    test's. ``util/run_unittest_leg.py`` relies on that to catch a module still
    holding an earlier import (GitHub issue #981).

    Args:
        test: The test being set up.
        restore: Also put back, once the class finishes, whatever the region held
            before its first test. This is the per-class form of a ``setUp`` that
            snapshots, purges and restores around each test.

    """
    cls = type(test)
    held = cls.__dict__.get(_CLASS_IMPORT)
    if held is not None:
        restore_modules(held, ISOLATED_PREFIXES)
    else:
        if restore:
            cls.addClassCleanup(restore_modules, snapshot_modules(ISOLATED_PREFIXES), ISOLATED_PREFIXES)
        purge_modules(['pcapkit'])
        held = {}
        setattr(cls, _CLASS_IMPORT, held)
        cls.addClassCleanup(delattr, cls, _CLASS_IMPORT)
    # Registered first, so it runs after the test's own cleanups.
    test.addCleanup(_keep_lazy_imports, held)


def _keep_lazy_imports(held: 'dict[str, types.ModuleType]') -> None:
    """Add to ``held`` the real :mod:`pcapkit` modules the test imported.

    This is how the class's import is built up. Without it, the conftest restore
    drops a submodule imported during the test, and the next test of the class
    imports it again as a second module object. The parent package still holds
    the first one as an attribute, and :func:`unittest.mock.patch` resolves
    through that attribute before Python 3.12 -- so a patch would land on a module
    the code under test no longer uses. Only modules loaded from a file are kept;
    a stand-in a test bound, and its own cleanup has not removed, is not.

    """
    for name, module in snapshot_modules(ISOLATED_PREFIXES).items():
        spec = getattr(module, '__spec__', None)
        if name not in held and spec is not None and spec.origin and getattr(module, '__name__', None) == name:
            held[name] = module


def _close_quietly(target: object) -> None:
    """Call ``target.close()``, swallowing any :exc:`Exception` it raises.

    :exc:`BaseException` is deliberately not caught: a
    :exc:`KeyboardInterrupt` or a :exc:`SystemExit` arriving during teardown
    should still end the run.

    Args:
        target: Object to close, or :data:`None`. Anything without a callable
            ``close`` attribute is ignored.

    """
    try:
        # Inside the ``try`` because the lookup itself can raise: a test double
        # with ``close`` as a property, or a custom ``__getattr__``, fails here
        # rather than at the call, and that would defeat the whole point.
        close = getattr(target, 'close', None)
        if not callable(close):
            return
        close()
    except Exception:  # pylint: disable=broad-except
        # This runs from teardown, where raising would replace the real test
        # failure with a secondary error from cleanup and hide what actually
        # broke. A half-constructed engine is the common case: the underlying
        # handle may never have been opened, so closing it raises rather than
        # being a no-op.
        pass


def close_extractor(extractor: object) -> None:
    """Release everything an :class:`~pcapkit.foundation.extraction.Extractor` holds.

    Tests that abandon an extractor part-way through a capture never reach
    :meth:`Extractor._cleanup <pcapkit.foundation.extraction.Extractor._cleanup>`
    or :meth:`Extractor.__exit__ <pcapkit.foundation.extraction.Extractor.__exit__>`,
    so nothing in the library closes up after them. Both of those close the
    engine as well as an input file the extractor opened itself, and this helper
    closes both, whoever opened the input: the input file is not the only
    resource. The ``pcap_ct`` and ``pypcap`` engines hold a
    live :class:`pcap.pcap` handle, and ``pyshark`` holds a temporary file, so
    dropping the extractor without closing the engine leaks an OS-level handle
    per test. Under a suite that builds hundreds of extractors that accumulates
    into a file-descriptor exhaustion whose failure surfaces somewhere unrelated.

    Closes in the same order the library does -- input file, then engine -- and
    closes the engine even if closing the input file fails, so one broken
    resource cannot strand the other.

    Args:
        extractor: The extractor to close. Deliberately typed :obj:`object` and
            probed with :func:`getattr`, because teardown also reaches here for
            extractors that failed part-way through ``__init__`` (in which case
            ``_exeng`` was never assigned) and for test doubles that stand in
            for one.

    """
    # ``_exeng`` is read before the input file is touched so that a failure
    # closing the stream cannot lose the reference to the engine.
    stream = getattr(extractor, '_ifile', None)
    engine = getattr(extractor, '_exeng', None)
    try:
        _close_quietly(stream)
    finally:
        _close_quietly(engine)


#: What CPython's child watchers log for a child whose exit status something else
#: collected first, reporting ``255`` in its place (#2620).
LOST_EXIT_STATUS = 'will report returncode 255'

_T = TypeVar('_T')


class _LostExitStatus(logging.Handler):
    """Collects the pids asyncio logs as :data:`LOST_EXIT_STATUS`."""

    def __init__(self) -> None:
        super().__init__()
        self.pids = set()  # type: set[str]

    def emit(self, record: 'logging.LogRecord') -> None:
        message = record.getMessage()
        if LOST_EXIT_STATUS in message:
            self.pids.update(re.findall(r'\bpid (\d+)', message))


def _forget_lost_tshark(error: BaseException) -> None:
    """Empty ``_running_processes`` on the pyshark capture ``error`` came from.

    Its tshark is reaped already, so nothing is left to stop. Left in place, the
    capture's ``__del__`` closes it again and raises the same crash in whichever
    test is running when it is collected.

    """
    trace = error.__traceback__
    while trace is not None:
        running = getattr(trace.tb_frame.f_locals.get('self'), '_running_processes', None)
        if isinstance(running, set):
            running.clear()
        trace = trace.tb_next


def retry_reaped_tshark(attempt: 'Callable[[], _T]') -> '_T':
    """Run a PyShark extraction, and once more if asyncio lost its tshark's exit status.

    pyshark 0.6 kills a tshark it has not seen exit when it cleans up. On Python 3.9
    to 3.12, :meth:`asyncio.subprocess.Process.kill` goes through
    :meth:`subprocess.Popen.send_signal`, which polls first, so a tshark that has
    exited but whose ``SIGCHLD`` the event loop has not dispatched is reaped right
    there. The child watcher then finds no child, logs :data:`LOST_EXIT_STATUS` and
    reports ``255``, which pyshark raises as ``TSharkCrashException`` when the
    capture closes. That race is CPython's gh-87744, fixed in 3.13 by signalling
    with :func:`os.kill` (#2620).

    Only that case is retried, and only once: a ``TSharkCrashException``, matched by
    name, whose pid asyncio logged as lost during the attempt. A crash of tshark's
    own raises at once, as does a second loss, so a fault that persists still fails.
    The retry is reported as a :exc:`RuntimeWarning`.

    Args:
        attempt: Runs the extraction and returns its result. A retry calls it
            again, so it must start from nothing rather than from what the lost
            run left behind.

    Returns:
        What ``attempt`` returned.

    """
    lost = _LostExitStatus()
    watchers = logging.getLogger('asyncio')
    watchers.addHandler(lost)
    try:
        return attempt()
    except Exception as error:  # pylint: disable=broad-except
        crashed = re.search(r'\(pid (\d+)\)', str(error))
        if (type(error).__name__ != 'TSharkCrashException' or crashed is None
                or crashed.group(1) not in lost.pids):
            raise
        _forget_lost_tshark(error)
        pid = crashed.group(1)
    finally:
        watchers.removeHandler(lost)
    warnings.warn(f'asyncio lost the exit status of tshark (pid {pid}) to another reaper '
                  '(#2620); retrying once', RuntimeWarning, stacklevel=2)
    return attempt()


#: Seconds, counted from the call, that :func:`collect_until` keeps collecting for a
#: finaliser. CPython runs the finaliser before ``collect`` returns, so it gets no
#: grace. GraalPy's ``collect`` can return before a loaded runner has run the
#: finaliser (#1963). PyPy runs it one collection later than CPython, so the grace
#: gives the finaliser time to run there. A finaliser that never runs still fails
#: once the grace is spent. Shared by every test that waits on one (#2134).
FINALISER_GRACE = {'graalpy': 10.0, 'pypy': 1.0}.get(sys.implementation.name, 0.0)

#: :func:`collect_until` cannot give up before this many :func:`gc.collect` calls
#: when given a grace. On PyPy 7.3.19 an abandoned extractor's finaliser ran only
#: after two (observed), so the grace is not spent on a first collection alone.
MIN_COLLECTIONS_WITH_GRACE = 2


def collect_until(done: 'Callable[[], bool]', grace: float = FINALISER_GRACE) -> bool:
    """Collect garbage until ``done()`` holds or ``grace`` seconds pass from the call.

    ``done`` is checked after each collection. With a grace, the wait cannot give
    up before :data:`MIN_COLLECTIONS_WITH_GRACE` collections; with ``0``, one runs.
    Returns whether ``done()`` held after one of them.
    """
    deadline = time.monotonic() + grace
    attempts = 0
    while True:
        gc.collect()
        attempts += 1
        if done():
            return True
        # NOTE: with a grace, a first collection that outlasts it must not end the
        # wait: PyPy's finaliser needs a second one (#2481), so run that too.
        enough = grace <= 0 or attempts >= MIN_COLLECTIONS_WITH_GRACE
        if enough and time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


#: Flags every ``bash`` a test starts is run with, as GitHub Actions runs a
#: ``shell: bash`` step (#2306). Without them, a ``bash -c`` started with ``SHLVL``
#: unset or 0, as a top-level shell is, sources :file:`~/.bashrc` when
#: ``SSH_CLIENT`` is set or its stdin is a socket, and that file's output and
#: ``PATH`` leak into the step under test. A stdin of :data:`subprocess.DEVNULL`
#: does not help: ``SSH_CLIENT`` alone is enough.
BASH_STARTUP = ('--noprofile', '--norc')


def bash_argv(*args: str, executable: str = 'bash') -> 'list[str]':
    """The argv running ``bash`` with ``args`` and no startup files.

    Args:
        *args: What follows :data:`BASH_STARTUP`, such as ``'-e', '-c', script``.
        executable: The ``bash`` to run, such as a path :func:`shutil.which`
            resolved.

    Returns:
        ``executable``, then :data:`BASH_STARTUP`, then ``args``.

    """
    return [executable, *BASH_STARTUP, *args]


#: A stand-in ``gh``, written to a file on a step's ``PATH`` with ``jq``'s directory
#: after it, which logs each call's arguments as a line of ``$CALLS``. ``gh api``
#: answers from ``$REPLIES/<method>-<path, '/' as '_'>.json``: through the call's
#: ``--jq`` with ``jq -r``, which writes a string raw as gh does, whole without one,
#: or nothing under ``--silent``; a missing reply is a 404. ``gh run download``
#: copies the directory ``$ARTIFACTS`` into its ``--dir``, and fails without one.
FAKE_GH = '''#!/bin/sh
printf '%s\\n' "$*" >> "$CALLS"
if [ "$1 $2" = 'run download' ]; then
  while [ $# -gt 0 ]; do
    [ "$1" != --dir ] || dir="$2"
    shift
  done
  [ -d "${ARTIFACTS:-}" ] || { echo 'no valid artifacts found to download' >&2; exit 1; }
  mkdir -p "$dir"
  exec cp -R "$ARTIFACTS/." "$dir"
fi
endpoint='' filter='' method=GET silent=''
while [ $# -gt 0 ]; do
  case "$1" in
    --jq) filter="$2"; shift ;;
    -X) method="$2"; shift ;;
    -f|-F) shift ;;
    --silent) silent=1 ;;
    repos/*) endpoint="$1" ;;
  esac
  shift
done
reply="$REPLIES/$method-$(printf '%s' "${endpoint%%\\?*}" | tr '/' '_').json"
[ -f "$reply" ] || { echo "HTTP 404: Not Found ($method $endpoint)" >&2; exit 1; }
[ -z "$silent" ] || exit 0
[ -n "$filter" ] || exec cat "$reply"
exec jq -r "$filter" "$reply"
'''


#: What :func:`disable_git_maintenance` sets (#3863). A commit, merge, rebase or
#: fetch reads ``maintenance.auto`` before starting ``git maintenance run --auto``,
#: detached by default, whose repack can outlive the test and race its cleanup;
#: that run's ``gc`` task reads ``gc.auto``, and each ``autoDetach`` keeps
#: whatever still runs in the foreground.
GIT_MAINTENANCE_OFF = (('maintenance.auto', 'false'), ('maintenance.autoDetach', 'false'),
                       ('gc.auto', '0'), ('gc.autoDetach', 'false'))
#: What a bare repository sets on top: receive-pack's own switch, for the pushes it takes.
GIT_BARE_MAINTENANCE_OFF = (('receive.autogc', 'false'),)
#: :data:`GIT_MAINTENANCE_OFF` as ``-c`` options, for the commands a test runs in a
#: repository whose config it must not write: this checkout's.
GIT_MAINTENANCE_OFF_OPTIONS = tuple(option for key, value in GIT_MAINTENANCE_OFF
                                    for option in ('-c', f'{key}={value}'))


def disable_git_maintenance(repository: 'pathlib.Path | str') -> None:
    """Turn off git's automatic maintenance in ``repository``, which a test built.

    Writes :data:`GIT_MAINTENANCE_OFF` into the repository's own config file, and
    :data:`GIT_BARE_MAINTENANCE_OFF` too where it is bare, so every git process
    there reads them whatever its environment: a script's, and the receive-pack a
    push to a local path starts, which drops ``GIT_CONFIG_*``.

    Args:
        repository: A working tree with a :file:`.git` directory, or a bare
            repository.

    Raises:
        ValueError: If ``repository`` has no config file of its own, as a linked
            worktree does not, or is this checkout.

    """
    git_dir = pathlib.Path(repository) / '.git'
    bare = not git_dir.exists()
    if bare:
        git_dir = git_dir.parent
    config = git_dir / 'config'
    if not config.is_file() or git_dir.resolve() == (ROOT / '.git').resolve():
        raise ValueError(f'{repository} is not a repository a test built')
    for key, value in GIT_MAINTENANCE_OFF + (GIT_BARE_MAINTENANCE_OFF if bare else ()):
        subprocess.run(['git', 'config', '--file', str(config), key, value], cwd=git_dir,  # nosec: B603 B607
                       check=True, capture_output=True, timeout=scale_timeout(30))
