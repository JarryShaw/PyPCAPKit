# -*- coding: utf-8 -*-
"""Run one unit-tier directory under plain :mod:`unittest`, in a single process.

GitHub issue #981: the test modules
:mod:`tests.protocols.application.test_http_unit` and
:mod:`tests.test_base_class_contract` each pass alone and :program:`pytest`
reports the whole run green when they are collected together, but plain
:mod:`unittest` over the same modules in one process fails some of their
``subTest`` cases. ``pytest-subtests`` is *not* why: that plugin is not
installed in this project at all (absent from the ``test`` extra in
``pyproject.toml``), and plain :program:`pytest` (9.1.1 in this checkout)
already reports a failed ``subTest`` as its own top-level ``SUBFAILED`` entry
rather than folding it into a passing parent -- confirmed here with a
synthetic two-``subTest`` probe that pytest reported as two separate
failures. The real cause (fixed separately, in
:mod:`tests.test_base_class_contract`) is cross-module ``pcapkit`` reimport
pollution that :mod:`tests.conftest`'s autouse ``restore_module_table``
fixture reconciles after every test -- but only under :program:`pytest`,
because that fixture lives in a ``conftest.py`` that plain :mod:`unittest`
never loads. Without it, whatever a sibling module's
:func:`tests._support.purge_modules` leaves behind survives into the next
module run in the same process.

That is this script's whole reason to exist: it is not a faster or stricter
pytest, it is a *different* test runner, chosen because plain
:mod:`unittest` never loads ``tests/conftest.py`` and so gets none of the
reconciliation :func:`tests.conftest.restore_module_table` performs -- the
same reconciliation that, under ordinary pytest, is what let #981's defect
through undetected. A ``subTest`` failure under
:class:`unittest.TextTestRunner` is a top-level ``FAIL``/``ERROR``, counted
and printed, with no autouse fixture smoothing the import table out from
under it.

A cheaper alternative exists, and is recorded here rather than left
undocumented: running ``pytest --noconftest`` over just those same
modules, in that order, disables the very same autouse fixture directly and
reproduces the identical ``subTest`` failures in about 70s on a tree without
#981's fix, under the exact :program:`pytest` version this CI already installs.
Whether that single invocation would suffice in place of this dedicated
runner and its per-directory matrix has not been evaluated; this paragraph
records that gap rather than inventing a reason for the choice.

Scope, and why it stops where it does
--------------------------------------

The whole suite in one process is not an option -- it OOMs at 29 GB on the
machine this was diagnosed on. This script instead runs one :file:`tests/`
subdirectory per invocation (its ``directory`` argument), which is what
:file:`.github/workflows/unit-tests.yml`'s ``unittest-ordering`` job calls
once per entry of its own matrix -- the leg list lives in that workflow, not
as a module-level constant here. :mod:`tests.protocols` is the largest leg;
its CI timings, whole and sharded, are in that workflow's own
comment rather than restated here. At the other end sit
:mod:`tests.dumpkit` and :mod:`tests.interface`, small legs within a few
seconds of each other in wall time (~39s and ~38s). Neither small leg is
:mod:`tests.const` (~268s), which is larger by test count as well.

Peak RSS was measured for the three cheapest legs only, via
:func:`resource.getrusage` on ``RUSAGE_CHILDREN`` in this venv:
:mod:`tests.cli` 152 MiB, :mod:`tests.dumpkit` 237 MiB, :mod:`tests.interface`
305 MiB. No figure was taken for the larger legs, and that workflow comment
gives wall times only, no RSS -- but the largest of the three is still
some 90x short of 29 GB, which is enough to place the OOM on running
*everything* in one process rather than on any one directory.

Every module :func:`ordering_root_modules` returns runs in *every* invocation,
after the directory's own modules -- not before, and not interleaved. Issue #981's own
reproduction is a sibling module (``tests.protocols.application.test_http_unit``)
*polluting* a root-level module (:mod:`tests.test_base_class_contract`) that
runs after it in the same process; ``tests.test_base_class_contract`` first and
the directory second would never reproduce that shape, because the pollution
would land after the sensitive module had already made its assertions and
finished. Running the directory first and the root modules second is what gives
any purging module in that directory a chance to desync a root module that
assumes its own import is current -- matching the reproduction exactly for
``protocols`` and ``const``, and giving the same opportunity to every other
directory this script is pointed at.

#3148 -- only a root module that can be desynced takes that place in every leg:
one that imports :mod:`pcapkit` at its top level, names :data:`sys.modules`, or
calls ``import_module`` or ``reload`` (:func:`reads_module_table`). The owner ruled
there that the rest, whose run no earlier module changes, run once, after the first
part of :data:`ROOT_LEG`, which ``unittest-ordering`` and ``project-tests``'
docs-only cells both run.

GitHub issue #1029 -- sharding a leg: ``directory`` may be a deeper path such as
``protocols/internet``, and ``--exclude SUBDIR`` (repeatable) drops a
subdirectory, so ``protocols --exclude protocols/internet`` is "the rest". The
workflow uses that pair to shard :mod:`tests.protocols`. A leg
invoked without ``--exclude`` runs every unit-tier module under its directory.
The price is that modules in different shards do not share a process, so
pollution between them is invisible; the workflow comment records which
pairs that loses.

GitHub issue #2254 -- sharding a flat leg: :mod:`tests.project` has no
subdirectories to exclude, so ``--part N`` cuts it at the module names
:data:`SHARD_BOUNDARIES` holds for it, in ascending order: part 1 is every module
sorting before the first, each later part runs from its predecessor's name to its
own, and the last takes the rest, so a new module lands in exactly one part
(#2913). Every caller asks for a part rather than naming a boundary, so the
``unittest-ordering`` cells and ``project-tests``' docs-only cells cannot cut in
different places (#2916). ``--before NAME`` and ``--from NAME`` cut at any other
name, by hand. A name is compared with each module's path below the leg, so it can
sit inside a subdirectory as well: ``protocols --exclude protocols/internet``
with a ``--part`` cuts the rest of :mod:`tests.protocols` at its entry, the same
``--exclude`` on each, and ``protocols/internet`` with one cuts that subdirectory
at its own (#3464).

What this still does not catch: a defect running the *other* direction (a
root module polluting a directory module), a root module the syntactic rule
above misreads, interference between two
directories neither of which is bundled with the other in the same leg, and
anything that only manifests with the fixture-dependent tier
(:data:`tests._tiers.FIXTURE_TIER_DIRS`) alongside it -- ``tests/integration/``
is deliberately never one of the ``unittest-ordering`` job's matrix legs
(defined in :file:`.github/workflows/unit-tests.yml`, not in this module),
both because it needs generated captures this script does not build and
because it is already run whole, under :program:`pytest`, by the
``integration`` job.

A stalled leg: ``--stall-dump SECONDS`` (or ``PCAPKIT_UNITTEST_STALL_DUMP``)
arms :func:`faulthandler.dump_traceback_later`, so a leg still running after
that long writes every thread's stack to stderr once, then carries on. The
default, 1080s, is just under the ``unittest-ordering`` step's 20-minute cap,
so a leg about to be killed says where it was first; a step with a shorter cap
passes its own (#2164). ``0`` disables it.

Memory: every purge-then-import leaves the previous generation as cyclic
garbage, and the interpreter's own collector intermittently falls behind --
three plain runs of ``protocols/internet`` peaked at 1008, 781 and 1650 MiB, the
last with ``test_mh_unit`` tests at up to 7.3s rather than 1.2-1.8s. So
``--gc-every N`` (default 10) runs :func:`gc.collect` after every N tests:
491 MiB peak at the same 420s wall. Collecting after every test cost 80s more
for 320 MiB.

It is a collect, deliberately *not* a :data:`sys.modules` restore. The loader
imports every module before any test runs, so a module's import-time bindings
belong to the generation live at load; restoring that snapshot hands it back,
which is the very skew this leg exists to expose. On
#981's own reproduction (``32bcfba15^``, ``test_http_unit`` then
``test_base_class_contract``) no restore gives 1 failure and 3 errors; restoring
after each module, or around each test, gives 0 and 0; a collect after each test
keeps 1 and 3, since it frees only what no test can reach.

"""
from __future__ import annotations

import argparse
import ast
import faulthandler
import gc
import os
import pathlib
import sys
import time
import unittest
from typing import Iterator, Sequence

#: Repository root -- resolved from this file's own location, not from the
#: working directory or ``PYTHONPATH``, so this script runs the same way
#: whether it is invoked as ``python util/run_unittest_leg.py ...`` from the
#: repository root (what CI does) or from anywhere else.
ROOT = pathlib.Path(__file__).resolve().parents[1]
TESTS_ROOT = ROOT / 'tests'

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests._tiers import is_unit_tier  # noqa: E402  pylint: disable=wrong-import-position

#: Root-level modules no leg runs. The rest are discovered rather than
#: hand-listed, so a new ``tests/test_*.py`` file is picked up without this script
#: changing; see the module docstring for which run in every leg, and why after
#: the directory's own modules rather than before or interleaved.
#:
#: ``tests.test_tier_guard_xdist`` is excluded on purpose: with
#: ``pytest-xdist`` installed (the ``test`` extra pulls it in, and this
#: script's own CI job installs that extra for the other root modules'
#: sake), its ``XdistSubprocessTests`` spawns a real, deliberately slow
#: ``pytest -n 2 --dist load`` subprocess that the pytest-based
#: ``test``/``integration``/``gate`` jobs already exercise -- duplicating
#: that cost here would buy nothing against the ordering class of defect
#: this script exists to catch.
_EXCLUDED_ROOT_MODULES = frozenset({'tests.test_tier_guard_xdist'})

#: Seconds before a still-running leg dumps every thread's stack: just under
#: the ``unittest-ordering`` step's 20-minute cap, so the dump lands before the
#: kill.
DEFAULT_STALL_DUMP = 1080

#: Environment override for :data:`DEFAULT_STALL_DUMP`; ``--stall-dump`` wins.
STALL_DUMP_ENV = 'PCAPKIT_UNITTEST_STALL_DUMP'

#: The paths below each leg at which ``--part`` cuts it, ascending (#2254, #2913):
#: module names for the flat ``project``, whose ``unittest-ordering`` cells and
#: ``project-tests``' docs-only cells both cut here (#2916), and for ``protocols/internet``
#: (#3464); for ``protocols``, whose cells also pass ``--exclude protocols/internet``, a
#: path inside ``link/``, the ``schema/`` directory and a name among the modules directly
#: in :file:`tests/protocols`. Each is chosen so the parts take about the same CI time;
#: move one to rebalance, and the workflow's cells, which ask for a part, follow.
SHARD_BOUNDARIES = {
    'project': ('test_dep', 'test_dependency_gates_745_b', 'test_dependency_gates_745_c', 'test_dev', 'test_m',
                'test_r', 'test_t'),
    'protocols': ('link/test_i', 'schema', 'test_p'),
    'protocols/internet': ('test_icmpv6_nd_scapy_o',),
}

#: The leg whose first part also runs, once, the root modules
#: :func:`ordering_root_modules` leaves out (#3148).
ROOT_LEG = 'project'

#: The calls that look a module up in :data:`sys.modules`, or replace it there.
_MODULE_TABLE_CALLS = frozenset({'import_module', 'reload', '__import__'})
#: The statements whose bodies run on import, as a module's own top level does.
_TRY = (ast.Try, ast.TryStar) if hasattr(ast, 'TryStar') else (ast.Try,)

#: Run a full :func:`gc.collect` after every this many tests; see the
#: module docstring for the measurements behind it. ``--gc-every 0`` disables.
DEFAULT_GC_EVERY = 10


class _CollectingResult(unittest.TextTestResult):
    """A :class:`~unittest.TextTestResult` that runs :func:`gc.collect` every *n* tests.

    Only unreachable objects are freed, so nothing a later test can reach -- the
    :data:`sys.modules` table above all -- changes; when they would otherwise be
    freed was already up to the interpreter's own thresholds.

    """

    gc_every = DEFAULT_GC_EVERY

    def stopTest(self, test: 'unittest.TestCase') -> None:
        super().stopTest(test)
        if self.gc_every > 0 and self.testsRun % self.gc_every == 0:
            gc.collect()


def _dotted(path: 'pathlib.Path') -> 'str':
    """``path`` as the dotted module name :class:`unittest.TestLoader` wants."""
    return '.'.join(path.relative_to(ROOT).with_suffix('').parts)


def root_modules() -> 'tuple[str, ...]':
    """Every root-level ``tests/test_*.py`` module but the excluded one."""
    return tuple(sorted(
        name for name in (_dotted(path) for path in sorted(TESTS_ROOT.glob('test_*.py')))
        if name not in _EXCLUDED_ROOT_MODULES
    ))


def reads_module_table(path: 'pathlib.Path') -> 'bool':
    """Whether the module at ``path`` can be desynced by what an earlier one left in :data:`sys.modules`.

    It can when it imports :mod:`pcapkit` at its top level, a ``try:`` or ``if:`` there
    included, so its bindings are the generation live at load, as #981's
    :mod:`tests.test_base_class_contract` does; names :data:`sys.modules`; or calls
    ``import_module``, ``reload`` or ``__import__``, under an alias too. The check is
    syntactic and best-effort, and a module that does not parse counts.

    """
    try:
        tree = ast.parse(path.read_text(encoding='utf-8'), str(path))
    except SyntaxError:
        return True
    for stmt in _on_import(tree.body):
        if isinstance(stmt, ast.Import) and any(alias.name.split('.')[0] == 'pcapkit' for alias in stmt.names):
            return True
        if isinstance(stmt, ast.ImportFrom) and not stmt.level and (stmt.module or '').split('.')[0] == 'pcapkit':
            return True
    sys_names, calls = {'sys'}, set(_MODULE_TABLE_CALLS)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            sys_names.update(alias.asname for alias in node.names if alias.name == 'sys' and alias.asname)
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module in ('sys', 'importlib'):
            for alias in node.names:
                if node.module == 'sys' and alias.name == 'modules':
                    return True
                if node.module == 'importlib' and alias.name in _MODULE_TABLE_CALLS:
                    calls.add(alias.asname or alias.name)
    for node in ast.walk(tree):
        if (isinstance(node, ast.Attribute) and node.attr == 'modules'
                and isinstance(node.value, ast.Name) and node.value.id in sys_names):
            return True
        if isinstance(node, ast.Call):
            func = node.func
            if (func.attr in _MODULE_TABLE_CALLS if isinstance(func, ast.Attribute)
                    else isinstance(func, ast.Name) and func.id in calls):
                return True
    return False


def _on_import(body: 'list[ast.stmt]') -> 'Iterator[ast.stmt]':
    """The statements of ``body`` that run on import, through each ``try:`` and ``if:``
    but the body of an ``if TYPE_CHECKING:``, which never runs."""
    for node in body:
        yield node
        if isinstance(node, _TRY):
            yield from _on_import(node.body + [stmt for handler in node.handlers for stmt in handler.body]
                                  + node.orelse + node.finalbody)
        elif isinstance(node, ast.If):
            test = node.test
            if (test.id if isinstance(test, ast.Name) else getattr(test, 'attr', None)) != 'TYPE_CHECKING':
                yield from _on_import(node.body)
            yield from _on_import(node.orelse)


def ordering_root_modules() -> 'tuple[str, ...]':
    """The :func:`root_modules` every leg runs: those :func:`reads_module_table` accepts (#981, #3148)."""
    return tuple(name for name in root_modules()
                 if reads_module_table(ROOT.joinpath(*name.split('.')).with_suffix('.py')))


def cell_root_modules(directory: 'str', start: 'str | None' = None) -> 'tuple[str, ...]':
    """The :func:`root_modules` a leg runs after its own (#3148).

    All of them in a part of :data:`ROOT_LEG` that starts the leg, which ``start``
    unset says, and :func:`ordering_root_modules` in every other.

    """
    if directory == ROOT_LEG and start is None:
        return root_modules()
    return ordering_root_modules()


def _resolve(spec: 'str', what: 'str') -> 'pathlib.Path':
    """``spec`` as an existing directory strictly inside :data:`TESTS_ROOT`.

    Raises:
        SystemExit: ``spec`` does not name a directory under ``tests/``.

    """
    path = (TESTS_ROOT / spec).resolve()
    if path == TESTS_ROOT or TESTS_ROOT not in path.parents or not path.is_dir():
        raise SystemExit(f'no such tests/ subdirectory: tests/{spec}' if what == 'leg'
                         else f'--exclude is not a subdirectory of the leg: tests/{spec}')
    return path


def leg_modules(directory: 'str', exclude: 'Sequence[str]' = (), *,
                before: 'str | None' = None, start: 'str | None' = None) -> 'tuple[str, ...]':
    """Every unit-tier ``test_*.py`` module under ``tests/<directory>``.

    Args:
        directory: a subdirectory of :data:`TESTS_ROOT` -- a direct child
            (``'protocols'``) or, to shard a leg that is too slow for one job,
            a deeper path (``'protocols/internet'``).
        exclude: subdirectories of ``directory`` (also relative to
            :data:`TESTS_ROOT`) whose modules are left out, so that one shard
            can be "everything in ``directory`` except its sibling shards".
            Empty by default, as for every unsharded leg.
        before: keep only the modules whose path below ``tests/<directory>``,
            in POSIX form, sorts before this string (#2254).
        start: keep only the modules whose path sorts at or after it. One
            boundary passed as ``before`` to one shard and as ``start`` to the
            other splits a flat directory such as ``project`` in two, with every
            module, a new one included, in exactly one of them.

    Returns:
        Dotted module names, in path-sorted order.

    Raises:
        SystemExit: ``directory`` is not a subdirectory of :data:`TESTS_ROOT`,
            or an ``exclude`` entry is not a subdirectory of ``directory``.

    """
    leg_root = _resolve(directory, 'leg')
    skipped = [_resolve(spec, 'exclude') for spec in exclude]
    for path in skipped:
        if leg_root not in path.parents:
            raise SystemExit(f'--exclude is not a subdirectory of the leg: {path.relative_to(ROOT)}')

    def in_range(path: 'pathlib.Path') -> 'bool':
        key = path.relative_to(leg_root).as_posix()
        return (before is None or key < before) and (start is None or key >= start)

    return tuple(
        _dotted(path) for path in sorted(leg_root.rglob('test_*.py'))
        if is_unit_tier(path) and not any(skip in path.parents for skip in skipped) and in_range(path)
    )


def part_bounds(directory: 'str', part: 'int') -> 'dict[str, str]':
    """:func:`leg_modules`'s ``before`` and ``start`` for part ``part`` of ``directory`` (#2913).

    Raises:
        SystemExit: ``directory`` has no :data:`SHARD_BOUNDARIES` entry, or ``part``
            is not one of its parts.

    """
    if directory not in SHARD_BOUNDARIES:
        raise SystemExit(f'--part: tests/{directory} has no boundary in SHARD_BOUNDARIES')
    names = SHARD_BOUNDARIES[directory]
    if not 1 <= part <= len(names) + 1:
        raise SystemExit(f'--part: tests/{directory} has parts 1 to {len(names) + 1}, not {part}')
    bounds: 'dict[str, str]' = {}
    if part > 1:
        bounds['start'] = names[part - 2]
    if part <= len(names):
        bounds['before'] = names[part - 1]
    return bounds


def build_suite(directory: 'str', exclude: 'Sequence[str]' = (), *,
                before: 'str | None' = None, start: 'str | None' = None) -> 'unittest.TestSuite':
    """The combined suite for one leg: ``directory``'s own tests, then :func:`cell_root_modules`'.

    See the module docstring for why that order, not the reverse; ``before`` and
    ``start`` are :func:`leg_modules`'s.

    """
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for name in leg_modules(directory, exclude, before=before, start=start):
        suite.addTests(loader.loadTestsFromName(name))
    for name in cell_root_modules(directory, start):
        suite.addTests(loader.loadTestsFromName(name))
    return suite


def main(argv: 'list[str] | None' = None) -> 'int':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        'directory',
        help="a subdirectory of tests/ to run alongside the root-level "
             "modules, e.g. 'protocols' or 'protocols/internet'",
    )
    parser.add_argument(
        '--exclude', action='append', default=[], metavar='SUBDIR',
        help="a subdirectory of DIRECTORY (relative to tests/) to leave out; "
             "repeatable. Used to run the remainder of a sharded leg.",
    )
    parser.add_argument(
        '--part', type=int, metavar='N',
        help='run part N of DIRECTORY, cut at its SHARD_BOUNDARIES names',
    )
    parser.add_argument(
        '--before', metavar='NAME',
        help="keep only the modules whose path below DIRECTORY sorts before NAME, "
             "e.g. 'test_q'. Used with --from to shard a flat leg in two.",
    )
    parser.add_argument(
        '--from', dest='start', metavar='NAME',
        help='keep only the modules whose path below DIRECTORY sorts at or after NAME',
    )
    parser.add_argument(
        '-v', '--verbose', action='store_true',
        help='pass verbosity 2 to unittest.TextTestRunner instead of the default 1',
    )
    parser.add_argument(
        '--stall-dump', type=float, default=None, metavar='SECONDS',
        help=f"dump every thread's stack to stderr once the leg has run this long "
             f"(default ${STALL_DUMP_ENV}, else {DEFAULT_STALL_DUMP}); 0 disables",
    )
    parser.add_argument(
        '--gc-every', type=int, default=DEFAULT_GC_EVERY, metavar='N',
        help=f'run gc.collect() after every N tests (default {DEFAULT_GC_EVERY}); 0 disables',
    )
    args = parser.parse_args(argv)
    if args.part is not None:
        if args.before is not None or args.start is not None:
            parser.error('--part sets the boundary itself; drop --before and --from')
        for key, value in part_bounds(args.directory, args.part).items():
            setattr(args, key, value)
    stall_dump = args.stall_dump
    if stall_dump is None:
        try:
            stall_dump = float(os.environ.get(STALL_DUMP_ENV) or DEFAULT_STALL_DUMP)
        except ValueError:
            parser.error(f'${STALL_DUMP_ENV} is not a number of seconds: '
                         f'{os.environ[STALL_DUMP_ENV]!r}')

    start = time.monotonic()
    if stall_dump > 0:
        # ``sys.__stderr__``, not ``sys.stderr``: faulthandler keeps the file
        # descriptor it is given, and a test that swaps ``sys.stderr`` for a
        # buffer must not be where the dump goes.
        faulthandler.dump_traceback_later(stall_dump, repeat=False,
                                          file=sys.__stderr__ or sys.stderr, exit=False)
    try:
        return _run(args, start)
    finally:
        faulthandler.cancel_dump_traceback_later()


def _run(args: 'argparse.Namespace', start: 'float') -> 'int':
    """Build and run the leg, then print its one-line tally whatever happened."""
    # An unsharded leg passes no boundary, so its build_suite call matches what the stall-dump tests stub.
    cut = {key: getattr(args, key, None) for key in ('before', 'start')}
    suite = build_suite(args.directory, args.exclude,
                        **{key: value for key, value in cut.items() if value is not None})
    result_class = type('_LegResult', (_CollectingResult,), {'gc_every': args.gc_every})
    runner = unittest.TextTestRunner(verbosity=2 if args.verbose else 1, resultclass=result_class)
    result: 'unittest.TestResult | None' = None
    try:
        result = runner.run(suite)
        return 0 if result.wasSuccessful() else 1
    finally:
        elapsed = time.monotonic() - start
        # In a ``finally`` so a leg that *fails*, and a leg that unwinds on an
        # exception -- including the ``KeyboardInterrupt`` CPython's default
        # SIGINT handler raises, which :class:`unittest.case._Outcome`'s
        # ``testPartExecutor`` re-raises rather than swallowing -- still
        # reports its elapsed time.
        tally = ('interrupted before a result was available' if result is None else
                 f'{result.testsRun} test(s), {len(result.failures)} failure(s), '
                 f'{len(result.errors)} error(s)')
        left_out = ''.join(f' (without tests/{spec})' for spec in args.exclude)
        if cut['start'] is not None:
            left_out += f" (from {cut['start']})"
        if cut['before'] is not None:
            left_out += f" (before {cut['before']})"
        roots = len(cell_root_modules(args.directory, cut['start']))
        print(f'tests/{args.directory}{left_out} + {roots} root module(s): '
              f'{tally}, {elapsed:.1f}s elapsed')


if __name__ == '__main__':
    sys.exit(main())
