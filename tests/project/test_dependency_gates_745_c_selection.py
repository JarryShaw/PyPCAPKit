# -*- coding: utf-8 -*-
"""#745: which jobs run pytest and which gates each reaches, and the last of the scan's cases.

The rest of :mod:`tests.project.test_dependency_gates_745_b_scan`, which says what
the three modules check and why on ``latest`` alone (#4415).

"""
from __future__ import annotations

import ast
import contextlib
import functools
import os
import pathlib
import re
import shutil
import subprocess
import sys
import textwrap
import types
import unittest
import unittest.mock
from typing import TYPE_CHECKING

from tests import _dependency_gates, _tiers
from tests._steps import job_section
from tests._support import write_module
from tests.project._dependency_gate_cases import DependencyGateScanCase, doctored_workflow, readings, throwaway_suite

if TYPE_CHECKING:
    from typing import Any, Iterator

#: Test tier (#1958): reads the repository's text, the same on every interpreter,
#: on ``latest`` alone (#3547).
__tier__ = 'LATEST'


class DependencyGateScanTests(DependencyGateScanCase):
    """Finding the gates, and resolving what each flag requires.

    Driven against modules written for the purpose rather than against the
    suite, for :class:`~tests.test_tier_guard.AuditTests`' reason: each shape
    needs a case that fails without the code handling it, and several of these
    shapes appear exactly once in the real tree.

    """

    def test_the_module_reached_under_another_name_is_the_module(self) -> None:
        """A write reaching the module through ``sys.modules`` under another name, keyed by ``__spec__.name``, or
        imported by its own name, by ``import_module`` under any name, refuses its names as ``sys.modules[__name__]``
        does; another module's entry does not (#4222)."""
        probe = "import importlib\nimport sys\nfrom importlib.util import find_spec\nN = 'dpkt'\n"
        refused = {
            'sys.modules imported by name': "from sys import modules\nsetattr(modules[__name__], 'N', 'scapy')",
            'a name bound to sys.modules': "table = sys.modules\ntable[__name__].__dict__['N'] = 'scapy'",
            'keyed by __spec__.name': "setattr(sys.modules[__spec__.name], 'N', 'scapy')",
            'import_module(__name__)': "setattr(importlib.import_module(__name__), 'N', 'scapy')",
            'import_module imported by name': "from importlib import import_module\n"
                                              "import_module(__name__).__dict__['N'] = 'scapy'",
            'import_module under an alias': "from importlib import import_module as load\n"
                                            "module = load(name=__name__)\nvars(module)['N'] = 'scapy'",
        }
        for label, body in refused.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body, 'find_spec(N) is not None'),
                                 (frozenset(),) * 2)
        with self.subTest(case="another module's entry"):
            self.assertEqual(readings(self, self.tmp_path, probe + "setattr(sys.modules['os'], 'N', 'scapy')",
                                      'find_spec(N) is not None'), (frozenset({'dpkt'}),) * 2)

    def test_the_remaining_spellings_of_sys_modules_another_module_run_on_import_reads_refuse(self) -> None:
        """A store on the test module another module run on import makes through ``sys.modules`` as ``dict()`` or
        ``copy()`` of ``vars(sys)`` or ``sys.__dict__``, by a name too, ``builtins.vars``, a lookup ``getattr`` gets
        or a name holds, ``'modules'`` in pieces or held by a name, a parameter's default, keyword-only too, and
        ``operator.getitem`` refuses, by its name or one joined from a name, also beside ``'modules'`` in pieces or
        held by a name (#4345, #4350); of another entry it reads (#4337)."""
        forms = {
            'dict of vars of sys': "dict(vars(sys))['modules'][{}].N = 1",
            'a copy of vars of sys': "vars(sys).copy()['modules'][{}].N = 1",
            'builtins.vars of sys': "import builtins\nbuiltins.vars(sys)['modules'][{}].N = 1",
            'setdefault of the __dict__ of sys': "sys.__dict__.setdefault('modules', None)[{}].N = 1",
            'get of vars of sys got by getattr': "getattr(vars(sys), 'get')('modules')[{}].N = 1",
            'a name bound to get of a name bound to the __dict__ of sys': (
                "d = sys.__dict__\ng = d.get\ng('modules')[{}].N = 1"),
            'vars of sys by modules in pieces': "vars(sys)['mod' + 'ules'][{}].N = 1",
            'vars of sys by a name bound to modules': "k = 'modules'\nvars(sys)[k][{}].N = 1",
            'a default bound to sys.modules.__getitem__': (
                "\n\ndef f(g=sys.modules.__getitem__):\n    g({}).N = 1\n\n\nf()"),
            'a default bound to sys.modules': "\n\ndef f(m=sys.modules):\n    m[{}].N = 1\n\n\nf()",
            'operator.getitem of sys.modules': "import operator\noperator.getitem(sys.modules, {}).N = 1",
            'get of sys.modules got by getattr': "getattr(sys.modules, 'get')({}).N = 1",
            'a copy of the __dict__ of sys': "sys.__dict__.copy()['modules'][{}].N = 1",
            'a name bound to a copy of vars of sys': "d = vars(sys).copy()\nd['modules'][{}].N = 1",
            'a name bound to get of the __dict__ of sys': "g = sys.__dict__.get\ng('modules')[{}].N = 1",
            'a keyword-only default bound to sys.modules.__getitem__': (
                "\n\ndef f(*, g=sys.modules.__getitem__):\n    g({}).N = 1\n\n\nf()"),
        }
        for label, text in forms.items():
            for key, reading in (('tests.test_read_', frozenset()), ('tests.test_other_', frozenset({'dpkt'}))):
                for how, spelt in (('by its name', repr(f'{key}unit')), ('by a name joined', "P + 'unit'")):
                    with self.subTest(case=f'{label}, {key}unit {how}'):
                        files = {'w.py': f"import sys\nP = '{key}'\n{text.format(spelt)}\n"}
                        self.assertEqual(self.suite_reading(files, 'import tests.w'), reading)

    def test_the_module_anywhere_in_a_call_reaching_a_repository_binding_is_handed(self) -> None:
        """The module anywhere in a call's arguments, a ``*`` or ``**`` display or a name bound to one, given to what
        reaches a repository module's binding any way, held in a tuple or a ``dict`` or through ``getattr``,
        patches any name (#4239)."""
        one = {'_one.py': 'from unittest import mock\nq = mock.patch.object\n'}
        me = 'sys.modules[__name__]'
        shapes = {
            'a tuple': f"from tests import _one\nt = (_one.q,)\nt[0]({me}, 'N', 'yaml').start()",
            'a dict': f"from tests import _one\nd = {{'q': _one.q}}\nd['q']({me}, 'N', 'yaml').start()",
            'getattr': f"import tests._one as o\ngetattr(o, 'q')({me}, 'N', 'yaml').start()",
            '*args bound to it': f"import tests._one as o\nargs = ({me}, 'N', 'yaml')\no.q(*args).start()",
            '** of a dict': (f"import tests._one as o\n"
                             f"o.q(**{{'target': {me}, 'attribute': 'N', 'new': 'yaml'}}).start()"),
        }
        for label, body in shapes.items():
            with self.subTest(case=label):
                self.assertEqual(self.suite_reading(one, body), frozenset())

    def test_the_scope_map_and_an_unreadable_import_degrade_quietly(self) -> None:
        """The scopes around each ``def`` and ``class`` are a mapping of every one of them; a module gone or not
        parsing imports nothing; a ``skipUnless`` given its condition through ``*`` adds no inline gate to the
        readings, which :func:`~tests._dependency_gates.module_gates` refuses (#4222)."""
        tree = ast.parse('class A:\n    def f(self):\n        pass\n\n\ndef g():\n    pass\n')
        around = _dependency_gates._Around(tree)
        self.assertEqual(len(around), 3)
        self.assertEqual(sorted(around[key] for key in around), [frozenset(), frozenset(), frozenset({'f'})])
        for broken in (self.tmp_path / 'missing.py', write_module(self.tmp_path, 'broken.py', 'def (:\n')):
            with self.subTest(path=broken.name):
                self.assertEqual(_dependency_gates._flag_imports(broken), {})
                self.assertEqual(_dependency_gates._module_imports(broken), {})
        module = write_module(self.tmp_path, 'test_unpacked_unit.py', """
            import unittest

            ARGUMENTS = (True, 'skip')


            @unittest.skipUnless(*ARGUMENTS)
            class Tests(unittest.TestCase):
                pass
            """)
        self.assertEqual(_dependency_gates.module_inline_requirements(module), {})

    def test_one_flag_name_may_mean_two_things_and_is_resolved_per_module(self) -> None:
        """``HAS_RUNTIME`` is the core dependencies in most modules, not in every one.

        :file:`tests/foundation/engines/test_runtime_engines.py` reuses the name
        for those plus ``dpkt``, ``scapy`` and ``pyshark``. Resolved by
        name instead of per module, either that module's extra
        requirements would be demanded of every other module, or the
        others would excuse it -- and it is the one HAS_RUNTIME gate in the
        suite that really does go dark.

        """
        requirements = _dependency_gates.flag_requirements()
        wide = requirements[('tests/foundation/engines/test_runtime_engines.py', 'HAS_RUNTIME')]
        narrow = requirements[('tests/corekit/test_infoclass.py', 'HAS_RUNTIME')]

        self.assertEqual(narrow, frozenset({'tbtrim', 'aenum', 'chardet', 'dictdumper'}))
        self.assertEqual(wide - narrow, frozenset({'dpkt', 'scapy', 'pyshark'}))

    def test_runner_code_built_from_names_a_def_a_lambda_or_bytes_is_resolved(self) -> None:
        """Code clearing ``sys.meta_path`` given ``exec``, ``eval`` or ``compile`` with a namespace of its own
        refuses under either gate where it resolves to a string: an f-string, ``%``, ``str.format`` or ``+`` over
        names bound once to strings, ``str()`` of one, a ``def`` or a name bound once to a ``lambda`` taking nothing
        that only returns one, and bytes, as a constant or a name bound once to one, as the UTF-8 they decode to;
        harmless code, bytes that do not decode and ``str()`` of bytes read, as JarryShaw/DictDumper@e975208 reads
        them (#4287), as do a ``def`` called given an argument and a ``lambda`` taking a parameter, neither of which
        is resolved, as JarryShaw/DictDumper@483bbee pins them (#4305)."""
        probe = "import importlib\nimport importlib.util\nimport sys\nN = 'dpkt'\n"
        gates = ('importlib.util.find_spec(N) is not None', "importlib.util.find_spec('dpkt') is not None")
        imported, use = "__import__('sys')", '\nn = len(sys.meta_path)'
        clear = f'"{imported}.meta_path.clear()"'
        code = 'def code():\n    {}return ' + clear + '\n\n\n'
        refused = []
        for runner in ('exec', 'eval'):
            refused += [
                f"a = 'meta_path'\n{runner}(f\"{imported}.{{a}}.clear()\", {{}})",
                f"m = 'meta' + '_path'\n{runner}(f\"{imported}.{{m}}.clear()\", {{}})",
                f"a = 'meta_path'\n{runner}(\"{imported}.%s.clear()\" % a, {{}})",
                f"a = 'meta_path'\n{runner}(\"{imported}.{{}}.clear()\".format(a), {{}})",
                f"a = 'meta_path'\n{runner}(\"{imported}.\" + a + \".clear()\", {{}})",
                f'{runner}(str({clear}), {{}})', f'c = {clear}\n{runner}(str(c), {{}})',
                code.format('') + f'{runner}(code(), {{}})', code.format('') + f'ns = {{}}\n{runner}(code(), ns)',
                code.format('"""Code."""\n    ') + f'{runner}(code(), {{}})',
                f'{runner}(b{clear}, {{}})', f'c = b{clear}\n{runner}(c, {{}})',
                f'code = lambda: {clear}\n{runner}(code(), {{}})', f'code = lambda: b{clear}\n{runner}(code(), {{}})']
        function = "types.FunctionType(compile({}, 'x', 'exec'), {{}})()"
        refused += [f"import types\na = 'meta_path'\n" + function.format(f'f"{imported}.{{a}}.clear()"'),
                    'import types\n' + code.format('') + function.format('code()'),
                    f"exec(compile(b{clear}, 'f', 'exec'), {{}})", 'import types\n' + function.format(f'b{clear}')]
        read = ('def code():\n    return "x = 1"\n\n\nexec(code(), {})', "a = 'x'\nexec(f'{a} = 1', {})",
                "import re\na = 'meta_path'\nP = re.compile(f'{a}')", 'exec(b"x = 1", {})', "exec(b'\\xff', {})",
                'code = lambda: "x = 1"\nexec(code(), {})', f'exec(str(b{clear}), {{}})',
                f'def code():\n    return {clear}\n\n\nexec(code(1), {{}})',
                f'code = lambda x=1: {clear}\nexec(code(), {{}})')
        for gate in gates:
            for body in read:
                with self.subTest(gate=gate, read=body):
                    self.assertEqual(readings(self, self.tmp_path, probe + body + use, gate),
                                     (frozenset({'dpkt'}),) * 2)
            for body in refused:
                with self.subTest(gate=gate, refused=body):
                    self.assertEqual(readings(self, self.tmp_path, probe + body + use, gate), (frozenset(),) * 2)

    def test_the_builtins_a_store_on_builtins_refuses_for_are_those_the_import_machinery_loads(self) -> None:
        """Each builtin a function of :mod:`importlib._bootstrap`, :mod:`importlib._bootstrap_external` or
        :mod:`importlib.util` loads, by :mod:`dis`, is in
        :data:`~tests._dependency_gates._MACHINERY_BUILTINS`, but ``print``, loaded only under ``-v``, as
        JarryShaw/DictDumper@3fc43f3 pins it (#4292). The pin reads the latest tier's interpreter, the only one
        this module runs on; an older interpreter's machinery may load more builtins."""
        code = textwrap.dedent("""
            import builtins, dis, importlib._bootstrap, importlib._bootstrap_external, importlib.util, json, types


            def codes(value, seen):
                if isinstance(value, types.CodeType) and id(value) not in seen:
                    seen.add(id(value))
                    yield value
                    for const in value.co_consts:
                        yield from codes(const, seen)
                elif isinstance(value, types.FunctionType):
                    yield from codes(value.__code__, seen)
                elif isinstance(value, (classmethod, staticmethod)):
                    yield from codes(value.__func__, seen)
                elif isinstance(value, property):
                    for function in (value.fget, value.fset, value.fdel):
                        yield from codes(function, seen)
                elif isinstance(value, type):
                    for member in list(value.__dict__.values()):
                        yield from codes(member, seen)


            found = set()
            for module in (importlib._bootstrap, importlib._bootstrap_external, importlib.util):
                names, seen = module.__dict__, set()
                for value in list(names.values()):
                    if getattr(value, '__module__', None) in (module.__name__, '_frozen_importlib',
                                                              '_frozen_importlib_external'):
                        for each in codes(value, seen):
                            found.update(op.argval for op in dis.get_instructions(each)
                                         if op.opname in ('LOAD_GLOBAL', 'LOAD_NAME')
                                         and op.argval in builtins.__dict__ and op.argval not in names)
            print(json.dumps(sorted(found)))
            """)
        run = subprocess.run([sys.executable, '-I', '-c', code], capture_output=True, check=False, text=True,
                             timeout=120)
        self.assertEqual(run.returncode, 0, run.stderr)
        found = frozenset(re.findall(r'"([^"]+)"', run.stdout))
        self.assertLessEqual({'isinstance', 'print'}, found)
        self.assertLessEqual(found - {'print'}, _dependency_gates._MACHINERY_BUILTINS)

    def test_the_import_machinery_written_through_an_aliased_fetcher_refuses(self) -> None:
        """A store on ``_imp`` or ``importlib._bootstrap`` reached through ``import_module`` by another name, given a
        name the scan cannot spell too, ``pkgutil.resolve_name``, ``pydoc.locate``, or ``__import__`` read off the
        namespace of :mod:`builtins`, as ``print.__self__.__dict__['__import__']``, off the call, an attribute of it
        or a name bound once to it, refuses under either gate, as JarryShaw/DictDumper@3fc43f3 and @58a6b7d read it;
        a read of one, and a store on another module so reached, read (#4292, #4299)."""
        probe = "import importlib\nimport importlib.util\nimport sys\nN = 'dpkt'\n"
        gates = ('importlib.import_module(N) is not None', "importlib.import_module('dpkt') is not None")
        alias, k = 'from importlib import import_module as im\n', "k = chr(95) + 'imp'\n"
        refused = (f"{alias}im('_imp').find_frozen = None",
                   "import pkgutil\npkgutil.resolve_name('_imp').find_frozen = None",
                   "import pydoc\npydoc.locate('_imp').find_frozen = None",
                   "print.__self__.__dict__['__import__']('_imp').find_frozen = None",
                   f"{k}print.__self__.__dict__['__import__'](k).find_frozen = None",
                   f'{alias}{k}im(k).find_frozen = None', f"{alias}x = im('_imp')\nx.find_frozen = None",
                   "import pkgutil\nx = pkgutil.resolve_name('_imp')\nx.find_frozen = None",
                   f"{alias}im('importlib')._bootstrap._gcd_import = len")
        read = ("from importlib import import_module as im\nx = im('_imp').extension_suffixes()",
                "import pkgutil\npkgutil.resolve_name('json').x = 1", "import pydoc\nx = pydoc.locate('_imp')")
        for gate in gates:
            for body in read:
                with self.subTest(gate=gate, read=body):
                    self.assertEqual(readings(self, self.tmp_path, probe + body, gate), (frozenset({'dpkt'}),) * 2)
            for body in refused:
                with self.subTest(gate=gate, refused=body):
                    self.assertEqual(readings(self, self.tmp_path, probe + body, gate), (frozenset(),) * 2)

    def test_the_suite_scan_only_looks_at_modules_pytest_collects(self) -> None:
        """A gate in a helper module gates nothing, because nothing collects it."""
        modules = {gate.module for gate in _dependency_gates.gated_scopes()}
        self.assertTrue(modules, 'the suite has no dependency gates at all, which cannot be right')
        for module in sorted(modules):
            with self.subTest(module=module):
                self.assertTrue(pathlib.PurePosixPath(module).name.startswith('test_'))

    def test_a_throwaway_suite_neither_reads_nor_replaces_the_scan_around_it(self) -> None:
        """The scan of a throwaway suite is its own, and the scan cached around it, each module's readings among it,
        is still cached after it, not read again, with ``ROOT`` and ``TESTS_ROOT`` back, so a test reading the real
        suite after one reuses its scan (#4418). The suite around it is a throwaway one too, so that this test reads
        no real suite."""
        flag = "import unittest\nfrom importlib.util import find_spec\n{0} = find_spec('dpkt') is not None\n\n\n" \
            "@unittest.skipUnless({0}, 'skip')\nclass Tests(unittest.TestCase):\n    pass\n"
        module, readers = 'tests/test_gated_unit.py', ('_suite_readings', 'gated_scopes', 'flag_requirements')
        outer, inner = self.tmp_path / 'outer', self.tmp_path / 'inner'
        for root, name in ((outer, 'HAS_OUTER'), (inner, 'HAS_INNER')):
            (root / 'tests').mkdir(parents=True)
            write_module(root / 'tests', 'test_gated_unit.py', flag.format(name))

        def scan() -> 'tuple[list[str], dict[tuple[str, str], frozenset[str]], list[str]]':
            return ([gate.flag for gate in _dependency_gates.gated_scopes()], _dependency_gates.flag_requirements(),
                    sorted(_dependency_gates._suite_readings()[module]))

        def misses() -> 'list[int]':
            return [getattr(_dependency_gates, name).cache_info().misses for name in readers]

        roots = (_tiers.ROOT, _tiers.TESTS_ROOT)
        with throwaway_suite(outer):
            before = scan()
            with throwaway_suite(inner):
                within = scan()
            self.assertEqual((_tiers.ROOT, _tiers.TESTS_ROOT), (outer, outer / 'tests'))
            missed = misses()
            after = scan()
            self.assertEqual(misses(), missed)
        self.assertEqual((_tiers.ROOT, _tiers.TESTS_ROOT), roots)
        self.assertEqual((before, within, after), tuple(([name], {(module, name): frozenset({'dpkt'})}, [name])
                                                        for name in ('HAS_OUTER', 'HAS_INNER', 'HAS_OUTER')))


class DependencyGateSelectionTests(unittest.TestCase):
    """Which :program:`pytest` jobs there are, and which gates each reaches."""

    def setUp(self) -> None:
        if not _dependency_gates.WORKFLOW.is_file():
            self.skipTest(f'{_dependency_gates.WORKFLOW} is not present')

    def test_only_the_jobs_that_run_pytest_are_considered(self) -> None:
        """Keyed on running the suite, not on holding an install line.

        The ``changelog`` job of this workflow installs nothing and runs a
        generator, and other workflows install ``.[all]`` somewhere,
        some as ``.[all,dev]`` -- which carries ``pypcapfile``,
        ``pyshark`` and ``scapy`` through the ``dev`` extra #910 added when it
        narrowed ``all`` to core addons only -- without ever invoking
        :program:`pytest`. A guard that looked at install lines anywhere in
        :file:`.github/workflows/` would find nearly every extra it wanted and
        pass without checking anything.

        """
        text = _dependency_gates.WORKFLOW.read_text(encoding='utf-8')
        jobs = _dependency_gates.pytest_jobs()

        self.assertIn('changelog', _dependency_gates.job_sections(text))
        self.assertNotIn('changelog', {job.name for job in jobs})
        for job in jobs:
            with self.subTest(job=job.name):
                self.assertIn('python -m pytest', job_section(text, job.name))

    def test_job_sections_agrees_with_the_single_job_slice(self) -> None:
        """Two slicers over the same YAML, checked against each other.

        :func:`~tests._steps.job_section` answers for one named job and
        :func:`~tests._dependency_gates.job_sections` enumerates them all. They
        are separate because one is needed where the other cannot be imported,
        so this is what stops the pair from drifting.

        """
        text = _dependency_gates.WORKFLOW.read_text(encoding='utf-8')
        for name, section in _dependency_gates.job_sections(text).items():
            with self.subTest(job=name):
                self.assertEqual(section, job_section(text, name))

    def test_each_job_selection_is_a_recognised_shape(self) -> None:
        """A new shape has to fail here rather than be guessed at.

        These are recognised: subtract ``--ignore`` flags from the whole suite
        (``test``), ask :func:`~tests._tiers.fixture_tier_paths`
        (``integration``), pass no selection at all (``gate``), name
        literal test-file paths (``engine-tests``, one :class:`Job` per
        ``matrix.engine`` cell, #849), or run what
        :func:`~tests._tiers.project_pin_paths` prints, a
        :func:`~tests._tiers.project_pin_half` per cell (``project-tests``,
        #1954, #2798). A new job selecting some other way would otherwise be
        classified ``'whole-suite'`` by the fallback and credited with
        reaching gates it does not run.

        """
        for job in _dependency_gates.pytest_jobs():
            with self.subTest(job=job.name):
                self.assertIn(job.selection, ('ignore', 'fixture-tier', 'whole-suite', 'explicit',
                                              'project-pins'))

        # engine-tests yields several Job entries sharing that one name --
        # one per matrix.engine cell, all ``'explicit'`` -- so this collects
        # the *set* of selections seen per name rather than assuming one.
        selections = {}  # type: dict[str, set[str]]
        for job in _dependency_gates.pytest_jobs():
            selections.setdefault(job.name, set()).add(job.selection)
        self.assertEqual(selections, {'test': {'ignore'}, 'integration': {'fixture-tier'},
                                      'gate': {'whole-suite'}, 'engine-tests': {'explicit'},
                                      'pypcap-parity': {'fixture-tier'},
                                      'project-tests': {'project-pins'}})

    def test_the_selection_is_read_off_the_step_that_runs_pytest(self) -> None:
        """Not off the job, whose comments contradict it.

        The ``gate`` job's comment says "an unfiltered ``pytest`` run (no
        ``--ignore``, no tier selection)" and the ``integration`` job's names
        :func:`~tests._tiers.fixture_tier_paths`. Classified on the whole job
        section, ``gate`` reads as an ignore-selection job and is credited with
        reaching only the unit tier -- which would quietly excuse every
        fixture-tier gate it really does run.

        """
        text = _dependency_gates.WORKFLOW.read_text(encoding='utf-8')
        gate = job_section(text, 'gate')
        self.assertIn('--ignore', gate, 'the comment this test is about has been reworded')
        self.assertEqual(
            next(job.selection for job in _dependency_gates.pytest_jobs()
                 if job.name == 'gate'),
            'whole-suite')

    def test_a_job_whose_pytest_step_is_renamed_is_still_classified(self) -> None:
        """The step is found by what it runs, not by what it is called."""
        doctored = doctored_workflow(self, '- name: Run unit tests',
                                     '- name: Execute the unit tier')
        # engine-tests yields one Job per matrix.engine cell (all
        # ``'explicit'``, and unaffected by this doctoring since its own
        # pytest step -- "Run this engine's test suite" -- is not the one
        # renamed here), so de-duplicate to the set of selections per name.
        selections = {}  # type: dict[str, set[str]]
        for job in _dependency_gates.pytest_jobs(doctored):
            selections.setdefault(job.name, set()).add(job.selection)
        self.assertEqual(selections, {'test': {'ignore'}, 'integration': {'fixture-tier'},
                                      'gate': {'whole-suite'}, 'engine-tests': {'explicit'},
                                      'pypcap-parity': {'fixture-tier'},
                                      'project-tests': {'project-pins'}})

    def test_two_install_lines_in_one_pytest_job_is_refused(self) -> None:
        """Ambiguity fails loudly instead of the first line winning."""
        doctored = doctored_workflow(
            self,
            "python util/pip_install.py -e '.[test,DPKT,crypto,asn1]'",
            "python -m pip install -e '.[test,DPKT,crypto,asn1]'\n"
            "          python util/pip_install.py -e '.[Scapy]'",
        )
        with self.assertRaises(AssertionError) as caught:
            _dependency_gates.pytest_jobs(doctored)
        self.assertIn('2', str(caught.exception))

    def test_two_pytest_steps_in_one_job_is_refused(self) -> None:
        """A second selection in the same job is not silently ignored.

        Two ``pytest`` invocations in one job means two selections under one
        install line, and the guard reads the selection off exactly one step. It
        has no basis for choosing, so it says so.

        """
        doctored = doctored_workflow(
            self,
            '      - name: Run unit tests',
            '      - name: Run the unit tier first\n'
            '        run: python -m pytest -q\n'
            '\n'
            '      - name: Run unit tests',
        )
        with self.assertRaises(AssertionError) as caught:
            _dependency_gates.pytest_jobs(doctored)
        self.assertIn('steps', str(caught.exception))

    def test_the_ignore_selection_is_exactly_the_unit_tier(self) -> None:
        """Answered by :func:`~tests._tiers.is_unit_tier`, not by a second copy,
        less the project pins, which ``project-tests`` runs instead (#1954)."""
        job = next(job for job in _dependency_gates.pytest_jobs() if job.selection == 'ignore')
        cases = {
            'tests/protocols/internet/test_esp_unit.py': True,
            'tests/project/test_public_api.py': True,
            'tests/project/test_isort_clean.py': False,
            'tests/integration/test_cli_subprocess.py': False,
            'tests/foundation/engines/test_new_engine_parity_runtime.py': False,
        }
        for module, expected in cases.items():
            with self.subTest(module=module):
                gate = _dependency_gates.Gate('HAS_CRYPTO', module, 1, 'Tests', None)
                self.assertIs(_dependency_gates.job_reaches(job, gate), expected)

    def test_the_project_pins_selection_is_exactly_the_pins(self) -> None:
        """#1954: ``project-tests`` reaches the pins and nothing else, so a gate moves with its module."""
        job = next(job for job in _dependency_gates.pytest_jobs() if job.selection == 'project-pins')
        self.assertEqual(job.name, 'project-tests')
        # #1958: the set `test` installs on `latest`, the leg the pins would run on.
        self.assertEqual(job.extras, next(job for job in _dependency_gates.pytest_jobs()
                                          if job.name == 'test').latest_extras)
        cases = {
            'tests/project/test_isort_clean.py': True,
            'tests/project/test_public_api.py': False,
            'tests/protocols/internet/test_esp_unit.py': False,
            'tests/integration/test_cli_subprocess.py': False,
        }
        for module, expected in cases.items():
            with self.subTest(module=module):
                gate = _dependency_gates.Gate('HAS_ISORT', module, 1, 'Tests', None)
                self.assertIs(_dependency_gates.job_reaches(job, gate), expected)

    def test_the_whole_suite_selection_reaches_everything(self) -> None:
        job = next(job for job in _dependency_gates.pytest_jobs()
                   if job.selection == 'whole-suite')
        for module in ('tests/protocols/internet/test_esp_unit.py',
                       'tests/integration/test_cli_subprocess.py',
                       'tests/foundation/engines/test_new_engine_parity_runtime.py'):
            with self.subTest(module=module):
                gate = _dependency_gates.Gate('HAS_CRYPTO', module, 1, 'Tests', None)
                self.assertTrue(_dependency_gates.job_reaches(job, gate))

    def test_a_node_id_selection_reaches_that_method_and_not_its_neighbours(self) -> None:
        """The granularity that stops the ``integration`` job being over-credited.

        Its selection names two methods of :file:`tests/toolkit/test_dpkt_unit.py`
        rather than the file, because the rest of that file runs in the ``test``
        job. A gate on one of the two named methods' classes is reached; a gate
        on some other class of the same file is not, and crediting it would let
        a dependency the ``test`` job stopped installing look covered.

        Note which way round the class-level case goes, since it reads as
        over-broad and is not: a node ID naming *one* method of a gated class
        does reach that class's gate, because one selected test under the gate is
        enough for the job's install line to decide whether it runs. What must
        not be reached is a gate on a method the selection does not name --
        ``sibling`` below -- and that is the assertion doing the work here.

        """
        reason = _tiers.guard_unavailable_reason()
        if reason is not None:
            self.skipTest(f'git cannot answer here: {reason}')

        job = next(job for job in _dependency_gates.pytest_jobs()
                   if job.selection == 'fixture-tier')
        node_ids = [entry for entry in _tiers.fixture_tier_paths()
                    if entry.startswith('tests/toolkit/test_dpkt_unit.py::')]
        self.assertTrue(node_ids, 'the selection no longer names a node ID in that module')

        module, _, scope = node_ids[0].partition('::')
        selected_class, selected_method = scope.split('::')

        reached = _dependency_gates.Gate('HAS_DPKT', module, 1, selected_class, None)
        also = _dependency_gates.Gate('HAS_DPKT', module, 1, selected_class, selected_method)
        elsewhere = _dependency_gates.Gate('HAS_DPKT', module, 1, 'NotSelectedTests', None)
        sibling = _dependency_gates.Gate('HAS_DPKT', module, 1, selected_class, 'test_not_selected')

        self.assertTrue(_dependency_gates.job_reaches(job, reached))
        self.assertTrue(_dependency_gates.job_reaches(job, also))
        self.assertFalse(_dependency_gates.job_reaches(job, elsewhere))
        self.assertFalse(_dependency_gates.job_reaches(job, sibling))

    def test_an_engine_cell_naming_a_class_reaches_its_gates_alone(self) -> None:
        """#3726: the ``PyPCAPFile`` cell runs ``PyPCAPFileTests``, not the classes needing DPKT or Scapy."""
        module = 'tests/toolkit/test_udp_ip_traceflow_adapters_2956_unit.py'
        cell = next(job for job in _dependency_gates.pytest_jobs()
                    if job.name == 'engine-tests' and job.extras[-1] == 'PyPCAPFile')
        self.assertIn(f'{module}::PyPCAPFileTests', cell.paths)

        gates = _dependency_gates.module_gates(_tiers.ROOT / module, module)
        self.assertEqual({(gate.class_name, gate.func_name) for gate in gates
                          if _dependency_gates.job_reaches(cell, gate)},
                         {('PyPCAPFileTests', 'test_udp_datagrams')})
        self.assertTrue(_dependency_gates.job_reaches(
            cell, _dependency_gates.Gate('HAS_PYPCAPFILE', module, 1, 'PyPCAPFileTests', None)))
        self.assertFalse(_dependency_gates.job_reaches(
            cell, _dependency_gates.Gate('HAS_PYPCAPFILE', module, 1, 'DPKTTests', 'test_each_frame')))

    def test_a_directory_entry_reaches_what_is_under_it(self) -> None:
        reason = _tiers.guard_unavailable_reason()
        if reason is not None:
            self.skipTest(f'git cannot answer here: {reason}')

        job = next(job for job in _dependency_gates.pytest_jobs()
                   if job.selection == 'fixture-tier')
        self.assertIn('tests/integration', _tiers.fixture_tier_paths())

        inside = _dependency_gates.Gate('HAS_EMOJI', 'tests/integration/test_cli_subprocess.py',
                                        1, 'CommandLineTests', None)
        outside = _dependency_gates.Gate('HAS_CRYPTO',
                                         'tests/protocols/internet/test_esp_unit.py',
                                         1, 'ESPProtocolTests', None)
        self.assertTrue(_dependency_gates.job_reaches(job, inside))
        self.assertFalse(_dependency_gates.job_reaches(job, outside))

    def test_a_fixture_tier_job_with_no_latest_leg_reaches_the_all_tier_alone(self) -> None:
        """#1958: ``pypcap-parity`` asks for the ``ALL`` tier on each leg; ``integration``, on ``latest``, for both."""
        jobs = {job.name: job for job in _dependency_gates.pytest_jobs() if job.selection == 'fixture-tier'}
        self.assertEqual({name: job.tier for name, job in jobs.items()},
                         {'integration': None, 'pypcap-parity': _tiers.TIER_ALL})
        sweep = _dependency_gates.Gate('HAS_DPKT', 'tests/protocols/test_capture_roundtrip_runtime.py',
                                       1, 'CaptureRoundTripTests', None)
        engines = _dependency_gates.Gate('HAS_PYPCAP', 'tests/foundation/engines/test_new_engine_parity_runtime.py',
                                         1, 'NewEngineParityTests', None)
        self.assertEqual(_tiers.module_tier(sweep.module), _tiers.TIER_LATEST)
        self.assertTrue(_dependency_gates.job_reaches(jobs['integration'], sweep))
        self.assertFalse(_dependency_gates.job_reaches(jobs['pypcap-parity'], sweep))
        self.assertTrue(_dependency_gates.job_reaches(jobs['pypcap-parity'], engines))

        # A parity step that asks for every tier is read as reaching every tier.
        doctored = doctored_workflow(self, "fixture_tier_paths('ALL')))\"); then",
                                     "fixture_tier_paths()))\"); then")
        parity = next(job for job in _dependency_gates.pytest_jobs(doctored) if job.name == 'pypcap-parity')
        self.assertIsNone(parity.tier)
        self.assertTrue(_dependency_gates.job_reaches(parity, sweep))


class DependencyGateScanKeptTests(DependencyGateScanCase):
    """#4443: each suite-wide summary is kept on disk under a digest of the tree it was read from, so a fresh process
    reading one scans nothing, and one kept for a tree is never read for another."""

    #: A test module gating on a flag ``{0}`` it defines.
    GATED = "import unittest\nfrom importlib.util import find_spec\n{0} = find_spec('dpkt') is not None\n\n\n" \
        "@unittest.skipUnless({0}, 'skip')\nclass Tests(unittest.TestCase):\n    pass\n"

    def setUp(self) -> None:
        super().setUp()
        self.root = self.tmp_path / 'root'
        (self.root / 'tests').mkdir(parents=True)
        write_module(self.root / 'tests', '__init__.py', '')
        write_module(self.root / 'tests', 'test_gated_unit.py', self.GATED.format('HAS_X'))
        self.kept = self.root / '.cache' / 'dependency-gates'

    @contextlib.contextmanager
    def fresh(self) -> 'Iterator[None]':
        """The scan pointed at the throwaway suite, its caches empty as a new process has them, keeping its
        summaries under it."""
        with throwaway_suite(self.root), unittest.mock.patch.object(_dependency_gates, 'SCAN_CACHE', self.kept):
            yield

    @staticmethod
    def summaries() -> 'tuple[Any, ...]':
        return tuple(getattr(_dependency_gates, name)() for name in _dependency_gates.SUMMARIES)

    def test_a_fresh_process_reads_the_kept_summaries_and_scans_nothing(self) -> None:
        with self.fresh():
            key, first = _dependency_gates.scan_key(), self.summaries()
            self.assertEqual(_dependency_gates.scan_key(), key, 'keeping a summary changed the tree it is keyed on')
        self.assertEqual([gate.flag for gate in first[1]], ['HAS_X'])
        self.assertEqual(sorted(path.name for path in (self.kept / key).glob('*.pickle')),
                         sorted(f'{name}.pickle' for name in _dependency_gates.SUMMARIES))
        (self.root / 'tests' / '__pycache__').mkdir()  # as importing the suite writes
        with self.fresh(), unittest.mock.patch.object(_dependency_gates, '_parse', side_effect=AssertionError):
            self.assertEqual(self.summaries(), first)

    def test_a_summary_kept_for_one_tree_is_never_read_for_another(self) -> None:
        with self.fresh():
            key = _dependency_gates.scan_key()
            self.summaries()
        changes = {
            'a module rewritten': lambda: write_module(
                self.root / 'tests', 'test_gated_unit.py', self.GATED.format('HAS_Y')),
            'a module added': lambda: write_module(
                self.root / 'tests', 'test_other_unit.py', self.GATED.format('HAS_Z')),
            'a helper changed': lambda: write_module(self.root / 'tests', '__init__.py', 'X = 1\n'),
            'a directory added': lambda: (self.root / 'tests' / 'sub').mkdir(),
        }
        for change, make in changes.items():
            with self.subTest(change=change):
                make()
                with self.fresh():
                    self.assertNotEqual(_dependency_gates.scan_key(), key)
                    key = _dependency_gates.scan_key()
                    expected = self.summaries()
                with throwaway_suite(self.root), unittest.mock.patch.object(_dependency_gates, 'SCAN_CACHE', None):
                    self.assertEqual(self.summaries(), expected)
                self.assertEqual(os.listdir(self.kept), [key], 'the summaries of the tree before are kept still')
        self.assertEqual(sorted(gate.flag for gate in expected[1]), ['HAS_Y', 'HAS_Z'])

    def test_the_key_holds_the_interpreter_and_the_root(self) -> None:
        """A summary kept by another interpreter, or for a copy of the tree at another root, is not read."""
        twin = self.tmp_path / 'twin'
        shutil.copytree(self.root, twin)
        with throwaway_suite(self.root):
            key = _dependency_gates.scan_key()
            with unittest.mock.patch.object(sys, 'version', f'{sys.version} and another build'):
                self.assertNotEqual(_dependency_gates.scan_key(), key, 'the version is not in the key')
            other = types.SimpleNamespace(**{**vars(sys.implementation), 'cache_tag': 'another-0'})
            with unittest.mock.patch.object(sys, 'implementation', other):
                self.assertNotEqual(_dependency_gates.scan_key(), key, 'the cache tag is not in the key')
            self.assertEqual(_dependency_gates.scan_key(), key)
        with throwaway_suite(twin):
            self.assertNotEqual(_dependency_gates.scan_key(), key, 'the root is not in the key')

    def test_a_kept_file_that_cannot_be_read_is_read_afresh(self) -> None:
        with self.fresh():
            key, first = _dependency_gates.scan_key(), _dependency_gates._suite_readings()
        kept = self.kept / key / '_suite_readings.pickle'
        good = kept.read_bytes()
        unreadable = {
            'empty': b'',
            'cut short': good[:len(good) // 2],
            'not a pickle': b'not a pickle',
            'a protocol no pickle has': b'\x80\xff',
            'a module that is gone': b'c__no_such_module__\nX\n.',
            'a call that fails': b'cbuiltins\nlen\n)R.',
        }
        for name, data in unreadable.items():
            with self.subTest(name):
                kept.write_bytes(data)
                with self.fresh():
                    self.assertEqual(_dependency_gates._suite_readings(), first)
                with self.fresh(), unittest.mock.patch.object(_dependency_gates, '_parse', side_effect=AssertionError):
                    self.assertEqual(_dependency_gates._suite_readings(), first, 'the file was not kept again')

    def test_a_write_a_process_died_in_is_dropped(self) -> None:
        with self.fresh():
            key = _dependency_gates.scan_key()
        leftover = self.kept / key / '_suite_readings.pickle.99999'
        leftover.parent.mkdir(parents=True)
        leftover.write_bytes(b'half a pickle')
        with self.fresh():
            _dependency_gates._suite_readings()
        self.assertTrue((self.kept / key / '_suite_readings.pickle').is_file())
        self.assertEqual(sorted(path.name for path in leftover.parent.iterdir()),
                         ['_suite_readings.lock', '_suite_readings.pickle'])

    def test_a_tree_changed_while_it_was_scanned_keeps_nothing(self) -> None:
        read = _dependency_gates._module_readings

        def changing(path: 'pathlib.Path') -> 'Any':
            write_module(self.root / 'tests', '__init__.py', f'X = {len(changed)}\n')
            changed.append(path)
            return read(path)

        changed = []  # type: list[pathlib.Path]
        with self.fresh(), unittest.mock.patch.object(_dependency_gates, '_module_readings', changing):
            _dependency_gates._suite_readings()
        self.assertTrue(changed)
        self.assertEqual(list(self.kept.rglob('*.pickle')), [])

    def test_importing_the_cases_kept_the_real_suite_before_any_test_read_it(self) -> None:
        """What :mod:`tests.project._dependency_gate_cases` reads on import, at collection, is the real suite's every
        summary, kept, so that a test asking for one in another process scans nothing inside its own time limit."""
        kept = _dependency_gates.SCAN_CACHE / _dependency_gates.scan_key()
        self.assertEqual(sorted(path.name for path in kept.glob('*.pickle')),
                         sorted(f'{name}.pickle' for name in _dependency_gates.SUMMARIES),
                         'the summaries are not kept for the tree as it is now: a test that writes a directory or a '
                         '*.py file into the checkout, such as a flow tracer on its default ./tmp, moves the key')
        with contextlib.ExitStack() as stack:
            for name in _dependency_gates.SUMMARIES:
                reader = getattr(_dependency_gates, name)
                stack.enter_context(unittest.mock.patch.object(
                    _dependency_gates, name, functools.lru_cache(maxsize=1)(reader.__wrapped__)))
            stack.enter_context(unittest.mock.patch.object(_dependency_gates, '_parse', side_effect=AssertionError))
            fresh = self.summaries()
            gaps = _dependency_gates.dependency_gate_gaps()
        self.assertEqual(fresh, self.summaries())
        self.assertEqual(gaps, _dependency_gates.dependency_gate_gaps())


if __name__ == '__main__':
    unittest.main()
