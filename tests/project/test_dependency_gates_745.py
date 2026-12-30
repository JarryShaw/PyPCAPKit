# -*- coding: utf-8 -*-
"""#745: every CI job that reaches a ``HAS_*`` gate installs what the gate asks for.

The tier rule decides *which* job collects a test, and :mod:`tests._dependency_gates`
decides whether that job installs what the test is gated on. A
``skipUnless(HAS_CRYPTO, ...)`` reached only by a job that does not install
``cryptography`` is a test that never runs and never says so -- #729 and #738 were
that defect, and #745 is the ticket for stopping the third instance.

These read :file:`pyproject.toml`, the workflows, the test modules and modules
written to temporary files, none of which differs by interpreter, and nothing at
collection asks :mod:`tests._dependency_gates`. So they run on ``latest`` alone,
in a project pin, rather than on every leg with :file:`tests/test_tier_guard.py`
(#3547).

"""
from __future__ import annotations

import ast
import itertools
import pathlib
import re
import subprocess
import sys
import sysconfig
import tempfile
import textwrap
import threading
import unittest
import unittest.mock
from typing import TYPE_CHECKING, cast

from tests import _dependency_gates, _tiers
from tests._steps import job_section
from tests._support import write_module

if TYPE_CHECKING:
    from typing import Optional

#: Test tier (#1958): reads the repository's text, the same on every interpreter,
#: on ``latest`` alone (#3547).
__tier__ = 'LATEST'


#: A module opening with ``header`` that defines ``HAS_X`` as ``condition`` and gates a test on it inline.
GATED = '''
import unittest
{header}


HAS_X = {condition}


class Tests(unittest.TestCase):
    @unittest.skipUnless({condition}, 'skip')
    def test_it(self):
        pass
'''


def readings(case: 'unittest.TestCase', directory: 'pathlib.Path', header: 'str',
             condition: 'str') -> 'tuple[frozenset[str], Optional[frozenset[str]]]':
    """What ``condition`` requires as the flag and as the inline gate of :data:`GATED`; :data:`None` for the
    inline one where it probes nothing and so is no gate."""
    module = write_module(directory, 'test_read_unit.py', GATED.format(header=header, condition=condition))
    flags = _dependency_gates.module_flag_requirements(module)
    inline = _dependency_gates.module_inline_requirements(module)
    case.assertLessEqual(set(inline), {condition})
    return flags['HAS_X'], inline.get(condition)


def doctored_workflow(case: 'unittest.TestCase', old: 'str', new: 'str') -> 'pathlib.Path':
    """A throwaway copy of the unit-test workflow, with ``old`` replaced by ``new``.

    The only honest way to show a guard works is to break the thing it guards
    and watch it fire, and the thing
    :class:`DependencyGateFalsifiabilityTests` guards is a file no test may edit
    in place -- so the break happens on a copy and
    :func:`~tests._dependency_gates.dependency_gate_gaps` is pointed at that.
    ``old`` has to still be present, or the test would be proving nothing about
    a workflow that has since been rewritten.

    """
    text = _dependency_gates.WORKFLOW.read_text(encoding='utf-8')
    case.assertIn(old, text, f'{old!r} is no longer in the workflow')
    tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-doctored-workflow-')
    case.addCleanup(tmpdir.cleanup)
    path = pathlib.Path(tmpdir.name) / 'unit-tests.yml'
    path.write_text(text.replace(old, new, 1), encoding='utf-8')
    return path


def doctored_pyproject(case: 'unittest.TestCase', old: 'str', new: 'str') -> 'pathlib.Path':
    """A throwaway copy of :file:`pyproject.toml`, with ``old`` replaced by ``new``.

    :func:`doctored_workflow` for the *other* input, and it needs one thing that
    one does not. :func:`~tests._dependency_gates.dependency_gate_gaps` takes a
    workflow path as an argument, so doctoring a workflow needs no patching at
    all; :file:`pyproject.toml` is reached through the
    :data:`~tests._dependency_gates.PYPROJECT` module constant by two
    :func:`functools.lru_cache`\\ d readers, so a caller has to patch the
    constant *and* clear both caches -- on the way in, or the real reading is
    still cached, and on the way out, or the doctored one leaks into every test
    that runs afterwards. Registering those cleanups here is the point of having
    a helper rather than open-coding it.

    """
    text = _dependency_gates.PYPROJECT.read_text(encoding='utf-8')
    case.assertIn(old, text, f'{old!r} is no longer in pyproject.toml')
    tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-doctored-pyproject-')
    case.addCleanup(tmpdir.cleanup)
    path = pathlib.Path(tmpdir.name) / 'pyproject.toml'
    path.write_text(text.replace(old, new, 1), encoding='utf-8')

    case.addCleanup(_dependency_gates.extras_providing.cache_clear)
    case.addCleanup(_dependency_gates.declared_requirements.cache_clear)
    _dependency_gates.declared_requirements.cache_clear()
    _dependency_gates.extras_providing.cache_clear()
    return path


class DependencyRequirementTests(unittest.TestCase):
    """Reading :file:`pyproject.toml`, and deciding what an extra provides.

    The interesting case is an extra *of a requirement*: the ``test`` extra
    carries plain ``beautifulsoup4`` and the ``vendor`` extra carries
    ``beautifulsoup4[html5lib]``, and the difference between them is exactly the
    difference between ``HAS_CRAWLER_DEPS``, which CI satisfies, and
    ``HAS_VENDOR_DEPS``, which it does not. Collapse the two and the guard
    reports one of them wrongly.

    """

    def test_a_requirement_splits_into_name_extras_and_marker(self) -> None:
        cases = {
            'dpkt': ('dpkt', frozenset(), None),
            'cryptography>=3.4': ('cryptography', frozenset(), None),
            "pypcapfile; python_version < '3.12'":
                ('pypcapfile', frozenset(), "python_version < '3.12'"),
            'requests[socks]': ('requests', frozenset({'socks'}), None),
            'beautifulsoup4[html5lib]': ('beautifulsoup4', frozenset({'html5lib'}), None),
            "pcap-ct>=1.3.0b3; python_version >= '3.10'":
                ('pcap-ct', frozenset(), "python_version >= '3.10'"),
        }
        for text, expected in cases.items():
            with self.subTest(requirement=text):
                requirement = _dependency_gates.requirement_key(text)
                self.assertEqual(
                    (requirement.name, requirement.extras, requirement.marker), expected)
                self.assertEqual(requirement.text, text)

    def test_names_compare_per_pep_503(self) -> None:
        """``pcap_ct``, ``PCAP.CT`` and ``pcap-ct`` are one distribution."""
        for spelling in ('pcap_ct', 'PCAP.CT', 'pcap--ct', 'Pcap-CT'):
            with self.subTest(spelling=spelling):
                self.assertEqual(_dependency_gates.requirement_key(spelling).name, 'pcap-ct')

    def test_asking_for_an_extra_of_a_requirement_is_not_symmetric(self) -> None:
        """The asymmetry the whole ``HAS_VENDOR_DEPS`` verdict rests on.

        ``beautifulsoup4[html5lib]`` installs ``beautifulsoup4``, so it provides
        it. Plain ``beautifulsoup4`` does not install ``html5lib``, so it does
        not provide ``beautifulsoup4[html5lib]``. A matcher that compared only
        distribution names would call the ``test`` extra sufficient for the
        vendor modules that need :mod:`html5lib`, and the methods they hold
        would read as covered while they went on skipping.

        """
        plain = (_dependency_gates.requirement_key('beautifulsoup4'),)
        with_extra = (_dependency_gates.requirement_key('beautifulsoup4[html5lib]'),)

        self.assertTrue(_dependency_gates.provided_by(with_extra, 'beautifulsoup4'))
        self.assertTrue(_dependency_gates.provided_by(with_extra, 'beautifulsoup4[html5lib]'))
        self.assertTrue(_dependency_gates.provided_by(plain, 'beautifulsoup4'))
        self.assertFalse(_dependency_gates.provided_by(plain, 'beautifulsoup4[html5lib]'))

    def test_a_version_specifier_and_a_marker_do_not_defeat_matching(self) -> None:
        requirements = (_dependency_gates.requirement_key("pypcapfile; python_version < '3.12'"),
                        _dependency_gates.requirement_key('cryptography>=3.4'))
        self.assertTrue(_dependency_gates.provided_by(requirements, 'pypcapfile'))
        self.assertTrue(_dependency_gates.provided_by(requirements, 'cryptography'))
        self.assertFalse(_dependency_gates.provided_by(requirements, 'dpkt'))

    def test_the_extras_read_back_what_pyproject_declares(self) -> None:
        """Spot checks on the extras the rest of this suite reasons about."""
        declared = _dependency_gates.declared_requirements()

        # A second line caps PyPy below 3.11 (#2040), and ESP's RFC 9227 suites
        # need gostcrypto (#3009).
        self.assertEqual(
            [requirement.text for requirement in declared['crypto']],
            ["cryptography>=3.4; platform_python_implementation != 'PyPy' or python_version >= '3.11'",
             "cryptography>=3.4,<46; platform_python_implementation == 'PyPy' and python_version < '3.11'",
             'gostcrypto==1.2.5'])
        self.assertTrue(_dependency_gates.provided_by(declared['asn1'], 'pycrate'))
        # No ``NGAP`` alias (#3659); pip compares extras case-insensitively.
        self.assertNotIn('ngap', {name.lower() for name in declared})
        self.assertTrue(_dependency_gates.provided_by(declared['cli'], 'emoji'))
        # The `test` extra carries requests and bs4 (#507) but not html5lib.
        self.assertTrue(_dependency_gates.provided_by(declared['test'], 'requests'))
        self.assertTrue(_dependency_gates.provided_by(declared['test'], 'beautifulsoup4'))
        self.assertFalse(
            _dependency_gates.provided_by(declared['test'], 'beautifulsoup4[html5lib]'))
        self.assertTrue(
            _dependency_gates.provided_by(declared['vendor'], 'beautifulsoup4[html5lib]'))

    def test_a_bracket_inside_a_requirement_does_not_end_the_array(self) -> None:
        """``vendor`` is the case a "slice to the first ``]``" parse gets wrong.

        ``vendor = [ "requests[socks]", "beautifulsoup4[html5lib]", "pycrate" ]``
        holds two closing brackets before its own, so a naive scan stops inside
        the first requirement and reports an extra with one malformed entry.
        ``pycrate`` (added for GitHub issue #880's NGAP crawlers -- the owner's
        ruling was to declare it in this extra rather than install it ad hoc in
        a workflow) carries no brackets of its own; it is here so the third
        entry does not silently vanish from the sweep the way a truncated parse
        would drop it too.

        """
        declared = _dependency_gates.declared_requirements()
        self.assertEqual({requirement.name for requirement in declared['vendor']},
                         {'requests', 'beautifulsoup4', 'pycrate'})

    def test_a_hash_inside_a_requirement_is_no_comment(self) -> None:
        text = 'extra = [\n    "pkg @ https://example.com/pkg.zip#sha256=0",  # a comment\n]\n'
        array = _dependency_gates._toml_array(text, 'extra')
        self.assertEqual([requirement.text for requirement in array or ()],
                         ['pkg @ https://example.com/pkg.zip#sha256=0'])

    def test_all_is_narrowed_to_core_addons_by_910(self) -> None:
        """#910: ``all`` means core addons only, not every engine an end user might want.

        The owner's ruling limits ``all`` to the core addons -- ``cli``,
        ``crypto`` and ``pycrate`` (``asn1``) -- and the third-party capture
        engines (``dpkt``, ``scapy``, ``pyshark``, ``pypcapfile``) have their
        own on-demand extras instead, covered by
        :meth:`test_dev_carries_what_the_toolchain_imports`.

        """
        declared = _dependency_gates.declared_requirements()
        for provider in ('emoji', 'cryptography', 'pycrate'):
            with self.subTest(provider=provider):
                self.assertTrue(_dependency_gates.provided_by(declared['all'], provider))
        for removed in ('dpkt', 'scapy', 'pyshark', 'pypcapfile', 'requests', 'beautifulsoup4'):
            with self.subTest(removed=removed):
                self.assertFalse(_dependency_gates.provided_by(declared['all'], removed))

    def test_dev_carries_what_the_toolchain_imports(self) -> None:
        """#910's ``dev`` extra: what pylint/mypy/Sphinx need to see, not what an end user wants.

        Installed alongside ``all`` (``.[all,dev]``) by ``lint.yml`` and
        ``deploy-pages.yml``, so that the narrowed ``all`` above does not also
        grow ``lint.yml``'s own ``import-error`` messages. Deliberately does *not* repeat
        ``pypcap``/``pcap-ct``: those two stay out of every extra, and adding
        them here would install a C extension or a pre-release just to resolve
        an import CI has already decided to carry as an advisory finding.

        """
        declared = _dependency_gates.declared_requirements()
        self.assertIn('dev', declared)
        for provider in ('dpkt', 'scapy', 'pyshark', 'pypcapfile', 'requests', 'beautifulsoup4'):
            with self.subTest(provider=provider):
                self.assertTrue(_dependency_gates.provided_by(declared['dev'], provider))
        for absent in ('pypcap', 'pcap-ct'):
            with self.subTest(absent=absent):
                self.assertFalse(_dependency_gates.provided_by(declared['dev'], absent))

    def test_scapy_is_floored_at_the_first_release_main_passes_on(self) -> None:
        """#1572: ``Scapy`` and ``dev`` both require ``scapy>=2.6.0``.

        On 2.5.0 ``main`` reads a PCAP-NG nanosecond interface as microseconds and
        ``packet2dict`` reports DNS records and field order differently; 2.6.0, the
        next release, fixes all three. Unmarked: 2.6.0 needs Python 3.7, below this
        project's ``requires-python`` floor (#2051).

        """
        declared = _dependency_gates.declared_requirements()
        floor = 'scapy>=2.6.0'
        self.assertEqual([requirement.text for requirement in declared['Scapy']], [floor])
        self.assertIn(floor, [requirement.text for requirement in declared['dev']])

    def test_the_core_dependencies_are_read_from_project_not_build_system(self) -> None:
        """``[build-system] requires`` also holds ``setuptools``; this is not it."""
        core = _dependency_gates.declared_requirements()[_dependency_gates.CORE]
        names = {requirement.name for requirement in core}
        self.assertLessEqual({'dictdumper', 'chardet', 'aenum', 'tbtrim'}, names)
        self.assertNotIn('setuptools', names)

    def test_every_extra_any_pytest_job_installs_is_declared(self) -> None:
        """An install line naming an extra that does not exist resolves to nothing."""
        if not _dependency_gates.WORKFLOW.is_file():
            self.skipTest(f'{_dependency_gates.WORKFLOW} is not present')

        declared = _dependency_gates.declared_requirements()
        jobs = _dependency_gates.pytest_jobs()
        self.assertTrue(jobs, 'no job in the workflow runs pytest, which cannot be right')
        for job in jobs:
            self.assertTrue(job.extras, f'the {job.name!r} job installs no extra at all')
            for extra in job.extras:
                with self.subTest(job=job.name, extra=extra):
                    self.assertIn(extra, declared)


class DependencyGateScanTests(unittest.TestCase):
    """Finding the gates, and resolving what each flag requires.

    Driven against modules written for the purpose rather than against the
    suite, for :class:`~tests.test_tier_guard.AuditTests`' reason: each shape
    needs a case that fails without the code handling it, and several of these
    shapes appear exactly once in the real tree.

    """

    def setUp(self) -> None:
        tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-dependency-gates-')
        self.addCleanup(tmpdir.cleanup)
        self.tmp_path = pathlib.Path(tmpdir.name)

    def test_class_level_and_method_level_gates_are_both_found(self) -> None:
        """The claim #745 makes: a text search misses most of them.

        Both decorators below gate tests on ``HAS_DPKT``, and the class-level
        one gates two methods through a single line. Counting decorators that
        sit next to a ``def`` finds one of the two; counting both finds the gate
        on ``Two`` that darkens ``test_a`` and ``test_b`` together.

        The line reported is the decorated ``class`` or ``def``, not the
        decorator above it -- 5 and 15 below, where the decorators are on 4 and
        14 -- because that is the line a reader is being sent to.

        """
        module = write_module(self.tmp_path, 'test_gates_unit.py', """
            import unittest


            @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
            class Two(unittest.TestCase):
                def test_a(self):
                    pass

                def test_b(self):
                    pass


            class One(unittest.TestCase):
                @unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
                def test_c(self):
                    pass
            """)

        gates = _dependency_gates.module_gates(module, 'test_gates_unit.py')
        self.assertEqual(
            [(gate.flag, gate.lineno, gate.class_name, gate.func_name) for gate in gates],
            [('HAS_DPKT', 5, 'Two', None), ('HAS_DPKT', 15, 'One', 'test_c')],
        )

    def test_a_decorator_that_is_not_skip_unless_is_ignored(self) -> None:
        """``skipIf`` inverts the condition, and ``expectedFailure`` is unrelated."""
        module = write_module(self.tmp_path, 'test_other_unit.py', """
            import unittest


            class Tests(unittest.TestCase):
                @unittest.skipIf(HAS_DPKT, 'dpkt is installed')
                def test_a(self):
                    pass

                @unittest.expectedFailure
                def test_b(self):
                    pass
            """)
        self.assertEqual(_dependency_gates.module_gates(module, 'test_other_unit.py'), ())

    def test_a_module_level_function_gate_reports_no_class(self) -> None:
        module = write_module(self.tmp_path, 'test_bare_unit.py', """
            import unittest


            @unittest.skipUnless(HAS_EMOJI, 'emoji not installed')
            def test_it():
                pass
            """)
        gates = _dependency_gates.module_gates(module, 'test_bare_unit.py')
        self.assertEqual([(gate.class_name, gate.func_name) for gate in gates],
                         [(None, 'test_it')])

    def test_every_shape_the_suite_writes_a_flag_in_resolves(self) -> None:
        """Five spellings, all in use, none of them interchangeable.

        Each of these is the only shape some real module uses, so a resolver
        that handled only the obvious ``find_spec('x') is not None`` would
        silently report most of them as gating on nothing -- and a flag that
        requires nothing can never be a gap, which is failure by silence again.

        """
        module = write_module(self.tmp_path, 'test_shapes_unit.py', """
            import importlib
            import importlib.util

            RUNTIME_DEPS = ('tbtrim', 'aenum')


            def _importable(*modules):
                for module in modules:
                    try:
                        importlib.import_module(module)
                    except ImportError:
                        return False
                return True


            def _has_pypcapfile():
                importlib.import_module('pcapfile.savefile')
                return True


            def _has_all(*modules):
                if not modules:
                    return True
                return importlib.util.find_spec(modules[0]) is not None and _has_all(*modules[1:])


            HAS_PLAIN = importlib.util.find_spec('dpkt') is not None
            HAS_TUPLE = all(importlib.util.find_spec(n) is not None for n in RUNTIME_DEPS)
            HAS_INLINE = all(importlib.util.find_spec(n) is not None
                             for n in ('requests', 'bs4'))
            HAS_HELPER_ARGS = _importable('pcap._pcap')
            HAS_HELPER_BODY = _has_pypcapfile()
            HAS_RECURSIVE = _has_all('dpkt', 'scapy')
            """)

        self.assertEqual(_dependency_gates.module_flag_requirements(module), {
            'HAS_PLAIN': frozenset({'dpkt'}),
            'HAS_TUPLE': frozenset({'tbtrim', 'aenum'}),
            'HAS_INLINE': frozenset({'requests', 'bs4'}),
            'HAS_HELPER_ARGS': frozenset({'pcap._pcap'}),
            'HAS_HELPER_BODY': frozenset({'pcapfile.savefile'}),
            'HAS_RECURSIVE': frozenset({'dpkt', 'scapy'}),
        })

    def test_a_helper_reads_each_parameter_from_its_argument_or_its_default(self) -> None:
        """A helper's parameter holds what the call passes it, by position or by keyword, else its default, for a
        ``def`` and a ``lambda`` and each kind of parameter, a module-level name's string too, read in the module; a
        local holds what its one plain assignment in the helper binds it to, in a branch too, since a read before it
        raises; a probe reads its ``name=`` as well, as a flag and inline. A parameter a ``*`` or ``**`` argument may
        fill holds nothing, as one passed nothing and without a default does, and no ``*args``, ``**kwargs``, local
        bound twice, loop or comprehension variable, nor a module-level name bound twice, holds the string a
        module-level name of its own was bound to, so its inline gate requires no module it can name, which
        :meth:`DependencyGateCoverageTests.test_every_gated_flag_is_classified` refuses as it does such a flag
        (#4222)."""
        probe = 'from importlib.util import find_spec'
        resolved = {
            **{f'a {form} default, {kind}': (f'{probe}\n{helper.format(parameters)}', 'has()', {'dpkt'})
               for form, helper in (('def', '\n\ndef has({}):\n    return find_spec(n) is not None'),
                                    ('lambda', 'has = lambda {}: find_spec(n) is not None'))
               for kind, parameters in (('positional', "n='dpkt'"), ('positional-only', "n='dpkt', /"),
                                        ('keyword-only', "*, n='dpkt'"))},
            'a default bound to a module-level name': (f"{probe}\nDPKT = 'dpkt'\n"
                                                       'has = lambda n=DPKT: bool(find_spec(n))', 'has()', {'dpkt'}),
            'a module-level name': (f"{probe}\nDPKT = 'dpkt'", 'find_spec(DPKT) is not None', {'dpkt'}),
            'a parameter hiding a module-level name': (f"{probe}\nn = 'scapy'\n"
                                                       "has = lambda n='dpkt': bool(find_spec(n))", 'has()', {'dpkt'}),
            'a keyword in place of the default': (f"{probe}\nhas = lambda *, n='dpkt': bool(find_spec(n))",
                                                  "has(n='scapy')", {'scapy'}),
            'a parameter before a defaulted one': (f"{probe}\n\n\ndef has(a, n='dpkt'):\n"
                                                   '    return find_spec(n) is not None', 'has(1)', {'dpkt'}),
            'a local': (f"{probe}\n\n\ndef has():\n    name = 'dpkt'\n    return find_spec(name) is not None",
                        'has()', {'dpkt'}),
            'a local bound once, in a branch, beside a module-level name of its own': (
                f"{probe}\nDPKT = 'dpkt'\n\n\ndef has():\n    if compute():\n        DPKT = 'scapy'\n"
                '    return find_spec(DPKT) is not None', 'has()', {'scapy'}),
            'a def called by keyword': (f'{probe}\n\n\ndef has(n):\n    return find_spec(n) is not None',
                                        "has(n='dpkt')", {'dpkt'}),
            'a lambda called by keyword': (f'{probe}\nhas = lambda n: bool(find_spec(n))', "has(n='dpkt')", {'dpkt'}),
            'a parameter passed on to another helper': (f'{probe}\nhas = lambda n: bool(find_spec(n))\n'
                                                        "docs = lambda m='dpkt': has(m)", 'docs()', {'dpkt'}),
            'find_spec(name=...)': (probe, "find_spec(name='dpkt') is not None", {'dpkt'}),
            'import_module(name=...)': ('from importlib import import_module', "bool(import_module(name='dpkt'))",
                                        {'dpkt'}),
        }
        for label, (header, condition, requires) in resolved.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, header, condition), (frozenset(requires),) * 2)

        unread = {
            'an argument through *': (f"{probe}\nARGS = ('dpkt',)\nhas = lambda n='scapy': bool(find_spec(n))",
                                      'has(*ARGS)'),
            'an argument through **': (f"{probe}\nOPTIONS = {{'n': 'dpkt'}}\n"
                                       "has = lambda n='scapy': bool(find_spec(n))",
                                       'has(**OPTIONS)'),
            'a parameter passed nothing': (f'{probe}\nhas = lambda n: bool(find_spec(n))', 'has()'),
            'a computed module': (probe, "find_spec('fu' + 'ro') is not None"),
            'a *args beside a module-level name of its own': (f"{probe}\nNAMES = 'dpkt'\n\n\ndef has(*NAMES):\n"
                                                              '    return find_spec(NAMES[0]) is not None', 'has()'),
            'a **kwargs beside a module-level name of its own': (f"{probe}\nOPTIONS = 'dpkt'\n\n\n"
                                                                 'def has(**OPTIONS):\n'
                                                                 '    return find_spec(OPTIONS) is not None', 'has()'),
            'a local bound twice beside a module-level name of its own': (
                f"{probe}\nDPKT = 'dpkt'\n\n\ndef has():\n    DPKT = 'scapy'\n    if compute():\n"
                "        DPKT = 'pyshark'\n    return find_spec(DPKT) is not None", 'has()'),
            'a loop variable beside a module-level name of its own': (
                f"{probe}\nname = 'dpkt'\n\n\ndef has(*names):\n    for name in names:\n"
                '        if find_spec(name) is None:\n            return False\n    return True', 'has()'),
            'a comprehension variable beside a module-level name of its own': (
                f"{probe}\nn = 'dpkt'\n\n\ndef has(*names):\n    return all(find_spec(n) for n in names)", 'has()'),
            'a module-level name rebound to something else': (f"{probe}\nDPKT = 'dpkt'\nDPKT = compute()",
                                                              'find_spec(DPKT) is not None'),
            'a default bound twice': (f"{probe}\nDPKT = 'scapy'\nhas = lambda n=DPKT: bool(find_spec(n))\n"
                                      "DPKT = 'dpkt'",
                                      'has()'),
            'a module-level name rebound by unpacking': (f"{probe}\nDPKT = 'dpkt'\nDPKT, OTHER = compute()",
                                                         'find_spec(DPKT) is not None'),
        }
        for label, (header, condition) in unread.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, header, condition), (frozenset(),) * 2)

    def test_a_probe_it_cannot_read_leaves_the_whole_gate_unread(self) -> None:
        """Beside a probe it can read, on either side of an ``and`` or an ``or``, as an element of a tuple it runs
        over, one of a helper's ``*args``, a module beside the ``package`` it is imported from, or one asked to be
        absent, there or in a helper: the flag and the inline gate require nothing and no side suffices, so the gate
        is refused as one probing only what it cannot read is, rather than read as requiring the rest (#4222,
        #4224)."""
        helper = 'def has(n):\n    return find_spec(n)'
        cases = {
            'and': (helper, "find_spec('scapy') and has(*['dpkt'])"),
            'or': (helper, "find_spec('scapy') or has(*['dpkt'])"),
            'a tuple element': ('', "all(find_spec(n) is not None for n in ('scapy', 'fu' + 'ro'))"),
            'an argument among *args': ('def has(*names):\n    for name in names:\n'
                                        '        if find_spec(name) is None:\n            return False\n'
                                        '    return True', "has('scapy', 'fu' + 'ro')"),
            'a module beside its package': ('', "bool(import_module('.' + 'cyaml', 'scapy'))"),
            'a module asked to be absent': ('', "find_spec('scapy') and not find_spec('fu' + 'ro')"),
            'a module asked to be absent in a helper': (helper, "find_spec('scapy') and not has(*['dpkt'])"),
        }
        for label, (body, condition) in cases.items():
            with self.subTest(case=label):
                header = f'from importlib import import_module\nfrom importlib.util import find_spec\n\n\n{body}'
                module = write_module(self.tmp_path, 'test_read.py', GATED.format(header=header, condition=condition))
                self.assertEqual(_dependency_gates.module_flag_requirements(module), {'HAS_X': frozenset()})
                self.assertEqual(_dependency_gates.module_inline_requirements(module), {condition: frozenset()})
                self.assertEqual(_dependency_gates.module_flag_alternatives(module), {})

    def test_a_helper_reads_its_free_names_and_helpers_in_the_module_never_in_its_caller(self) -> None:
        """Python resolves a callee's free names in the module, so a ``def`` or ``lambda`` probing a module-level
        name probes its string wherever it is called from: from a caller binding that name as a parameter, a local
        or a comprehension variable, or hiding the helper it calls behind a name of its own (#4222)."""
        probe = 'from importlib.util import find_spec'
        found = '\n\n\ndef found():\n    return find_spec(M) is not None\n'
        cases = {
            'a parameter of a def': (f"{probe}\nM = 'dpkt'{found}\n\ndef has(M='scapy'):\n    return found()", 'has()'),
            'a local of a def': (f"{probe}\nM = 'dpkt'{found}\n\ndef has():\n    M = 'scapy'\n    return found()",
                                 'has()'),
            'a parameter of a lambda': (f"{probe}\nM = 'dpkt'\nfound = lambda: find_spec(M) is not None\n"
                                        "has = lambda M='scapy': found()", 'has()'),
            'a comprehension variable': (f"{probe}\nM = 'dpkt'\nfound = lambda: find_spec(M) is not None\n"
                                         "has = lambda: all(found() for M in ('scapy',))", 'has()'),
            'a helper hidden in the caller': (f"{probe}\nM = 'dpkt'{found}\n\ndef calls():\n    return found()\n\n\n"
                                              'def has(found=None):\n    return calls()', 'has()'),
        }
        for label, (header, condition) in cases.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, header, condition), (frozenset({'dpkt'}),) * 2)

    def test_a_module_level_name_is_read_only_through_its_one_binding(self) -> None:
        """A name bound once at module level, by a plain assignment of a string or of another such name, or by a
        ``for`` loop over a tuple of them, holds that wherever it is read. Bound twice, or once in any other way, or
        rebound where no binding of it is written, by a ``global`` in a function, as an attribute, through
        ``globals()``, ``setattr``, an ``exec`` given no namespace, or a ``from ... import *``, it holds nothing, so
        the gate requires no module it can name and is refused, rather than read as one binding of it (#4222)."""
        probe = 'from importlib.util import find_spec'
        resolved = {
            'a plain assignment': (f"{probe}\nN = 'dpkt'", {'dpkt'}),
            'another such name': (f"{probe}\nA = 'dpkt'\nN = A", {'dpkt'}),
            'a for loop, its one binding': (f"{probe}\nfor N in ('scapy',):\n    pass", {'scapy'}),
            'an exec given a namespace': (f"{probe}\nN = 'dpkt'\nexec('N = 1', {{}})", {'dpkt'}),
        }
        for label, (header, requires) in resolved.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path,
                                          header, 'find_spec(N) is not None'), (frozenset(requires),) * 2)

        refused = {
            'an augmented assignment': "N = 'fu'\nN += 'ro'",
            'a del': "N = 'dpkt'\ndel N",
            'a del, then a binding again': "N = 'scapy'\ndel N\nN = 'dpkt'",
            'a global in a function it calls': "N = 'scapy'\n\n\ndef rebind():\n    global N\n    N = 'dpkt'\n\n\n"
                                               'rebind()',
            'a global in a function it never calls': "N = 'dpkt'\n\n\ndef rebind():\n    global N\n    N = 'scapy'",
            'an import as': "N = 'dpkt'\nimport json as N",
            'a from import as': "N = 'dpkt'\nfrom os import sep as N",
            'a star import': "N = 'dpkt'\nfrom string import *",
            'a with as': "import contextlib\nN = 'dpkt'\nwith contextlib.nullcontext('scapy') as N:\n    pass",
            'an except as': "N = 'dpkt'\ntry:\n    raise ValueError\nexcept ValueError as N:\n    pass",
            'a for loop beside an assignment': "N = 'dpkt'\nfor N in ('scapy',):\n    pass",
            'a walrus': "N = 'dpkt'\n(N := 'scapy')",
            'an assignment in an if': "N = 'dpkt'\nif compute():\n    N = 'scapy'",
            'a list': "N = ['dpkt']",
            'globals()': "N = 'dpkt'\nglobals()['N'] = 'scapy'",
            'an exec': "N = 'dpkt'\nexec(\"N = 'scapy'\")",
            'setattr': "import sys\nN = 'dpkt'\nsetattr(sys.modules[__name__], 'N', 'scapy')",
            'an attribute of the module': "import sys\nN = 'dpkt'\nsys.modules[__name__].N = 'scapy'",
            'the module dict': "import sys\nN = 'dpkt'\nsys.modules[__name__].__dict__['N'] = 'scapy'",
        }
        for label, header in refused.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path,
                                          f'{probe}\n{header}', 'find_spec(N) is not None'), (frozenset(),) * 2)
        # A list reads as nothing whatever is done to it after, element or loop alike.
        for condition in ('find_spec(N[0]) is not None', 'all(find_spec(n) is not None for n in N)'):
            with self.subTest(case='a list', condition=condition):
                self.assertEqual(readings(self, self.tmp_path, f"{probe}\nN = ['scapy']\nN.append('dpkt')", condition),
                                 (frozenset(),) * 2)

    def test_a_name_rebound_through_the_modules_namespace_is_refused(self) -> None:
        """At module level ``locals()`` is the module's namespace, as ``globals()``, ``vars()`` and the module's
        ``__dict__`` are, and a function's ``__globals__`` and a frame's ``f_globals`` and ``f_locals`` reach it
        too, so a name rebound or deleted through any of them, aliased, imported under another name, as an attribute,
        or as a string a call or a subscript is given, or by ``__setattr__`` or ``__delattr__``, or by ``exec`` or
        ``eval`` given None, a name bound to None once, unpacked code or no globals of their own, holds nothing. A
        runner given a dict display or comprehension, a ``dict()``, or a name every binding of which binds one, as
        its globals, first or as ``globals=``, writes none of the module's names, whatever ``*`` or ``**`` gives it
        after, and nor do a name spelled as one of those attributes or the mode the builtin ``compile`` or
        ``ast.parse`` is given; a string anywhere else in their call, or the mode given a name spelled so but bound
        otherwise, is refused. A module is written or not as a whole, so any object's ``__dict__`` refuses its
        flags and a gate reading a name of it, but not an inline gate naming its module as a string (#4222)."""
        probe = "import builtins\nimport sys\nfrom importlib.util import find_spec\nN = 'scapy'\n"
        refused = {
            'locals()': "locals()['N'] = 'dpkt'",
            'locals().update': "locals().update(N='dpkt')",
            'vars()': "vars()['N'] = 'dpkt'",
            'vars of the module': "vars(sys.modules[__name__])['N'] = 'dpkt'",
            "the module's dict updated": "sys.modules[__name__].__dict__.update(N='dpkt')",
            "an alias of the module's dict": "module = sys.modules[__name__]\nmodule.__dict__['N'] = 'dpkt'",
            'globals().setdefault': "del N\nglobals().setdefault('N', 'dpkt')",
            'globals().__setitem__': "globals().__setitem__('N', 'dpkt')",
            'globals().update': "globals().update(N='dpkt')",
            'globals aliased': "namespace = globals\nnamespace()['N'] = 'dpkt'",
            'builtins.globals()': "builtins.globals()['N'] = 'dpkt'",
            "getattr of 'globals'": "getattr(builtins, 'globals')()['N'] = 'dpkt'",
            "a function's __globals__": "(lambda: None).__globals__['N'] = 'dpkt'",
            "a frame's f_globals": "sys._getframe().f_globals['N'] = 'dpkt'",
            "a frame's f_locals": "sys._getframe().f_locals['N'] = 'dpkt'",
            "the module's __setattr__": "sys.modules[__name__].__setattr__('N', 'dpkt')",
            'an exec given None': "exec(\"N = 'dpkt'\", None)",
            'an exec given a name bound to None': "namespace = None\nexec(\"N = 'dpkt'\", namespace)",
            'an exec given a dict and locals()': "exec(\"N = 'dpkt'\", {}, locals())",
            'an exec aliased': "run = exec\nrun(\"N = 'dpkt'\")",
            'an eval of a walrus': "eval(\"(N := 'dpkt')\")",
            'globals imported as another name': "from builtins import globals as namespace\nnamespace()['N'] = 'dpkt'",
            "attrgetter given '__dict__' third": "import operator\n"
                                                 "operator.attrgetter('__name__', '__doc__', '__dict__')"
                                                 "(sys.modules[__name__])[2]['N'] = 'dpkt'",
            "methodcaller given '__setattr__'": "import operator\noperator.methodcaller('__setattr__', 'N', 'dpkt')"
                                                '(sys.modules[__name__])',
            "__builtins__ subscripted with 'exec'": "__builtins__['exec'](\"N = 'dpkt'\")",
            "getattr_static given attr='__dict__'": "import inspect\nmodule = sys.modules[__name__]\n"
                                                    "inspect.getattr_static(module, attr='__dict__').__get__(module)"
                                                    "['N'] = 'dpkt'",
            'its own __dict__ imported': "from test_read_unit import __dict__ as namespace\nnamespace['N'] = 'dpkt'",
            'an exec given a name bound to a dict, then None': "namespace = {}\nnamespace = None\n"
                                                               "exec(\"N = 'dpkt'\", namespace)",
            'an exec given starred code, then a dict': "exec(*[\"global N\\nN = 'dpkt'\", None], {})",
            'an exec given a starred globals': "exec(\"N = 'dpkt'\", *[None])",
            "the module's __delattr__": "sys.modules[__name__].__delattr__('N')",
            'a delattr of the module': "delattr(sys.modules[__name__], 'N')",
            'a compile given a writer as its source': "code = compile('globals', '<probe>', 'eval')",
            'a compile given a writer past its mode': "code = compile('1', '<probe>', 'exec', 0, 'globals')",
            'a compile given a writer as dont_inherit=': (
                "code = compile('1', '<probe>', 'exec', dont_inherit='globals')"),
            'an ast.parse given a writer as filename=': (
                "import ast\ntree = ast.parse('1', filename='globals', mode='exec')"),
            'a getattr given a writer third': "value = getattr(builtins, 'missing', 'globals')",
            "attrgetter imported as parse, given '__dict__' third": (
                "from operator import attrgetter as parse\n"
                "parse('__name__', '__doc__', '__dict__')(sys.modules[__name__])[2]['N'] = 'dpkt'"),
            "a compile rebound, given 'exec' third": (
                "import operator\ncompile = operator.attrgetter\n"
                "compile('__name__', '__doc__', 'exec')(builtins)[2](\"N = 'dpkt'\")"),
            "an ast that is a class, given 'exec' third": (
                "import operator\n\n\nclass ast:\n    parse = staticmethod(operator.attrgetter)\n\n\n"
                "ast.parse('__name__', '__doc__', 'exec')(builtins)[2](\"N = 'dpkt'\")"),
            "an ast imported from another module, given 'exec' third": (
                "import operator as ast\ntree = ast.parse('1', '<probe>', 'exec')"),
            "an ast.parse replaced, given 'exec' third": (
                "import ast\nimport operator\noriginal = ast.parse\nast.parse = operator.attrgetter\n"
                "ast.parse('__name__', '__doc__', 'exec')(builtins)[2](\"N = 'dpkt'\")\nast.parse = original"),
            "a compile replaced in builtins, given 'exec' third": (
                "import operator\noriginal = builtins.compile\nbuiltins.compile = operator.attrgetter\n"
                "compile('__name__', '__doc__', 'exec')(builtins)[2](\"N = 'dpkt'\")\nbuiltins.compile = original"),
            "an ast imported, then rebound, given 'exec' third": (
                "import ast\nimport operator\n\n\nclass ast:\n    parse = staticmethod(operator.attrgetter)\n\n\n"
                "ast.parse('__name__', '__doc__', 'exec')(builtins)[2](\"N = 'dpkt'\")"),
            "an ast set in builtins, given 'exec' third": (
                "import operator\nimport types\nbuiltins.ast = types.SimpleNamespace(parse=operator.attrgetter)\n"
                "ast.parse('__name__', '__doc__', 'exec')(builtins)[2](\"N = 'dpkt'\")\ndel builtins.ast"),
        }
        for label, body in refused.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path,
                                          probe + body, 'find_spec(N) is not None'), (frozenset(),) * 2)
        own = {
            'an exec given a dict': "exec(\"N = 'dpkt'\", {})",
            'an exec given a name bound to a dict': "namespace = {}\nexec(\"N = 'dpkt'\", namespace)",
            'an exec given dict()': "exec(\"N = 'dpkt'\", dict())",
            'an exec given globals= a dict': "exec(\"N = 'dpkt'\", globals={})",
            'an eval given globals= a dict': "eval(\"(N := 'dpkt')\", globals={})",
            'an exec given a dict and **kwargs': "exec(\"N = 'dpkt'\", {}, **{'locals': None})",
            'a name spelled as a namespace attribute': 'f_globals = None',
            'a compile given its mode': "code = compile('1', '<probe>', 'exec')",
            'an ast.parse given mode=': "import ast\ntree = ast.parse('1', mode='exec')",
            'an ast.parse given its mode': "import ast\ntree = ast.parse('1', '<probe>', 'exec')",
            'an exec given a dict comprehension': "exec(\"N = 'dpkt'\", {key: value for key, value in ()})",
            'an exec given a dict, then starred': "exec(\"N = 'dpkt'\", {}, *[None])",
            "another object's __dict__": 'attributes = type.__dict__',
            "another object's vars and setattr": 'import types\nholder = types.SimpleNamespace()\n'
                                                 "setattr(holder, 'N', vars(holder).get('N'))",
            "a frame's f_globals read": "found = sys._getframe().f_globals.get('N')",
        }
        for label, body in own.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body, 'find_spec(N) is not None'),
                                 (frozenset({'scapy'}),) * 2)
        with self.subTest(case="a string beside a namespace written"):
            self.assertEqual(readings(self, self.tmp_path, probe + "globals()['N'] = 'dpkt'",
                                      "find_spec('scapy') is not None"), (frozenset(), frozenset({'scapy'})))

    def test_a_helpers_name_is_read_only_through_its_one_binding(self) -> None:
        """In a helper as at module level: a local bound once holds what it is bound to, a loop variable each string
        it runs over; one bound twice, a parameter rebound among them, or bound any other way, holds nothing, as does
        one a nested function's ``nonlocal`` rebinds, one a closure or a generator reads that is rebound after it, and
        a nested function's own parameter (#4222)."""
        probe = 'import contextlib\nfrom importlib.util import find_spec\n\n\n'
        resolved = {
            'a loop variable, its one binding': ('def has(*names):\n    for n in names:\n'
                                                 '        if find_spec(n) is None:\n            return False\n'
                                                 '    return True', "has('dpkt', 'scapy')", {'dpkt', 'scapy'}),
            'a tuple it runs over': ("DOCS = ('emoji', 'dpkt')\n\n\ndef has(names):\n"
                                     '    return all(find_spec(n) for n in names)', 'has(DOCS)', {'emoji', 'dpkt'}),
        }
        for label, (header, condition, requires) in resolved.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + header, condition), (frozenset(requires),) * 2)

        refused = {
            'a local in a branch beside one above': "    n = 'dpkt'\n    if compute():\n        n = 'scapy'\n",
            'a parameter rebound': "    n = 'dpkt'\n",
            'an augmented assignment': "    n = 'fu'\n    n += 'ro'\n",
            'a del': "    n = 'scapy'\n    del n\n",
            'a walrus': "    n = 'dpkt'\n    (n := 'scapy')\n",
            'an import as': "    n = 'dpkt'\n    from os import sep as n\n",
            'an except as': "    try:\n        raise ValueError\n    except ValueError as n:\n        pass\n",
            'a nonlocal in a nested function': "    n = 'scapy'\n\n    def rebind():\n        nonlocal n\n"
                                               "        n = 'dpkt'\n\n    rebind()\n",
            'a global': "    global n\n    n = 'dpkt'\n",
            'a list mutated': "    n = ['dpkt']\n    n[0] = 'scapy'\n",
        }
        for label, body in refused.items():
            with self.subTest(case=label):
                helper = f"n = 'dpkt'\n\n\ndef has(n='pyshark'):\n{body}    return find_spec(n) is not None"
                if label != 'a parameter rebound':
                    helper = helper.replace("def has(n='pyshark')", 'def has()')
                self.assertEqual(readings(self, self.tmp_path, probe + helper, 'has()'), (frozenset(),) * 2)
        nested = {
            'a closure rebound after a lambda': "    n = 'scapy'\n    g = lambda: find_spec(n) is not None\n"
                                                "    n = 'dpkt'\n    return g()",
            'a closure rebound after a def': "    n = 'scapy'\n\n    def g():\n"
                                             "        return find_spec(n) is not None\n"
                                             "\n    n = 'dpkt'\n    return g()",
            'a generator rebound before it runs': "    n = 'scapy'\n    gen = (find_spec(n) for _ in 'x')\n"
                                                  "    n = 'dpkt'\n    return all(gen)",
            "a nested function's own parameter": "    n = 'dpkt'\n\n    def g(n='scapy'):\n"
                                                 '        return find_spec(n) is not None\n\n    return g()',
            'a with as': "    n = 'dpkt'\n    with contextlib.nullcontext('scapy') as n:\n"
                         '        return find_spec(n) is not None',
            'a loop variable rebound in the body': "    for n in ('dpkt',):\n        n = 'scapy'\n"
                                                   '        return find_spec(n) is not None',
        }
        for label, body in nested.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path,
                                          f'{probe}def has():\n{body}', 'has()'), (frozenset(),) * 2)

    def test_a_string_and_a_tuple_of_strings_are_read_apart(self) -> None:
        """A tuple's element reads as any of its strings, and a loop over it as each; a string's slice, a loop over
        a string, by a helper too, and a tuple probed whole, cannot be read, since Python asks for a part of it or
        for no string at all (#4222)."""
        probe = 'from importlib.util import find_spec'
        self.assertEqual(readings(self, self.tmp_path,
                                  f"{probe}\nNAMES = ('emoji', 'dpkt')", 'find_spec(NAMES[1]) is not None'),
                         (frozenset({'emoji', 'dpkt'}),) * 2)
        refused = {
            'a slice of a string': (f"{probe}\nN = 'dpkt'", 'find_spec(N[1:]) is not None'),
            'a loop over a string': (f"{probe}\nN = 'ab'", 'all(find_spec(n) for n in N)'),
            'a string a helper runs over': (f'{probe}\n\n\ndef has(names):\n    for n in names:\n'
                                            '        if find_spec(n) is None:\n            return False\n'
                                            '    return True', "has('ab')"),
            'a tuple probed whole': (f"{probe}\nNAMES = ('dpkt',)", 'find_spec(NAMES) is not None'),
        }
        for label, (header, condition) in refused.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, header, condition), (frozenset(),) * 2)

    def test_a_call_it_cannot_follow_leaves_the_gate_unread(self) -> None:
        """A module-level name bound to a ``def`` or ``lambda`` it does not take for a helper, as one defined twice,
        under an ``if``, or behind a decorator, or bound to a ``class``, runs code this scan does not read, as does a
        helper's name a scope binds over it, a caller's parameter, a nested function's own ``def`` or a
        comprehension's variable, so beside a probe it can read the gate requires nothing, as a flag and inline
        (#4222)."""
        probe = 'import functools\nfrom importlib.util import find_spec\n\n\n'
        has = "def has():\n    return find_spec('dpkt') is not None"
        hidden = {
            "a caller's parameter": 'def hiding(has=print):\n    return has()',
            "a nested function's own def": "def hiding():\n    def inner():\n        def has():\n"
                                           "            return find_spec('scapy') is not None\n\n"
                                           '        return has()\n\n    return inner()',
            "a comprehension's variable": 'def hiding():\n    return all(has() for has in (print,))',
        }
        cases = {
            **{f'a helper hidden by {kind}': f'{has}\n\n\n{body}' for kind, body in hidden.items()},
            'a def defined twice': f"{has}\n\n\nfirst = has()\n\n\n{has.replace('dpkt', 'scapy')}",
            'a def under an if': f"if compute():\n    {has.replace(chr(10), chr(10) + '    ')}",
            'a decorated def': f'@functools.lru_cache\n{has}',
            'a class': "class has:\n    def __init__(self):\n        find_spec('dpkt')",
            'a nested def hiding a helper': f"{has}\n\n\ndef hiding():\n    def has():\n"
                                            "        return find_spec('scapy') is not None\n\n    return has()",
        }
        for label, header in cases.items():
            with self.subTest(case=label):
                condition = f"find_spec('pyshark') and {'hiding' if 'hiding' in header else 'has'}()"
                self.assertEqual(readings(self, self.tmp_path, probe + header, condition), (frozenset(),) * 2)

    def test_a_call_it_cannot_follow_under_a_negation_leaves_the_gate_unread(self) -> None:
        """Under a ``not``, compared ``is None`` or ``== None``, or tested ``in`` a container of :data:`None` alone, a
        call this scan cannot follow may still need a module, as one returning ``find_spec('dpkt') is None`` does, so
        beside a probe it can read the gate requires nothing, as a flag and inline, and alone it is still a gate,
        refused; ``not not`` reads as the call itself. So do a helper calling such a call, and one a class binds over
        (#4224)."""
        probe = 'import functools\nimport sys\nfrom importlib.util import find_spec\n\n\n'
        absent = "find_spec('dpkt') is None"
        kinds = {
            'a decorated def': f'@functools.lru_cache\ndef has():\n    return {absent}',
            'a class': f'class has:\n    def __init__(self):\n        {absent}',
            'a def defined twice': f'def has():\n    return {absent}\n\n\nfirst = has()\n\n\n'
                                   f'def has():\n    return {absent}',
            'a def under an if': f'if sys.argv:\n    def has():\n        return {absent}',
            'a lambda rebound': f'has = lambda: {absent}\nhas = lambda: {absent}',
            'a helper calling a decorated def': (f'@functools.lru_cache\ndef found():\n    return {absent}\n\n\n'
                                                 'def has():\n    return found()'),
        }
        negations = ('not has()', 'has() is None', 'has() == None', 'has() in (None,)', 'None in [has()]',
                     'not (has() is not None)', 'not not has()')
        for kind, header in kinds.items():
            for negation in negations:
                with self.subTest(kind=kind, negation=negation):
                    self.assertEqual(readings(self, self.tmp_path, probe + header,
                                              f"find_spec('scapy') is not None and {negation}"), (frozenset(),) * 2)
            with self.subTest(kind=kind, negation='alone'):
                self.assertEqual(readings(self, self.tmp_path, probe + header, 'not has()'), (frozenset(),) * 2)

        module = write_module(self.tmp_path, 'test_read_unit.py', f"""
            import unittest
            from importlib.util import find_spec


            def has():
                return {absent}


            class Tests(unittest.TestCase):
                has = print

                @unittest.skipUnless(find_spec('scapy') is not None and not has(), 'skip')
                def test_it(self):
                    pass
            """)
        self.assertEqual(_dependency_gates.module_inline_requirements(module),
                         {"find_spec('scapy') is not None and not has()": frozenset()})

    def test_a_name_a_scope_around_a_gate_binds_is_not_the_modules(self) -> None:
        """A method's decorator reads its class's names, and a decorator in a function that function's, its
        parameters too, so a name either binds holds nothing there, and two inline gates of one source text in two
        such scopes read as one requiring nothing, as does a call of a helper whose name either binds over it. A
        flag one of them binds, or the module it is read through, is refused outright, and so is a flag rebound at
        module level (#4222)."""
        probe = 'import unittest\nfrom importlib.util import find_spec\n\n'
        inline = {
            "a class's name": "N = 'dpkt'\n\n\nclass Tests(unittest.TestCase):\n    N = 'scapy'\n\n"
                              "    @unittest.skipUnless(find_spec(N) is not None, 'skip')\n    def test_it(self):\n"
                              '        pass',
            "a function's name": "N = 'dpkt'\n\n\ndef make():\n    N = 'scapy'\n\n"
                                 "    @unittest.skipUnless(find_spec(N) is not None, 'skip')\n"
                                 '    class Tests(unittest.TestCase):\n        pass\n\n    return Tests',
            "a function's parameter": "N = 'dpkt'\n\n\ndef make(N='scapy'):\n"
                                      "    @unittest.skipUnless(find_spec(N) is not None, 'skip')\n"
                                      '    class Tests(unittest.TestCase):\n        pass\n\n    return Tests',
            'one source text in two scopes': "N = 'dpkt'\n\n\nclass A(unittest.TestCase):\n    N = 'scapy'\n\n"
                                             "    @unittest.skipUnless(find_spec(N) is not None, 'skip')\n"
                                             '    def test_it(self):\n        pass\n\n\n'
                                             'class B(unittest.TestCase):\n'
                                             "    @unittest.skipUnless(find_spec(N) is not None, 'skip')\n"
                                             '    def test_it(self):\n        pass',
        }
        for label, body in inline.items():
            with self.subTest(case=label):
                module = write_module(self.tmp_path, 'test_scoped.py', probe + body)
                self.assertEqual(_dependency_gates.module_inline_requirements(module),
                                 {'find_spec(N) is not None': frozenset()})

        module = write_module(self.tmp_path, 'test_scoped.py', probe + (
            "\ndef has():\n    return find_spec('dpkt') is not None\n\n\nclass Tests(unittest.TestCase):\n"
            "    has = print\n\n    @unittest.skipUnless(find_spec('pyshark') and has(), 'skip')\n"
            '    def test_it(self):\n        pass'))
        with self.subTest(case='a helper its class binds over'):
            self.assertEqual(_dependency_gates.module_inline_requirements(module),
                             {"find_spec('pyshark') and has()": frozenset()})

        refused = {
            'a flag its class binds': ("HAS_X = find_spec('dpkt') is not None\n\n\nclass Tests(unittest.TestCase):\n"
                                       "    HAS_X = find_spec('scapy') is not None\n\n"
                                       "    @unittest.skipUnless(HAS_X, 'skip')\n    def test_it(self):\n        pass",
                                       11, 'HAS_X'),
            'the module a flag is read through': ('from tests import _workflows\n\n\nclass Tests(unittest.TestCase):\n'
                                                  '    _workflows = None\n\n'
                                                  "    @unittest.skipUnless(_workflows.HAS_YAML, 'skip')\n"
                                                  '    def test_it(self):\n        pass', 11, '_workflows'),
        }
        for label, (body, lineno, name) in refused.items():
            with self.subTest(case=label):
                module = write_module(self.tmp_path, 'test_scoped.py', probe + body)
                with self.assertRaisesRegex(AssertionError, rf'^test_scoped\.py:{lineno} gates on {name}, which a '
                                                            r'scope around the gate binds as well'):
                    _dependency_gates.module_gates(module, 'test_scoped.py')

        module = write_module(self.tmp_path, 'test_scoped.py', probe + (
            "HAS_X = find_spec('scapy') is not None\nHAS_X = HAS_X and find_spec('dpkt') is not None"))
        self.assertEqual(_dependency_gates.module_flag_requirements(module), {'HAS_X': frozenset()})

    def test_each_part_of_a_comprehension_and_a_loop_is_read_in_its_scope(self) -> None:
        """A comprehension's condition and a dict comprehension's key are read with its variable bound, a name a
        target unpacks into holds nothing, not a module-level name of its own, a ``for`` loop's ``else`` is read,
        and a module passed through ``*`` cannot be read (#4222)."""
        probe = 'from importlib.util import find_spec'
        resolved = {
            "a comprehension's condition": (f"{probe}\nn = 'scapy'", "any(True for n in ('dpkt',) if find_spec(n))"),
            "a dict comprehension's key": (probe, "bool({find_spec(n): n for n in ('dpkt',)})"),
            "a for loop's else": (f'{probe}\n\n\ndef has(*names):\n    for n in names:\n        pass\n    else:\n'
                                  "        return find_spec('dpkt') is not None", 'has()'),
        }
        for label, (header, condition) in resolved.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, header, condition), (frozenset({'dpkt'}),) * 2)
        refused = {
            'a target unpacked': (f"{probe}\nn = 'dpkt'\nPAIRS = (('a', 'scapy'),)",
                                  'all(find_spec(n) for a, n in PAIRS)'),
            'a module through *': (probe, "find_spec(*('dpkt',)) is not None"),
        }
        for label, (header, condition) in refused.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, header, condition), (frozenset(),) * 2)

    def test_each_scope_and_binding_its_docstrings_name_is_read_so(self) -> None:
        """A ``def``, ``lambda`` or ``class`` met on the way reads its decorators, defaults, bases and keywords where it
        stands, and binds names of its own, an ``async def``'s and each kind of parameter's too; each kind of
        comprehension reads its iterable and each part with its variable bound, as a loop over a list literal does; a
        ``:=`` in a default, a decorator, a base, a keyword or a comprehension's condition, and a ``case {**N}``, rebind
        a module-level name, and one in a ``lambda`` or an ``async def`` does not; a parameter a ``*`` argument may fill
        holds nothing, as a call of an ``async def`` cannot be read; and a runner, a namespace writer and ``ast.parse``
        are told apart as the module's namespace check says: a runner named other than called by name writes, and one
        given a call for its globals runs in globals of its own (#4224)."""
        probe = 'import ast\nimport builtins\nimport sys\nimport types\nfrom importlib.util import find_spec'
        nested = ("\n\n\ndef has():\n    n = 'dpkt'\n\n    def g({}):\n        return find_spec(n) is not None\n\n"
                  '    return g()')
        dpkt = {
            'a lambda default': ('', "(lambda spec=find_spec('dpkt'): spec is not None)()"),
            "a nested def's default": ("\n\n\ndef has():\n    def inner(spec=find_spec('dpkt')):\n"
                                       '        return spec\n\n    return inner() is not None', 'has()'),
            "a nested def's keyword-only default": ("\n\n\ndef has():\n    def inner(*, spec=find_spec('dpkt')):\n"
                                                    '        return spec\n\n    return inner() is not None', 'has()'),
            "a nested def's decorator": ("\n\n\ndef has():\n    @(lambda f: find_spec('dpkt') and f)\n"
                                         '    def inner():\n        return True\n\n    return inner()', 'has()'),
            "a nested class's base": ("\n\n\ndef has():\n    class Probe(type(find_spec('dpkt'))):\n        pass\n\n"
                                      '    return True', 'has()'),
            "a nested class's keyword": ("\n\n\ndef has():\n    class Probe(metaclass=type(find_spec('dpkt'))):\n"
                                         '        pass\n\n    return True', 'has()'),
            "a nested class's decorator": ("\n\n\ndef has():\n    @(lambda c: find_spec('dpkt') and c)\n"
                                           '    class Probe:\n        pass\n\n    return True', 'has()'),
            'a list comprehension': ('', "all([find_spec(n) for n in ('dpkt',)])"),
            'a set comprehension': ('', "all({find_spec(n) for n in ('dpkt',)})"),
            "a dict comprehension's value": ('', "all({n: find_spec(n) for n in ('dpkt',)}.values())"),
            "a comprehension's iterable": ('', "all(spec for spec in (find_spec('dpkt'),))"),
            'a loop over a list literal': ('', "all(find_spec(n) for n in ['dpkt'])"),
            'a := in a lambda': ("\nN = 'dpkt'\nREBIND = lambda: (N := 'scapy')", 'find_spec(N) is not None'),
            'an assignment in an async def': ("\nN = 'dpkt'\n\n\nasync def rebind():\n    N = 'scapy'",
                                              'find_spec(N) is not None'),
        }
        scapy = {
            'a runner given a call for its globals': ("\nN = 'scapy'\nexec(\"N = 'dpkt'\", make())",
                                                      'find_spec(N) is not None'),
            'an attribute of its name read': ("\nN = 'scapy'\nVALUE = types.SimpleNamespace(N=1).N",
                                              'find_spec(N) is not None'),
            'ast imported twice, given its mode': ("\nimport ast as syntax\nN = 'scapy'\n"
                                                   "tree = ast.parse('1', mode='exec')", 'find_spec(N) is not None'),
        }
        refused = {
            "a lambda's parameter": ("\nN = 'scapy'", "(lambda N='dpkt': find_spec(N) is not None)()"),
            "a nested class's name": ("\nN = 'scapy'\n\n\ndef has():\n    class Probe:\n        N = 'dpkt'\n"
                                      '        found = find_spec(N)\n\n    return Probe.found is not None', 'has()'),
            "a nested async def's parameter": ("\nn = 'scapy'\n\n\ndef has():\n    async def inner(n='dpkt'):\n"
                                               '        return find_spec(n)\n\n    return True', 'has()'),
            **{f"a nested def's {kind}": (nested.format(parameters), 'has()')
               for kind, parameters in (('positional-only parameter', "n='scapy', /"),
                                        ('keyword-only parameter', "*, n='scapy'"), ('*args', '*n'),
                                        ('**kwargs', '**n'))},
            'a := in a default': ("\nN = 'dpkt'\n\n\ndef rebind(x=(N := 'scapy')):\n    pass",
                                  'find_spec(N) is not None'),
            'a := in a keyword-only default': ("\nN = 'dpkt'\n\n\ndef rebind(*, x=(N := 'scapy')):\n    pass",
                                               'find_spec(N) is not None'),
            'a := in a decorator': ("\nN = 'dpkt'\n\n\n@(N := (lambda f: f))\ndef rebind():\n    pass",
                                    'find_spec(N) is not None'),
            'a := in a base': ("\nN = 'dpkt'\n\n\nclass Rebind((N := object)):\n    pass", 'find_spec(N) is not None'),
            'a := in a keyword': ("\nN = 'dpkt'\n\n\nclass Rebind(metaclass=(N := type)):\n    pass",
                                  'find_spec(N) is not None'),
            "a := in a class's decorator": ("\nN = 'dpkt'\n\n\n@(N := (lambda c: c))\nclass Rebind:\n    pass",
                                            'find_spec(N) is not None'),
            "a := in a comprehension's condition": ("\nN = 'dpkt'\nVALUES = [x for x in 'a' if (N := 'scapy')]",
                                                    'find_spec(N) is not None'),
            'a positional argument after a *': ("\nARGS = ()\n\n\ndef has(a='pyshark', n='scapy'):\n"
                                                '    return find_spec(n) is not None', "has(*ARGS, 'dpkt')"),
            'an async def beside a probe': ("\n\n\nasync def has():\n    return find_spec('dpkt') is not None",
                                            "find_spec('pyshark') and has()"),
            'a runner called as an attribute': ("\nN = 'scapy'\nbuiltins.exec(\"N = 'dpkt'\", {})",
                                                'find_spec(N) is not None'),
            "the module's __setattr__ given a dict": ("\nN = 'scapy'\nsys.modules[__name__].__setattr__('N', {})",
                                                      'find_spec(N) is not None'),
            "an element of an attribute's tuple": ("\nCONFIG = types.SimpleNamespace(names=('dpkt',))",
                                                   'find_spec(CONFIG.names[0]) is not None'),
        }
        if hasattr(ast, 'MatchMapping'):  # ``match`` is 3.10+
            refused['a case {**N}'] = ("\nN = 'dpkt'\nmatch {}:\n    case {**N}:\n        pass",
                                       'find_spec(N) is not None')
        for expected, cases in ((frozenset({'dpkt'}), dpkt), (frozenset({'scapy'}), scapy), (frozenset(), refused)):
            for label, (header, condition) in cases.items():
                with self.subTest(case=label):
                    self.assertEqual(readings(self, self.tmp_path, probe + header, condition), (expected,) * 2)

    def test_an_async_method_and_a_class_under_a_statement_are_gated_and_a_path_names_its_module(self) -> None:
        """Their gates are read as any other's, and a module read by path alone is named by it (#4224)."""
        module = write_module(self.tmp_path, 'test_async_unit.py', """
            import unittest
            from importlib.util import find_spec


            class Tests(unittest.TestCase):
                @unittest.skipUnless(find_spec('dpkt') is not None, 'skip')
                async def test_it(self):
                    pass


            if True:
                class Nested(unittest.TestCase):
                    @unittest.skipUnless(find_spec('scapy') is not None, 'skip')
                    def test_it(self):
                        pass
            """)
        self.assertEqual(_dependency_gates.module_gates(module), (
            _dependency_gates.Gate("find_spec('dpkt') is not None", module.as_posix(), 7, 'Tests', 'test_it'),
            _dependency_gates.Gate("find_spec('scapy') is not None", module.as_posix(), 14, 'Nested', 'test_it'),
        ))

    def test_a_condition_passed_by_keyword_is_read_and_one_unpacked_is_refused(self) -> None:
        """``skipUnless(condition=...)`` gates as a condition passed first does; one passed through ``*`` or ``**``
        cannot be read, so the scan refuses it and reads no inline gate from it (#4222)."""
        module = write_module(self.tmp_path, 'test_keyword.py', """
            import importlib.util
            import unittest


            class Tests(unittest.TestCase):
                @unittest.skipUnless(reason='no dpkt', condition=importlib.util.find_spec('dpkt') is not None)
                def test_a(self):
                    pass
            """)
        inline = "importlib.util.find_spec('dpkt') is not None"
        self.assertEqual([(gate.flag, gate.func_name) for gate in _dependency_gates.module_gates(module)],
                         [(inline, 'test_a')])
        self.assertEqual(_dependency_gates.module_inline_requirements(module), {inline: frozenset({'dpkt'})})

        for arguments in ('*ARGUMENTS', '**OPTIONS'):
            with self.subTest(arguments=arguments):
                module = write_module(self.tmp_path, 'test_unpacked.py', f"""
                    import unittest


                    @unittest.skipUnless({arguments})
                    class Tests(unittest.TestCase):
                        pass
                    """)
                with self.assertRaisesRegex(AssertionError, r'^test_unpacked\.py:5 gives skipUnless no condition'):
                    _dependency_gates.module_gates(module, 'test_unpacked.py')
                self.assertEqual(_dependency_gates.module_inline_requirements(module), {})


    def test_a_flag_imported_resolves_only_through_its_one_import_at_module_level(self) -> None:
        """A flag imported by name, or read through the module it is imported in, resolves through that import
        where it is the name's one binding at module level. Imported twice, from two modules, or only inside a
        function, which binding a gate sees is not followed, so it resolves through neither, which
        :meth:`DependencyGateCoverageTests.test_every_gated_flag_is_classified` refuses (#4222)."""
        flag = "import importlib.util\n\nHAS_X = importlib.util.find_spec({!r}) is not None\n"
        cases = {
            'a flag by name': ('from tests._one import HAS_X', 'HAS_X', {'dpkt'}),
            'its module': ('from tests import _one as flags', 'flags.HAS_X', {'dpkt'}),
            'a flag by name, twice': ('from tests._one import HAS_X\nfrom tests._two import HAS_X', 'HAS_X', None),
            'its module, twice': ('from tests import _one as flags\nfrom tests import _two as flags', 'flags.HAS_X',
                                  None),
            'a flag by name, in a function': ('def load():\n    from tests._one import HAS_X', 'HAS_X', None),
            # #4360: a relative import is not read against its package, though tests/_one.py is the path it would
            # have from the root.
            'a flag by name, relatively': ('from .tests._one import HAS_X', 'HAS_X', None),
        }
        cached = (_dependency_gates._suite_readings, _dependency_gates.gated_scopes,
                  _dependency_gates.flag_requirements)
        for index, (label, (imports, gate, requires)) in enumerate(cases.items()):
            with self.subTest(case=label):
                root = self.tmp_path / str(index)
                (root / 'tests').mkdir(parents=True)
                write_module(root / 'tests', '_one.py', flag.format('dpkt'))
                write_module(root / 'tests', '_two.py', flag.format('scapy'))
                write_module(root / 'tests', 'test_gated_unit.py', f"import unittest\n{imports}\n\n\n"
                             f"@unittest.skipUnless({gate}, 'skip')\nclass Tests(unittest.TestCase):\n    pass\n")
                with unittest.mock.patch.object(_tiers, 'ROOT', root), \
                        unittest.mock.patch.object(_tiers, 'TESTS_ROOT', root / 'tests'):
                    for function in cached:
                        function.cache_clear()
                    try:
                        (found,) = _dependency_gates.gated_scopes()
                        requirements = _dependency_gates.flag_requirements()
                    finally:
                        for function in cached:
                            function.cache_clear()
                self.assertEqual((found.module, found.flag), ('tests/test_gated_unit.py', 'HAS_X'))
                self.assertEqual(requirements.get(('tests/test_gated_unit.py', 'HAS_X')),
                                 None if requires is None else frozenset(requires))

    def test_a_gap_is_found_through_an_inline_gate_on_a_helpers_default_or_free_name(self) -> None:
        """An inline gate probing ``pyshark`` through a helper's default, a default naming a module-level name in a
        helper whose caller binds that name to ``scapy``, or a helper probing that name free under such a caller,
        requires ``pyshark``, and is a gap on each job a plain inline probe of it is (#4222)."""
        source = """
            import importlib.util
            import unittest

            ONE = 'pyshark'


            def _has(name='pyshark'):
                return importlib.util.find_spec(name) is not None


            def _found(module=ONE):
                return importlib.util.find_spec(module)


            def _shadowing(ONE='scapy'):
                return _found()


            def _free():
                return importlib.util.find_spec(ONE) is not None


            def _calling(ONE='scapy'):
                return _free()


            @unittest.skipUnless(importlib.util.find_spec('pyshark') is not None, 'no pyshark')
            class Plain(unittest.TestCase):
                pass


            @unittest.skipUnless(_has(), 'no pyshark')
            class Themed(unittest.TestCase):
                pass


            @unittest.skipUnless(_shadowing(), 'no pyshark')
            class Shadowed(unittest.TestCase):
                pass


            @unittest.skipUnless(_calling(), 'no pyshark')
            class Called(unittest.TestCase):
                pass
            """
        plain = "importlib.util.find_spec('pyshark') is not None"
        labels = (plain, '_has()', '_shadowing()', '_calling()')
        module = write_module(self.tmp_path, 'test_themed_unit.py', source)
        inline = _dependency_gates.module_inline_requirements(module)
        self.assertEqual(inline, dict.fromkeys(labels, frozenset({'pyshark'})))

        # Read as a root module of the real suite, which every whole-suite job reaches.
        relative = 'tests/test_tier_guard.py'
        gates = _dependency_gates.module_gates(module, relative)
        requirements = {(relative, label): modules for label, modules in inline.items()}
        with unittest.mock.patch.object(_dependency_gates, 'gated_scopes', lambda: gates), \
                unittest.mock.patch.object(_dependency_gates, 'flag_requirements', lambda: requirements), \
                unittest.mock.patch.object(_dependency_gates, 'flag_alternatives', dict):
            gaps = _dependency_gates.dependency_gate_gaps(
                doctored_workflow(self, "'.[test,Scapy,DPKT,crypto,cli,asn1,vendor,docs,PyShark]'",
                                  "'.[test,Scapy,DPKT,crypto,cli,asn1,vendor,docs]'"))
        jobs = {label: {gap.job for gap in gaps if gap.flag == label and gap.missing == ('pyshark',)}
                for label in labels}
        self.assertIn('test', jobs[plain])
        self.assertEqual(jobs, dict.fromkeys(labels, jobs[plain]))

    def test_a_namespace_only_read_and_a_match_capture_are_followed(self) -> None:
        """``globals()``, ``locals()``, a bare ``vars()`` and the module's own ``vars()`` and ``__dict__``, only read,
        by a load, a reader method or an ``in``, write none of its names, so the gate reads through ``N``; a
        ``case {**N}`` rebinds ``N``, so it holds nothing (#4222)."""
        probe = "import sys\nfrom importlib.util import find_spec\nN = 'dpkt'\n"
        reads = {
            'globals().get': "found = globals().get('N')",
            'locals() loaded': "found = locals()['N']",
            "'N' in globals()": "found = 'N' in globals()",
            'vars().get': "found = vars().get('N')",
            "the module's vars().get": "found = vars(sys.modules[__name__]).get('N')",
            "the module's __dict__.get": "found = sys.modules[__name__].__dict__.get('N')",
        }
        for label, body in reads.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body, 'find_spec(N) is not None'),
                                 (frozenset({'dpkt'}),) * 2)
        if sys.version_info >= (3, 10):
            with self.subTest(case='a match capture'):
                self.assertEqual(readings(self, self.tmp_path, probe + 'match {}:\n    case {**N}:\n        pass',
                                          'find_spec(N) is not None'), (frozenset(),) * 2)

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

    def test_a_name_patched_on_the_module_through_mock_is_refused(self) -> None:
        """:mod:`unittest.mock` rebinds the names it patches on the module itself, so one ``patch.object`` is given
        with the module, ``patch.multiple`` as a keyword with the module or a string naming it, or ``patch`` as the
        last part of a string whose rest names the module holds nothing, called, entered or decorating alike, as does
        every name where the attribute or keyword cannot be read, and a flag so patched around a gated class is
        refused. The module is its entry in ``sys.modules``, subscripted or got, or what ``import_module`` or
        ``__import__`` returns, given ``__name__``, ``__spec__.name``, ``__loader__.name`` or its name, or a name
        bound to one. Patching another of its names, an attribute of one, another module or another object writes
        none (#4224). A string target the scan cannot spell, by a format spec, field or ``%`` it cannot place, and
        what a helper returns through a ``global`` it binds patch every name, and what a helper building a string
        returns or a helper's ``case {**rest}`` captures none, as JarryShaw/DictDumper@483bbee pins them (#4305)."""
        probe = ('import importlib\nimport sys\nimport unittest.mock\nfrom unittest import mock\n'
                 "from unittest.mock import patch\nfrom importlib.util import find_spec\nN = 'dpkt'\n")
        module = 'sys.modules[__name__]'
        refused = {
            'patch.object, started': f"mock.patch.object({module}, 'N', 'scapy').start()",
            'patch.object, entered': f"with mock.patch.object({module}, 'N', 'scapy'):\n    pass",
            'patch.object, decorating': f"@mock.patch.object({module}, 'N', 'scapy')\ndef run():\n    pass",
            'patch.object given keywords': f"mock.patch.object(target={module}, attribute='N', new='scapy')",
            'patch.object given a computed attribute': f"mock.patch.object({module}, 'n'.upper(), 'scapy')",
            'its entry got': "mock.patch.object(sys.modules.get(__name__), 'N', 'scapy')",
            'its entry by __spec__.name': "mock.patch.object(sys.modules[__spec__.name], 'N', 'scapy')",
            'its entry by __loader__.name': "mock.patch.object(sys.modules[__loader__.name], 'N', 'scapy')",
            'its entry by its name': "mock.patch.object(sys.modules['tests.test_read_unit'], 'N', 'scapy')",
            'import_module': "mock.patch.object(importlib.import_module(__name__), 'N', 'scapy')",
            '__import__': "mock.patch.object(__import__(__name__), 'N', 'scapy')",
            'a name bound to it': f"this = {module}\nmock.patch.object(this, 'N', 'scapy')",
            'a chain of such names': f"this = {module}\nsame = this\nmock.patch.object(same, 'N', 'scapy')",
            'patch imported': f"patch.object({module}, 'N', 'scapy')",
            'unittest.mock.patch': f"unittest.mock.patch.object({module}, 'N', 'scapy')",
            'patch.multiple': f"mock.patch.multiple({module}, N='scapy')",
            'patch.multiple given its name': "mock.patch.multiple('test_read_unit', N='scapy')",
            'patch.multiple given **': f"mock.patch.multiple({module}, **{{'N': 'scapy'}})",
            'patch.multiple given its options': f"mock.patch.multiple({module}, create=True, N='scapy')",
            'patch': "mock.patch('test_read_unit.N', 'scapy').start()",
            'patch given its dotted name': "mock.patch('tests.project.test_read_unit.N', 'scapy').start()",
            'patch given keywords': "mock.patch(target='test_read_unit.N', new='scapy').start()",
            'patch imported, decorating': "@patch('test_read_unit.N', 'scapy')\ndef run():\n    pass",
            'patch given an f-string of __name__': "mock.patch(f'{__name__}.N', 'scapy').start()",
            'patch given an f-string of __name__ as a str': "mock.patch(f'{__name__!s}.N', 'scapy').start()",
            'patch given __name__ added to': "mock.patch(__name__ + '.N', 'scapy').start()",
            'patch given an f-string of __name__ with any width': "mock.patch(f'{__name__:>40}.N', 'scapy')",
            'its entry in sys.modules imported': "from sys import modules\nmock.patch.object(modules[__name__], 'N', 1)",
            'its entry got from sys.modules imported': ("from sys import modules\n"
                                                        "mock.patch.object(modules.get(__name__), 'N', 1)"),
            'itself imported as another name': ("import tests.test_read_unit as me\n"
                                                "mock.patch.object(me, 'N', 'scapy')"),
            'itself imported': "import test_read_unit\nmock.patch.object(test_read_unit, 'N', 'scapy')",
            'itself imported from its package': ("from tests import test_read_unit\n"
                                                 "mock.patch.object(test_read_unit, 'N', 1)"),
            'itself reached as an attribute': "import tests\nmock.patch.object(tests.test_read_unit, 'N', 'scapy')",
            'patch given an f-string of __name__ with a spec it cannot spell': (
                "w = make()\nmock.patch(f'{__name__:{w}}.N', 1)"),
            'patch given str.format of __name__ with a nested spec': (
                "w = make()\nmock.patch('{:{}}.N'.format(__name__, w), 1)"),
            'patch given str.format of an item of a field': "mock.patch('{a[0]}.N'.format(a=[__name__]), 1)",
            'patch given str.format of an attribute of a field': "mock.patch('{0.x}.N'.format(__name__), 1)",
            'patch given str.format of a field named by a superscript digit': (
                "mock.patch('{\u00b2}.N'.format(__name__), 1)"),
            'patch given str.format of a conversion it rejects': "mock.patch('{!x}.N'.format(__name__), 1)",
            'patch given str.format called on str and given nothing': 'mock.patch(str.format(), 1)',
            'patch given % of a dict with a key no string': "mock.patch('%(a)s.OTHER' % {1: 'x', 'a': __name__}, 1)",
            'patch given % of a tuple starring a name': "w = make()\nmock.patch('%s.N' % (*w,), 1)",
            'what a helper returns through a global it binds': (
                "G = 1\n\n\ndef me():\n    global G\n    G = mock\n    return G\n\n\nX = me()\n"
                "mock.patch.object(X, 'N', 1)"),
        }
        for label, body in refused.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body, 'find_spec(N) is not None'),
                                 (frozenset(),) * 2)
        read = {
            'another of its names': f"mock.patch.object({module}, 'OTHER', 'scapy')",
            'another of its names, by patch': "mock.patch('test_read_unit.OTHER', 'scapy')",
            'an attribute of the name': "mock.patch('test_read_unit.N.upper', str)",
            'patch.multiple given its options and another name': f"mock.patch.multiple({module}, create=True, OTHER=1)",
            'another module': "mock.patch.object(sys, 'N', 'scapy')",
            "another module's entry": "mock.patch.object(sys.modules['os'], 'N', 'scapy')",
            'another module, by patch': "mock.patch('os.N', 'scapy')",
            'a module whose name ends alike': "mock.patch('other_test_read_unit.N', 'scapy')",
            'another module, by patch.multiple': "mock.patch.multiple('os', N='scapy')",
            'another object': "mock.patch.object(mock, 'N', 'scapy')",
            'another of its names, by attribute=': f"mock.patch.object({module}, attribute='OTHER', new=1)",
            'what a helper building a string returns': (
                "def me():\n    s = '{}'.format('x')\n    return mock\n\n\nm = me()\nmock.patch.object(m, 'N', 1)"),
            'another of its names, by an f-string': "mock.patch(f'{__name__}.OTHER', 'scapy')",
            'another module by a converted f-string': "mock.patch(f'{__name__!r}.N', 'scapy')",
            'another module by a padded and cut f-string': "mock.patch(f'{__name__:>30.4}.N', 'scapy')",
            '__main__, which pytest never runs a module as': "mock.patch('__main__.N', 'scapy')",
            "another module's entry in sys.modules imported": ("from sys import modules\n"
                                                               "mock.patch.object(modules['os'], 'N', 1)"),
        }
        if sys.version_info >= (3, 10):
            read["what a helper's case {**rest} captures"] = (
                "def me(d):\n    match d:\n        case {**rest}:\n            return rest\n\n\nX = me({})\n"
                "mock.patch.object(X, 'N', 1)")
        for label, body in read.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body, 'find_spec(N) is not None'),
                                 (frozenset({'dpkt'}),) * 2)

        with self.subTest(case="a name spelled as patch.multiple's option"):
            self.assertEqual(readings(self, self.tmp_path,
                                      f"{probe}create = 'dpkt'\nmock.patch.multiple({module}, create=True, N=1)",
                                      'find_spec(create) is not None'), (frozenset({'dpkt'}),) * 2)
        with self.subTest(case='a package patching itself'):
            (self.tmp_path / 'pkg').mkdir()
            package = write_module(self.tmp_path, 'pkg/__init__.py', probe + "mock.patch('tests.pkg.N', 'scapy')\n"
                                   'HAS_X = find_spec(N) is not None\n')
            self.assertEqual(_dependency_gates.module_flag_requirements(package), {'HAS_X': frozenset()})

        gated = write_module(self.tmp_path, 'test_read_unit.py', """
            import sys
            import unittest
            from importlib.util import find_spec
            from unittest import mock

            HAS_X = find_spec('scapy') is not None

            with mock.patch.object(sys.modules[__name__], 'HAS_X', False):
                @unittest.skipUnless(HAS_X, 'skip')
                class Tests(unittest.TestCase):
                    pass
            """)
        self.assertEqual(_dependency_gates.module_flag_requirements(gated), {'HAS_X': frozenset()})

    def test_a_flag_or_its_module_patched_on_the_gating_module_resolves_through_neither(self) -> None:
        """A flag imported by name, or the module it is read through, that :mod:`unittest.mock` patches on the module
        holding the gate is not what the import binds, so it resolves to nothing; a patch of the module it is
        imported from rebinds nothing the gate reads (#4224)."""
        flag = "import importlib.util\n\nHAS_X = importlib.util.find_spec('dpkt') is not None\n"
        cases = {
            'a flag by name': ('from tests._one import HAS_X', 'HAS_X', 'tests.test_patched_unit.HAS_X', None),
            'its module': ('from tests import _one as flags', 'flags.HAS_X', 'tests.test_patched_unit.flags', None),
            'a flag patched where it is defined': ('from tests._one import HAS_X', 'HAS_X', 'tests._one.HAS_X',
                                                   {'dpkt'}),
        }
        cached = (_dependency_gates._suite_readings, _dependency_gates.gated_scopes,
                  _dependency_gates.flag_requirements)
        for index, (label, (imports, gate, target, requires)) in enumerate(cases.items()):
            with self.subTest(case=label):
                root = self.tmp_path / str(index)
                (root / 'tests').mkdir(parents=True)
                write_module(root / 'tests', '_one.py', flag)
                write_module(root / 'tests', 'test_patched_unit.py', f"import unittest\nfrom unittest import mock\n"
                             f"{imports}\n\nmock.patch({target!r}, None).start()\n\n\n"
                             f"@unittest.skipUnless({gate}, 'skip')\nclass Tests(unittest.TestCase):\n    pass\n")
                with unittest.mock.patch.object(_tiers, 'ROOT', root), \
                        unittest.mock.patch.object(_tiers, 'TESTS_ROOT', root / 'tests'):
                    for function in cached:
                        function.cache_clear()
                    try:
                        (found,) = _dependency_gates.gated_scopes()
                        requirements = _dependency_gates.flag_requirements()
                    finally:
                        for function in cached:
                            function.cache_clear()
                self.assertEqual((found.module, found.flag), ('tests/test_patched_unit.py', 'HAS_X'))
                self.assertEqual(requirements.get(('tests/test_patched_unit.py', 'HAS_X')),
                                 None if requires is None else frozenset(requires))

    def test_a_subscript_key_is_read_through_the_index_python_3_8_wraps_it_in(self) -> None:
        """Python 3.8 holds a subscript's key in an ``ast.Index``, so ``__builtins__['exec']`` and
        ``sys.modules[__name__]`` are read through it, as on the interpreters after (#4222)."""

        class Index(ast.AST):  # what 3.8's parser wraps a key in, which later ones cannot build
            _fields = ('value',)

        cases = {
            "__builtins__['exec']": "__builtins__['exec'](\"N = 'scapy'\")",
            'sys.modules[__name__]': "import sys\nsetattr(sys.modules[__name__], 'N', 'scapy')",
        }
        for label, source in cases.items():
            with self.subTest(case=label):
                tree = ast.parse(source)
                (subscript,) = (node for node in ast.walk(tree) if isinstance(node, ast.Subscript))
                subscript.slice = Index(value=subscript.slice)
                with unittest.mock.patch.object(ast, 'Index', Index, create=True):
                    self.assertTrue(_dependency_gates._namespace_written(tree))

    def test_another_modules_function_globals_patched_writes_none_of_its_names(self) -> None:
        """``mock.patch.dict(family.build.__globals__, {'dict': ...})`` patches only a name the module reads nowhere,
        so ``RUNTIME_DEPS`` is read still, whoever's ``build`` it is; patching ``RUNTIME_DEPS`` itself, or a builtin
        the scan reads, clearing the namespace or giving it names that are not literal, refuses its names (#4222)."""
        probe = "from unittest import mock\nfrom importlib.util import find_spec\nRUNTIME_DEPS = ('tbtrim', 'aenum')\n"
        condition = 'all(find_spec(name) is not None for name in RUNTIME_DEPS)'
        patched = "\n\ndef run(family, names):\n    with mock.patch.dict(family.build.__globals__{}):\n        pass\n"
        cases = {
            "a name it reads nowhere": (", {'dict': dict}", {'tbtrim', 'aenum'}),
            'a name it reads nowhere, by keyword': (', dict=dict', {'tbtrim', 'aenum'}),
            'a name it binds': (", {'RUNTIME_DEPS': ()}", set()),
            'a builtin the scan reads': (", {'all': any}", set()),
            'cleared': (", {'dict': dict}, clear=True", set()),
            'names not literal': (', **names', set()),
            'names held in a name': (', names', set()),
        }
        for label, (arguments, requires) in cases.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + patched.format(arguments), condition),
                                 (frozenset(requires),) * 2)

    def test_a_patch_that_may_reach_the_module_is_refused(self) -> None:
        """A ``patch.object`` owner the scan cannot tell from the module patches the attribute it names, and any
        name where that cannot be read: an attribute of a ``def`` or ``class``, what a helper returns that reaches
        the module, an entry or import where ``sys.modules`` may be set to it, a decorated ``def``. So do a target
        ``patch`` is given that cannot be spelt, ``patch.dict`` of what may be the module's namespace, and a private
        patcher of :mod:`unittest.mock`. Another module, an attribute of one, a plain ``def`` or ``class``, what a
        clean helper returns, a parameter, and an entry set to :data:`None` patch none (#4231)."""
        probe = ('import importlib\nimport os\nimport sys\nimport types\nfrom unittest import mock\n'
                 "from importlib.util import find_spec\nN = 'dpkt'\n")
        klass = 'class C:\n    m = sys.modules[__name__]\n\n\n'
        refused = {
            'a class attribute': f"{klass}mock.patch.object(C.m, 'N', 1)",
            'a function attribute': ("def f():\n    pass\n\n\nf.m = sys.modules[__name__]\n"
                                     "mock.patch.object(f.m, 'N', 1)"),
            'an attribute of it off its package': "import tests\nmock.patch.object(tests.test_read_unit.me, 'N', 1)",
            'its attribute imported': "from tests.test_read_unit import me\nmock.patch.object(me, 'N', 1)",
            'an imported module whose attribute is set': ("os.m = sys.modules[__name__]\n"
                                                          "mock.patch.object(os.m, 'N', 1)"),
            'an import after an entry is set': ("sys.modules['fake'] = sys.modules[__name__]\nimport fake\n"
                                                "mock.patch.object(fake, 'N', 1)"),
            'an entry set by patch.dict': ("mock.patch.dict(sys.modules, fake=sys.modules[__name__]).start()\n"
                                           "mock.patch.object(sys.modules['fake'], 'N', 1)"),
            'what a helper spelling it returns': ("def me():\n"
                                                  "    return importlib.import_module('tests.test_read_unit')\n\n\n"
                                                  "X = me()\nmock.patch.object(X, 'N', 1)"),
            'what a helper returning a class attribute returns': (f"{klass}def me():\n    return C.m\n\n\nX = me()\n"
                                                                   "mock.patch.object(X, 'N', 1)"),
            'a decorated def': ("def deco(f):\n    return sys.modules[__name__]\n\n\n@deco\ndef thing():\n"
                                "    pass\n\n\nmock.patch.object(thing, 'N', 1)"),
            'an attribute it cannot read': f"{klass}mock.patch.object(C.m, name, 1)",
            'patch given a name it cannot read': "t = make()\nmock.patch(t, 1)",
            'patch given the stem of __file__': ("import pathlib\n"
                                                 "mock.patch('tests.' + pathlib.Path(__file__).stem + '.N', 1)"),
            'patch given an f-string it cannot spell': "mock.patch(f'{x}.N', 1)",
            'its namespace spelt to patch.dict': "mock.patch.dict('tests.test_read_unit.__dict__', {'N': 1})",
            'its namespace built for patch.dict': "mock.patch.dict(__name__ + '.__dict__', N=1)",
            "a class attribute's namespace given patch.dict": f"{klass}mock.patch.dict(C.m.__dict__, N=1)",
            "a class attribute's vars given patch.dict": f"{klass}mock.patch.dict(vars(C.m), N=1)",
            'mock._patch_object': "mock._patch_object(sys.modules[__name__], 'N', 1)",
            "getattr's mock attribute it cannot spell": "getattr(mock, name)(sys.modules[__name__], 'N', 1)",
            # JarryShaw/DictDumper@ff85eb6 refuses each of these too, so they are refused here, not read (#4241).
            'an entry set to None': ("mock.patch.dict(sys.modules, {'pcap': None}).start()\n"
                                     "mock.patch.object(os.path, 'N', 1)"),
            'an f-string naming another module': "mock.patch(f'pcapkit.{x}.protocol.N', 1)",
        }
        for label, body in refused.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body, 'find_spec(N) is not None'),
                                 (frozenset(),) * 2)
        # NOTE: Each goes red where _patched reads every mock.patch call as patching any name (#4231).
        read = {
            "another module's attribute": "mock.patch.object(os.path, 'N', 1)",
            'another package entry, then its attribute': "mock.patch.object(sys.modules['os'].path, 'N', 1)",
            'a class of its own': "class Helper:\n    pass\n\n\nmock.patch.object(Helper, 'N', 1)",
            'what a clean helper returns': ("def me():\n    return getattr(types, 'SimpleNamespace')(a=1)\n\n\n"
                                            "X = me()\nmock.patch.object(X, 'N', 1)"),
            'another of its names, by an attribute it cannot read': f"{klass}mock.patch.object(C.m, 'OTHER', 1)",
            'another dict given patch.dict': "mock.patch.dict(os.environ, N='1')",
            'patch.stopall': "mock.patch.stopall()",
        }
        for label, body in read.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body, 'find_spec(N) is not None'),
                                 (frozenset({'dpkt'}),) * 2)

    def test_a_patch_through_a_binding_or_a_built_target_is_refused(self) -> None:
        """A ``patch.object`` owner bound in a loop, a comprehension, a parameter, a ``with``, a local, or an
        attribute stored on ``self`` or ``cls``, holds what each binding gives it, so one that may be the module
        patches its attribute, as does a parameter no call passes; a call given ``sys.modules`` writes it unless it
        is ``patch.dict`` or ``update``; and an f-string target with a field after its last literal dot patches any
        name. A new object a method call gives other than constants, and a class attribute a patch sets, hold
        what they are given. Each binding of another module, a clean helper's result and a loop over constants patch
        none (#4231)."""
        probe = ('import importlib\nimport os\nimport sys\nfrom unittest import mock\n'
                 "from importlib.util import find_spec\nN = 'dpkt'\n")
        me = 'sys.modules[__name__]'
        helper = "def t(m):\n    mock.patch.object(m, 'N', 1)\n\n\nt(os)\n"
        klass = "class T:\n    m = os\n\n    def test(self):\n        mock.patch.object(self.m, 'N', 1)\n\n\n"
        refused = {
            'a loop target': f"for m in (os, {me}):\n    mock.patch.object(m, 'N', 1)",
            'a loop target in a function': f"def t():\n    for m in (os, {me}):\n        mock.patch.object(m, 'N', 1)",
            'a comprehension target': f"[mock.patch.object(m, 'N', 1) for m in ({me},)]",
            'a parameter a call passes it': f"def t(m):\n    mock.patch.object(m, 'N', 1)\n\n\nt({me})",
            'a parameter defaulting to it': f"def t(m={me}):\n    mock.patch.object(m, 'N', 1)",
            'a parameter no call passes': "def run(owner, name):\n    mock.patch.object(owner, name, 1)",
            'an attribute stored on self': ("class T:\n    def setUp(self):\n        self.m = sys.modules[__name__]\n\n"
                                            "    def test(self):\n        mock.patch.object(self.m, 'N', 1)"),
            'an attribute stored on cls': ("class T:\n    @classmethod\n    def setUpClass(cls):\n"
                                           "        cls.m = importlib.import_module('tests.test_read_unit')\n\n"
                                           "    def test(self):\n        mock.patch.object(self.m, 'N', 1)"),
            "a local of a helper's result": (f"def h():\n    return {me}\n\n\ndef t():\n    m = h()\n"
                                             "    mock.patch.object(m, 'N', 1)"),
            'a with target': "def t():\n    with ctx() as m:\n        mock.patch.object(m, 'N', 1)",
            "a local of getattr's sys.modules": ("def t():\n    m = getattr(sys, 'modules')[__name__]\n"
                                                 "    mock.patch.object(m, 'N', 1)"),
            'sys.modules given a helper': (f"def mutate(t):\n    t['fake'] = {me}\n\n\nmutate(sys.modules)\n"
                                           "mock.patch.object(sys.modules['fake'], 'N', 1)"),
            'sys.modules given a helper with None': (f"def mutate(t, v=None):\n    t['fake'] = {me}\n\n\n"
                                                     "mutate(sys.modules, None)\n"
                                                     "mock.patch.object(sys.modules['fake'], 'N', 1)"),
            'an f-string ending in a field': "mock.patch(f'tests.{k}', 1)",
            'an f-string ending in a field, by keyword': "mock.patch(target=f'tests.{k}', new=1)",
            'an f-string ending in a field, through a name': "t = f'tests.{k}'\nmock.patch(t, 1)",
            'a dict stored into, then given update': (f"d = {{}}\nd['fake'] = {me}\nsys.modules.update(d)\n"
                                                      "mock.patch.object(sys.modules['fake'], 'N', 1)"),
            'a dict stored into, then given patch.dict': (f"d = {{}}\nd['fake'] = {me}\n"
                                                          "mock.patch.dict(sys.modules, d).start()\n"
                                                          "mock.patch.object(sys.modules['fake'], 'N', 1)"),
            'a dict updated': (f"d = {{}}\nd.update(fake={me})\nsys.modules.update(d)\n"
                               "mock.patch.object(sys.modules['fake'], 'N', 1)"),
            'a namespace whose attribute is set': (f"import types\nns = types.SimpleNamespace()\nns.mod = {me}\n"
                                                   "sys.modules['fake'] = ns\n"
                                                   "mock.patch.object(sys.modules['fake'].mod, 'N', 1)"),
            'a Mock of its own': (f"def Mock():\n    return {me}\n\n\nsys.modules['fake'] = Mock()\n"
                                  "mock.patch.object(sys.modules['fake'], 'N', 1)"),
            'a function aliased': f"{helper}f = t\nf({me})",
            'a function passed': f"{helper}\n\ndef run(fn):\n    fn({me})\n\n\nrun(t)",
            'a function given to partial': f"import functools\n{helper}functools.partial(t, {me})()",
            'a function mapped': f"{helper}list(map(t, [{me}]))",
            'a decorated function': f"def deco(f):\n    f({me})\n    return f\n\n\n@deco\n{helper}",
            'a list appended to': f"mods = [os]\nmods.append({me})\nfor m in mods:\n    mock.patch.object(m, 'N', 1)",
            'a class attribute reassigned': f"{klass}T.m = {me}",
            'an instance attribute set': f"{klass}t = T()\nt.m = {me}",
            'an attribute as an f-string field': "mock.patch(f'tests.{o.k}', 1)",
            'an attribute as an import key': ("class C:\n    K = 'os'\n\n\nC.K = 'tests.test_read_unit'\n"
                                              "mock.patch.object(sys.modules[C.K], 'N', 1)"),
            'a shadowed fresh callable': ("import types\nimport tests.test_read_unit as types\n"
                                          "sys.modules['fake'] = types.SimpleNamespace()\n"
                                          "mock.patch.object(sys.modules['fake'], 'N', 1)"),
            'a fresh callable given a name': (f"import types\nsys.modules['fake'] = types.SimpleNamespace(mod={me})\n"
                                              "mock.patch.object(sys.modules['fake'].mod, 'N', 1)"),
            'a Mock configured': (f"m = mock.Mock()\nm.configure_mock(mod={me})\nsys.modules['fake'] = m\n"
                                  "mock.patch.object(sys.modules['fake'].mod, 'N', 1)"),
            'a Mock attached to': (f"m = mock.Mock()\nm.attach_mock({me}, 'mod')\nsys.modules['fake'] = m\n"
                                   "mock.patch.object(sys.modules['fake'].mod, 'N', 1)"),
            'a namespace given __setattr__': (f"import types\nns = types.SimpleNamespace()\n"
                                              f"ns.__setattr__('mod', {me})\nsys.modules['fake'] = ns\n"
                                              "mock.patch.object(sys.modules['fake'].mod, 'N', 1)"),
            'a module given ModuleType.__setattr__': (f"import types\nns = types.ModuleType('fake')\n"
                                                      f"types.ModuleType.__setattr__(ns, 'mod', {me})\n"
                                                      "sys.modules['fake'] = ns\n"
                                                      "mock.patch.object(sys.modules['fake'].mod, 'N', 1)"),
            'a class attribute patched': f"{klass}mock.patch.object(T, 'm', {me}).start()",
            'a class attribute patched by keyword': f"{klass}mock.patch.object(T, 'm', new={me})",
            'a class attribute patched by multiple': f"{klass}mock.patch.multiple(T, m={me}).start()",
            'a class attribute patched, then read on the class': (f"class T:\n    m = os\n\n\n"
                                                                  f"mock.patch.object(T, 'm', {me}).start()\n"
                                                                  "mock.patch.object(T.m, 'N', 1)"),
            # JarryShaw/DictDumper@ff85eb6 refuses each of these too, so they are refused here, not read (#4241).
            'a loop over other modules': "for m in (os, sys):\n    mock.patch.object(m, 'N', 1)",
            'an f-string over a loop of constants': "for k in ('a', 'b'):\n    mock.patch(f'tests.{k}.N', 1)",
            'sys.modules updated with None': "sys.modules.update({'pcap': None})\nmock.patch.object(os.path, 'N', 1)",
            'a context manager helper': ("import contextlib\n\n\n@contextlib.contextmanager\ndef spy(m):\n"
                                         "    with mock.patch.object(m, name, 1):\n        yield\n\n\nspy(os)"),
        }
        for label, body in refused.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body, 'find_spec(N) is not None'),
                                 (frozenset(),) * 2)
        # NOTE: Each goes red where _patched reads every mock.patch call as patching any name (#4231).
        read = {
            'a parameter a call passes another module': "def t(m):\n    mock.patch.object(m, 'N', 1)\n\n\nt(os)",
            "a clean helper's result": "def h():\n    return os\n\n\nmock.patch.object(h(), 'N', 1)",
            'patch.dict setting nothing': ("class T:\n    def setUp(self):\n"
                                           "        self.m = importlib.import_module(self.name)\n\n"
                                           "    def test(self):\n        mock.patch.dict(vars(self.m))"),
            'a class attribute patched with another module': f"{klass}mock.patch.object(T, 'm', sys).start()",
        }
        for label, body in read.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body, 'find_spec(N) is not None'),
                                 (frozenset({'dpkt'}),) * 2)

    def test_a_store_or_an_entry_that_may_make_the_module_is_refused(self) -> None:
        """An owner whose chain holds an attribute a store may set to the module is not told from it: an attribute
        store, ``setattr``, also off :mod:`builtins` by a name the scan cannot spell, ``object.__setattr__``, and
        ``patch``, ``patch.object`` or ``patch.multiple`` given ``new`` or a ``**`` that may pass it; a reach of a
        namespace, a lookup name or a name the scan cannot read sets any. A value plainly not the module sets none.
        ``sys.modules`` is written by key, ``patch.dict('sys.modules')`` and ``getattr(sys, name)`` too, so an import
        or a string patch finding a written entry reads it, and another reads as before (#4233)."""
        probe = ('import builtins\nimport os\nimport posixpath\nimport sys\nimport types\nfrom unittest import mock\n'
                 "from importlib.util import find_spec\nN = 'dpkt'\nM = sys.modules[__name__]\n")
        owner = "\nmock.patch.object(posixpath.mm, 'N', 1).start()"
        refused = {
            'patch.object given new': "mock.patch.object(os.path, 'mm', M, create=True).start()" + owner,
            'setattr': "setattr(os.path, 'mm', M)" + owner,
            'setattr off builtins by a name it cannot spell': ("getattr(builtins, 'set' + name)(os.path, 'mm', M)"
                                                               + owner),
            'object.__setattr__': "object.__setattr__(os.path, 'mm', M)" + owner,
            'an attribute store': "types.SimpleNamespace.mm = M" + owner,
            'patch given new': "mock.patch('os.path.mm', M, create=True).start()" + owner,
            'patch given its target in **': ("kw = {'target': 'os.path.mm', 'new': M, 'create': True}\n"
                                              "mock.patch(**kw).start()" + owner),
            'patch.multiple given new': "mock.patch.multiple(os.path, mm=M, create=True).start()" + owner,
            'patch.dict of a string target': "mock.patch.dict('os.environ', mm=M).start()" + owner,
            'a lookup name stored': "types.SimpleNamespace.__getattr__ = lambda self, name: M" + owner,
            'a name it cannot read stored': "setattr(os.path, name, M)" + owner,
            'a namespace updated': "vars(os.path).update(mm=M)" + owner,
            'attrgetter': "from operator import attrgetter\nattrgetter(name)(os.path)" + owner,
            'an entry imported': "sys.modules['yaml'] = M\nimport yaml\nmock.patch.object(yaml, 'N', 1)",
            'an entry updated from a dict': ("d = {}\nd['yaml'] = M\nsys.modules.update(d)\nimport yaml\n"
                                             "mock.patch.object(yaml, 'N', 1)"),
            'an entry set to a mock holding it': ("box = mock.Mock()\nbox.configure_mock(yaml=M)\n"
                                                  "sys.modules['fake'] = box\nimport fake\n"
                                                  "mock.patch.object(fake.yaml, 'N', 1)"),
            "an entry set by patch.dict('sys.modules')": ("mock.patch.dict('sys.modules', fake=M).start()\n"
                                                          "import fake\nmock.patch.object(fake, 'N', 1)"),
            'an entry set off getattr of sys': ("getattr(sys, name)['fake'] = M\nimport fake\n"
                                                "mock.patch.object(fake, 'N', 1)"),
            'a string patch finding an entry': "sys.modules['fake'] = M\nmock.patch('fake.N', 1).start()",
            'patch.multiple finding an entry': "sys.modules['fake'] = M\nmock.patch.multiple('fake', N=1).start()",
            'patch.dict finding an entry': "sys.modules['fake'] = M\nmock.patch.dict('fake.__dict__', N=1).start()",
            # JarryShaw/DictDumper@ff85eb6 refuses each of these too, so they are refused here, not read (#4241).
            'an entry under another name': "sys.modules['yaml'] = M\nmock.patch.object(os.path, 'N', 1)",
        }
        for label, body in refused.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body, 'find_spec(N) is not None'),
                                 (frozenset(),) * 2)
        read = {
            'a constant stored': "os.path.mm = 'x'" + owner,
            'another module stored': "setattr(os.path, 'mm', types)" + owner,
            'a lambda of a constant stored by a name it cannot read': "setattr(os.path, name, lambda: None)" + owner,
            'a namespace only read': "os.path.__dict__['sep']\nvars(os.path).get('sep')" + owner,
        }
        for label, body in read.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body, 'find_spec(N) is not None'),
                                 (frozenset({'dpkt'}),) * 2)

    def test_a_getattr_by_a_name_it_cannot_spell_reads_its_module(self) -> None:
        """A ``getattr`` by a name the scan cannot spell, or one holding ``patch``, off a module of the
        modules that may hold a patcher or of this repository may get one, so patches any name, a class of such a
        module too; one off a package of this repository that never names ``mock`` or ``patch``, or another module,
        or by a loop name over strings none of which holds ``patch``, gets none (#4236)."""
        probe = 'import importlib\nimport os\nimport pcapkit.protocols\nfrom importlib.util import find_spec\n'
        refused = {
            'off a patching module': 'getattr(importlib, name)',
            'off a repository module importing mock': 'from tests import _support\ngetattr(_support, name)',
            'a name holding patch': "getattr(importlib, '_patcher')",
            'off a class of a package naming a patcher': ('from tests.protocols.undissected import _ledger\n'
                                                          'getattr(_ledger.CodesLedger, name)'),
            'by a loop name holding patch': ("from tests import _support\nfor hook in ('patcher',):\n"
                                             '    getattr(_support, hook)'),
            'by a loop name a global declares': ("from tests import _support\n\n\ndef f():\n    global hook\n"
                                                 "    for hook in ('families', 'registry'):\n"
                                                 '        getattr(_support, hook)\n\n\n'
                                                 "def g():\n    global hook\n    hook = 'patch'\n"),
        }
        for label, body in refused.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body + "\nN = 'dpkt'\n",
                                          'find_spec(N) is not None'), (frozenset(),) * 2)
        read = {
            'off a package never naming a patcher': 'getattr(pcapkit.protocols, name)',
            'by a loop name holding no patch': ("from tests import _support\nfor hook in ('families', 'registry'):\n"
                                                '    getattr(_support, hook)'),
            'off another module': 'getattr(os, name)',
        }
        for label, body in read.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body + "\nN = 'dpkt'\n",
                                          'find_spec(N) is not None'), (frozenset({'dpkt'}),) * 2)

    def test_a_tree_is_rewritten_once_however_many_readers_ask(self) -> None:
        """A module's ``getattr`` spellings are rewritten once per tree, so the readers that each ask for them, its own
        writes and what it patches, share one copy, and the tree itself is left as parsed (#4237)."""
        # pylint: disable=protected-access
        tree = ast.parse("import functools\nfrom unittest import mock\nget = functools.partial(getattr)\n"
                         "get(mock, 'patch')('pcapkit.X')\n")
        before = ast.dump(tree)
        bindings = {name: [None if value is None else ast.dump(value) for value in values]
                    for name, values in _dependency_gates._bindings_of(tree).items()}
        rewritten = _dependency_gates._getattrs(tree)
        self.assertIsNot(rewritten, tree)
        self.assertIs(_dependency_gates._getattrs(tree), rewritten)
        _dependency_gates._patched(tree, 'test_read_unit')
        _dependency_gates._patched(tree, 'test_read_unit')
        self.assertEqual(ast.dump(tree), before)
        self.assertEqual({name: [None if value is None else ast.dump(value) for value in values]
                          for name, values in _dependency_gates._bindings_of(tree).items()}, bindings)

    def test_a_tree_is_walked_and_its_bindings_read_once_however_many_readers_ask(self) -> None:
        """A module's tree is walked once, and its bindings read once, however many readers ask: what it patches,
        read twice, walks the tree itself once and reads its bindings once across every set of functions it reads
        aliases for (#4244)."""
        # pylint: disable=protected-access
        tree = ast.parse("import sys\nfrom unittest import mock\nmock.patch.object(sys, 'argv', [])\n")
        walk, name_bindings = ast.walk, _tiers.name_bindings
        with unittest.mock.patch.object(ast, 'walk', side_effect=walk) as walked, \
                unittest.mock.patch.object(_tiers, 'name_bindings', side_effect=name_bindings) as bound:
            first = _dependency_gates._patched(tree, 'test_read_unit')
            self.assertEqual(_dependency_gates._patched(tree, 'test_read_unit'), first)
        self.assertEqual(first, frozenset())  # sys is another module, so none of its own names is patched
        self.assertEqual(sum(call.args[0] is tree for call in walked.call_args_list), 1)
        self.assertEqual(sum(call.args[0] is tree for call in bound.call_args_list), 1)
        self.assertEqual(_dependency_gates._walked(tree), tuple(walk(tree)))

    def test_a_string_target_through_a_part_that_may_hold_the_module_patches_its_name(self) -> None:
        """A string ``patch``, ``patch.multiple`` or ``patch.dict`` target is read the way
        :func:`pkgutil.resolve_name` finds it, a ``:`` parting two parts as a ``.`` does: through a part a store,
        ``setattr`` or a creating patch may set to the module, a part where a store's name is not read, or a part
        naming the module, it patches its name, spelt from constants or by ``%`` too; through another module, or with
        no owner, none (#4237)."""
        probe = 'import os\nimport sys\nfrom unittest import mock\nfrom importlib.util import find_spec\n'
        module = 'sys.modules[__name__]'
        stored = f'os.path.mm = {module}\n'
        refused = {
            'a string patch without new': f"{stored}mock.patch('os.path.mm.N').start()",
            'a string patch with autospec': f"{stored}mock.patch('os.path.mm.N', autospec=True).start()",
            'a string built from constants': f"{stored}mock.patch('os.path.' + 'mm.N', 1).start()",
            'a string parted by a colon': f"{stored}mock.patch('os.path:mm.N', 1).start()",
            'patch.multiple': f"{stored}mock.patch.multiple('os.path.mm', N='yaml').start()",
            'patch.multiple parted by a colon': f"{stored}mock.patch.multiple('os.path:mm', N='yaml').start()",
            'patch.dict of its __dict__': f"{stored}mock.patch.dict('os.path.mm.__dict__', N='yaml').start()",
            'a patch.object creating the attribute': (f"mock.patch.object(os.path, 'mm', {module}, create=True).start()"
                                                      "\nmock.patch('os.path.mm.N', 'yaml').start()"),
            'a store through a name': f"p = os.path\np.mm = {module}\nmock.patch('os.path.mm.N', 'yaml').start()",
            'setattr by another name': f"put = setattr\nput(os.path, 'mm', {module})\nmock.patch('os.path.mm.N', 1)",
            'a store whose name is not read': (f"setattr(os.path, os.environ['K'], {module})\n"
                                               "mock.patch('os.path.mm.N', 1)"),
            'a store in a def': f"def f():\n    os.path.mm = {module}\n\n\nf()\nmock.patch('os.path.mm.N', 1).start()",
            'a patch decorating a def': f"{stored}@mock.patch('os.path.mm.N', 1)\ndef f():\n    pass\n",
            'a part naming it, then a name': "mock.patch('tests.test_read_unit.X.N', 1).start()",
            'a part naming it, then a class attribute': (f"class C:\n    m = {module}\n\n\n"
                                                         "mock.patch('tests.test_read_unit.C.m.N', 'yaml').start()"),
            'it parted by a colon': "mock.patch('tests:test_read_unit.N', 1).start()",
            '%c of a character': f"{stored}mock.patch('os.path.m%c.N' % 'm', 'yaml').start()",
            'an empty precision': f"{stored}mock.patch('os.path.mm%.s.N' % 'x', 'yaml').start()",
        }
        for label, body in refused.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body + "\nN = 'dpkt'\n",
                                          'find_spec(N) is not None'), (frozenset(),) * 2)
        read = {
            'another module': "mock.patch('os.path.N', 1).start()\nmock.patch('os:path.N', 1).start()",
            'patch.multiple and patch.dict of another': (
                "mock.patch.multiple('os.path', N='yaml').start()\nmock.patch.dict('os.environ', N='1').start()"),
            'it parted by a colon, another name': "mock.patch('tests:test_read_unit.Z', 1).start()",
            'a target of no owner': "mock.patch('N', 1)",
        }
        for label, body in read.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body + "\nN = 'dpkt'\n",
                                          'find_spec(N) is not None'), (frozenset({'dpkt'}),) * 2)

    def test_a_name_bound_only_to_skip_unless_gates_as_skip_unless_does(self) -> None:
        """A ``skipUnless`` called by a name bound only to it, through a chain of such names too, or through
        ``getattr`` of its name, gates as ``unittest.skipUnless`` does (#4237)."""
        shapes = {
            'an assigned alias': ('skip_unless = unittest.skipUnless\n', 'skip_unless'),
            'an imported alias': ('from unittest import skipUnless as su\n', 'su'),
            'a chained alias': ('first = unittest.skipUnless\nsecond = first\n', 'second'),
            'a getattr of its name': ('', "getattr(unittest, 'skipUnless')"),
        }
        for label, (bind, decorator) in shapes.items():
            with self.subTest(case=label):
                module = write_module(self.tmp_path, 'test_alias_unit.py',
                                      f"import unittest\n{bind}HAS_X = False\n\n\n@{decorator}(HAS_X, 'skip')\n"
                                      'class Tests(unittest.TestCase):\n    pass\n')
                self.assertEqual([gate.flag for gate in _dependency_gates.module_gates(module)], ['HAS_X'])

    def test_a_skip_unless_reached_any_other_way_is_refused_naming_its_line(self) -> None:
        """A ``skipUnless`` reached in a collected module other than as a decorator a gate is read from, through
        ``functools.partial``, an element, a call in place of ``@``, on a nested function, or by a name bound to it
        as an attribute of what holds it, is refused, and the refusal names its line (#4237)."""
        shapes = {
            'through partial': "@functools.partial(unittest.skipUnless)(HAS_X, 'skip')  # refused\nclass Tests(T):\n"
                               '    pass\n',
            'an element': "@[unittest.skipUnless][0](HAS_X, 'skip')  # refused\nclass Tests(T):\n    pass\n",
            'called in place': ("class Tests(T):\n    pass\n\n\n"
                                "Tests = unittest.skipUnless(HAS_X, 'skip')(Tests)  # refused\n"),
            'on a nested def': ("def make():\n    @unittest.skipUnless(HAS_X, 'skip')  # refused\n"
                                '    def test_it(self):\n        pass\n    return test_it\n'),
            'off what holds it': ("class H:\n    s = unittest.skipUnless\n\n\n@H.s(HAS_X, 'skip')  # refused\n"
                                  'class Tests(T):\n    pass\n'),
            'by a name bound otherwise too': ("try:\n    from unittest import skipUnless as su\nexcept ImportError:\n"
                                              "    su = None\n\n\n@su(HAS_X, 'skip')  # refused\n"
                                              'class Tests(T):\n    pass\n'),
        }
        header = 'import functools\nimport unittest\nT = unittest.TestCase\nHAS_X = False\n'
        for label, body in shapes.items():
            with self.subTest(case=label):
                module = write_module(self.tmp_path, 'test_stray_unit.py', header + body)
                line = next(number for number, text in enumerate((header + body).splitlines(), 1)
                            if text.endswith('# refused'))
                with self.assertRaisesRegex(AssertionError, rf'test_stray_unit\.py:{line} reaches '):
                    _dependency_gates.module_gates(module)

    def test_a_skip_unless_through_a_getter_is_refused(self) -> None:
        """A ``skipUnless`` reached by a ``getattr`` of a name the scan spells, by another name or through
        ``functools.partial``, by ``operator.attrgetter``, or as an item of ``vars()`` or ``__dict__`` gates at
        runtime, so, read through the getattr rewrite, it is refused, naming its line (#4239)."""
        shapes = {
            'a built name': "getattr(unittest, 'skipUn' + 'less')",
            'getattr by another name': "g(unittest, 'skipUnless')",
            'getattr through partial': "functools.partial(getattr, unittest)('skipUnless')",
            'attrgetter': "operator.attrgetter('skipUnless')(unittest)",
            'an item of vars()': "vars(unittest)['skipUnless']",
            'an item of __dict__': "unittest.__dict__['skipUnless']",
        }
        header = 'import functools\nimport operator\nimport unittest\ng = getattr\nHAS_X = False\n\n\n'
        for label, decorator in shapes.items():
            with self.subTest(case=label):
                module = write_module(self.tmp_path, 'test_unread_unit.py',
                                      f"{header}@{decorator}(HAS_X, 'skip')\nclass Tests(unittest.TestCase):\n"
                                      '    pass\n')
                with self.assertRaisesRegex(AssertionError, r'test_unread_unit\.py:8 reaches skipUnless through a '
                                                            r'getter'):
                    _dependency_gates.module_gates(module)
        module = write_module(self.tmp_path, 'test_unread_unit.py',
                              f"{header}@getattr(unittest, 'skipUnless')(HAS_X, 'skip')\n"
                              'class Tests(unittest.TestCase):\n    pass\n')
        self.assertEqual([gate.flag for gate in _dependency_gates.module_gates(module)], ['HAS_X'])

    def test_limit_a_skip_unless_in_a_module_pytest_does_not_collect_is_read_nowhere(self) -> None:
        """A stated limit: a ``skipUnless`` on a base class in a module pytest does not collect gates the collected
        subclasses at runtime, but is neither read nor refused, since such a base gates real suites (#4237)."""
        root = self.tmp_path / 'suite'
        (root / 'tests').mkdir(parents=True)
        write_module(root / 'tests', '_base.py', "import unittest\nHAS_X = False\n\n\n"
                     "@unittest.skipUnless(HAS_X, 'skip')\nclass Base(unittest.TestCase):\n    pass\n")
        write_module(root / 'tests', 'test_sub_unit.py', 'from tests._base import Base\n\n\n'
                     'class Tests(Base):\n    pass\n')
        with unittest.mock.patch.object(_tiers, 'ROOT', root), \
                unittest.mock.patch.object(_tiers, 'TESTS_ROOT', root / 'tests'):
            _dependency_gates.gated_scopes.cache_clear()
            try:
                self.assertEqual(_dependency_gates.gated_scopes(), ())
            finally:
                _dependency_gates.gated_scopes.cache_clear()

    def test_a_getattr_or_attrgetter_reached_any_way_but_as_a_call_patches_any_name(self) -> None:
        """A ``getattr`` reached any way but as a call of it, so that what it gets is not read, patches any name: as
        a default, an argument, a dict value or a ``class`` attribute, through ``staticmethod`` or ``__call__``, by a
        name bound in one arm, twice or passed on, by a ``partial`` of it bound and passed on, given its object or
        name through ``*``; so do ``operator.attrgetter`` and what it makes, passed on, and ``__builtins__`` reached
        by a key not spelt. A ``partial`` of a ``partial`` of it, ``__builtins__['getattr']``, a name bound to it
        and ``reduce`` of it read as it (#4237)."""
        probe = ('import functools\nimport os\nimport sys\nfrom unittest import mock\n'
                 'from importlib.util import find_spec\n')
        entry = "['zz'] = sys.modules[__name__]\nmock.patch('zz.N', 'yaml').start()"
        patch = "('tests.test_read_unit.N', 'yaml').start()"
        refused = {
            '__builtins__ by a key not spelt': f"__builtins__[os.environ['K']](sys, 'modules'){entry}",
            'given through *': f"a = (sys, 'modules')\ngetattr(*a){entry}",
            'a default': f"def f(g=getattr):\n    return g(sys, 'modules')\n\n\nf(){entry}",
            'an argument': f"def f(g):\n    return g(sys, 'modules')\n\n\nf(getattr){entry}",
            'a dict value': f"{{'g': getattr}}['g'](sys, 'modules'){entry}",
            'staticmethod': f"class K:\n    g = staticmethod(getattr)\n\n\nK.g(sys, 'modules'){entry}",
            'a class attribute': f"class K:\n    g = getattr\n\n\nK.g(sys, 'modules'){entry}",
            '__call__': f"getattr.__call__(sys, 'modules'){entry}",
            'a name bound in one arm': (
                f"if os.environ.get('K'):\n    g = getattr\nelse:\n    g = len\ng(sys, 'modules'){entry}"),
            'a name bound twice': f"g = len\ng = getattr\ng(sys, 'modules'){entry}",
            'a name passed on': f"g = getattr\n\n\ndef f(h):\n    return h(sys, 'modules')\n\n\nf(g){entry}",
            'a partial bound and passed on': (
                f"p = functools.partial(getattr, sys)\n\n\ndef f(q):\n    return q('modules')\n\n\nf(p){entry}"),
            'a patcher through *': f"a = (mock, 'patch')\ngetattr(*a){patch}",
            'an attrgetter passed on': (
                f"import operator\n\n\ndef f(a):\n    return a(mock)\n\n\nf(operator.attrgetter('patch')){patch}"),
            'an attrgetter bound and passed on': (
                "import operator\nag = operator.attrgetter('patch')\n\n\ndef f(a):\n    return a(mock)\n\n\n"
                f"f(ag){patch}"),
            'attrgetter itself passed on': (
                f"import operator\n\n\ndef f(a):\n    return a('patch')(mock)\n\n\nf(operator.attrgetter){patch}"),
        }
        for label, body in refused.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body + "\nN = 'dpkt'\n",
                                          'find_spec(N) is not None'), (frozenset(),) * 2)
        read = {
            'a partial bound and called': "p = functools.partial(getattr, os)\nx = p('sep')",
            'a partial of a partial bound and called': (
                "p = functools.partial(functools.partial(getattr), os)\nx = p('sep')"),
            "__builtins__['getattr']": "x = __builtins__['getattr'](os, 'sep')",
            'a name bound to it and called': "g = getattr\nx = g(os, 'sep')",
            'reduce': "x = functools.reduce(getattr, ['path', 'sep'], os)",
            "builtins' getattr by a name": "import builtins\nga = builtins.getattr\nx = ga(os, 'sep')",
        }
        for label, body in read.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body + "\nN = 'dpkt'\n",
                                          'find_spec(N) is not None'), (frozenset({'dpkt'}),) * 2)

    def test_a_getattr_through_a_getter_a_walrus_or_reduce_initial_is_read(self) -> None:
        """A ``getattr`` of ``__getattribute__``, a name bound by ``:=`` and passed on, ``inspect.getattr_static``,
        ``globals()['getattr']`` and ``reduce`` of ``getattr`` given ``initial=`` each reach ``sys.modules``, so a
        string patch through what they set patches any name (#4239)."""
        probe = ('import functools\nimport inspect\nimport os\nimport sys\nfrom unittest import mock\n'
                 'from importlib.util import find_spec\n')
        entry = "['zz'] = sys.modules[__name__]\nmock.patch('zz.N', 'yaml').start()"
        shapes = {
            'getattr of __getattribute__': f"getattr(sys, '__getattribute__')('modules'){entry}",
            'a name bound by := and passed on': (
                f"(g := getattr)(os, 'sep')\n\n\ndef f(h):\n    return h(sys, 'modules')\n\n\nf(g){entry}"),
            'reduce given initial=': f"functools.reduce(getattr, ['modules'], initial=sys){entry}",
            'inspect.getattr_static': f"inspect.getattr_static(sys, 'modules'){entry}",
            "globals()['getattr']": f"globals()['getattr'](sys, 'modules'){entry}",
        }
        for label, body in shapes.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body + "\nN = 'dpkt'\n",
                                          'find_spec(N) is not None'), (frozenset(),) * 2)
        self.assertEqual(readings(self, self.tmp_path, probe + "x = inspect.getattr_static(os, 'sep')\nN = 'dpkt'\n",
                                  'find_spec(N) is not None'), (frozenset({'dpkt'}),) * 2)

    def test_a_patcher_held_but_by_a_name_or_got_statically_patches_any_name(self) -> None:
        """A patcher held in a tuple, a ``class`` attribute, a ``def``'s return value or an argument, rather than by
        a name bound to it, and one got through ``inspect.getattr_static`` or ``globals()['getattr']``, patch any
        name; one bound to a name reads as it, and a name bound to anything else is no patcher (#4239)."""
        probe = 'import inspect\nfrom unittest import mock\nfrom importlib.util import find_spec\n'
        target = "('tests.test_read_unit.N', 'yaml').start()"
        shapes = {
            'a tuple': f't = (mock.patch,)\nt[0]{target}',
            'a class attribute': f'class K:\n    p = mock.patch\n\n\nK.p{target}',
            "a def's return value": f'def p():\n    return mock.patch\n\n\np(){target}',
            'an argument': f'def f(p):\n    p{target}\n\n\nf(mock.patch)',
            'inspect.getattr_static': f"inspect.getattr_static(mock, 'patch'){target}",
            "globals()['getattr']": f"globals()['getattr'](mock, 'patch'){target}",
        }
        for label, body in shapes.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body + "\nN = 'dpkt'\n",
                                          'find_spec(N) is not None'), (frozenset(),) * 2)
        self.assertEqual(readings(self, self.tmp_path, f"{probe}p = mock.patch\np{target}\nN = 'dpkt'\n",
                                  'find_spec(N) is not None'), (frozenset(),) * 2)
        unrelated = ("for patch in (mock.MagicMock(),):\n    with patch:\n        pass\n"
                     "t = (mock.patch.stopall,)\nN = 'dpkt'\n")
        self.assertEqual(readings(self, self.tmp_path, probe + unrelated, 'find_spec(N) is not None'),
                         (frozenset({'dpkt'}),) * 2)

    def test_a_setattr_through_a_rewritten_call_and_the_audit_rows_are_read(self) -> None:
        """A ``setattr`` of the module through a display item, ``functools.partial``, ``map``, a ``lambda`` called
        in place or a ``def`` returning it, a class's ``__setattr__`` given the module, a ``getattr`` off
        ``importlib.import_module('sys')`` by a name not spelt, a ``patch.dict`` target off a ``class`` holding the
        string ``'sys.modules'``, and a string target whose part is a word :func:`pkgutil.resolve_name` takes but no
        identifier, each rebind ``N`` at import, so read as doing so (#4239)."""
        probe = ('import functools\nimport importlib\nimport os\nimport sys\nfrom unittest import mock\n'
                 'from importlib.util import find_spec\n')
        me = 'sys.modules[__name__]'
        shapes = {
            'a display item': f"[setattr][0]({me}, 'N', 'yaml')",
            'partial': f"functools.partial(setattr, {me})('N', 'yaml')",
            'map': f"list(map(setattr, [{me}], ['N'], ['yaml']))",
            'a lambda in place': f"(lambda: setattr)()({me}, 'N', 'yaml')",
            "a def's return": f"def s():\n    return setattr\n\n\ns()({me}, 'N', 'yaml')",
            "a class's __setattr__": f"type({me}).__setattr__({me}, 'N', 'yaml')",
            'getattr off import_module': (f"h = sys.argv[0][:0] + 'modules'\n"
                                          f"getattr(importlib.import_module('sys'), h)['zz'] = {me}\n"
                                          "mock.patch('zz.N', 'yaml').start()"),
            'a chain off a class': (f"class K:\n    t = 'sys.modules'\n\n\n"
                                    f"mock.patch.dict(K.t, {{'zz': {me}}}).start()\n"
                                    "mock.patch('zz.N', 'yaml').start()"),
            'a word part': f"setattr(os.path, 'x\\u00b2', {me})\nmock.patch('os.path.x\\u00b2.N', 'yaml').start()",
            'a word part, multiple': (f"setattr(os.path, 'x\\u00b2', {me})\n"
                                      "mock.patch.multiple('os.path.x\\u00b2', N='yaml').start()"),
        }
        for label, body in shapes.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body + "\nN = 'dpkt'\n",
                                          'find_spec(N) is not None'), (frozenset(),) * 2)
        controls = {
            'a chain off an import': "mock.patch.dict(os.environ, {'zz': 'x'}).start()\nmock.patch('zz.N', 'yaml')",
            'a digit-led part': f"setattr(os.path, 'q', {me})\nmock.patch('os.path.2q.N', 'yaml')",
        }
        for label, body in controls.items():
            with self.subTest(control=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body + "\nN = 'dpkt'\n",
                                          'find_spec(N) is not None'), (frozenset({'dpkt'}),) * 2)

    def test_a_from_imported_patcher_a_class_chain_an_aliased_getter_and_a_bound_setattr_are_read(self) -> None:
        """A ``patch`` a from-import binds, held in a tuple, a ``class`` attribute or an argument; a ``patch.dict``
        target off a ``class`` attribute bound to ``sys.modules``, inherited, stored outside the body, bound by a
        tuple, through an alias or nested, or off a ``SimpleNamespace``; ``getattr_static`` imported by another name;
        ``setattr`` by a name bound to it, returned by a ``def`` or as ``builtins.setattr``; and a ``__setattr__`` or
        ``super`` held each rebind ``N`` at import, so read as doing so (#4239)."""
        probe = 'import os\nimport sys\nfrom unittest import mock\nfrom importlib.util import find_spec\n'
        me = 'sys.modules[__name__]'
        target = "('tests.test_read_unit.N', 'yaml').start()"
        entry = f"mock.patch.dict(%s, {{'zz': {me}}}).start()\nmock.patch('zz.N', 'yaml').start()"
        shapes = {
            'a from-imported patch in a tuple': f'from unittest.mock import patch\nt = (patch,)\nt[0]{target}',
            'patch as pp, a class attribute': (
                f'from unittest.mock import patch as pp\n\n\nclass K:\n    p = pp\n\n\nK.p{target}'),
            'a from-imported patch, an argument': (
                f'from unittest.mock import patch\n\n\ndef f(p):\n    p{target}\n\n\nf(patch)'),
            't = sys.modules': 'class K:\n    t = sys.modules\n\n\n' + entry % 'K.t',
            'inherited': "class B:\n    t = 'sys.modules'\n\n\nclass K(B):\n    pass\n\n\n" + entry % 'K.t',
            'stored outside': "class K:\n    t = {}\n\n\nK.t = 'sys.modules'\n" + entry % 'K.t',
            'a tuple-assign': "class K:\n    t, u = 'sys.modules', 1\n\n\n" + entry % 'K.t',
            'an alias': "class K:\n    t = 'sys.modules'\n\n\nL = K\n" + entry % 'L.t',
            'nested': "class K:\n    class J:\n        t = 'sys.modules'\n\n\n" + entry % 'K.J.t',
            'a SimpleNamespace': "import types\nns = types.SimpleNamespace(t='sys.modules')\n" + entry % 'ns.t',
            'getattr_static as gs': (f"from inspect import getattr_static as gs\ngs(sys, 'modules')['zz'] = {me}\n"
                                     "mock.patch('zz.N', 'yaml').start()"),
            'sa = setattr': f"sa = setattr\nsa({me}, 'N', 'yaml')",
            'q = s()': f"def s():\n    return setattr\n\n\nq = s()\nq({me}, 'N', 'yaml')",
            'builtins.setattr': f"import builtins\nbuiltins.setattr({me}, 'N', 'yaml')",
            'a parameter chain': ("class K:\n    t = 'sys.modules'\n\n\ndef f(o):\n    "
                                  f"mock.patch.dict(o.t, {{'zz': {me}}}).start()\n\n\nf(K)\n"
                                  "mock.patch('zz.N', 'yaml').start()"),
            'cls in a classmethod': ("class K:\n    t = 'sys.modules'\n\n    @classmethod\n    def f(cls):\n        "
                                     f"mock.patch.dict(cls.t, {{'zz': {me}}}).start()\n\n\nK.f()\n"
                                     "mock.patch('zz.N', 'yaml').start()"),
            'a held from-imported patch.dict': ("from unittest.mock import patch\nt = (patch.dict,)\n"
                                                "t[0]('tests.test_read_unit.__dict__', N='yaml').start()"),
            "super's __setattr__": f"super(type({me}), {me}).__setattr__('N', 'yaml')",
            "super's __setattr__ by another name": f"sp = super\nsp(type({me}), {me}).__setattr__('N', 'yaml')",
            'a comprehension root': ("class K:\n    t = 'sys.modules'\n\n\n"
                                     f"[mock.patch.dict(o.t, {{'zz': {me}}}).start() for o in (K,)]\n"
                                     "mock.patch('zz.N', 'yaml').start()"),
            'a loop in a def': ("class K:\n    t = 'sys.modules'\n\n\ndef f(*a):\n    for o in a:\n        "
                                f"mock.patch.dict(o.t, {{'zz': {me}}}).start()\n\n\nf(K)\n"
                                "mock.patch('zz.N', 'yaml').start()"),
            'inherited through a metaclass': ("class M(type):\n    t = property(lambda c: 'sys.modules')\n\n\n"
                                              "class B(metaclass=M):\n    pass\n\n\nclass K(B):\n    t = {}\n\n\n"
                                              + entry % 'K.t'),
            "a held class's __setattr__": f"f = type({me}).__setattr__\nf({me}, 'N', 'yaml')",
            'a held super': f"s = super(type({me}), {me})\ns.__setattr__('N', 'yaml')",
            "a held super's __setattr__": f"s = super(type({me}), {me})\nf = s.__setattr__\nf('N', 'yaml')",
            'super in a tuple': f"sp = (super,)\nsp[0](type({me}), {me}).__setattr__('N', 'yaml')",
            'super in an annotated tuple': f"sp: tuple = (super,)\nsp[0](type({me}), {me}).__setattr__('N', 'yaml')",
            'super in a walrus tuple': f"(sp := (super,))\nsp[0](type({me}), {me}).__setattr__('N', 'yaml')",
            'super annotated by name': f"sp: object = super\nsp(type({me}), {me}).__setattr__('N', 'yaml')",
            'super by a walrus': f"(sp := super)\nsp(type({me}), {me}).__setattr__('N', 'yaml')",
            'super by a name declared bare': f"sp: object\nsp = super\nsp(type({me}), {me}).__setattr__('N', 'yaml')",
        }
        for label, body in shapes.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body + "\nN = 'dpkt'\n",
                                          'find_spec(N) is not None'), (frozenset(),) * 2)
        other = "class C:\n    pass\n\n\nc = C()\n"
        controls = {
            'a plain class chain': ("class K:\n    t = {}\n\n\nmock.patch.dict(K.t, {'zz': 1}).start()\n"
                                    "mock.patch('zz.N', 'yaml')\n"),
            'super annotated by name, another owner': other + "sp: object = super\nsp(C, c).__setattr__('N', 'yaml')\n",
            'super by a walrus, another owner': other + "(sp := super)\nsp(C, c).__setattr__('N', 'yaml')\n",
        }
        for label, body in controls.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body + "N = 'dpkt'\n",
                                          'find_spec(N) is not None'), (frozenset({'dpkt'}),) * 2)

    def test_limit_a_setattr_passed_on_or_a_class_store_ahead_of_a_string_is_read_nowhere(self) -> None:
        """A stated limit: a ``setattr`` passed as an argument or a default, a tuple's or a dict's item, a
        ``staticmethod``, chosen by a ternary or ``or``, a zero-argument ``super().__setattr__`` in a class the module
        is made an instance of, and a class's ``__setattr__`` storing the module on another object ahead of a string
        target, rebind ``N`` at import, but are not read (#4239)."""
        probe = 'import os\nimport sys\nfrom unittest import mock\nfrom importlib.util import find_spec\n'
        me = 'sys.modules[__name__]'
        shapes = {
            'an argument': f"def f(s):\n    s({me}, 'N', 'yaml')\n\n\nf(setattr)",
            "a tuple's item": f"t = (setattr,)\nt[0]({me}, 'N', 'yaml')",
            'a staticmethod': f"class K:\n    s = staticmethod(setattr)\n\n\nK.s({me}, 'N', 'yaml')",
            'a default': f"def f(s=setattr):\n    s({me}, 'N', 'yaml')\n\n\nf()",
            'a ternary': f"(setattr if os.sep else len)({me}, 'N', 'yaml')",
            'an or': f"(None or setattr)({me}, 'N', 'yaml')",
            "a dict's item": f"{{'a': setattr}}['a']({me}, 'N', 'yaml')",
            'a zero-argument super()': (f"class C(type(sys)):\n    def go(self):\n        "
                                        f"super().__setattr__('N', 'yaml')\n\n\n{me}.__class__ = C\n{me}.go()"),
            "a class's store ahead of a string": (f"type(os.path).__setattr__(os.path, 'mm', {me})\n"
                                                  "mock.patch('os.path.mm.N', 'yaml').start()"),
        }
        # JarryShaw/DictDumper@ff85eb6 refuses this one too, so it is refused here, not read (#4241).
        refused = {'a zero-argument super()': shapes.pop('a zero-argument super()')}
        for label, body in shapes.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body + "\nN = 'dpkt'\n",
                                          'find_spec(N) is not None'), (frozenset({'dpkt'}),) * 2)
        for label, body in refused.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body + "\nN = 'dpkt'\n",
                                          'find_spec(N) is not None'), (frozenset(),) * 2)

    def suite_reading(self, files: 'dict[str, str]', body: 'str') -> 'frozenset[str]':
        """What :data:`GATED`'s flag requires in a test module of a throwaway suite holding ``files`` beside it,
        its header ``body``."""
        root = self.tmp_path / f'suite{len(list(self.tmp_path.iterdir()))}'
        (root / 'tests').mkdir(parents=True)
        for name, text in {'__init__.py': '', **files}.items():
            (root / 'tests' / name).parent.mkdir(parents=True, exist_ok=True)
            write_module(root / 'tests', name, text)
        module = write_module(root / 'tests', 'test_read_unit.py', GATED.format(
            header='import sys\nfrom unittest import mock\nfrom importlib.util import find_spec\n' + body
            + "\nN = 'dpkt'\n", condition='find_spec(N) is not None'))
        caches = [value for value in vars(_dependency_gates).values() if hasattr(value, 'cache_clear')]
        with unittest.mock.patch.object(_tiers, 'ROOT', root), \
                unittest.mock.patch.object(_tiers, 'TESTS_ROOT', root / 'tests'):
            for cache in caches:
                cache.cache_clear()
            try:
                return _dependency_gates.module_flag_requirements(module)['HAS_X']
            finally:
                for cache in caches:
                    cache.cache_clear()

    def test_a_name_another_module_run_on_import_sets_on_the_module_refuses(self) -> None:
        """A module of this repository the test module imports, or a string names, or one those import in turn,
        that spells its name and stores, patches or ``patch.multiple``-s a name on it as it is imported, or cannot be
        read, may rebind ``N``, so the flag refuses, as does any such module where a relative import, an import by a
        name the scan cannot spell or one on the way cannot be read, ``getattr(sys, 'modules')``, ``vars(sys)``'s
        or ``sys.__dict__``'s ``'modules'`` and ``sys.modules.__getitem__`` too (#4333), got by ``get``,
        ``__getitem__`` or ``getattr``, through a name bound to either or to ``sys.modules.__getitem__``, and
        ``setdefault`` (#4334); one setting another name, one never imported, one setting it only in a function, one
        under a dot directory, and one beside such an import only in a function read (#4319, #4325), as do an item
        ``'modules'`` of a dict display, its ``copy()`` or ``dict()``, a name bound to a dict or ``builtins.vars()``
        given no argument, a name bound to ``get`` of another mapping or a dict display, an item of another namespace,
        got by ``get`` or by a name bound to its key too, a default bound to another mapping and ``operator.getitem``
        of one, as JarryShaw/DictDumper@5af42a3 and JarryShaw/DictDumper@fb02de9 read them (#4348, #4350); so do a
        name bound to ``sys.modules.get`` or ``setdefault``, ``vars(sys).__getitem__`` or ``sys.__dict__.setdefault``,
        ``builtins.dict(vars(sys))``, and a positional-only, ``lambda`` or ``async def`` default (#4376)."""
        own = "sys.modules['tests.test_read_unit']"
        refused = {
            'a store through sys.modules': {'w.py': f"import sys\n{own}.N = 'yaml'\n"},
            'a store on the module imported': {
                'w.py': "import tests.test_read_unit\ntests.test_read_unit.N = 'yaml'\n"},
            'patch.multiple given **': {'w.py': (
                f"import sys\nfrom unittest import mock\nkw = {{}}\nmock.patch.multiple({own}, **kw).start()\n")},
            'patch.object': {'w.py': f"import sys\nfrom unittest import mock\nmock.patch.object({own}, 'N', 1).start()\n"},
            'a module that does not parse': {'w.py': 'def (:\n    test_read_unit\n'},
            'a store by a module it imports in turn': {
                'w.py': 'import tests.v\n', 'v.py': f"import sys\n{own}.N = 'yaml'\n"},
            'a store by a module two imports deep': {
                'w.py': 'import tests.v\n', 'v.py': 'import tests.u\n', 'u.py': f"import sys\n{own}.N = 'yaml'\n"},
            'a store by any module where one it imports in turn does not parse': {
                'w.py': 'import tests.bad\n', 'bad.py': 'def (:\n', 'z.py': f"import sys\n{own}.N = 'yaml'\n"},
            'a store through sys.modules by a name spelt in pieces': {
                'w.py': "import sys\nsys.modules['tests.test_read_' + 'unit'].N = 'yaml'\n"},
            'a store through sys.modules by a name joined from a name': {
                'w.py': "import sys\nP = 'tests.test_read_'\nsys.modules[P + 'unit'].N = 'yaml'\n"},
            'a store on an import by a name spelt in pieces': {
                'w.py': "import importlib\nM = importlib.import_module(f'tests.test_{\"read\"}_unit')\nM.N = 'yaml'\n"},
            'a store through a name bound to sys.modules by a name joined from a name': {'w.py': (
                "import sys\nm = sys.modules\nP = 'tests.test_read_'\nm[P + 'unit'].N = 'yaml'\n")},
            'a store through a name bound to getattr of sys.modules by a name joined from a name': {'w.py': (
                "import sys\nm = getattr(sys, 'modules')\nP = 'tests.test_read_'\nm[P + 'unit'].N = 'yaml'\n")},
            'a store on an import by an importer imported under another name, spelt in pieces': {'w.py': (
                "from importlib import import_module as im\nM = im('tests.test_read_' + 'unit')\nM.N = 'yaml'\n")},
            'a store on an import by an importer bound to a name, spelt in pieces': {'w.py': (
                "imp = __import__\nM = imp('tests.test_read_' + 'unit', fromlist=['x'])\nM.N = 'yaml'\n")},
            'a store through vars of sys, its modules, by a name joined from a name': {'w.py': (
                "import sys\nP = 'tests.test_read_'\nvars(sys)['modules'][P + 'unit'].N = 'yaml'\n")},
            'a store through a name bound to vars of sys, its modules, by a name joined from a name': {'w.py': (
                "import sys\nm = vars(sys)['modules']\nP = 'tests.test_read_'\nm[P + 'unit'].N = 'yaml'\n")},
            'a store through the __dict__ of sys, its modules, by a name joined from a name': {'w.py': (
                "import sys\nP = 'tests.test_read_'\nsys.__dict__['modules'][P + 'unit'].N = 'yaml'\n")},
            'a store through a name bound to the __dict__ of sys, its modules, by a name joined from a name': {
                'w.py': (
                    "import sys\nm = sys.__dict__['modules']\nP = 'tests.test_read_'\nm[P + 'unit'].N = 'yaml'\n")},
            'a store through sys.modules.__getitem__ by a name joined from a name': {'w.py': (
                "import sys\nP = 'tests.test_read_'\nsys.modules.__getitem__(P + 'unit').N = 'yaml'\n")},
            'a store through vars of sys, its modules, by its name': {
                'w.py': "import sys\nvars(sys)['modules']['tests.test_read_unit'].N = 'yaml'\n"},
            'a store through the __dict__ of sys, its modules, by its name': {
                'w.py': "import sys\nsys.__dict__['modules']['tests.test_read_unit'].N = 'yaml'\n"},
            'patch.object of vars of sys, its modules, by its name': {'w.py': (
                "import sys\nfrom unittest import mock\n"
                "mock.patch.object(vars(sys)['modules']['tests.test_read_unit'], 'N', 1).start()\n")},
            'a store through sys.modules.__getitem__ by its name': {
                'w.py': "import sys\nsys.modules.__getitem__('tests.test_read_unit').N = 'yaml'\n"},
            'a store through get of the __dict__ of sys, its modules, by its name': {
                'w.py': "import sys\nsys.__dict__.get('modules')['tests.test_read_unit'].N = 'yaml'\n"},
            'a store through get of vars of sys, its modules, by a name joined from a name': {'w.py': (
                "import sys\nP = 'tests.test_read_'\nvars(sys).get('modules')[P + 'unit'].N = 'yaml'\n")},
            'a store through __getitem__ of vars of sys, its modules, by its name': {
                'w.py': "import sys\nvars(sys).__getitem__('modules')['tests.test_read_unit'].N = 'yaml'\n"},
            'a store through getattr of the __dict__ of sys, its modules, by its name': {
                'w.py': "import sys\ngetattr(sys, '__dict__')['modules']['tests.test_read_unit'].N = 'yaml'\n"},
            'a store through getattr of the __dict__ of sys, its modules, by a name joined from a name': {'w.py': (
                "import sys\nP = 'tests.test_read_'\ngetattr(sys, '__dict__')['modules'][P + 'unit'].N = 'yaml'\n")},
            'a store through a name bound to the __dict__ of sys, its modules, by its name': {
                'w.py': "import sys\nd = sys.__dict__\nd['modules']['tests.test_read_unit'].N = 'yaml'\n"},
            'a store through a name bound to the __dict__ of sys, its modules, by a name joined from a name': {
                'w.py': "import sys\nd = sys.__dict__\nP = 'tests.test_read_'\nd['modules'][P + 'unit'].N = 'yaml'\n"},
            'a store through the __dict__ of sys imported under another name, its modules, by its name': {
                'w.py': "from sys import __dict__ as d\nd['modules']['tests.test_read_unit'].N = 'yaml'\n"},
            'a store through a name bound to sys.modules.__getitem__ by its name': {
                'w.py': "import sys\ng = sys.modules.__getitem__\ng('tests.test_read_unit').N = 'yaml'\n"},
            'a store through a name bound to sys.modules.__getitem__ by a name joined from a name': {
                'w.py': "import sys\ng = sys.modules.__getitem__\nP = 'tests.test_read_'\ng(P + 'unit').N = 'yaml'\n"},
            'a store through setdefault of vars of sys, its modules, by its name': {'w.py': (
                "import sys\nvars(sys)['modules'].setdefault('tests.test_read_unit', None).N = 'yaml'\n")},
            'a store through setdefault of vars of sys, its modules, by a name joined from a name': {'w.py': (
                "import sys\nP = 'tests.test_read_'\nvars(sys)['modules'].setdefault(P + 'unit', None).N = 'yaml'\n")},
            'a store through sys.modules.setdefault by its name': {
                'w.py': "import sys\nsys.modules.setdefault('tests.test_read_unit', None).N = 'yaml'\n"},
            # #4376: as JarryShaw/DictDumper@3c6e2ac reads them.
            'a store through a name bound to sys.modules.get': {
                'w.py': "import sys\ng = sys.modules.get\ng('tests.test_read_unit').N = 'yaml'\n"},
            'a store through a name bound to sys.modules.setdefault': {
                'w.py': "import sys\ng = sys.modules.setdefault\ng('tests.test_read_unit').N = 'yaml'\n"},
            'a store through a name bound to __getitem__ of vars of sys': {
                'w.py': "import sys\ng = vars(sys).__getitem__\ng('modules')['tests.test_read_unit'].N = 'yaml'\n"},
            'a store through a name bound to setdefault of the __dict__ of sys': {
                'w.py': "import sys\ng = sys.__dict__.setdefault\ng('modules')['tests.test_read_unit'].N = 'yaml'\n"},
            'a store through builtins.dict of vars of sys, its modules': {'w.py': (
                "import builtins\nimport sys\n"
                "builtins.dict(vars(sys))['modules']['tests.test_read_unit'].N = 'yaml'\n")},
            'a store through a positional-only default bound to sys.modules': {'w.py': (
                "import sys\n\n\ndef f(m=sys.modules, /):\n    m['tests.test_read_unit'].N = 'yaml'\n\n\nf()\n")},
            "a store through a lambda's default bound to sys.modules": {'w.py': (
                "import sys\n(lambda m=sys.modules: setattr(m['tests.test_read_unit'], 'N', 'yaml'))()\n")},
            "a store through an async def's default bound to sys.modules": {'w.py': (
                "import asyncio\nimport sys\n\n\nasync def f(m=sys.modules):\n"
                "    m['tests.test_read_unit'].N = 'yaml'\n\n\nasyncio.run(f())\n")},
            # NOTE: refused as ``os.modules`` is: ``modules`` is read off any name, which may hold sys (#4334).
            'a store through vars of another module, its modules, by its name': {
                'w.py': "import os\nvars(os)['modules']['tests.test_read_unit'].N = 'yaml'\n"},
            'patch.multiple of a target spelt in pieces': {'w.py': (
                "from unittest import mock\nP = 'tests.test_read_'\n"
                "mock.patch.multiple(P + 'unit', N='yaml').start()\n")},
            'a patch target spelt in pieces': {'w.py': (
                "from unittest import mock\nP = 'tests.test_read_'\nmock.patch(P + 'unit.N', 'yaml').start()\n")},
        }
        for label, (files, body) in {  # as JarryShaw/DictDumper@ef0b736 reads them (#4325)
            'a module that does not parse, called': ({'broken.py': 'def (:\n'}, 'import tests.broken as b\nb.q(1)'),
            'a module that does not parse, patched by patch.object': (
                {'broken.py': 'def (:\n'}, "import tests.broken\nmock.patch.object(tests.broken, 'X', 1).start()"),
            'a namespace package, called': ({'../ns/sub/m.py': 'X = 1\n'}, 'import ns\nns.q(1)'),
            'a namespace package imported under another name, called': (
                {'../ns/sub/m.py': 'X = 1\n'}, 'import ns as q\nq.go()'),
            'a namespace subpackage imported under another name, called': (
                {'../ns/sub/m.py': 'X = 1\n'}, 'import ns.sub as s\ns.go()'),
            'patch.dict of a module': (
                {'_one.py': 'ns = {}\n'}, "import tests._one\nmock.patch.dict(tests._one, {'x': 1}).start()"),
            'patch.dict of an attribute of a namespace package': (
                {'../docs/a.py': 'X = 1\n'}, "import docs\nmock.patch.dict(docs.x, {'x': 1}).start()"),
            'patch.dict of a module a string imports': ({'_one.py': 'ns = {}\n'}, (
                "import importlib\ntests = importlib.import_module('tests')\n"
                "mock.patch.dict(tests._one, {'x': 1}).start()")),
            'a namespace package a string imports, called': (
                {'../ns/sub/m.py': 'X = 1\n'}, "import importlib\nq = importlib.import_module('ns')\nq.go()"),
            # #4360: __import__ by another name gives the first part too, the namespace package.
            'a namespace package __import__ by a name gives, called': (
                {'../ns/sub/m.py': 'X = 1\n'}, "imp = __import__\nq = imp('ns.sub.m')\nq.go()"),
            'a namespace package __import__ imported under another name gives, called': (
                {'../ns/sub/m.py': 'X = 1\n'}, "from builtins import __import__ as imp\nq = imp('ns.sub.m')\nq.go()"),
        }.items():
            with self.subTest(case=label):
                self.assertEqual(self.suite_reading(files, body), frozenset())
        for label, files in refused.items():
            with self.subTest(case=label):
                self.assertEqual(self.suite_reading(files, 'import tests.w'), frozenset())
        behind = {'a_mid.py': 'import tests.abad\n', 'abad.py': 'def (:\n', 'spell.py': "X = 'tests.test_read_unit'\n"}
        lazy = "import importlib, os\nimportlib.import_module(os.environ['M'])\n"
        losing = {  # what the module importing it reads beside it, an import of no module it can name (#4376)
            "__import__ given a fromlist of '*'": "__import__('tests', fromlist=['*'])\n",
            '__import__ given a fromlist it cannot spell': (
                "import os\n__import__('tests', fromlist=[os.environ['M']])\n"),
            '__import__ given a level with other globals': "__import__('o', {}, None, [], 1)\n",
            '__import__ given **': "__import__('tests', **{})\n",
            'import_module given no name': 'import importlib\nimportlib.import_module()\n',
            'import_module given a name it cannot spell': (
                "import importlib, os\nimportlib.import_module(os.environ['M'])\n"),
        }
        for label, (files, body) in {
            'a store by any module beside a relative import': (
                {'z.py': f"import sys\n{own}.N = 'yaml'\n"}, 'from . import w'),
            'a store by a module a string names': (
                {'w.py': f"import sys\n{own}.N = 'yaml'\n"}, "import importlib\nimportlib.import_module('tests.w')"),
            'a store by any module beside an import by a name it cannot spell': (
                {'w.py': f"import sys\n{own}.N = 'yaml'\n"},
                "import importlib, os\nimportlib.import_module(os.environ['W'])"),
            'a store by any module beside one outside any package importing by a name it cannot spell': (
                {'w.py': f"import sys\n{own}.N = 'yaml'\n", '../lazy.py': lazy}, 'import lazy'),
            # #4376: one on the way that does not parse is still reached past one importing what it cannot spell.
            'a module that does not parse behind another, beside one importing by a name it cannot spell': (
                {**behind, 'z_dyn.py': "import importlib, os\nimportlib.import_module(os.environ['M'])\n"},
                'import tests.a_mid\nimport tests.z_dyn'),
            "a module that does not parse behind another, beside one giving __import__ a fromlist of '*'": (
                {**behind, 'z_dyn.py': "__import__('tests', fromlist=['*'])\n"},
                'import tests.a_mid\nimport tests.z_dyn'),
            **{f'a module that does not parse, imported beside {label}': (
                {**behind, 'a_mid.py': 'import tests.abad\n' + text}, 'import tests.a_mid')
               for label, text in losing.items()},
            'a module that does not parse, named by __import__ given ** in one outside any package': (
                {'spell.py': behind['spell.py'], '../a_mid.py': "__import__('abad', **{})\n", '../abad.py': 'def (:\n'},
                'import a_mid'),
            'a store through getattr of sys.modules': (
                {'w.py': "import sys\ngetattr(sys, 'modules')['tests.test_read_unit'].N = 'yaml'\n"}, 'import tests.w'),
        }.items():
            with self.subTest(case=label):
                self.assertEqual(self.suite_reading(files, body), frozenset())
        read = {
            'another name stored': ({'w.py': f"import sys\n{own}.T = 'yaml'\n"}, 'import tests.w'),
            'a module never imported': ({'w.py': f"import sys\n{own}.N = 'yaml'\n"}, ''),
            'a store in a function': ({'w.py': f"import sys\n\n\ndef f():\n    {own}.N = 'yaml'\n"}, 'import tests.w'),
            'a store under a dot directory beside a relative import': (
                {'.hidden/store.py': f"import sys\n{own}.N = 'yaml'\n"}, 'from . import w'),
            'a plain module imported': ({'patchy.py': 'X = 1\n'}, 'import tests.patchy\nx = tests.patchy.X'),
            'a plain module from-imported': ({'patchy.py': 'X = 1\n'}, 'from tests import patchy'),
            'a module a namespace package holds, called': (
                {'../ns/sub/m.py': 'def go():\n    pass\n'}, 'import ns.sub.m\nns.sub.m.go()'),
            'a module a string names that does not parse': (
                {'broken.py': 'def (:\n'}, "import importlib\nimportlib.import_module('tests.broken')"),
            # #4376: one in a package it cannot read runs any module of that package, as pcapkit's lazy importers do.
            'a store off the way, beside one in a package importing by a name it cannot spell': (
                {'w.py': f"import sys\n{own}.N = 'yaml'\n", '../pkg/__init__.py': '', '../pkg/lazy.py': lazy},
                'import pkg.lazy'),
            'a store through sys.modules by another name spelt in pieces': (
                {'w.py': "import sys\nsys.modules['tests.test_other_' + 'unit'].N = 'yaml'\n"}, 'import tests.w'),
            'a store through a name bound to sys.modules by another name joined from a name': ({'w.py': (
                "import sys\nimport tests.test_read_unit\nm = sys.modules\nP = 'tests.test_other_'\n"
                "m[P + 'unit'].N = 'yaml'\n")}, 'import tests.w'),
            'a store through vars of sys, its modules, by another name joined from a name': ({'w.py': (
                "import sys\nP = 'tests.test_other_'\nvars(sys)['modules'][P + 'unit'].N = 'yaml'\n")},
                'import tests.w'),
            'a store through the __dict__ of sys, its modules, by another name joined from a name': ({'w.py': (
                "import sys\nP = 'tests.test_other_'\nsys.__dict__['modules'][P + 'unit'].N = 'yaml'\n")},
                'import tests.w'),
            'a store through sys.modules.__getitem__ by another name joined from a name': ({'w.py': (
                "import sys\nP = 'tests.test_other_'\nsys.modules.__getitem__(P + 'unit').N = 'yaml'\n")},
                'import tests.w'),
            'a store through getattr of the __dict__ of sys, its modules, by another name joined from a name': ({
                'w.py': ("import sys\nP = 'tests.test_other_'\n"
                         "getattr(sys, '__dict__')['modules'][P + 'unit'].N = 'yaml'\n")}, 'import tests.w'),
            'a store through a name bound to sys.modules.__getitem__ by another name joined from a name': ({'w.py': (
                "import sys\ng = sys.modules.__getitem__\nP = 'tests.test_other_'\ng(P + 'unit').N = 'yaml'\n")},
                'import tests.w'),
            'a store through setdefault of vars of sys, its modules, by another name joined from a name': ({
                'w.py': ("import sys\nP = 'tests.test_other_'\n"
                         "vars(sys)['modules'].setdefault(P + 'unit', None).N = 'yaml'\n")}, 'import tests.w'),
            'a store by a name spelt in pieces only in a function': ({'w.py': (
                "import sys\n\n\ndef f():\n    sys.modules['tests.test_read_' + 'unit'].N = 'yaml'\n")},
                'import tests.w'),
            'a store by a name spelt in pieces in a module never imported': (
                {'w.py': "import sys\nsys.modules['tests.test_read_' + 'unit'].N = 'yaml'\n"}, ''),
            'a patch target spelt in pieces setting another name': ({'w.py': (
                "from unittest import mock\nP = 'tests.test_read_'\nmock.patch(P + 'unit.T', 'yaml').start()\n")},
                'import tests.w'),
            'a store by a module beside an import in a function by a name it cannot spell': (
                {'w.py': f"import sys\n{own}.N = 'yaml'\n"},
                "import importlib, os\n\n\ndef f():\n    importlib.import_module(os.environ['W'])"),
            'an item modules of a dict display': ({'w.py': (
                "import types\nimport tests.test_read_unit\n"
                "{'modules': {'tests.test_read_unit': types.SimpleNamespace()}}['modules']['tests.test_read_unit']"
                ".N = 'yaml'\n")}, 'import tests.w'),
            'an item modules of a name bound to a dict': ({'w.py': (
                "import types\nimport tests.test_read_unit\n"
                "d = {'modules': {'tests.test_read_unit': types.SimpleNamespace()}}\n"
                "d['modules']['tests.test_read_unit'].N = 'yaml'\n")}, 'import tests.w'),
            'a name bound to get of another mapping': ({'w.py': (
                "import types\nimport tests.test_read_unit\nD = {'tests.test_read_unit': types.SimpleNamespace()}\n"
                "g = D.get\ng('tests.test_read_unit').N = 'yaml'\n")}, 'import tests.w'),
            'an item of another namespace': ({'w.py': (
                "import types\nimport tests.test_read_unit\n"
                "ns = types.SimpleNamespace(D={'tests.test_read_unit': types.SimpleNamespace()})\n"
                "vars(ns)['D']['tests.test_read_unit'].N = 'yaml'\n")}, 'import tests.w'),
            'an item modules of a copy of a dict display': ({'w.py': (
                "import types\nimport tests.test_read_unit\n"
                "{'modules': {'tests.test_read_unit': types.SimpleNamespace()}}.copy()['modules']"
                "['tests.test_read_unit'].N = 'yaml'\n")}, 'import tests.w'),
            'an item modules of dict of a dict display': ({'w.py': (
                "import types\nimport tests.test_read_unit\n"
                "dict({'modules': {'tests.test_read_unit': types.SimpleNamespace()}})['modules']"
                "['tests.test_read_unit'].N = 'yaml'\n")}, 'import tests.w'),
            'an item modules of builtins.vars given no argument': ({'w.py': (
                "import builtins\nimport types\nimport tests.test_read_unit\n"
                "modules = {'tests.test_read_unit': types.SimpleNamespace()}\n"
                "builtins.vars()['modules']['tests.test_read_unit'].N = 'yaml'\n")}, 'import tests.w'),
            'a name bound to get of a dict display': ({'w.py': (
                "import types\nimport tests.test_read_unit\n"
                "g = {'modules': {'tests.test_read_unit': types.SimpleNamespace()}}.get\n"
                "g('modules')['tests.test_read_unit'].N = 'yaml'\n")}, 'import tests.w'),
            'another item through a name bound to get of another namespace': ({'w.py': (
                "import types\nimport tests.test_read_unit\n"
                "ns = types.SimpleNamespace(D={'tests.test_read_unit': types.SimpleNamespace()})\n"
                "g = vars(ns).get\ng('D')['tests.test_read_unit'].N = 'yaml'\n")}, 'import tests.w'),
            'an item of another namespace by a name bound to its key': ({'w.py': (
                "import types\nimport tests.test_read_unit\n"
                "ns = types.SimpleNamespace(D={'tests.test_read_unit': types.SimpleNamespace()})\n"
                "k = 'D'\nvars(ns)[k]['tests.test_read_unit'].N = 'yaml'\n")}, 'import tests.w'),
            'a default bound to another mapping': ({'w.py': (
                "import types\nimport tests.test_read_unit\nD = {'tests.test_read_unit': types.SimpleNamespace()}\n"
                "\n\ndef f(n, m=D):\n    m['tests.test_read_unit'].N = n\n\n\nf('yaml')\n")}, 'import tests.w'),
            'operator.getitem of another mapping': ({'w.py': (
                "import operator\nimport types\nimport tests.test_read_unit\n"
                "D = {'tests.test_read_unit': types.SimpleNamespace()}\n"
                "operator.getitem(D, 'tests.test_read_unit').N = 'yaml'\n")}, 'import tests.w'),
        }
        for label, (files, body) in read.items():
            with self.subTest(case=label):
                self.assertEqual(self.suite_reading(files, body), frozenset({'dpkt'}))

    def test_a_module_a_target_spelt_in_place_names_is_followed(self) -> None:
        """A module of this repository a ``patch``, ``patch.multiple`` or ``patch.dict`` target, or what
        ``importlib.import_module`` or ``runpy.run_module`` is given, names, built in place too, is followed as an
        import is, and one storing on the test module refuses; an importer or ``run_module`` given a name the scan
        cannot spell or a relative one counts every module that spells the test module's name; one storing on
        another entry reads, as do the stores of the probe it calls and through ``getattr(sys, 'modules')`` of
        another, as JarryShaw/DictDumper@34a23e8 reads them (#4342)."""
        stored = "import sys\nD = {{}}\nsys.modules['{}'].N = 'yaml'\n"
        cases = {
            'a joined string target': "mock.patch('.'.join(['tests', 'o', 'X']), 1, create=True).start()",
            'patch.multiple of a joined target': (
                "mock.patch.multiple(target='.'.join(['tests', 'o']), X=1, create=True).start()"),
            'patch.dict of a joined target': "mock.patch.dict(in_dict='.'.join(['tests', 'o', 'D']), k=1).start()",
            'an import by a joined name': "import importlib\nimportlib.import_module('.'.join(['tests', 'o']))",
            'a run_module of a joined name': "import runpy\nrunpy.run_module(mod_name='.'.join(['tests', 'o']))",
            'a run_module of its name': "import runpy\nrunpy.run_module('tests.o')",
            'a joined target naming an attribute after a colon': "mock.patch('tests' + '.o:X', 1, create=True).start()",
            'a run_module imported under another name, of a joined name': (
                "from runpy import run_module as r\nr('.'.join(['tests', 'o']))"),
        }
        unread = {
            'an import by a joined relative name': (
                "import importlib\nimportlib.import_module('.'.join(['', 'o']), 'tests')"),
            'an import by a name it cannot spell': "import importlib\nimportlib.import_module('tests.' + chr(111))",
            'a run_module of a name it cannot spell': "import runpy\nrunpy.run_module('tests.' + chr(111))",
            'a run_module of a relative name': "import runpy\nrunpy.run_module('.o')",
        }
        for label, body in {**cases, **unread}.items():
            for key in ('tests.test_read_unit', 'tests.test_other_unit'):
                with self.subTest(case=f'{label}, storing on {key}'):
                    reading = frozenset({'dpkt'}) if key == 'tests.test_other_unit' else frozenset()
                    self.assertEqual(self.suite_reading({'o.py': stored.format(key)}, body), reading)
        controls = {
            'a store of the probe it calls': "import {} as t\nt.find_spec = lambda name: None\n",
            'a store through getattr of sys.modules': "import sys\ngetattr(sys, 'modules')['{}'].N = 'yaml'\n",
        }
        for label, text in controls.items():
            for key, reading in (('tests.test_read_unit', frozenset()), ('tests.test_other_unit', frozenset({'dpkt'}))):
                with self.subTest(case=f'{label}, {key}'):
                    self.assertEqual(self.suite_reading({'third.py': text.format(key)}, 'import tests.third'), reading)

    def test_each_name_of_the_fromlist_import_is_given_is_followed(self) -> None:
        """Each name of the ``fromlist`` ``__import__`` is given, by position or keyword, at level ``0`` too, is
        followed under its package, and one storing on the test module refuses; ``__import__`` given a ``level``, ``*``
        or a ``fromlist`` it cannot spell, holding ``'*'`` or held by a name counts every module that spells the test
        module's name; one naming another module, or a ``fromlist`` of ``None``, reads, as
        JarryShaw/DictDumper@620ae67 reads them (#4360)."""
        stored = "import sys\nsys.modules['{}'].N = 'yaml'\n"
        followed = {
            'a fromlist by keyword': "__import__('tests', fromlist=['o'])",
            'a fromlist by position': "__import__('tests', None, None, ('o',))",
            'a fromlist at level 0': "__import__('tests', None, None, ['o'], 0)",
        }
        unread = {
            'a level by position': "__import__('o', {'__package__': 'tests'}, None, [], 1)",
            'a level by keyword': "__import__('o', {'__package__': 'tests'}, level=1)",
            'a fromlist it cannot spell': "import os\n__import__('tests', fromlist=[os.environ.get('M', 'o')])",
            'a fromlist held by a name': "F = ['o']\n__import__('tests', fromlist=F)",
            'a fromlist given by *': "__import__('tests', *[None, None, ['o']])",
            'a star fromlist': "__import__('tests', fromlist=['*'])",
        }
        for label, body in {**followed, **unread}.items():
            for key in ('tests.test_read_unit', 'tests.test_other_unit'):
                with self.subTest(case=f'{label}, storing on {key}'):
                    reading = frozenset({'dpkt'}) if key == 'tests.test_other_unit' else frozenset()
                    self.assertEqual(self.suite_reading({'o.py': stored.format(key)}, body), reading)
        others = {
            'a fromlist naming another': "__import__('tests', fromlist=['lib'])",
            'a fromlist of None': "__import__('tests', fromlist=None)",
        }
        files = {'o.py': stored.format('tests.test_read_unit'), 'lib.py': 'X = 1\n'}
        for label, body in others.items():
            with self.subTest(case=label):
                self.assertEqual(self.suite_reading(files, body), frozenset({'dpkt'}))

    def test_each_name_of_the_fromlist_a_module_on_the_way_gives_import_is_followed(self) -> None:
        """A module on the way giving ``__import__`` a ``fromlist``, a name of a subpackage too, or a ``level`` with
        ``globals()`` second, an empty name too, or the name by keyword, as ``import_module`` too, is followed under
        its package, so one storing on the test module refuses; one giving it ``*``, ``**``, ``'*'``, a ``fromlist`` it
        cannot spell or a ``level`` with ``globals()`` by keyword or other globals, or ``import_module`` its name by
        ``**``, may run any module of its package; one naming another module reads, given ``globals()`` by keyword and
        no level too, as JarryShaw/DictDumper@3c6e2ac, JarryShaw/DictDumper@21fa1d9 and JarryShaw/DictDumper@7de26c5
        read them (#4376, #4386)."""
        stored = "import sys\nsys.modules['{}'].N = 'yaml'\n"
        followed = {
            'a fromlist': "__import__('tests', fromlist=['o'])\n",
            'a fromlist naming a module of a subpackage': "__import__('tests', fromlist=['sub.o'])\n",
            'a fromlist under a subpackage': "__import__('tests.sub', fromlist=['o'])\n",
            'a level by position': "__import__('o', globals(), None, [], 1)\n",
            'a level by keyword': "__import__('o', globals(), level=1)\n",
            'an empty name with a level': "__import__('', globals(), None, ['o'], 1)\n",
            'the name by keyword': "__import__(name='tests', fromlist=['o'])\n",
            'import_module given the name by keyword': "import importlib\nimportlib.import_module(name='tests.o')\n",
        }
        unread = {
            'a fromlist given by *': "__import__('tests', *[None, None, ['o']])\n",
            'arguments given by **': "__import__('tests', **{'fromlist': ['o']})\n",
            'a star fromlist': "__import__('tests', fromlist=['*'])\n",
            'a fromlist it cannot spell': "import os\n__import__('tests', fromlist=[os.environ.get('M', 'o')])\n",
            'a level with other globals': "__import__('o', {'__package__': 'tests'}, None, [], 1)\n",
            'a level with globals() by keyword': "__import__('lib', globals=globals(), level=1)\n",
            'import_module given its name by **': "import importlib\nimportlib.import_module(**{'name': 'tests.o'})\n",
        }
        for label, text in {**followed, **unread}.items():
            for key in ('tests.test_read_unit', 'tests.test_other_unit'):
                with self.subTest(case=f'{label}, storing on {key}'):
                    reading = frozenset({'dpkt'}) if key == 'tests.test_other_unit' else frozenset()
                    files = {'third.py': text, 'o.py': stored.format(key), 'sub/__init__.py': '',
                             'sub/o.py': stored.format(key)}
                    self.assertEqual(self.suite_reading(files, 'import tests.third'), reading)
        for label, (text, reading) in {
            'a fromlist naming another': ("__import__('tests', fromlist=['lib'])\n", frozenset({'dpkt'})),
            'globals() by keyword and no level': ("__import__('o', globals=globals())\n", frozenset({'dpkt'})),
        }.items():
            files = {'third.py': text, 'lib.py': 'X = 1\n', 'o.py': stored.format('tests.test_read_unit')}
            with self.subTest(case=label):
                self.assertEqual(self.suite_reading(files, 'import tests.third'), reading)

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

    def test_a_patch_object_of_the_module_another_module_holds_refuses(self) -> None:
        """``patch.object`` of a name or attribute a module of this repository binds to what reads as the test module
        refuses, through ``import``, ``from`` and an importer, as do one off a module that does not parse, one bound
        only in a function, one stored on another class, and one of another entry through a name bound to
        ``vars(sys)['modules']`` (#4334); through a name bound to another, an item of a tuple, ``setattr``, a keyword,
        a re-export and ``pop`` too (#4337), a relative re-export and an attribute of an import as well (#4345);
        another entry or module held, or one a function returns, reads."""
        held = "import sys, types\nT = types.SimpleNamespace()\nT.mod = mod = sys.modules['{}']\n"
        refused = {
            'a name bound to its entry': (
                {'o.py': held.format('tests.test_read_unit')}, "import tests.o as o\nmock.patch.object(o.mod, 'N', 1)"),
            'an attribute its entry is stored on': (
                {'o.py': held.format('tests.test_read_unit')},
                "import tests.o\nmock.patch.object(tests.o.T.mod, 'N', 1)"),
            'a name bound to its entry, from-imported': (
                {'o.py': "import sys\nmod = sys.modules['tests.test_read_unit']\n"},
                "from tests.o import mod\nmock.patch.object(mod, 'N', 1)"),
            'a name bound to it imported': (
                {'o.py': "import importlib\nmod = importlib.import_module('tests.test_read_unit')\n"},
                "from tests import o\nmock.patch.object(o.mod, 'N', 1)"),
            'a name of a module that does not parse': (
                {'o.py': 'def (:\n'}, "import tests.o as o\nmock.patch.object(o.mod, 'N', 1)"),
            # NOTE: these two refuse in the safe direction: a binding in a def counts, and a store on any owner.
            'a name bound to its entry only in a function': (
                {'o.py': "import sys\n\n\ndef f():\n    mod = sys.modules['tests.test_read_unit']\n"},
                "import tests.o as o\nmock.patch.object(o.mod, 'N', 1)"),
            'an attribute of one class beside its entry stored on another': ({'o.py': (
                "import sys\n\n\nclass A:\n    mod = None\n\n\nclass B:\n    pass\n\n\n"
                "B.mod = sys.modules['tests.test_read_unit']\n")},
                "import tests.o as o\nmock.patch.object(o.A.mod, 'N', 1)"),
            # NOTE: ``m`` reads as ``getattr(sys, 'modules')``, a call, so may set any entry; only an attribute is
            # exempt (#4333).
            "another entry through a name bound to vars(sys)['modules']": (
                {'lib.py': 'X = 1\n'}, "m = vars(sys)['modules']\nmock.patch.object(m['tests.lib'], 'N', 1)"),
        }
        forms = {
            'a name bound to a name bound to': ("import sys\na = sys.modules['{}']\nmod = a\n", 'mod'),
            'an item of a tuple of': ("import sys\nmod = (sys.modules['{}'],)[0]\n", 'mod'),
            'an attribute setattr sets to': (
                "import sys, types\nT = types.SimpleNamespace()\nsetattr(T, 'mod', sys.modules['{}'])\n", 'T.mod'),
            'a keyword of a namespace given': (
                "import sys, types\nT = types.SimpleNamespace(mod=sys.modules['{}'])\n", 'T.mod'),
            'a name bound to pop of vars of sys, its modules, given': (
                "import sys\nmod = vars(sys)['modules'].pop('{}')\n", 'mod'),
        }
        patched = "import tests.o as o\nmock.patch.object(o.{}, 'N', 1)"
        refused.update({f'{label} its entry': ({'o.py': text.format('tests.test_read_unit')}, patched.format(name))
                        for label, (text, name) in forms.items()})
        exports = {
            'a name another module re-exports': 'from tests.p import mod\n',
            'a name another module re-exports relatively': 'from .p import mod\n',
            'a name bound to an attribute of an import': 'import tests.p as q\nmod = q.mod\n',
        }
        read = {
            'a name two modules re-export from each other': (
                {'o.py': 'from tests.p import mod\n', 'p.py': 'from tests.o import mod\n'},
                "import tests.o as o\nmock.patch.object(o.mod, 'N', 1)"),
            # NOTE: a function's return is not followed, as no reader here follows one into a call (#4337).
            'a name bound to what a function returns, its entry': ({'o.py': (
                "import sys\n\n\ndef f():\n    return sys.modules['tests.test_read_unit']\n\n\nmod = f()\n")},
                "import tests.o as o\nmock.patch.object(o.mod, 'N', 1)"),
            **{f'{label} another entry': ({'o.py': text.format('os')}, patched.format(name))
               for label, (text, name) in forms.items()},
            'a name bound to another entry': (
                {'o.py': held.format('os')}, "import tests.o as o\nmock.patch.object(o.mod, 'N', 1)"),
            'an attribute another entry is stored on': (
                {'o.py': held.format('os')}, "import tests.o\nmock.patch.object(tests.o.T.mod, 'N', 1)"),
            'a name bound to another module': ({'o.py': 'import os\nmod = os\n'},
                                               "import tests.o as o\nmock.patch.object(o.mod, 'N', 1)"),
            'another entry through a name bound to sys.modules': (
                {'lib.py': 'X = 1\n'}, "m = sys.modules\nmock.patch.object(m['tests.lib'], 'N', 1)"),
        }
        for label, export in exports.items():
            for key, entry in (('tests.test_read_unit', 'its entry'), ('tests.test_other_unit', 'another entry')):
                (refused if key == 'tests.test_read_unit' else read)[f'{label} bound to {entry}'] = (
                    {'o.py': export, 'p.py': f"import sys\nmod = sys.modules['{key}']\n"}, patched.format('mod'))
        for key, entry in (('tests.test_read_unit', 'its entry'), ('tests.test_other_unit', 'another entry')):
            (refused if key == 'tests.test_read_unit' else read)[f'a name re-exported from two up bound to {entry}'] = (
                {'sub/__init__.py': '', 'sub/o.py': 'from ..pkg.p import mod\n', 'pkg/__init__.py': '',
                 'pkg/p.py': f"import sys\nmod = sys.modules['{key}']\n"},
                "import tests.sub.o as o\nmock.patch.object(o.mod, 'N', 1)")
        for label, (files, body) in refused.items():
            with self.subTest(case=label):
                self.assertEqual(self.suite_reading(files, f'{body}.start()'), frozenset())
        for label, (files, body) in read.items():
            with self.subTest(case=label):
                self.assertEqual(self.suite_reading(files, f'{body}.start()'), frozenset({'dpkt'}))

    def test_a_string_target_through_an_import_binding_another_name_reads_its_own_module(self) -> None:
        """A string target whose first part an import binds to a module of another name, ``import tests.x as t``,
        reads ``t`` as :func:`pkgutil.resolve_name` does, a module this scan supplies, not ``tests.x``; one through
        ``from tests import x`` reads its dotted name, and a ``patch.object`` of either reads the module it holds
        (#4237)."""
        shapes = {
            'a string through an alias import': "import tests.x as t\nmock.patch('t.N', 'yaml').start()",
            'an object through an alias import': "import tests.x as t\nmock.patch.object(t, 'N', 'yaml').start()",
            'a string through a from import': "from tests import x\nmock.patch('tests.x.N', 'yaml').start()",
            'an object through a from import': "from tests import x\nmock.patch.object(x, 'N', 'yaml').start()",
        }
        for label, body in shapes.items():
            with self.subTest(case=label):
                self.assertEqual(self.suite_reading({'x.py': 'Y = 1\n'}, body), frozenset({'dpkt'}))

    def test_another_module_setting_sys_modules_or_given_the_module_is_read(self) -> None:
        """A repository module the test module imports that may set an entry of ``sys.modules``, by an item,
        replacing it whole, through ``operator.setitem`` or under ``from sys import *``, may set one to the test
        module, so a string patch or a ``patch.object`` of an imported module may patch it; and the module given to
        what a repository module binds, which may be a patcher, star-bound and rebound too, patches any name; so
        does the module's name given in any position to a function that sets an entry, through a name too, and
        another name given leaves the requirement (#4239); an entry set in text it runs counts too, ``sys.modules``
        reached through ``vars(sys)`` or ``sys.__dict__`` among them (#4333)."""
        me = "sys.modules['tests.test_read_unit']"
        given = "import tests.other as o\no.q(sys.modules[__name__], 'N', 'yaml').start()"
        shapes = {
            'a string patch of an entry set elsewhere': ({'_hh.py': f"import sys\nsys.modules['hh'] = {me}\n"},
                                                         "from tests import _hh\nmock.patch('hh.N', 'yaml').start()"),
            'D1 from sys import *': ({'other.py': ("N = 'x'\nfrom sys import *\n"
                                                   "modules['tests.other'] = modules['tests.test_read_unit']\n")},
                                     "import tests.other\nmock.patch.object(tests.other, 'N', 'yaml').start()"),
            'E16 sys.modules replaced': ({'other.py': f"import sys\nsys.modules = {{**sys.modules, 'zz': {me}}}\n"},
                                         "import tests.other\nmock.patch('zz.N', 'yaml').start()"),
            'E17 operator.setitem of sys.__dict__': (
                {'other.py': f"import operator\nimport sys\noperator.setitem(sys.__dict__, 'modules', {{'zz': {me}}})\n"
                 }, "import tests.other\nmock.patch('zz.N', 'yaml').start()"),
            'a patcher imported': ({'_one.py': 'from unittest import mock\nq = mock.patch.object\n'},
                                   "from tests._one import q\nq(sys.modules[__name__], 'N', 'yaml').start()"),
            'K5 a star-bound patcher rebound': ({'helper.py': 'from unittest import mock\nmk = mock.patch.object\n',
                                                 'other.py': 'from tests.helper import *\nq = mk\n'}, given),
            'K5 an explicit import rebound': ({'helper.py': 'from unittest import mock\nmk = mock.patch.object\n',
                                               'other.py': 'from tests.helper import mk\nq = mk\n'}, given),
        }
        star = "from tests.b import *\nmodules['zz'] = modules['tests.test_read_unit']\n"
        sets = {'other.py': f"import sys\nsys.modules['tests.other'] = {me}\n"}
        helper = {'helper.py': 'from unittest import mock\nmk = mock.patch.object\n',
                  'other.py': 'from tests.helper import mk\nq = mk\n'}
        writer = {'b.py': f"import sys\nsys.modules['zz'] = {me}\n"}
        zz = "\nmock.patch('zz.N', 'yaml').start()"
        shapes.update({
            'a star import of a star import of sys': ({'a.py': star, 'b.py': 'from sys import *\n'},
                                                      f'import tests.a{zz}'),
            'a star import of sys.modules imported': ({'a.py': star, 'b.py': 'from sys import modules\n'},
                                                      f'import tests.a{zz}'),
            'setattr of an imported module': (sets, "import tests.other as oo\nsetattr(oo, 'N', 'yaml')"),
            'patch.dict of its __dict__': (sets, "import tests.other as oo\n"
                                                 "mock.patch.dict(oo.__dict__, N='yaml').start()"),
            'a held patcher': (helper, "import tests.other as o\nf = o.q\n"
                                       "f(sys.modules[__name__], 'N', 'yaml').start()"),
            'starred arguments': (helper, "import tests.other as o\n"
                                          "o.q(*(sys.modules[__name__], 'N', 'yaml')).start()"),
            'import_module(__name__)': (helper, "import importlib\nimport tests.other as o\n"
                                                "o.q(importlib.import_module(__name__), 'N', 'yaml').start()"),
            'a walrus module': (helper, "import tests.other as o\n"
                                        "o.q((m := sys.modules[__name__]), 'N', 'yaml').start()"),
            'import_module of the writer': (writer, f"import importlib\nimportlib.import_module('tests.b'){zz}"),
            '__import__ of the writer': (writer, f"__import__('tests.b'){zz}"),
            '__import__ with a fromlist': (writer, f"__import__('tests', fromlist=['b']){zz}"),
            'runpy.run_module': (writer, f"import runpy\nrunpy.run_module('tests.b'){zz}"),
            'exec of a constant there': (
                {'b.py': "exec(\"import sys\\nsys.modules['zz'] = sys.modules['tests.test_read_unit']\")\n"},
                f'import tests.b{zz}'),
            'exec of a constant there, through vars of sys': ({'b.py': (
                "exec(\"import sys\\nvars(sys)['modules']['zz'] = sys.modules['tests.test_read_unit']\")\n")},
                f'import tests.b{zz}'),
            'exec of a constant there, through the __dict__ of sys': ({'b.py': (
                "exec(\"import sys\\nsys.__dict__['modules']['zz'] = sys.modules['tests.test_read_unit']\")\n")},
                f'import tests.b{zz}'),
        })
        reg = {'o.py': ('import sys\n\n\ndef reg(name, modname):\n    sys.modules[name] = sys.modules[modname]\n\n\n'
                        'class R:\n    def reg(self, name, modname):\n        sys.modules[name] = sys.modules[modname]\n')}
        shapes.update({f'its name {label}': (reg, f'import tests.o as o\n{call}{zz}') for label, call in {
            'by __name__': "o.reg('zz', __name__)",
            'first': "o.reg(__name__, 'zz')",
            'by keyword': "o.reg(modname=__name__, name='zz')",
            'spelt': "o.reg('zz', 'tests.test_read_unit')",
            'as an f-string': "o.reg('zz', f'{__name__}')",
            'through a name': "n = __name__\no.reg('zz', n)",
            'through a name bound to it spelt': "n = 'tests.test_read_unit'\no.reg('zz', n)",
            'through a chain of names': "n = __name__\nm = n\no.reg('zz', m)",
            'in starred arguments': "args = ('zz', __name__)\no.reg(*args)",
            'built in pieces and bound': "n = 'tests.test_' + 'read_unit'\no.reg('zz', n)",
            'to a held callee': "r = o.reg\nr('zz', __name__)",
            'to a callee held in a tuple': "fs = (o.reg,)\nfs[0]('zz', __name__)",
            'to a callee through getattr': "getattr(o, 'reg')('zz', __name__)",
            'to a functools.partial': "import functools\nfunctools.partial(o.reg, 'zz')(__name__)",
            'to a functools.partial held': "import functools\np = functools.partial(o.reg, 'zz')\np(__name__)",
            'to a method': "o.R().reg('zz', __name__)",
        }.items()})
        shapes['its name to a dotted callee'] = (reg, f"import tests.o\ntests.o.reg('zz', __name__){zz}")
        for label, (files, body) in shapes.items():
            with self.subTest(case=label):
                self.assertEqual(self.suite_reading(files, body), frozenset())
        with self.subTest(case='another name given'):
            self.assertEqual(self.suite_reading(reg, f"import tests.o as o\no.reg('zz', 'tests.lib'){zz}"),
                             frozenset({'dpkt'}))

    def test_a_helper_writing_sys_modules_for_other_keys_leaves_the_requirements(self) -> None:
        """A helper module that sets ``sys.modules`` entries for other keys, at import and in a function, sets none to
        the test module, which imports an unrelated name from it and hands what a repository module made to it, so
        the flag keeps its requirement (#4239)."""
        files = {'_inst.py': ("import sys\nimport types\n\n\ndef install(name):\n"
                              "    sys.modules[name] = types.ModuleType(name)\n\n\ndef unrelated(value):\n"
                              "    return value\n\n\nsys.modules['zz_other'] = types.ModuleType('zz_other')\n"),
                 'lib.py': 'def make():\n    return 1\n'}
        body = ("import tests.lib\nfrom tests._inst import unrelated\n\nunrelated(tests.lib.make())\n"
                "mock.patch('os.sep', '/').start()\n")
        self.assertEqual(self.suite_reading(files, body), frozenset({'dpkt'}))

    def test_every_binding_of_an_imported_repository_module_is_followed_where_another_may_set_it(self) -> None:
        """Where a repository module the test module imports may set ``sys.modules['tests.other']`` to it, every
        binding of ``tests.other`` is followed as the module's own aliases are: a name bound to it, the dotted
        import, a parameter a ``def`` is called with it on, and ``importlib.import_module`` of its name, so a
        ``setattr`` through any rebinds ``N``; ``os`` stays another module (#4239)."""
        sets = {'other.py': "import sys\nsys.modules['tests.other'] = sys.modules['tests.test_read_unit']\n"}
        shapes = {
            'a name bound to it': "import tests.other as oo\nm = oo\nsetattr(m, 'N', 'yaml')",
            'the dotted import': "import tests.other\nsetattr(tests.other, 'N', 'yaml')",
            'a parameter': "import tests.other as oo\n\n\ndef f(m):\n    setattr(m, 'N', 'yaml')\n\n\nf(oo)",
            'import_module of its name': ("import importlib\nimport tests.other\n"
                                          "setattr(importlib.import_module('tests.other'), 'N', 'yaml')"),
        }
        for label, body in shapes.items():
            with self.subTest(case=label):
                self.assertEqual(self.suite_reading(sets, body), frozenset())
        self.assertEqual(self.suite_reading(sets, "import os\nimport tests.other\nsetattr(os, 'N', 'yaml')"),
                         frozenset({'dpkt'}))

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

    def test_limit_a_value_or_sys_modules_entry_a_repository_module_holds_is_read_nowhere(self) -> None:
        """A stated limit: a ``getattr`` a repository module binds and the test module imports, a ``sys.modules``
        entry a repository module sets reached other than as an imported module, and a repository class whose
        ``__setattr__`` writes the test module are not read, so a patch through any reads its gate (#4237, #4239)."""
        hh = "import sys\nsys.modules['hh'] = sys.modules['tests.test_read_unit']\n"
        shapes = {
            'getattr imported': ({'_one.py': 'g = getattr\n'},
                                 "from tests._one import g\ng(sys, 'modules')['zz'] = sys.modules[__name__]\n"
                                 "mock.patch('zz.N', 'yaml').start()"),
            "a repository class's __setattr__": (
                {'_setter.py': "import sys\n\n\nclass S:\n    def __setattr__(self, name, value):\n"
                               "        setattr(sys.modules['tests.test_read_unit'], 'N', value)\n"},
                "import os.path\nfrom tests._setter import S\nos.path.mm = S()\n"
                "mock.patch('os.path.mm.Z', 'yaml', create=True).start()"),
            'a patch.object of an entry set elsewhere': (
                {'_hh.py': hh}, "from tests import _hh\nmock.patch.object(sys.modules['hh'], 'N', 'yaml').start()"),
        }
        # JarryShaw/DictDumper@ff85eb6 refuses this one too, so it is refused here, not read (#4241).
        refused = {'getattr imported': shapes.pop('getattr imported')}
        for label, (files, body) in shapes.items():
            with self.subTest(case=label):
                self.assertEqual(self.suite_reading(files, body), frozenset({'dpkt'}))
        for label, (files, body) in refused.items():
            with self.subTest(case=label):
                self.assertEqual(self.suite_reading(files, body), frozenset())

    def test_every_getattr_spelling_and_sys_modules_reach_is_read(self) -> None:
        """A ``getattr`` called by a name bound to it, as ``builtins.getattr``, through ``functools.partial``,
        ``functools.reduce``, ``operator.attrgetter`` or ``methodcaller``, or ``__getattribute__``, an item of a
        namespace, a call through ``partial``, ``map`` or a display item, an aliased patch method, a ``patch.dict``
        target bound to a string or not spelt, :mod:`sys` as another module's attribute, and ``sys.modules``
        replaced whole all read as written, as does a helper calling or reading what may be the module; a target
        plainly a mapping sets no entry (#4238)."""
        probe = ('import builtins\nimport functools\nimport operator\nimport os\nimport posixpath\nimport sys\n'
                 'from importlib.util import find_spec\nfrom unittest import mock\n')
        module = 'sys.modules[__name__]'
        string = "\nmock.patch('fake.N', 'yaml')\n"
        stored = "\nmock.patch.object(posixpath.mm, 'N', 'yaml')\n"
        refused = {
            'getattr by a name bound to it': f"g = getattr\ng(sys, 'modules')['fake'] = {module}{string}",
            'builtins.getattr': f"builtins.getattr(sys, 'modules')['fake'] = {module}{string}",
            'partial of getattr in place': f"functools.partial(getattr, sys)('modules')['fake'] = {module}{string}",
            'partial of getattr bound once': (f"get = functools.partial(getattr, sys)\n"
                                              f"get('modules')['fake'] = {module}{string}"),
            'reduce of getattr': f"functools.reduce(getattr, ['modules'], sys)['fake'] = {module}{string}",
            'attrgetter': f"operator.attrgetter('modules')(sys)['fake'] = {module}{string}",
            'methodcaller of a patch method': f"operator.methodcaller('object', {module}, 'N', 'yaml')(mock.patch)\n",
            'a getattr of a getattr': f"getattr(builtins, 'getattr')(sys, 'modules')['fake'] = {module}{string}",
            '__getattribute__': f"sys.__getattribute__('modules')['fake'] = {module}{string}",
            'an item of vars': f"vars(sys)['modules']['fake'] = {module}{string}",
            'an item of a name bound to __dict__': f"ns = sys.__dict__\nns['modules']['fake'] = {module}{string}",
            'an item of __builtins__': (f"vars(os.path)['__builtins__']['getattr'](sys, 'modules')['fake'] = "
                                        f"{module}{string}"),
            'a patch.dict target bound to a string': f"T = 'sys.modules'\nmock.patch.dict(T, fake={module}){string}",
            'a patch.dict target not spelt': (f"mock.patch.dict(f\"sys.{{os.environ.get('K', 'modules')}}\", "
                                              f"fake={module}){string}"),
            'a patch.dict target an item': f"mock.patch.dict(vars(sys)['modules'], fake={module}){string}",
            'setattr of sys': f"setattr(sys, 'modules', {{'fake': {module}}}){string}",
            'patch.dict of sys.__dict__': f"mock.patch.dict(sys.__dict__, modules={{'fake': {module}}}){string}",
            'patch.object of sys': f"mock.patch.object(sys, 'modules', {{'fake': {module}}}){string}",
            'patch.multiple of sys': f"mock.patch.multiple(sys, modules={{'fake': {module}}}){string}",
            'patch of sys.modules': f"mock.patch('sys.modules', {{'fake': {module}}}){string}",
            'an aliased patch method': f"p = mock.patch.object\np(os.path, 'mm', {module}, create=True){stored}",
            'partial of setattr': f"functools.partial(setattr, os.path, 'mm')({module}){stored}",
            'map of setattr': f"list(map(setattr, [os.path], ['mm'], [{module}])){stored}",
            'a display item': f"[setattr][0](os.path, 'mm', {module}){stored}",
            'a lambda of getattr called in place': (f"(lambda o, n: getattr(o, n))(sys, 'modules')['fake'] = "
                                                    f"{module}{string}"),
            'sys as an attribute of another module': (f"K = os.environ.get('K', 'modules')\n"
                                                      f"getattr(os.__dict__['sys'], K)['fake'] = {module}{string}"),
            'an item stored on sys.__dict__': f"sys.__dict__['modules'] = {{'fake': {module}}}{string}",
            'sys.__dict__ updated': f"sys.__dict__.update(modules={{'fake': {module}}}){string}",
            'vars(sys) updated': f"vars(sys).update(modules={{'fake': {module}}}){string}",
            'patch.dict of a name bound to sys.__dict__': (f"d = sys.__dict__\n"
                                                           f"mock.patch.dict(d, modules={{'fake': {module}}}){string}"),
            'object.__setattr__ of sys': f"object.__setattr__(sys, 'modules', {{'fake': {module}}}){string}",
            'sys.__setattr__': f"sys.__setattr__('modules', {{'fake': {module}}}){string}",
            'a lambda of getattr bound to a name': (f"g = lambda o, n: getattr(o, n)\n"
                                                    f"g(sys, 'modules')['fake'] = {module}{string}"),
            'a lambda returning getattr': f"h = lambda: getattr\nh()(sys, 'modules')['fake'] = {module}{string}",
            'a def returning getattr': (f"def get(o, n):\n    return getattr(o, n)\n\n\n"
                                        f"get(sys, 'modules')['fake'] = {module}{string}"),
            'sys.__dict__ merged in place': f"sys.__dict__ |= {{'modules': {{'fake': {module}}}}}{string}",
            'operator.setitem of sys.__dict__': (f"operator.setitem(sys.__dict__, 'modules', {{'fake': {module}}})"
                                                 f"{string}"),
            'the __dict__ of sys imported by name': (f"import importlib\nimportlib.import_module('sys').__dict__"
                                                     f"['modules'] = {{'fake': {module}}}{string}"),
            'operator.setitem bound to a name': (f"si = operator.setitem\n"
                                                 f"si(sys.__dict__, 'modules', {{'fake': {module}}}){string}"),
            'dict.__setitem__ bound to a name': (f"ds = dict.__setitem__\n"
                                                 f"ds(sys.__dict__, 'modules', {{'fake': {module}}}){string}"),
            'sys.__dict__.__ior__': f"sys.__dict__.__ior__({{'modules': {{'fake': {module}}}}}){string}",
            'object.__getattribute__ of sys': (f"object.__getattribute__(sys, 'modules')['fake'] = "
                                               f"{module}{string}"),
            'modules of a star import of sys': f"from sys import *\nmodules['fake'] = {module}{string}",
        }
        helper = "\n\n\nY = me()\nmock.patch.object(Y, 'N', 1)\n"
        clean = {
            'a helper calling what may give the module': (f"import gc\n\n\ndef me():\n"
                                                          f"    return gc.get_objects()[0]{helper}"),
            'a helper reading a name its comprehension rebinds': (
                f"import gc\nX = gc.get_objects()[0]\n\n\ndef me():\n    [X for X in ()]\n    return X{helper}"),
            'a helper reading an item stored': f"R = {{}}\nR['m'] = {module}\n\n\ndef me():\n    return R['m']{helper}",
            'a helper reading an item stored through an alias': (
                f"R = {{}}\nA = R\nA['m'] = {module}\n\n\ndef me():\n    return R['m']{helper}"),
            'a helper reading a repository def': (
                f"import tests._support as s\n\n\ndef me():\n    return s.write_module{helper}"),
            'a helper reading an item stored through a tuple alias': (
                f"R = {{}}\n(a, c) = (R, 1)\na['m'] = {module}\n\n\ndef me():\n    return R['m']{helper}"),
            'a helper reading an item stored through an item alias': (
                f"R = {{}}\nD = {{'k': R}}\nv = D['k']\nv['m'] = {module}\n\n\ndef me():\n    return R['m']{helper}"),
            'a helper reading an item stored through a walrus': (
                f"R = {{}}\n(a := R)['m'] = {module}\n\n\ndef me():\n    return R['m']{helper}"),
            'a helper reading an item stored through a returned alias': (
                f"R = {{}}\n\n\ndef get():\n    return R\n\n\nget()['m'] = {module}\n\n\n"
                f"def me():\n    return R['m']{helper}"),
        }
        refused.update(clean)
        # JarryShaw/DictDumper@ff85eb6 refuses each of these too, so they are refused here, not read (#4241).
        refused['a getattr of another attribute'] = f"g = getattr\ng(sys, 'path')[0] = ''{string}"
        for label, body in refused.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body + "N = 'dpkt'\n",
                                          'find_spec(N) is not None'), (frozenset(),) * 2)
        read = {
            'a patch.dict target an attribute chain': (f"class R:\n    table = {{}}\n\n\n"
                                                       f"mock.patch.dict(R.table, fake=1){string}"),
            'a patch.dict target bound to a dict': f"d = {{}}\nmock.patch.dict(d, fake=1){string}",
        }
        for label, body in read.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body + "N = 'dpkt'\n",
                                          'find_spec(N) is not None'), (frozenset({'dpkt'}),) * 2)

    def test_a_loop_or_comprehension_target_is_no_alias_a_limit(self) -> None:
        """A stated limit: a ``for`` or comprehension target is no alias, since names are read across scopes and
        one would reach every list that shares its name, so a helper reading an item stored through one still
        reads as clean; closing the limit flips these (#4238)."""
        probe = 'import sys\nfrom importlib.util import find_spec\nfrom unittest import mock\n'
        module = 'sys.modules[__name__]'
        helper = "\n\n\ndef me():\n    return R['m']\n\n\nY = me()\nmock.patch.object(Y, 'N', 1)\n"
        limits = {
            'a for target over a display': f"R = {{}}\nfor r in [R]:\n    r['m'] = {module}{helper}",
            'a for target over a name bound to a display': (
                f"R = {{}}\nRS = [R]\nfor r in RS:\n    r['m'] = {module}{helper}"),
            'a for target in a function': (f"R = {{}}\n\n\ndef go():\n    for r in (R,):\n        r['m'] = {module}"
                                           f"\n\n\ngo(){helper}"),
            'a comprehension target': f"R = {{}}\n[r.__setitem__('m', {module}) for r in [R]]{helper}",
        }
        for label, body in limits.items():
            with self.subTest(limit=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body + "N = 'dpkt'\n",
                                          'find_spec(N) is not None'), (frozenset({'dpkt'}),) * 2)

    def test_a_repository_module_writes_where_one_it_imports_writes(self) -> None:
        """A module of this repository writes ``sys.modules`` where one it imports does, in turn and through a
        cycle, an import by a name the scan cannot spell running any module of its package, beyond DictDumper, and
        one it reads beside such an import, a ``fromlist`` of ``'*'`` or an importer given no name running still,
        as does the module ``__import__`` names given ``**`` (#4376); a ``del`` of an entry or a loop over them
        writes none. A name a star import, a value reading another module's name, or a ``def`` it calls may bind
        holds a patcher where they do (#4238). A ``patch.multiple`` of ``'os.sys'`` given ``**`` writes, as it may
        set ``modules`` (#4315)."""
        files = {
            'chain/__init__.py': '', 'chain/sub.py': 'import chain.writer\n',
            'chain/writer.py': "import sys\nsys.modules['chain.other'] = sys\n",
            'cyc/__init__.py': '', 'cyc/a.py': 'import cyc.b\n',
            'cyc/b.py': "import cyc.a\nimport sys\nsys.modules['cyc.other'] = sys\n",
            'lazy/__init__.py': '',
            'lazy/a.py': 'import importlib\n\n\ndef load(name):\n    return importlib.import_module(name)\n',
            'lazy/w.py': "import sys\nsys.modules['lazy.other'] = sys\n",
            'star/__init__.py': '', 'star/a.py': 'import star.b\n',
            'star/b.py': "from sys import *\nmodules['x'] = 1\n",
            'fstar/__init__.py': '', 'fstar/helper.py': 'from fstar.inner import *\n',
            'fstar/inner.py': 'from unittest import mock\npatcher = mock.patch\n',
            'fval/__init__.py': '', 'fval/a.py': 'from unittest import mock\nm = mock\n',
            'fval/b.py': 'import fval.a\npatcher = [fval.a.m]\n',
            'fdef/__init__.py': '', 'fdef/mocking.py': '',
            'fdef/b.py': ("import importlib\n\n\ndef get():\n    return importlib.import_module('unit' + 'test')\n\n\n"
                          'patcher = [get()]\n'),
            'cln/__init__.py': '', 'cln/a.py': 'import cln.b\n',
            'cln/b.py': "import sys\nfor key in sys.modules:\n    pass\ndel sys.modules['cln.gone']\n",
            'mul/__init__.py': '', 'mul/sub.py': 'import mul.writer\n',
            'writer.py': "import sys\nsys.modules['pws.other'] = sys\n",
            'pws/__init__.py': '', 'pws/a.py': "import writer\n__import__('pws', fromlist=['*'])\n",
            'pwi/__init__.py': '', 'pwi/a.py': 'import importlib\nimport writer\nimportlib.import_module()\n',
            'pwk/__init__.py': '', 'pwk/a.py': "__import__('writer', **{})\n",
            'mul/writer.py': ("from unittest import mock\nM = {'meta_path': []}\n"
                              "mock.patch.multiple('os.sys', **M).start()\n"),
        }
        for name, text in files.items():
            (self.tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
            (self.tmp_path / name).write_text(text, encoding='utf-8')
        caches = (_dependency_gates._binds, _dependency_gates._patcher_free, _dependency_gates._patchless,
                  _dependency_gates._repository_writes, _dependency_gates._all_reached,
                  _dependency_gates._own_writes, _dependency_gates._imported_files,
                  _dependency_gates._package_files)
        for cache in caches:
            cache.cache_clear()
            self.addCleanup(cache.cache_clear)
        root = unittest.mock.patch.object(_tiers, 'ROOT', self.tmp_path)
        root.start()
        self.addCleanup(root.stop)
        cases = {'chain.sub': {'*'}, 'cyc.a': {'*'}, 'lazy.a': {'*'}, 'star.a': {'*'}, 'cln.a': set(), 'mul.sub': {'*'},
                 'pws.a': {'*'}, 'pwi.a': {'*'}, 'pwk.a': {'*'}}
        for module, patched in cases.items():
            with self.subTest(module=module):
                tree = ast.parse(f'import {module}\ngetattr({module}, name)\n')
                self.assertEqual(_dependency_gates._patched(tree, 'test_x'), frozenset(patched))
        for module in ('fstar.helper', 'fval.b', 'fdef.b'):
            with self.subTest(free=module):
                tree = ast.parse(f"import {module}\ngetattr({module}, 'patcher')\n")
                self.assertEqual(_dependency_gates._patched(tree, 'test_x'), frozenset({'*'}))

    def test_a_star_import_and_a_sys_modules_key_read_the_repository_module(self) -> None:
        """Beyond DictDumper, a star import of a repository module binds only its literal ``__all__``, so a
        submodule it does not list stays one, and a ``sys.modules`` write hides an import only for its own key or a
        package above it, or where a module along it writes one itself. An ``__all__`` changed after its display
        binds any name; a package building a string that spells a patching module, a class with a base but
        ``object`` or :class:`unittest.TestCase`, a keyword, or a read that may change it, and a value of
        ``__import__``, ``eval`` or ``exec`` may hold a patcher (#4236)."""
        files = {
            'pkg/__init__.py': 'from pkg.inner import *\n',
            'pkg/inner.py': "from unittest import mock\n__all__ = ['x']\nx = 1\n",
            'pkg/sub.py': 'def f():\n    pass\n',
            'pkg/writer.py': "def f():\n    import sys\n    sys.modules['pkg.sub'] = sys\n",
            'grown/__init__.py': 'from grown.inner import *\n',
            'grown/inner.py': ("from unittest import mock\n__all__ = ['x']\n__all__.extend(['sub'])\n"
                               'x = 1\nsub = mock\n'),
            'grown/sub.py': 'def f():\n    pass\n',
            'built/__init__.py': '',
            'built/sub.py': "import importlib\nm = importlib.import_module('unit' + 'test.mo' + 'ck')\n",
            'based/__init__.py': '',
            'based/base.py': "from unittest import mock\n\n\nclass Base:\n    patch = staticmethod(mock.patch)\n",
            'based/helper.py': 'from based.base import Base\n\n\nclass C(Base):\n    pass\n',
            'aug/__init__.py': 'from aug.inner import *\n',
            'aug/inner.py': "from unittest import mock\n__all__ = ['x']\n__all__ += ['sub']\nx = 1\nsub = mock\n",
            'aug/sub.py': 'def f():\n    pass\n',
            'joined/__init__.py': 'from joined.inner import *\n',
            'joined/inner.py': "from unittest import mock\n__all__ = ['x'] + ['sub']\nx = 1\nsub = mock\n",
            'joined/sub.py': 'def f():\n    pass\n',
            'cls/__init__.py': '',
            'cls/marker.py': 'from unittest import mock\n',
            'cls/keyword.py': 'class C(object, metaclass=type):\n    pass\n',
            'cls/stored.py': 'class C:\n    pass\n\n\nC.p = 1\n',
            'cls/alias.py': 'class C:\n    pass\n\n\nD = C\n',
            'cls/setter.py': "class C:\n    pass\n\n\nC.__setattr__('p', 1)\n",
            'cls/importer.py': 'm = __import__(name)\n',
            'cls/evaluated.py': 'm = eval(name)\n',
            'cls/executed.py': 'm = exec(name)\n',
            'pct/__init__.py': '',
            'pct/sub.py': "import importlib\nm = importlib.import_module('unit%s.mo%s' % ('test', 'ck'))\n",
            'refl/__init__.py': '',
            'refl/base.py': 'import unittest.mock as u\n',
            'refl/by_globals.py': ("import refl.base\n\n\nclass C:\n    pass\n\n\n"
                                   "globals()['C'].p = refl.base.u.patch\n"),
            'refl/by_type.py': 'import refl.base\n\n\nclass C:\n    pass\n\n\ni = C()\ntype(i).p = refl.base.u.patch\n',
            'refl/by_decorator.py': ('import refl.base\n\n\ndef dec(c):\n    c.p = refl.base.u.patch\n'
                                     '    return c\n\n\n@dec\nclass C:\n    pass\n'),
            'refl/by_class.py': 'import refl.base\n\n\nclass C:\n    pass\n\n\nC().__class__.p = refl.base.u.patch\n',
            'refl/by_mro_call.py': 'import refl.base\n\n\nclass C:\n    pass\n\n\nC.mro()[0].p = refl.base.u.patch\n',
            'refl/by_mro.py': 'import refl.base\n\n\nclass C:\n    pass\n\n\nC.__mro__[0].p = refl.base.u.patch\n',
            'refl/by_helper.py': ('import refl.base\n\n\ndef inject(o):\n    type(o).p = refl.base.u.patch\n\n\n'
                                  'class C:\n    pass\n\n\ninject(C())\n'),
            'refl/by_function_globals.py': ('import refl.base\n\n\nclass C:\n    def f(self):\n        pass\n\n\n'
                                            "C.f.__globals__['C'].p = refl.base.u.patch\n"),
            'refl/by_sys_modules.py': ('import sys\nimport refl.base\n\n\nclass C:\n    pass\n\n\n'
                                       'sys.modules[__name__].C.p = refl.base.u.patch\n'),
            'fmt/__init__.py': '',
            'fmt/sub.py': "import importlib\nm = importlib.import_module('unit{}.mo{}'.format('test', 'ck'))\n",
        }
        for name, text in files.items():
            (self.tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
            (self.tmp_path / name).write_text(text, encoding='utf-8')
        caches = (_dependency_gates._binds, _dependency_gates._patcher_free, _dependency_gates._patchless,
                  _dependency_gates._repository_writes, _dependency_gates._all_reached,
                  _dependency_gates._own_writes, _dependency_gates._imported_files,
                  _dependency_gates._package_files)
        for cache in caches:
            cache.cache_clear()
            self.addCleanup(cache.cache_clear)
        root = unittest.mock.patch.object(_tiers, 'ROOT', self.tmp_path)
        root.start()
        self.addCleanup(root.stop)
        getter = 'import sys\nimport {1}\n{0}getattr({2}, name)\n'
        anything = frozenset({'*'})
        cases = {
            'a submodule a star import does not list': ('', 'pkg.sub', '', frozenset()),
            'a sibling key written': ("sys.modules['pkg.other'] = 1\n", 'pkg.sub', '', frozenset()),
            'its own key written': ("sys.modules['pkg.sub'] = 1\n", 'pkg.sub', '', anything),
            'a package above it written': ("sys.modules['pkg'] = 1\n", 'pkg.sub', '', anything),
            'a module along it writing one': ('', 'pkg.writer', '', anything),
            'an __all__ extended after its display': ('', 'grown.sub', '', anything),
            'an __all__ added to after its display': ('', 'aug.sub', '', anything),
            'an __all__ built': ('', 'joined.sub', '', anything),
            'a package importing a module it spells': ('', 'built.sub', '', anything),
            'a package importing a module it spells by %': ('', 'pct.sub', '', anything),
            'a package importing a module it spells by format': ('', 'fmt.sub', '', anything),
            'a class with another base': ('', 'based.helper', '.C', anything),
            'a class with a keyword': ('', 'cls.keyword', '.C', anything),
            'a class stored to after its body': ('', 'cls.stored', '.C', anything),
            'a class aliased': ('', 'cls.alias', '.C', anything),
            'a class reached through __setattr__': ('', 'cls.setter', '.C', anything),
            'a value of __import__': ('', 'cls.importer', '', anything),
            'a value of eval': ('', 'cls.evaluated', '', anything),
            'a value of exec': ('', 'cls.executed', '', anything),
            'a class stored to through globals()': ('', 'refl.by_globals', '.C', anything),
            'a class stored to through type()': ('', 'refl.by_type', '.C', anything),
            'a class stored to by its decorator': ('', 'refl.by_decorator', '.C', anything),
            'a class stored to through __class__': ('', 'refl.by_class', '.C', anything),
            'a class stored to through mro()': ('', 'refl.by_mro_call', '.C', anything),
            'a class stored to through __mro__': ('', 'refl.by_mro', '.C', anything),
            'a class stored to by a helper': ('', 'refl.by_helper', '.C', anything),
            'a class stored to through __globals__': ('', 'refl.by_function_globals', '.C', anything),
            'a class stored to through sys.modules': ('', 'refl.by_sys_modules', '.C', anything),
        }
        for label, (write, module, attribute, patched) in cases.items():
            with self.subTest(case=label):
                tree = ast.parse(getter.format(write, module, module + attribute))
                self.assertEqual(_dependency_gates._patched(tree, 'test_x'), patched)

    def test_a_namespace_or_a_self_reach_the_scan_cannot_follow_is_refused(self) -> None:
        """A namespace bound, placed in a display or returned may be written through, so it sets any attribute; and
        whatever a module stores but a value plainly not it may be the module, however it got hold of it:
        ``sys.modules`` got any way, :mod:`gc`, a namespace read by a built key, an importer, :mod:`pickle` or
        :mod:`pydoc` (#4233)."""
        probe = ('import builtins\nimport os\nimport posixpath\nimport sys\nfrom unittest import mock\n'
                 "from importlib.util import find_spec\nN = 'dpkt'\nM = sys.modules[__name__]\n")
        owner = "\nmock.patch.object(posixpath.mm, 'N', 1).start()"
        ns = 'os.path.__dict__'
        refused = {
            'a namespace aliased': f"d = {ns}\ne = d\ne['mm'] = M",
            'a namespace in a list': f"items = [{ns}]\nitems[0]['mm'] = M",
            'a namespace in a dict': f"table = {{'a': {ns}}}\ntable['a']['mm'] = M",
            'a namespace unpacked': f"a, b = {ns}, 1\na['mm'] = M",
            'a namespace by walrus': f"(d := {ns})['mm'] = M",
            'a namespace looped over': f"for d in [{ns}]:\n    d['mm'] = M",
            'a namespace on a class': f"class C:\n    d = {ns}\n\n\nC.d['mm'] = M",
            'a namespace in a conditional': f"d = {ns} if N else None\nd['mm'] = M",
            'a namespace in a comprehension': f"[d for d in [{ns}]][0]['mm'] = M",
            'a namespace starred': f"[*[{ns}]][0]['mm'] = M",
            'a namespace through next': f"next(iter([{ns}]))['mm'] = M",
            'a namespace through max': f"max([{ns}])['mm'] = M",
            'an entry looked up as an owner': "sys.modules['fake'] = M\nmock.patch.object(sys.modules['fake'], 'N', 1)",
        }
        for label, body in refused.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body + owner, 'find_spec(N) is not None'),
                                 (frozenset(),) * 2)
        bare = ('import gc\nimport importlib\nimport operator\nimport os\nimport pathlib\nimport posixpath\n'
                'import sys\nfrom unittest import mock\nfrom importlib.util import find_spec\n'
                "N = 'dpkt'\nS = 'tests.' + pathlib.Path(__file__).stem\n")
        reaching = {
            'gc': "X = [o for o in gc.get_objects() if getattr(o, '__file__', None) == __file__][0]",
            'an importer given a built name': 'X = importlib.import_module(S)',
            'getattr of sys by a built name': "X = getattr(sys, 'mod' + 'ules')[S]",
            "sys's namespace": "X = sys.__dict__['mod' + 'ules'][S]",
            "vars of sys": "X = vars(sys)['mod' + 'ules'][S]",
            'modules imported from sys': 'from sys import modules as md\nX = md[S]',
            'attrgetter of sys': "X = operator.attrgetter('mod' + 'ules')(sys)[S]",
            "a namespace's entry by a built key": "X = os.__dict__['s' + 'ys'].__dict__['mod' + 'ules'][S]",
            'vars of an entry by a built key': "X = vars(vars(os)['s' + 'ys'])['mod' + 'ules'][S]",
            '__getattribute__ of an entry': "k = 'mod' + 'ules'\nX = vars(os)['s' + 'ys'].__getattribute__(k)[S]",
            "an importer's namespace by a built key": "X = vars(importlib)['s' + 'ys'].__dict__['mod' + 'ules'][S]",
            'an importer given a built name of sys': (
                "X = importlib.import_module('s' + 'ys').__dict__['mod' + 'ules'][S]"),
            'an importer given another module': (
                "X = importlib.import_module('os').__dict__['s' + 'ys'].__dict__['mod' + 'ules'][S]"),
            'pickle bytes of sys.modules': "import pickle\nX = pickle.loads(b'csys\\nmodules\\n.')[S]",
            'pickle bytes of __import__': (
                "import pickle\nX = pickle.loads(b'cbuiltins\\n__import__\\n.')(S, fromlist=('N',))"),
            'an unpickler finding a built name': (
                "import io\nimport pickle\n"
                "X = pickle.Unpickler(io.BytesIO(b'')).find_class('s' + 'ys', 'mod' + 'ules')[S]"),
            'pydoc importing the module': 'import pydoc\nX = pydoc.safeimport(S)',
        }
        for label, body in reaching.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, bare + body + "\nsetattr(os.path, 'mm', X)" + owner,
                                          'find_spec(N) is not None'), (frozenset(),) * 2)

    def test_a_functions_globals_are_the_modules_own_unless_an_imported_module_holds_it(self) -> None:
        """A function's ``__globals__`` written is the module's own namespace written, whether the function is
        reached by name, as a parameter, an alias or a loop variable, or by a module importing itself; only an
        attribute of a module the module binds by ``import`` alone is another module's (#4222)."""
        own = "def run():\n    pass\n\n\n"
        cases = {
            'a parameter': (own + "def poke(fn):\n    fn.__globals__['N'] = 1\n\n\npoke(run)\n", True),
            'an alias': (own + "alias = run\nalias.__globals__['N'] = 1\n", True),
            'a loop variable': (own + "for f in (run,):\n    f.__globals__['N'] = 1\n", True),
            'imported from itself': ("from tests.test_me_unit import run as r\nr.__globals__['N'] = 1\n", True),
            'itself imported': ("import tests.test_me_unit as m\nm.run.__globals__['N'] = 1\n", True),
            'a call of its own': ("import tests._other as family\nfamily.build().__globals__['N'] = 1\n", True),
            'an imported module bound again': ("import tests._other as family\nfamily = None\n"
                                               "family.build.__globals__['N'] = 1\n", True),
            "an imported module's": ("import tests._other as family\nfamily.build.__globals__['N'] = 1\n", False),
        }
        for index, (label, (source, written)) in enumerate(cases.items()):
            with self.subTest(case=label):
                root = self.tmp_path / str(index)
                (root / 'tests').mkdir(parents=True)
                write_module(root / 'tests', '_other.py', 'def build():\n    pass\n')
                (root / 'tests' / 'test_me_unit.py').write_text(source, encoding='utf-8')
                with unittest.mock.patch.object(_tiers, 'ROOT', root):
                    self.assertIs(_dependency_gates._namespace_written(ast.parse(source), source), written)

    def test_a_scan_reads_afresh_every_module_it_reaches_through_its_imports(self) -> None:
        """A module importing ``DEPS`` from ``tests/_b.py``, which imports it from ``tests/_c.py``, reads what
        ``tests/_c.py`` holds now once it changes, both ways, scanned again in one process (#4222)."""
        root = self.tmp_path / 'tree'
        (root / 'tests').mkdir(parents=True)
        condition = 'all(importlib.util.find_spec(name) is not None for name in DEPS)'
        module = write_module(root / 'tests', 'test_reached_unit.py', (
            f"import importlib.util\nimport unittest\nfrom tests._b import DEPS\n\n\n"
            f"@unittest.skipUnless({condition}, 'skip')\nclass Tests(unittest.TestCase):\n    pass\n"))
        write_module(root / 'tests', '_b.py', 'from tests._c import DEPS\n')
        states = [("DEPS = ('requests',)\n", {'requests'}), ("DEPS = ('bs4',)\nDEPS = ()\n", set()),
                  ("DEPS = ('bs4',)\n", {'bs4'})]
        with unittest.mock.patch.object(_tiers, 'ROOT', root):
            for text, requires in states:
                with self.subTest(third=text):
                    write_module(root / 'tests', '_c.py', text)
                    self.assertEqual(_dependency_gates.module_inline_requirements(module),
                                     {condition: frozenset(requires)})

    def test_a_tuple_imported_from_a_module_of_the_tree_is_read_through_the_import(self) -> None:
        """``from tests._deps import VENDOR_DEPS``, under its name or another, holds what ``tests/_deps.py`` binds it
        to, where that import is its one binding and nothing rebinds it there; imported twice, rebound in either
        module, or through a cycle of imports, it holds nothing (#4222)."""
        condition = 'all(importlib.util.find_spec(name) is not None for name in DEPS)'
        deps = "VENDOR_DEPS = ('requests', 'bs4')\n"
        cases = {
            'by its name': (deps, 'from tests._deps import VENDOR_DEPS as DEPS', {'requests', 'bs4'}),
            'a string': ("VENDOR_DEPS = 'requests'\n", 'from tests._deps import VENDOR_DEPS as DEPS', set()),
            'imported twice': (deps, 'from tests._deps import VENDOR_DEPS as DEPS\nfrom tests._deps import DEPS',
                               set()),
            'rebound where it is imported': (deps, 'from tests._deps import VENDOR_DEPS as DEPS\nDEPS = ()', set()),
            'rebound where it is bound': (deps + "VENDOR_DEPS = ('lxml',)\n",
                                          'from tests._deps import VENDOR_DEPS as DEPS', set()),
            'a cycle of imports': ('from tests.test_imported_unit import DEPS as VENDOR_DEPS\n',
                                   'from tests._deps import VENDOR_DEPS as DEPS', set()),
        }
        for index, (label, (source, imports, requires)) in enumerate(cases.items()):
            with self.subTest(case=label):
                root = self.tmp_path / str(index)
                (root / 'tests').mkdir(parents=True)
                write_module(root / 'tests', '_deps.py', source)
                module = write_module(root / 'tests', 'test_imported_unit.py', (
                    f"import importlib.util\nimport unittest\n{imports}\n\n\n"
                    f"@unittest.skipUnless({condition}, 'skip')\nclass Tests(unittest.TestCase):\n    pass\n"))
                with unittest.mock.patch.object(_tiers, 'ROOT', root):
                    found = _dependency_gates.module_inline_requirements(module)
                self.assertEqual(found, {condition: frozenset(requires)})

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

    def test_a_negated_probe_is_not_a_requirement(self) -> None:
        """``HAS_PYPCAP``'s shape, and why the walk tracks polarity.

        ``_importable('pcap') and not _importable('pcap._pcap')`` is how the
        suite tells upstream ``pypcap`` from ``pcap-ct``: both ship a top-level
        ``pcap``, and only ``pcap-ct``'s is a package with that submodule. A
        flat :func:`ast.walk` would report the flag as *needing* ``pcap._pcap``
        -- the one module whose presence makes it false.

        :func:`~tests._dependency_gates.module_flag_exclusions` is the mirror
        image, pinned on the same module: it is what recovers ``pcap._pcap``
        as the thing this flag needs *absent*, which is exactly what
        :func:`~tests._dependency_gates.module_flag_requirements` correctly
        drops.

        """
        module = write_module(self.tmp_path, 'test_negated_unit.py', """
            import importlib


            def _importable(*modules):
                for module in modules:
                    try:
                        importlib.import_module(module)
                    except ImportError:
                        return False
                return True


            HAS_PYPCAP = _importable('pcap') and not _importable('pcap._pcap')
            """)
        self.assertEqual(_dependency_gates.module_flag_requirements(module),
                         {'HAS_PYPCAP': frozenset({'pcap'})})
        self.assertEqual(_dependency_gates.module_flag_exclusions(module),
                         {'HAS_PYPCAP': frozenset({'pcap._pcap'})})

    def test_a_probe_compared_with_none_is_negated_as_not_negates_it(self) -> None:
        """``find_spec('_yaml') is None`` or ``== None``, the ``None`` on either side, asks for ``_yaml``'s absence as
        ``not find_spec('_yaml')`` does, and a ``not`` over the comparison negates it again
        (JarryShaw/DictDumper#319); compared with it any other way, the probe is read as needed and as absent alike
        (#4224). An early-out guard reads as its negation and its ``else`` as it stands, so ``HAS_CRYPTO``'s helper,
        which returns :data:`False` where ``find_spec('cryptography') is None``, requires ``cryptography``."""
        module = write_module(self.tmp_path, 'test_compared_unit.py', """
            import importlib.util


            def _guarded():
                if importlib.util.find_spec('cryptography') is None:
                    return False
                try:
                    import cryptography.hazmat
                except ImportError:
                    return False
                return True


            def _otherwise():
                if importlib.util.find_spec('lxml') is None:
                    return False
                else:
                    return importlib.util.find_spec('_yaml') is None


            HAS_PURE = importlib.util.find_spec('yaml') is not None and not importlib.util.find_spec('_yaml')
            HAS_IS = importlib.util.find_spec('yaml') is not None and importlib.util.find_spec('_yaml') is None
            HAS_EQ = importlib.util.find_spec('yaml') != None and importlib.util.find_spec('_yaml') == None
            HAS_LEFT = None is not importlib.util.find_spec('yaml') and None is importlib.util.find_spec('_yaml')
            HAS_NOT_IS = not (importlib.util.find_spec('yaml') is None) and not (
                importlib.util.find_spec('_yaml') is not None)
            HAS_NOT_EQ = not (importlib.util.find_spec('yaml') == None) and not (
                importlib.util.find_spec('_yaml') != None)
            HAS_ORDERED = importlib.util.find_spec('lxml') > None
            HAS_TRUE = bool(importlib.util.find_spec('lxml')) == True
            HAS_GUARDED = _guarded()
            HAS_OTHERWISE = _otherwise()
            """)
        compared = ('HAS_PURE', 'HAS_IS', 'HAS_EQ', 'HAS_LEFT', 'HAS_NOT_IS', 'HAS_NOT_EQ')
        self.assertEqual(_dependency_gates.module_flag_requirements(module), {
            **dict.fromkeys(compared, frozenset({'yaml'})), 'HAS_ORDERED': frozenset({'lxml'}),
            'HAS_TRUE': frozenset({'lxml'}), 'HAS_GUARDED': frozenset({'cryptography'}),
            'HAS_OTHERWISE': frozenset({'lxml'}),
        })
        # A helper's body reads under its call's polarity, so _otherwise's `is None` return is an exclusion.
        self.assertEqual(_dependency_gates.module_flag_exclusions(module), {
            **dict.fromkeys(compared, frozenset({'_yaml'})), 'HAS_ORDERED': frozenset({'lxml'}),
            'HAS_TRUE': frozenset({'lxml'}), 'HAS_GUARDED': frozenset(), 'HAS_OTHERWISE': frozenset({'_yaml'}),
        })

    def test_a_helper_reads_under_the_polarity_of_its_call(self) -> None:
        """A helper's body reads as though written in place of its call, so where ``g`` returns ``find_spec('dpkt')
        is None``, ``not g()`` needs ``dpkt``, as do ``g()`` compared ``is None`` or ``== None``, a helper calling it
        under a ``not`` or returning ``not g()``, and a ``not`` over a ``lambda``, an early-out guard or a parameter;
        ``g()`` and ``not not g()`` need it absent, as a flag and inline, and ``not g()`` alone is a gate. Which way
        any other comparison turns what it holds is not read, so a probe in one reads as needed whichever it is, as
        ``g() is False`` and ``(find_spec('dpkt') is None) == 0`` need ``dpkt`` (#4224)."""
        probe = 'from importlib.util import find_spec\n\n\n'
        g = "def g():\n    return find_spec('dpkt') is None"
        needs = {'scapy', 'dpkt'}
        cases = {
            (g, 'not g()'): needs,
            (g, 'g() is None'): needs,
            (g, 'g() == None'): needs,
            (g, 'not (g() is not None)'): needs,
            (g, 'g()'): {'scapy'},
            (g, 'not not g()'): {'scapy'},
            (f'{g}\n\n\ndef calls():\n    return g()', 'not calls()'): needs,
            (f'{g}\n\n\ndef negates():\n    return not g()', 'negates()'): needs,
            ("g = lambda: find_spec('dpkt') is None", 'not g()'): needs,
            ("def g():\n    if find_spec('dpkt') is not None:\n        return False\n    return True",
             'not g()'): needs,
            ('def g(name):\n    return find_spec(name) is None', "not g('dpkt')"): needs,
            (g, 'g() is False'): needs,
            (g, 'g() == False'): needs,
            (g, 'g() in (False,)'): needs,
            (g, 'g() is True'): needs,
            ('', "(find_spec('dpkt') is None) == 0"): needs,
            ('', "not (bool(find_spec('dpkt')) is False)"): needs,
        }
        for (header, condition), requires in cases.items():
            with self.subTest(header=header, condition=condition):
                self.assertEqual(readings(self, self.tmp_path, probe + header,
                                          f"find_spec('scapy') is not None and {condition}"),
                                 (frozenset(requires),) * 2)
        with self.subTest(condition='not g() alone'):
            self.assertEqual(readings(self, self.tmp_path, probe + g, 'not g()'), (frozenset({'dpkt'}),) * 2)

    def test_a_test_whose_polarity_is_not_known_reads_either_way(self) -> None:
        """An early-out guard under a negation reads either way, since ``is None`` tells the falsy value it returns
        from :data:`None`; so do a conditional expression's test, the test of an ``if`` whose arms bind a name the
        helper reads, and the value bound to such a name, as ``ok = find_spec('dpkt') is None`` then ``return not
        ok`` needs ``dpkt``, a bare ``ok: bool`` before it holding no value to read. A guard in a helper called plain, an ``if`` whose arms bind nothing read, and a guard
        returning a truthy value read as written (#4224)."""
        probe = 'from importlib.util import find_spec\n\n\n'
        guard = "def g():\n    if {test}:\n        return {value}\n    return find_spec('pyshark')"
        either = "find_spec('dpkt') is None or find_spec('cryptography')"
        cases = {
            (guard.format(test=either, value=False), 'g() is None'): {'dpkt', 'cryptography'},
            (guard.format(test=either, value=False), 'g() == None'): {'dpkt', 'cryptography'},
            (guard.format(test=either, value=False), 'g() in (None,)'): {'dpkt', 'cryptography'},
            (guard.format(test=either, value=False), 'g()'): {'dpkt', 'pyshark'},
            (guard.format(test="find_spec('dpkt') is None and find_spec('cryptography')", value=False), 'not g()'):
                {'dpkt', 'cryptography'},
            (guard.format(test="not find_spec('dpkt')", value=False), 'g() is None'): {'dpkt'},
            (guard.format(test="find_spec('dpkt') is None", value=False), 'not g()'): {'dpkt'},
            (guard.format(test="find_spec('dpkt') is None", value=False), 'g()'): {'dpkt', 'pyshark'},
            (guard.format(test="find_spec('dpkt') is None", value=True), 'g() is None'): {'dpkt'},
            (guard.format(test="find_spec('dpkt') is None", value=True), 'g()'): {'pyshark'},
            ("def g():\n    if find_spec('dpkt') is None:\n        return False\n"
             "    if find_spec('cryptography') is None:\n        return False\n    return find_spec('pyshark')",
             'g() is None'): {'dpkt', 'cryptography'},
            ("def g():\n    if find_spec('dpkt') is None:\n        return False\n    else:\n"
             "        if find_spec('cryptography') is None:\n            return False\n    return find_spec('pyshark')",
             'g() is None'): {'dpkt', 'cryptography'},
            ("def g():\n    return False if find_spec('dpkt') is None else find_spec('pyshark') is not None", 'g()'):
                {'dpkt', 'pyshark'},
            ('', "False if find_spec('dpkt') is None else True"): {'dpkt'},
            ('', "True if find_spec('dpkt') is None else find_spec('cryptography') is not None"):
                {'dpkt', 'cryptography'},
            ("def g():\n    if find_spec('dpkt') is None:\n        ok = False\n    else:\n        ok = True\n"
             '    return ok', 'g()'): {'dpkt'},
            ("def g():\n    ok = find_spec('dpkt') is None\n    return not ok", 'g()'): {'dpkt'},
            ("def g():\n    ok: bool\n    ok = find_spec('dpkt') is None\n    return not ok", 'g()'): {'dpkt'},
            ("def g():\n    spec = find_spec('dpkt')\n    return spec is not None", 'g()'): {'dpkt'},
            ("def g():\n    if find_spec('dpkt') is None:\n        unused = False\n    return find_spec('pyshark')",
             'g()'): {'pyshark'},
        }
        for (header, condition), requires in cases.items():
            with self.subTest(header=header, condition=condition):
                self.assertEqual(readings(self, self.tmp_path, probe + header,
                                          f"find_spec('scapy') is not None and ({condition})"),
                                 (frozenset({'scapy', *requires}),) * 2)

    def test_an_if_or_while_under_a_negated_call_reads_its_test_either_way(self) -> None:
        """Under a negated call, which return the negation reads is picked by the test of an ``if`` or ``while`` around
        it, as by a conditional expression's, so that test reads either way: ``not g()`` needs ``dpkt`` where ``g``
        returns ``find_spec('scapy')`` if ``find_spec('dpkt')`` and :data:`True` otherwise. Called plain, the test
        reads as written (#4230, JarryShaw/DictDumper#319)."""
        probe = 'from importlib.util import find_spec\n\n\n'
        forms = {
            'an if': "def g():\n    if find_spec('dpkt'):\n        return find_spec('scapy')\n    return True",
            'an if with an else': ("def g():\n    if find_spec('dpkt'):\n        return find_spec('scapy')\n"
                                   "    else:\n        return True"),
            'a while': "def g():\n    while find_spec('dpkt'):\n        return find_spec('scapy')\n    return True",
            'a conditional expression': "def g():\n    return find_spec('scapy') if find_spec('dpkt') else True",
        }
        for form, source in forms.items():
            for negation in ('not g()', 'g() is None', 'g() == None', 'g() in (None,)', 'not (g() is not None)'):
                with self.subTest(form=form, gate=negation):
                    gate = f"find_spec('yaml') is not None and {negation}"
                    self.assertEqual(readings(self, self.tmp_path, probe + source, gate),
                                     (frozenset({'yaml', 'dpkt'}),) * 2)
        compound = ("def g():\n    if find_spec('dpkt') and find_spec('scapy'):\n        return find_spec('lxml')\n"
                    "    return True")
        with self.subTest(form='an if testing two probes', gate='not g()'):
            self.assertEqual(readings(self, self.tmp_path, probe + compound,
                                      "find_spec('yaml') is not None and not g()"),
                             (frozenset({'yaml', 'dpkt', 'scapy'}),) * 2)
        with self.subTest(form='an if', gate='g()'):
            self.assertEqual(readings(self, self.tmp_path, probe + forms['an if'],
                                      "find_spec('yaml') is not None and g()"),
                             (frozenset({'yaml', 'dpkt', 'scapy'}),) * 2)

    def test_a_statement_test_reads_as_written_only_where_its_arm_may_hold_and_the_helper_is_tested_for_truth(
            self) -> None:
        """An ``if``, ``while`` or ``case`` guard picking an arm that may never be the helper's true way may hold
        one way only, which this scan does not tell, so it reads either way: an arm that raises, returns a value
        other than a true constant or one built of probes, as ``not True``, ``bool(0)``, a name or a call, or leaves
        by ``break`` or ``continue``, or one running on into such a way or off the helper's end; and one returning
        probes the gate, a test around or one inside it may already have settled. So does every such test, and a
        ``match`` subject, where the helper is negated or compared with :data:`None`, which an early-out guard
        returning ``False`` does not end, as ``False is not None`` holds (#4230, JarryShaw/DictDumper#319)."""
        probe = 'from importlib.util import find_spec\n\n\n'
        cases = {
            ("    if find_spec('lxml') is None:\n        return not True\n    return find_spec('dpkt')", 'g()'):
                {'dpkt', 'lxml'},
            ("    if find_spec('lxml') is None:\n        raise ImportError\n    return find_spec('dpkt')", 'g()'):
                {'dpkt', 'lxml'},
            ("    while find_spec('lxml') is None:\n        return not True\n    return find_spec('dpkt')", 'g()'):
                {'dpkt', 'lxml'},
            ("    if find_spec('dpkt'):\n        return False", 'g() is not None'): {'dpkt'},
            ("    if find_spec('dpkt') is None:\n        return 0\n    return find_spec('scapy')", 'g() is not None'):
                {'dpkt', 'scapy'},
            ("    if find_spec('scapy') is None:\n        if find_spec('dpkt'):\n            return None\n"
             "        return False\n    return True", 'g() is None'): {'dpkt', 'scapy'},
            ("    if find_spec('dpkt') is None:\n        return find_spec('scapy') and None\n    return True",
             'g() is not None'): {'dpkt', 'scapy'},
            ("    if find_spec('dpkt') is None:\n        return True\n    return find_spec('scapy')", 'g()'):
                {'scapy'},
            ("    if find_spec('lxml') is None:\n        return bool(0)\n    return find_spec('scapy')", 'g()'):
                {'scapy', 'lxml'},
            ("    while find_spec('lxml') is None:\n        return bool(0)\n    return find_spec('scapy')", 'g()'):
                {'scapy', 'lxml'},
            ("    if find_spec('lxml') is None:\n        return NO\n    return find_spec('scapy')", 'g()'):
                {'scapy', 'lxml'},
            ("    if find_spec('lxml') is None:\n        return never()\n    return find_spec('scapy')", 'g()'):
                {'scapy', 'lxml'},
            ("    if not find_spec('lxml'):\n        return bool(0)\n    return find_spec('scapy')", 'g()'):
                {'scapy', 'lxml'},
            ("    if find_spec('lxml') is None:\n        return find_spec('dpkt') and False\n"
             "    return find_spec('scapy')", 'g()'): {'dpkt', 'scapy', 'lxml'},
            ("    if find_spec('lxml') is None:\n        if True:\n            return bool(0)\n"
             "        return bool(0)\n    return find_spec('scapy')", 'g()'): {'scapy', 'lxml'},
            ("    while True:\n        if find_spec('lxml') is None:\n            break\n"
             "        return find_spec('scapy')\n    return bool(0)", 'g()'): {'scapy', 'lxml'},
            ("    for _ in [1]:\n        if find_spec('lxml') is None:\n            continue\n"
             "        return find_spec('scapy')\n    return bool(0)", 'g()'): {'scapy', 'lxml'},
            ("    if find_spec('lxml') is None:\n        x = 1\n    else:\n        return find_spec('scapy')\n"
             "    return bool(0)", 'g()'): {'scapy', 'lxml'},
            ("    while True:\n        if find_spec('lxml') is None:\n            x = 1\n        else:\n"
             "            return find_spec('scapy')\n        break\n    return bool(0)", 'g()'): {'scapy', 'lxml'},
            ("    if find_spec('dpkt') is None:\n        pass\n    else:\n        return find_spec('lxml')", 'g()'):
                {'dpkt', 'lxml'},
            ("    if not find_spec('dpkt'):\n        pass\n    else:\n        return find_spec('lxml')", 'g()'):
                {'dpkt', 'lxml'},
            ("    if find_spec('dpkt') is None:\n        pass\n    elif find_spec('scapy'):\n        return True\n"
             "    else:\n        return find_spec('lxml')", 'g()'): {'dpkt', 'scapy', 'lxml'},
            ("    for _ in [0]:\n        if find_spec('dpkt') is None:\n            pass\n        else:\n"
             "            return find_spec('lxml')", 'g()'): {'dpkt', 'lxml'},
            ("    try:\n        if find_spec('dpkt') is None:\n            pass\n        else:\n"
             "            return find_spec('lxml')\n    except ImportError:\n        pass", 'g()'):
                {'dpkt', 'lxml'},
            ("    if find_spec('dpkt'):\n        if find_spec('lxml') is None:\n"
             "            return find_spec('dpkt') is None\n        return find_spec('scapy')\n    return bool(0)",
             'g()'): {'dpkt', 'scapy', 'lxml'},
            ("    if find_spec('lxml') is None:\n        if find_spec('dpkt'):\n"
             "            return find_spec('scapy')\n        return bool(0)\n    return find_spec('scapy')",
             "find_spec('dpkt') is None and g()"): {'dpkt', 'scapy', 'lxml'},
            ("    for _ in [0]:\n        if find_spec('lxml') is None:\n            if NO:\n"
             "                return True\n            break\n        return find_spec('scapy')\n    return bool(0)",
             'g()'): {'scapy', 'lxml'},
            ("    for _ in [0]:\n        if find_spec('lxml') is None:\n            if find_spec('dpkt'):\n"
             "                return find_spec('scapy')\n            break\n        return True\n    return None",
             'g()'): {'dpkt', 'scapy', 'lxml'},
            ("    if find_spec('lxml') is None:\n        return find_spec('dpkt')\n    return find_spec('scapy')",
             "find_spec('dpkt') is None and g()"): {'dpkt', 'scapy', 'lxml'},
        }
        if sys.version_info >= (3, 10):
            cases.update({
                ("    match 1:\n        case 1 if find_spec('lxml') is None:\n            return not True\n"
                 "    return find_spec('dpkt')", 'g()'): {'dpkt', 'lxml'},
                ("    match 1:\n        case 1 if find_spec('dpkt'):\n            return find_spec('scapy')\n"
                 "    return True", 'not g()'): {'dpkt'},
                ("    match find_spec('dpkt') is None:\n        case True:\n            return False\n"
                 "    return find_spec('scapy')", 'g()'): {'dpkt', 'scapy'},
            })
        helpers = 'NO = False\n\n\ndef never():\n    return False\n\n\n'
        for (body, gate), requires in cases.items():
            with self.subTest(body=body, gate=gate):
                gated = f"find_spec('yaml') is not None and {gate}"
                self.assertEqual(readings(self, self.tmp_path, f'{probe}{helpers}def g():\n{body}', gated),
                                 (frozenset({'yaml', *requires}),) * 2)

    def test_an_and_or_or_compared_with_none_reads_each_operand_either_way_unless_none_wherever_false(self) -> None:
        """A probe is :data:`None` wherever it is false, so a comparison with :data:`None` turns it as ``not`` does;
        an ``and`` or ``or`` is whichever operand settles it, and ``find_spec('dpkt') is not None and
        find_spec('scapy')`` is ``False`` without dpkt, not :data:`None`, so ``g() is None`` needs ``dpkt`` there. A
        chain compared with :data:`None`, through a helper's return or inline, so reads each operand either way,
        unless it is :data:`None` wherever false: an ``and`` of probes, or an ``or`` whose last operand is one
        (#4230, JarryShaw/DictDumper#319)."""
        probe = 'from importlib.util import find_spec\n\n\n'
        leaky = "find_spec('dpkt') is not None and find_spec('scapy')"
        cases = {
            (leaky, 'g() is None'): {'dpkt', 'scapy'},
            (leaky, 'g() == None'): {'dpkt', 'scapy'},
            (leaky, 'g() in (None,)'): {'dpkt', 'scapy'},
            (leaky, 'None in [g()]'): {'dpkt', 'scapy'},
            (leaky, 'not (g() is not None)'): {'dpkt', 'scapy'},
            ("bool(find_spec('dpkt')) and find_spec('scapy')", 'g() is None'): {'dpkt', 'scapy'},
            ("find_spec('dpkt') is not None and (find_spec('scapy') or find_spec('lxml'))", 'g() is None'):
                {'dpkt', 'scapy', 'lxml'},
            (leaky, 'not g()'): set(),
            (leaky, 'g()'): {'dpkt', 'scapy'},
            ("find_spec('dpkt') or find_spec('scapy')", 'g() is None'): set(),
            ("find_spec('scapy') or None", 'g() is None'): set(),
            ("find_spec('dpkt') and find_spec('scapy')", 'g() is None'): set(),
            ("find_spec('dpkt') is None or find_spec('scapy')", 'g() is None'): {'dpkt'},
            ("(find_spec('dpkt') is not None and find_spec('scapy')) or find_spec('lxml')", 'g() is None'): set(),
        }
        for (returned, gate), requires in cases.items():
            with self.subTest(returned=returned, gate=gate):
                self.assertEqual(readings(self, self.tmp_path, f'{probe}def g():\n    return {returned}',
                                          f"find_spec('yaml') is not None and {gate}"),
                                 (frozenset({'yaml', *requires}),) * 2)
        inline = {
            f'({leaky}) is None': {'dpkt', 'scapy'},
            f'not (({leaky}) is not None)': {'dpkt', 'scapy'},
            "(find_spec('dpkt') or find_spec('scapy')) is None": set(),
            f'(not ({leaky})) is not None': set(),
        }
        for gate, requires in inline.items():
            with self.subTest(gate=gate):
                self.assertEqual(readings(self, self.tmp_path, probe, f"find_spec('yaml') is not None and {gate}"),
                                 (frozenset({'yaml', *requires}),) * 2)

    def test_an_or_reads_its_later_side_where_the_earlier_is_false(self) -> None:
        """``find_spec('dpkt') or g()`` reaches ``g()`` only without dpkt, so a ``g`` returning ``find_spec('dpkt')``
        past a test is never true by that way, and the test reads either way there (#4230, JarryShaw/DictDumper#319)."""
        module = write_module(self.tmp_path, 'test_either.py', """
            from importlib.util import find_spec


            def g():
                if find_spec('lxml') is None:
                    return find_spec('dpkt')
                return find_spec('scapy')


            HAS_X = find_spec('dpkt') or g()
            """)
        self.assertEqual(_dependency_gates.module_flag_alternatives(module),
                         {'HAS_X': (frozenset({'dpkt'}), frozenset({'dpkt', 'scapy', 'lxml'}))})

    def test_import_module_needs_its_module_whichever_way_it_is_read(self) -> None:
        """``import_module`` raises where its module is absent rather than return :data:`None`, so ``is None`` or
        ``not`` of it never holds there and a gate through it needs the module (#4230, JarryShaw/DictDumper#319)."""
        probe = 'from importlib import import_module\nfrom importlib.util import find_spec\n\n\n'
        cases = {
            ("    return import_module('dpkt') is None", 'g() is not None'): {'dpkt'},
            ("    return not import_module('dpkt')", 'g() is not None'): {'dpkt'},
            ("    if import_module('dpkt') is None:\n        return True\n    return find_spec('lxml')", 'g()'):
                {'dpkt', 'lxml'},
            ("    if not import_module('dpkt'):\n        return True\n    return find_spec('lxml')", 'g()'):
                {'dpkt', 'lxml'},
            ("    return not import_module('dpkt') or find_spec('lxml')", 'g()'): {'dpkt', 'lxml'},
            ("    try:\n        import_module('dpkt')\n    except ImportError:\n        return False\n"
             "    return find_spec('lxml')", 'g() is None'): {'dpkt'},
            ("    if find_spec('lxml'):\n        if not find_spec('dpkt'):\n"
             "            return import_module('yaml') is None\n        return True\n    return False", 'g()'):
                {'dpkt', 'lxml', 'yaml'},
            ("    if find_spec('lxml'):\n        if not find_spec('dpkt'):\n"
             "            return import_module('yaml') is None and find_spec('scapy')\n        return True\n"
             "    return False", 'g()'): {'dpkt', 'scapy', 'lxml', 'yaml'},
            ("    if find_spec('lxml'):\n        if not find_spec('dpkt'):\n"
             "            return not import_module('yaml') or import_module('scapy') is None\n        return True\n"
             "    return False", 'g()'): {'dpkt', 'scapy', 'lxml', 'yaml'},
            ("    if find_spec('lxml'):\n        if not find_spec('dpkt'):\n"
             "            return import_module('yaml') is None or find_spec('scapy')\n        return True\n"
             "    return False", 'g()'): {'scapy', 'lxml', 'yaml'},
            ("    if find_spec('lxml'):\n        if not find_spec('dpkt'):\n"
             "            return import_module('yaml') is not None\n        return True\n    return False", 'g()'):
                {'lxml', 'yaml'},
            ("    if find_spec('lxml'):\n        if not find_spec('dpkt'):\n"
             "            return find_spec('yaml') is None\n        return True\n    return False", 'g()'): {'lxml'},
        }
        for (body, gate), requires in cases.items():
            with self.subTest(body=body, gate=gate):
                self.assertEqual(readings(self, self.tmp_path, f'{probe}def g():\n{body}', gate),
                                 (frozenset(requires),) * 2)

    def test_an_import_module_a_try_catches_reads_as_find_spec_does(self) -> None:
        """An ``import_module`` in a ``try`` whose handler catches the :exc:`ImportError` raises nothing past it, so it
        reads as ``find_spec`` does: ``HAS_PYPCAP``'s ``_importable('pcap') and not _importable('pcap._pcap')`` needs
        ``pcap`` and ``pcap._pcap`` absent. Past a handler catching anything else, or one that may end the helper
        other than falsy, it is needed (#4230)."""
        helper = textwrap.dedent("""
            import importlib


            def _importable(*modules):
                for module in modules:
                    try:
                        importlib.import_module(module)
                    except {caught}:
                        return False
                return True


            HAS_PYPCAP = _importable('pcap') and not _importable('pcap._pcap')
            """)
        for caught, (requires, excludes) in {
            'ImportError': ({'pcap'}, {'pcap._pcap'}),
            'ModuleNotFoundError': ({'pcap'}, {'pcap._pcap'}),
            '(OSError, ImportError)': ({'pcap'}, {'pcap._pcap'}),
            'Exception': ({'pcap'}, {'pcap._pcap'}),
            'BaseException': ({'pcap'}, {'pcap._pcap'}),
            'OSError': ({'pcap', 'pcap._pcap'}, {'pcap._pcap'}),
        }.items():
            with self.subTest(caught=caught):
                module = write_module(self.tmp_path, 'test_caught_unit.py', helper.format(caught=caught))
                self.assertEqual(_dependency_gates.module_flag_requirements(module),
                                 {'HAS_PYPCAP': frozenset(requires)})
                self.assertEqual(_dependency_gates.module_flag_exclusions(module).get('HAS_PYPCAP', frozenset()),
                                 frozenset(excludes))

        shaped = textwrap.dedent("""
            import importlib
            from importlib.util import find_spec


            def _absent():
                try:
                    importlib.import_module('pcap._pcap')
                except ImportError:
            {handler}
            {after}


            HAS_X = find_spec('yaml') is not None and not _absent()
            """)
        falsy = ({'yaml'}, {'pcap._pcap'})
        needed = ({'yaml', 'pcap._pcap'}, set())
        for label, (handler, after, (requires, excludes)) in {
            'return False': ('return False', 'return True', falsy),
            'return None': ('return None', 'return True', falsy),
            'a bare return': ('return', 'return True', falsy),
            'pass off the end': ('pass', 'else:\n    return True', falsy),
            'return True': ('return True', 'return False', needed),
            'a re-raise': ('raise', 'return True', needed),
            'another error': ('raise RuntimeError', 'return True', needed),
            'pass, then a truthy return': ('pass', 'return True', needed),
            'a falsy return under a truthy finally': ('return False', 'finally:\n    return True', needed),
        }.items():
            with self.subTest(handler=label):
                module = write_module(self.tmp_path, 'test_caught_unit.py', shaped.format(
                    handler=textwrap.indent(handler, ' ' * 8), after=textwrap.indent(after, ' ' * 4)))
                self.assertEqual(_dependency_gates.module_flag_requirements(module), {'HAS_X': frozenset(requires)})
                self.assertEqual(_dependency_gates.module_flag_exclusions(module).get('HAS_X', frozenset()),
                                 frozenset(excludes))

        # A loop's next pass may return true, so ``pass`` runs on into it rather than off the helper's end.
        with self.subTest(handler='pass in a loop'):
            module = write_module(self.tmp_path, 'test_caught_unit.py', textwrap.dedent("""
                import importlib
                from importlib.util import find_spec


                def _absent():
                    for again in (False, True):
                        if again:
                            return True
                        try:
                            importlib.import_module('pcap._pcap')
                        except ImportError:
                            pass


                HAS_X = find_spec('yaml') is not None and not _absent()
                """))
            self.assertEqual(_dependency_gates.module_flag_requirements(module),
                             {'HAS_X': frozenset({'yaml', 'pcap._pcap'})})
            self.assertEqual(_dependency_gates.module_flag_exclusions(module).get('HAS_X', frozenset()), frozenset())

    def test_a_probe_in_a_container_of_none_alone_reads_as_compared_with_it(self) -> None:
        """``x in (None,)`` is ``x is None``, as ``None in (x,)`` is, and with a list, a set or a dict's one key in
        place of the tuple; the ``not in`` forms are ``x is not None``. So each condition here needs ``yaml`` and
        ``_yaml`` absent, as a flag and inline. A container holding anything beside :data:`None`, or a ``*`` or
        ``**`` entry that may stand for any number, is no comparison with it, and its probes read as needed
        (JarryShaw/DictDumper#319)."""
        header = 'from importlib.util import find_spec'
        for shape in ('(<x>,)', '[<x>]', '{<x>}', '{<x>: 0}'):
            # The probe tested in a container of None, and None in a container of the probe.
            for form in (f"<probe> <op> {shape.replace('<x>', 'None')}",
                         f"None <op> {shape.replace('<x>', '<probe>')}"):
                present, absent = (form.replace('<probe>', f'find_spec({module!r})') for module in ('yaml', '_yaml'))
                plain = f"{present.replace('<op>', 'not in')} and {absent.replace('<op>', 'in')}"
                negated = f"not ({present.replace('<op>', 'in')}) and not ({absent.replace('<op>', 'not in')})"
                for condition in (plain, negated):
                    with self.subTest(condition=condition):
                        self.assertEqual(readings(self, self.tmp_path, header, condition), (frozenset({'yaml'}),) * 2)

        for condition, requires in {
            "find_spec('yaml') in (None, False)": {'yaml'},
            "None in (find_spec('yaml'), find_spec('lxml'))": {'yaml', 'lxml'},
            "find_spec('yaml') in {None: 0, False: 1}": {'yaml'},
            "find_spec('yaml') in (*(None,),)": {'yaml'},
            "find_spec('yaml') in {**{None: 0}}": {'yaml'},
            "find_spec('yaml') in ()": {'yaml'},
            "None in (*[find_spec('yaml')],)": {'yaml'},
            "None in {**{find_spec('yaml'): 0}}": {'yaml'},
        }.items():
            with self.subTest(condition=condition):
                self.assertEqual(readings(self, self.tmp_path, header, condition), (frozenset(requires),) * 2)

    def test_a_probe_called_through_a_name_bound_only_to_one_is_read(self) -> None:
        """``find_spec`` or ``import_module`` imported ``as`` another name, or assigned to one, plain, annotated,
        unpacked or with ``:=``, from an attribute or a ``getattr`` naming it, at module level or in a helper, or
        through a chain of such names, probes as the name itself does, as a flag and inline; a module bound any way
        ``import`` allows already reached it as an attribute. A name rebound to anything else anywhere in the module
        is no probe, and one rebound to a ``class`` a call this scan cannot follow, so the gate requires nothing
        (#4222)."""
        reached = {
            ('import importlib.util as iu', "iu.find_spec('yaml') is not None"): {'yaml'},
            ('from importlib import util', "util.find_spec('yaml') is not None"): {'yaml'},
            ('import importlib as il', "il.util.find_spec('yaml') is not None and bool(il.import_module('lxml'))"):
                {'yaml', 'lxml'},
            ('import importlib.util\nu = importlib.util', "u.find_spec('yaml') is not None"): {'yaml'},
        }
        aliases = {
            ('from importlib.util import find_spec as fs', "fs('yaml') is not None"): {'yaml'},
            ('from importlib import import_module as im', "bool(im('yaml'))"): {'yaml'},
            ('import importlib.util\nfs = importlib.util.find_spec', "fs('yaml') is not None"): {'yaml'},
            ('import importlib\nim = importlib.import_module', "bool(im('yaml'))"): {'yaml'},
            ('import importlib as il\nfs = il.util.find_spec', "fs('yaml') is not None"): {'yaml'},
            ('from importlib.util import find_spec as fs\nprobe = fs', "probe('yaml') is not None"): {'yaml'},
            ("import importlib.util\nfs: 'object' = importlib.util.find_spec", "fs('yaml') is not None"): {'yaml'},
            ('import importlib, importlib.util\nfs, [im] = importlib.util.find_spec, [importlib.import_module]',
             "fs('yaml') is not None and bool(im('lxml'))"): {'yaml', 'lxml'},
            ('import importlib.util\nif (fs := importlib.util.find_spec):\n    pass',
             "fs('yaml') is not None"): {'yaml'},
            ('import importlib.util', "(fs := importlib.util.find_spec)('yaml') is not None"): {'yaml'},
            ('import importlib.util', "getattr(importlib.util, 'find_spec')('yaml') is not None"): {'yaml'},
            ("import importlib\nim = getattr(importlib, 'import_module')", "bool(im('yaml'))"): {'yaml'},
            ('import importlib.util\n\n\ndef _has():\n    fs = importlib.util.find_spec\n'
             "    return fs('yaml') is not None", '_has()'): {'yaml'},
            ('def _has():\n    from importlib.util import find_spec as fs\n'
             "    return fs('yaml') is not None", '_has()'): {'yaml'},
        }
        for (header, condition), requires in {**reached, **aliases}.items():
            with self.subTest(header=header, condition=condition):
                self.assertEqual(readings(self, self.tmp_path, header, condition), (frozenset(requires),) * 2)

        rebound = (
            'import importlib.util\nimport shutil\nfs = importlib.util.find_spec\nfs = shutil.which',
            'import shutil\nfrom importlib.util import find_spec as fs\nfor fs in (shutil.which,):\n    pass',
            'from importlib.util import find_spec as fs\ndel fs',
            'from importlib.util import find_spec as fs\n\n\ndef other(fs):\n    return fs',
            'import importlib.util\nfs, other = importlib.util.find_spec, *[print]',
            "import importlib\nfs = getattr(importlib, 'reload')",
        )
        for header in rebound:
            with self.subTest(header=header):
                self.assertEqual(readings(self, self.tmp_path, header, "fs('yaml') is not None"), (frozenset(), None))
        header = 'from importlib.util import find_spec as fs\n\n\nclass fs:\n    pass'
        self.assertEqual(readings(self, self.tmp_path, header, "fs('yaml') is not None"), (frozenset(),) * 2)

    def test_a_name_bound_once_and_only_to_a_lambda_is_a_helper(self) -> None:
        """Its call contributes its string arguments and what its body probes, as a ``def``'s does, as a flag and
        inline. A name bound to a ``lambda`` and to anything else is no helper either, and its call, which this scan
        cannot follow, leaves the gate requiring nothing; a name bound to a ``lambda`` inside a function is no probe
        (#4222)."""
        helpers = {
            ('from importlib.util import find_spec\nfs = lambda n: find_spec(n) is not None', "fs('yaml')"): {'yaml'},
            ("from importlib.util import find_spec\nhas = lambda: find_spec('yaml') is not None", 'has()'): {'yaml'},
            ("import importlib.util\nfs: 'object' = lambda n: importlib.util.find_spec(n) is not None",
             "fs('yaml')"): {'yaml'},
            ('from importlib.util import find_spec\nboth = lambda a, b: bool(find_spec(a)) and bool(find_spec(b))',
             "both('yaml', 'lxml')"): {'yaml', 'lxml'},
            ("from importlib.util import find_spec\nfs = lambda n: find_spec(n) is not None\nhas = lambda: fs('yaml')",
             'has()'): {'yaml'},
        }
        for (header, condition), requires in helpers.items():
            with self.subTest(header=header, condition=condition):
                self.assertEqual(readings(self, self.tmp_path, header, condition), (frozenset(requires),) * 2)

        rebound = (
            'from importlib.util import find_spec\nfs = lambda n: find_spec(n) is not None\nfs = print',
            'from importlib.util import find_spec\nfs = lambda n: find_spec(n) is not None\nfs = lambda n: True',
        )
        for header in rebound:
            with self.subTest(header=header):
                self.assertEqual(readings(self, self.tmp_path, header, "fs('yaml')"), (frozenset(),) * 2)

        others = (
            'from importlib.util import find_spec\n\n\ndef _make():\n    fs = lambda n: find_spec(n) is not None\n'
            '    return fs',
        )
        for header in others:
            with self.subTest(header=header):
                self.assertEqual(readings(self, self.tmp_path, header, "fs('yaml')"), (frozenset(), None))

    def test_an_early_out_guard_in_a_helper_reads_as_its_negation(self) -> None:
        """A helper runs past ``if T: return False`` only where ``T`` is false, so the guard reads as ``not T``: one
        opening with ``if find_spec('lxml') is None: return False`` requires ``lxml``, and one returning early where
        ``lxml`` is found needs it absent. A return of a falsy constant or an empty tuple, list or dict, or a bare
        ``return``, is an early-out (JarryShaw/DictDumper#319)."""
        guards = {
            "find_spec('lxml') is None": True,
            "find_spec('lxml') == None": True,
            "None is find_spec('lxml')": True,
            "find_spec('lxml') in (None,)": True,
            "not find_spec('lxml')": True,
            "not (find_spec('lxml') is not None)": True,
            "find_spec('lxml') is not None": False,
            "None is not find_spec('lxml')": False,
            "not (find_spec('lxml') is None)": False,
            "find_spec('lxml')": False,
        }
        returns = ('return False', 'return None', 'return 0', "return ''", 'return', 'return ()', 'return []',
                   'return {}')
        for guard, needs_lxml in guards.items():
            for value in returns if guard == "find_spec('lxml') is None" else ('return False',):
                with self.subTest(guard=guard, returns=value):
                    module = write_module(self.tmp_path, 'test_guarded_unit.py', f"""
                        from importlib.util import find_spec


                        def _has_lxml():
                            if {guard}:
                                {value}
                            return find_spec('yaml') is not None


                        HAS_LXML = _has_lxml()
                        """)
                    self.assertEqual(_dependency_gates.module_flag_requirements(module),
                                     {'HAS_LXML': frozenset({'lxml', 'yaml'} if needs_lxml else {'yaml'})})

    def test_an_early_out_guards_body_ends_the_helper_falsy_on_every_path(self) -> None:
        """A guard's body is an early-out where every way through it ends in a falsy return: statements running on
        to one, an inner ``if`` whose branches both end so, or a loop it breaks out of or continues, a ``return`` in
        a nested ``def`` being no return of the helper's. A truthy return anywhere in it, a ``raise``, a way that
        runs on past it, a non-empty tuple, list or dict returned, or a ``return`` only in a nested ``def`` or
        ``lambda`` is none, and the guard reads as written, but for a body that only raises or returns false, which is
        never the helper's true way, so its test reads either way; the body of an early-out, which ends the helper,
        is not read (#4230, JarryShaw/DictDumper#319)."""
        helper = textwrap.dedent("""
            import warnings
            from importlib.util import find_spec


            def _has_lxml():
                if find_spec('lxml') is None:
            {body}
                return find_spec('yaml') is not None


            HAS_LXML = _has_lxml()
            """)
        bodies = {
            'statements running on to a return': ("warnings.warn('no lxml')\nreturn False", True),
            'statements running on to a bare return': ("warnings.warn('no lxml')\nreturn", True),
            'an inner if whose branches both return': ("if find_spec('jinja2') is None:\n    return None\n"
                                                       'else:\n    return 0', True),
            'an inner if returning, then a return': ("if find_spec('jinja2') is None:\n    return None\n"
                                                     'return False', True),
            'a loop broken out of, then a return': ("for name in ('lxml', 'yaml'):\n    break\nreturn False", True),
            'a loop continued, then a return': ('while warnings.filters:\n    continue\nreturn False', True),
            'a def returning truthy, then a return': ('def fallback():\n    return True\nreturn False', True),
            'pass': ('pass', False),
            'a statement running on': ("warnings.warn('no lxml')", False),
            'an inner if running on': ('if warnings.filters:\n    return False', False),
            'an inner if whose else runs on': ('if warnings.filters:\n    return False\nelse:\n    pass', False),
            'a truthy return on one way': ('if warnings.filters:\n    return True\nreturn False', False),
            'a truthy return': ("warnings.warn('no lxml')\nreturn True", False),
            'a truthy return in a loop': ("for name in ('dpkt', 'emoji'):\n    warnings.warn(name)\n"
                                          '    return True\nreturn False', False),
            'an inner if whose else alone returns': ('if warnings.filters:\n    pass\nelse:\n    return False', False),
            'a return of a non-empty tuple': ('return (False,)', False),
            'a return of a non-empty list': ('return [None]', False),
            'a return of a non-empty dict': ('return {0: 0}', False),
            'a raise': ("raise ImportError('no lxml')", True),
            'a raise on one way': ("if warnings.filters:\n    raise ImportError('no lxml')\nreturn False", True),
            'a return only in a def': ('def fallback():\n    return False', False),
            'a return only in a lambda': ('fallback = lambda: False', False),
        }
        for label, (body, early) in bodies.items():
            with self.subTest(body=label):
                module = write_module(self.tmp_path, 'test_guarded_unit.py',
                                      helper.format(body=textwrap.indent(body, ' ' * 8)))
                self.assertEqual(_dependency_gates.module_flag_requirements(module),
                                 {'HAS_LXML': frozenset({'lxml', 'yaml'} if early else {'yaml'})})

    def test_an_early_out_guards_else_reads_as_it_stands_and_no_other_if_is_one(self) -> None:
        """The ``else`` of ``if T: return False`` runs where ``T`` is false and reads as written, so an ``elif``
        guard is one too; an ``if`` returning anything but a falsy value, or breaking out of or continuing a loop
        around it, a loop's ``else`` included, is no early-out; an arm that breaks, continues or returns false is never
        the helper's true way, so its test reads either way (#4230, JarryShaw/DictDumper#319)."""
        module = write_module(self.tmp_path, 'test_guarded_unit.py', """
            from importlib.util import find_spec


            def _chained():
                if find_spec('lxml') is None:
                    return False
                elif find_spec('jinja2') is None:
                    return False
                return True


            def _absent():
                if find_spec('lxml') is None:
                    return True
                return False


            def _computed():
                if find_spec('lxml') is None:
                    return find_spec('jinja2') is not None
                return False


            def _broken():
                for _ in range(1):
                    if find_spec('lxml') is None:
                        if find_spec('jinja2') is None:
                            break
                        return False
                    return True
                return find_spec('yaml') is not None


            def _continued():
                for _ in range(1):
                    if find_spec('lxml') is None:
                        if find_spec('jinja2') is None:
                            continue
                        return False
                    return True
                return find_spec('yaml') is not None


            def _broken_in_else():
                for _ in range(1):
                    if find_spec('lxml') is None:
                        for _ in ():
                            pass
                        else:
                            break
                        return False
                    return True
                return find_spec('yaml') is not None


            HAS_CHAINED = _chained()
            HAS_ABSENT = _absent()
            HAS_COMPUTED = _computed()
            HAS_BROKEN = _broken()
            HAS_CONTINUED = _continued()
            HAS_BROKEN_IN_ELSE = _broken_in_else()
            """)
        self.assertEqual(_dependency_gates.module_flag_requirements(module), {
            'HAS_CHAINED': frozenset({'lxml', 'jinja2'}),
            'HAS_ABSENT': frozenset(),
            'HAS_COMPUTED': frozenset({'jinja2'}),
            'HAS_BROKEN': frozenset({'lxml', 'jinja2', 'yaml'}),
            'HAS_CONTINUED': frozenset({'lxml', 'jinja2', 'yaml'}),
            'HAS_BROKEN_IN_ELSE': frozenset({'lxml', 'yaml'}),
        })

    def test_a_flag_that_asks_about_something_pip_cannot_install_requires_nothing(self) -> None:
        """``HAS_PROC_FD``'s shape: no probe, so no requirement, so no gap.

        The empty set is the signal, and
        :class:`DependencyGateCoverageTests` is what insists such a flag be
        named in :data:`~tests._dependency_gates.NON_DISTRIBUTION_FLAGS` with a
        reason rather than passing because it resolved to nothing.

        """
        module = write_module(self.tmp_path, 'test_procfd_unit.py', """
            import os

            HAS_PROC_FD = os.path.isdir('/proc/self/fd')
            """)
        self.assertEqual(_dependency_gates.module_flag_requirements(module),
                         {'HAS_PROC_FD': frozenset()})

    def test_a_which_or_os_name_flag_requires_nothing_and_inline_is_no_gate(self) -> None:
        """A ``shutil.which`` or ``os.name`` flag probes no module, so
        :data:`~tests._dependency_gates.NON_DISTRIBUTION_FLAGS` must name it; the same condition written inline is no
        gate the scan sees (#4224)."""
        module = write_module(self.tmp_path, 'test_bash_unit.py', """
            import os
            import shutil
            import unittest

            HAS_BASH = shutil.which('bash') is not None
            HAS_POSIX = os.name == 'posix'


            @unittest.skipUnless(HAS_BASH, 'no bash')
            class Flagged(unittest.TestCase):
                @unittest.skipUnless(HAS_POSIX, 'not POSIX')
                def test_it(self):
                    pass


            @unittest.skipUnless(shutil.which('bash') is not None, 'no bash')
            class Inline(unittest.TestCase):
                @unittest.skipUnless(os.name == 'posix', 'not POSIX')
                def test_it(self):
                    pass
            """)
        self.assertEqual(_dependency_gates.module_flag_requirements(module),
                         {'HAS_BASH': frozenset(), 'HAS_POSIX': frozenset()})
        self.assertEqual(_dependency_gates.module_inline_requirements(module), {})
        self.assertEqual({gate.flag for gate in _dependency_gates.module_gates(module)}, {'HAS_BASH', 'HAS_POSIX'})

    def test_a_flag_gated_where_it_is_not_defined_resolves_through_the_import(self) -> None:
        """``HAS_EMOJI`` is defined in a helper and gated two modules away.

        Checked against the real suite rather than a synthetic pair, because the
        import has to resolve to a path on disk and that is the part which
        breaks: :file:`tests/integration/test_cli_subprocess.py` gates on a flag
        whose only definition is in :file:`tests/integration/_helpers.py`, which
        is not a ``test_*.py`` and so is never scanned for gates.

        """
        requirements = _dependency_gates.flag_requirements()
        self.assertEqual(
            requirements[('tests/integration/test_cli_subprocess.py', 'HAS_EMOJI')],
            frozenset({'emoji'}),
        )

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

    def test_a_flag_read_through_its_module_resolves_through_the_import(self) -> None:
        """``edge.HAS_RUNTIME`` is a gate on ``HAS_RUNTIME``, read from the module ``edge`` names, which
        ``import tests.protocols._edge_roundtrip as edge`` binds as the ``from`` import does
        (JarryShaw/DictDumper#319)."""
        for spelling in ('from tests.protocols import _edge_roundtrip as edge',
                         'import tests.protocols._edge_roundtrip as edge'):
            with self.subTest(spelling=spelling):
                module = write_module(self.tmp_path, 'test_attribute_unit.py', f"""
                    import unittest

                    {spelling}


                    @unittest.skipUnless(edge.HAS_RUNTIME, 'runtime dependencies not installed')
                    class Tests(unittest.TestCase):
                        pass
                    """)
                gates = _dependency_gates.module_gates(module, 'test_attribute_unit.py')
                self.assertEqual([(gate.flag, gate.via) for gate in gates], [('HAS_RUNTIME', 'edge')])
                self.assertEqual(_dependency_gates._module_imports(module),
                                 {'edge': 'tests/protocols/_edge_roundtrip.py'})

        requirements = _dependency_gates.flag_requirements()
        self.assertEqual(requirements[('tests/test_windows_posix_gates_2102_unit.py', 'HAS_VENDOR_DEPS')],
                         frozenset({'requests', 'bs4'}))

    def test_an_inline_probe_is_a_gate_named_by_its_source(self) -> None:
        """A condition that probes a module itself gates on it; one that probes nothing does not."""
        module = write_module(self.tmp_path, 'test_inline_unit.py', """
            import importlib.util
            import os
            import unittest


            class Tests(unittest.TestCase):
                @unittest.skipUnless(importlib.util.find_spec('dpkt') is not None, 'dpkt not installed')
                def test_a(self):
                    pass

                @unittest.skipUnless(os.name == 'posix', 'POSIX only')
                def test_b(self):
                    pass
            """)
        label = "importlib.util.find_spec('dpkt') is not None"
        gates = _dependency_gates.module_gates(module, 'test_inline_unit.py')
        self.assertEqual([(gate.flag, gate.func_name) for gate in gates], [(label, 'test_a')])
        self.assertEqual(_dependency_gates.module_inline_requirements(module),
                         {label: frozenset({'dpkt'})})

    def test_an_inline_probe_by_another_name_is_a_gate(self) -> None:
        """:func:`~tests._dependency_gates.module_gates` reads a condition calling ``find_spec`` by an alias as a
        gate, as the flag readers do (JarryShaw/DictDumper#319)."""
        module = write_module(self.tmp_path, 'test_aliased_unit.py', """
            import importlib.util
            import unittest

            fs = importlib.util.find_spec


            class Tests(unittest.TestCase):
                @unittest.skipUnless(fs('xmod'), 'xmod not installed')
                def test_a(self):
                    pass
            """)
        gates = _dependency_gates.module_gates(module, 'test_aliased_unit.py')
        self.assertEqual([(gate.flag, gate.func_name) for gate in gates], [("fs('xmod')", 'test_a')])
        source = module.read_text(encoding='utf-8')
        probes = _dependency_gates._Probes(ast.parse(source), source)
        self.assertEqual(len(probes), 3)
        self.assertEqual(dict(probes), {'find_spec': frozenset({'find_spec'}),
                                        'import_module': frozenset({'import_module'}), 'fs': frozenset({'find_spec'})})

    def test_an_or_of_probes_needs_one_side(self) -> None:
        """``find_spec('dpkt') or find_spec('scapy')`` runs on either; a side probing nothing voids it."""
        module = write_module(self.tmp_path, 'test_either_unit.py', """
            import importlib.util
            import os
            import unittest


            class Tests(unittest.TestCase):
                @unittest.skipUnless(importlib.util.find_spec('dpkt') or importlib.util.find_spec('scapy'),
                                     'neither dpkt nor scapy is installed')
                def test_a(self):
                    pass

                @unittest.skipUnless(importlib.util.find_spec('dpkt') or os.name == 'nt', 'no dpkt')
                def test_b(self):
                    pass
            """)
        self.assertEqual(_dependency_gates.module_flag_alternatives(module), {
            "importlib.util.find_spec('dpkt') or importlib.util.find_spec('scapy')":
                (frozenset({'dpkt'}), frozenset({'scapy'})),
        })

    def test_each_spelling_of_a_find_spec_probe_resolves(self) -> None:
        """A bare ``find_spec``, one off a module imported under an alias, and an ``and`` needing both sides;
        :func:`~tests._dependency_gates.describe_gap` locates a gate by its class or its function alone."""
        module = write_module(self.tmp_path, 'test_spellings_unit.py', """
            import importlib.util as util
            import unittest
            from importlib.util import find_spec

            HAS_BARE = find_spec('dpkt') is not None
            HAS_ALIAS = util.find_spec('dpkt') is not None
            HAS_BOTH = find_spec('dpkt') is not None and find_spec('scapy') is not None


            @unittest.skipUnless(HAS_BARE, 'dpkt not installed')
            class Bare(unittest.TestCase):
                pass


            @unittest.skipUnless(HAS_BARE, 'dpkt not installed')
            def test_bare():
                pass
            """)
        self.assertEqual(_dependency_gates.module_flag_requirements(module), {
            'HAS_BARE': frozenset({'dpkt'}),
            'HAS_ALIAS': frozenset({'dpkt'}),
            'HAS_BOTH': frozenset({'dpkt', 'scapy'}),
        })
        gates = _dependency_gates.module_gates(module, 'test_spellings_unit.py')
        gap = _dependency_gates.Gap('HAS_BARE', 'test', ('dpkt',), gates)
        self.assertTrue(_dependency_gates.describe_gap(gap).endswith(
            '\n    test_spellings_unit.py:11 Bare\n    test_spellings_unit.py:16 test_bare'))

    def test_a_probe_the_module_may_rebind_reads_nothing(self) -> None:
        """A probe is read only where it is called by a name or chain bound to it by imports alone, or once by an
        assignment of one, and the module, as it is imported, sets no part of that chain, no ``__class__``,
        ``__code__`` or ``__import__``, nothing under :mod:`importlib`, no entry of ``sys.modules`` and nothing an
        import searches, as JarryShaw/DictDumper@ff85eb6 reads it; one it may rebind or whose answer it may change
        so reads nothing, while one it binds once or reads beside an unrelated store is read (#4241). :mod:`sys`
        reached as another module's attribute, as ``os.sys``, is :mod:`sys`, and ``_frozen_importlib`` is
        ``importlib._bootstrap`` (#4250). :mod:`site`, whose ``addsitedir`` adds to ``sys.path``, refuses where the
        module imports it on import or gives a call a string naming it, a name bound once to one too, and reads in a
        test's body, as ``sys.path`` changed there does; ``patch.dict`` of ``sys.path_importer_cache`` or of a
        namespace of the import machinery refuses, named by a string, as JarryShaw/DictDumper@483bbee pins it, or by
        a name bound once to one (#4305). A name bound once to such a name names :mod:`site` too, and so does a string
        built in place whose start the scan spells as the start of its name, as ``f's{k}'``; one whose start it cannot
        spell reads, as a name it cannot spell does. An import of :mod:`site` under ``if TYPE_CHECKING:`` or
        ``if False:`` refuses, as the scan reads every arm of an ``if`` (#4312). A string a call is given reads its
        names as the strings they are bound once to, and a ``:=`` as its value, so ``f'{S}'`` beside ``S = 'site'``
        refuses and ``'s' + S`` beside ``S = 'ql'`` reads (#4315). A name the module stores, augments or deletes on
        anything but a name only ``import`` statements bind to a top-level module, or patches on itself, may hold any
        string, so ``S`` and ``'s' + S`` beside ``M.S = ...``, ``L[0].S = ...``, ``m.S = ...`` in a def given ``M`` or
        ``xml.dom.S = ...`` refuse, though another name so stored, or one stored on ``json`` beside ``import json``,
        leaves ``S`` read, as a flag bound to no string and so patched does (#4317)."""
        probe = ('import builtins\nimport contextlib\nimport importlib\nimport importlib.util\nimport sys\n'
                 "import types\nfrom unittest import mock\nN = 'dpkt'\nM = sys.modules[__name__]\n")
        held = 'from importlib.util import find_spec\n'
        none = 'lambda n: None'
        direct = 'find_spec(N) is not None'
        chain = 'importlib.util.find_spec(N) is not None'
        bound = 'u.find_spec(N) is not None'
        literal = "find_spec('dpkt') is not None"
        space = f'NS = types.SimpleNamespace(find_spec={none})\n'
        sub = space + 'class Sub(types.ModuleType):\n    find_spec = property(lambda s: (lambda n: None))\n'
        named = 'from importlib.util import find_spec as fs\n'
        importer = 'importlib.import_module(N) is not None'
        uncached = f"{{{sysconfig.get_path('stdlib')!r}: None}}"  # a probe then misses an installed module
        code = '(lambda n, p=None: None).__code__'
        fake = ("real = builtins.__import__\n"
                "fake = lambda name, *a, **k: NS if name == 'importlib.util' else real(name, *a, **k)\n")
        held_away = {
            'patch.object of the module': f"mock.patch.object(M, 'find_spec', {none}).start()",
            'a store on the module': f'M.find_spec = {none}',
            'a store through sys.modules': f'sys.modules[__name__].find_spec = {none}',
            'a second assignment': f'find_spec = {none}',
            'a string patch': f"mock.patch('tests.test_read_unit.find_spec', {none}).start()",
            'patch.multiple of the module': f'mock.patch.multiple(M, find_spec={none}).start()',
            'a def': 'def find_spec(n):\n    return None',
            'a class': 'class find_spec:\n    def __new__(cls, n):\n        return None',
            'a loop': f'for find_spec in ({none},):\n    pass',
            'a with': f'with contextlib.nullcontext({none}) as find_spec:\n    pass',
            'an except': 'try:\n    raise ValueError\nexcept ValueError as find_spec:\n    pass',
            'a del': 'del find_spec',
            'a global in a def': f'def f():\n    global find_spec\n    find_spec = {none}\n\n\nf()',
            'a :=': f'(find_spec := {none})',
        }
        refused = {label: (held + body, direct) for label, body in held_away.items()}
        refused.update({
            'an import of something else': ('from logging import debug as find_spec', direct),
            'a store on importlib.util': (f'importlib.util.find_spec = {none}', chain),
            'a string patch of importlib.util': (f"mock.patch('importlib.util.find_spec', {none}).start()", chain),
            'patch.object of importlib.util': (f"mock.patch.object(importlib.util, 'find_spec', {none}).start()",
                                               chain),
            'setattr on importlib.util': (f"setattr(importlib.util, 'find_spec', {none})", chain),
            'a store on importlib.util, a getattr of it': (
                f'importlib.util.find_spec = {none}', "getattr(importlib.util, 'find_spec')(N) is not None"),
            'a store on importlib.util before a from import': (f'importlib.util.find_spec = {none}\n' + held, direct),
            'a store off a name bound to importlib.util': (f'u = importlib.util\nu.find_spec = {none}', bound),
            'importlib bound again': (space + 'importlib = types.SimpleNamespace(util=NS)', chain),
            'importlib bound by a loop': (space + 'for importlib in (types.SimpleNamespace(util=NS),):\n    pass',
                                          chain),
            'importlib bound by a global in a def': (
                space + 'def f():\n    global importlib\n    importlib = types.SimpleNamespace(util=NS)\n\n\nf()',
                chain),
            'a name bound to importlib.util and to another': (space + 'u = importlib.util\nu = NS', bound),
            'a name bound to importlib.util and by a loop': (space + 'u = importlib.util\nfor u in (NS,):\n    pass',
                                                             bound),
            'a store on the module of a name imported as': (named + f'M.fs = {none}', 'fs(N) is not None'),
            'an object mock on the module of a name imported as': (
                named + f"mock.patch.object(M, 'fs', {none}).start()", 'fs(N) is not None'),
            'a string target naming a name imported as': (
                named + f"mock.patch('tests.test_read_unit.fs', {none}).start()", 'fs(N) is not None'),
            'a store of importlib on the module': (space + 'M.importlib = types.SimpleNamespace(util=NS)', chain),
            'a dict mock of the namespace a string names': (
                f"mock.patch.dict('importlib.util.__dict__', find_spec={none}).start()", chain),
            'a store of util on importlib': (space + 'importlib.util = NS', chain),
            'setattr of util on importlib': (space + "setattr(importlib, 'util', NS)", chain),
            'an object mock of util on importlib': (space + "mock.patch.object(importlib, 'util', NS).start()", chain),
            'a string target naming importlib.util': (space + "mock.patch('importlib.util', NS).start()", chain),
            'a multiple mock of util on importlib': (space + 'mock.patch.multiple(importlib, util=NS).start()', chain),
            'a store of util through sys.modules': (space + "sys.modules['importlib'].util = NS", chain),
            'a name bound to importlib.util after a store of util': (
                space + 'importlib.util = NS\nu = importlib.util', bound),
            'a store of util, a getattr of it': (
                space + 'importlib.util = NS', "getattr(importlib.util, 'find_spec')(N) is not None"),
            'a __class__ of importlib.util': (sub + 'importlib.util.__class__ = Sub', chain),
            'a __class__ by setattr on a name bound to importlib.util': (
                sub + "u = importlib.util\nsetattr(u, '__class__', Sub)", bound),
            'a __class__ through sys.modules, a from import after': (
                sub + "sys.modules['importlib.util'].__class__ = Sub\n" + held, direct),
            'an entry of sys.modules, a from import after': (space + "sys.modules['importlib.util'] = NS\n" + held,
                                                             direct),
            'an entry of sys.modules it cannot spell': (
                space + "sys.modules[sys.argv[0] and 'importlib.util'] = NS\n" + held, direct),
            'sys.modules updated': (space + "sys.modules.update({'importlib.util': NS})\n" + held, direct),
            'an item of sys.modules set by its method': (
                space + "sys.modules.__setitem__('importlib.util', NS)\n" + held, direct),
            'a dict mock of sys.modules': (
                space + "mock.patch.dict(sys.modules, {'importlib.util': NS}).start()\n" + held, direct),
            'an entry of a name bound to sys.modules': (
                space + "mods = sys.modules\nmods['importlib.util'] = NS\n" + held, direct),
            '__import__ replaced on builtins': (space + fake + 'builtins.__import__ = fake\n' + held, direct),
            '__import__ replaced by a string target': (
                space + fake + "mock.patch('builtins.__import__', fake).start()\n" + held, direct),
            'the code of the probe replaced': (f'importlib.util.find_spec.__code__ = {code}', chain),
            'the code of the probe replaced by an object mock': (
                f"mock.patch.object(importlib.util.find_spec, '__code__', {code}).start()", chain),
            'the code of a name bound to the probe replaced': (
                f'f = importlib.util.find_spec\nf.__code__ = {code}', chain),
            'the code of import_module replaced': (f'importlib.import_module.__code__ = {code}',
                                                   'importlib.import_module(N) is not None'),
            'a helper of importlib.util replaced': ('importlib.util._find_spec = lambda n, p=None, t=None: None',
                                                    chain),
            'the entry of the probed module set to None': ("sys.modules['dpkt'] = None", chain),
            'sys.meta_path cleared': ("sys.modules.pop('dpkt', None)\nsys.meta_path.clear()", chain),
            'sys.path replaced': ('sys.path = []', chain),
            # sys reached as another module's attribute is sys, and _frozen_importlib is importlib._bootstrap (#4250).
            'sys.path replaced through os.sys': ('import os\nos.sys.path = []', chain),
            'sys.meta_path cleared through os.sys': ('import os\nos.sys.meta_path.clear()', chain),
            'sys.path inserted into through os.sys': ("import os\nos.sys.path.insert(0, '/x')", chain),
            'sys.path replaced through import_module of os': ("importlib.import_module('os').sys.path = []", chain),
            'sys.path replaced through __import__ of os': ("__import__('os').sys.path = []", chain),
            "a dict mock of os.sys's __dict__ a string names": (
                "mock.patch.dict('os.sys.__dict__', path=[]).start()", chain),
            'sys.path replaced through a from import of os.sys': ('from os import sys as s\ns.path = []', chain),
            'a string patch of sys.path through os.sys': ("mock.patch('os.sys.path', []).start()", chain),
            'a store on _frozen_importlib': ('import _frozen_importlib\n_frozen_importlib._find_spec = None', chain),
            'setattr on _frozen_importlib': (
                "import _frozen_importlib\nsetattr(_frozen_importlib, '_find_spec', None)", chain),
            'a string patch of _frozen_importlib': ("mock.patch('_frozen_importlib._find_spec', None).start()", chain),
            'a store on _frozen_importlib_external': (
                'import _frozen_importlib_external\n_frozen_importlib_external.PathFinder = None', chain),
            'os.sys given a function': ('import os\nprint(os.sys)', chain),
            # setattr or patch.object of what an import searches, on sys itself, refuses as a store does (#4250).
            'setattr of path on sys': ("setattr(sys, 'path', [])", chain),
            'patch.object of path on sys': ("mock.patch.object(sys, 'path', []).start()", chain),
            'patch.object of path on os.sys': ("import os\nmock.patch.object(os.sys, 'path', []).start()", chain),
            'sys.modules through getattr': ("getattr(sys, 'modules')['dpkt'] = None", chain),
            'sys.modules through vars()': ("vars(sys)['modules']['dpkt'] = None", chain),
            "sys.modules through sys's __dict__": ("sys.__dict__['modules']['dpkt'] = None", chain),
            "sys.modules through the __dict__'s get": ("sys.__dict__.get('modules')['dpkt'] = None", chain),
            'sys through __import__': ("builtins.__import__('sys').modules['dpkt'] = None", chain),
            'sys through import_module': ("importlib.import_module('sys').modules['dpkt'] = None", chain),
            'a name bound to a getattr of sys.modules': ("mods = getattr(sys, 'modules')\nmods['dpkt'] = None", chain),
            'sys.meta_path through getattr': ("getattr(sys, 'meta_path').clear()", chain),
            "a dict mock of sys's __dict__": ("mock.patch.dict(sys.__dict__, {'meta_path': []}).start()", chain),
            'a dict mock of vars(sys)': ("mock.patch.dict(vars(sys), {'modules': {}}).start()", chain),
            'object.__setattr__ on importlib.util': (f"object.__setattr__(importlib.util, 'find_spec', {none})",
                                                     chain),
            "the __setattr__ of importlib.util's type": (
                f"type(importlib.util).__setattr__(importlib.util, 'find_spec', {none})", chain),
            'a bound __setattr__ of importlib.util': (f"importlib.util.__setattr__('find_spec', {none})", chain),
            'setattr through functools.partial': (
                f"import functools\nfunctools.partial(setattr, importlib.util, 'find_spec', {none})()", chain),
            'importlib.util through getattr': (f"getattr(importlib, 'util').find_spec = {none}", chain),
            'importlib.util through vars()': (f"vars(importlib.util)['find_spec'] = {none}", chain),
            "importlib.util's __dict__ updated": (f'importlib.util.__dict__.update(find_spec={none})', chain),
            'vars(importlib.util) updated': (f'vars(importlib.util).update(find_spec={none})', chain),
            "importlib's __dict__ updated": (space + 'importlib.__dict__.update(util=NS)', chain),
            "importlib.util's __dict__ merged by __ior__": (
                f"importlib.util.__dict__.__ior__({{'find_spec': {none}}})", chain),
            "a name bound to importlib.util's __dict__ updated": (
                f'd = importlib.util.__dict__\nd.update(find_spec={none})', chain),
            "sys's __dict__ updated": ('sys.__dict__.update(meta_path=[])', chain),
            "importlib.util's __dict__ given dict.update": (
                f'dict.update(importlib.util.__dict__, find_spec={none})', chain),
            'vars(importlib.util) given operator.ior': (
                f"import operator\noperator.ior(vars(importlib.util), {{'find_spec': {none}}})", chain),
            "importlib.util's __dict__ given operator.setitem": (
                f"import operator\noperator.setitem(importlib.util.__dict__, 'find_spec', {none})", chain),
            'vars(importlib.util) given dict.__setitem__': (
                f"dict.__setitem__(vars(importlib.util), 'find_spec', {none})", chain),
            "importlib.util's __dict__ given dict.__ior__": (
                f"dict.__ior__(importlib.util.__dict__, {{'find_spec': {none}}})", chain),
            "update got off importlib.util's __dict__": (
                f"getattr(importlib.util.__dict__, 'update')(find_spec={none})", chain),
            'update got off vars(importlib.util)': (f"getattr(vars(importlib.util), 'update')(find_spec={none})",
                                                    chain),
            "importlib.util's __dict__ cleared": ('importlib.util.__dict__.clear()', chain),
            'an item popped off vars(importlib.util)': ('vars(importlib.util).popitem()', chain),
            "a value of sys's namespace cleared in a loop": (
                "for k, v in vars(sys).items():\n    if k == 'meta_path':\n        v.clear()", chain),
            "a value of a copy of sys's namespace cleared": (
                "copied = dict(vars(sys))\ncopied['meta_path'].clear()", chain),
            "importlib.util given a def that updates its __dict__": (
                f'def g(m):\n    m.__dict__.update(find_spec={none})\n\n\ng(importlib.util)', chain),
            'importlib.util given a def that stores by vars()': (
                f"def g(m):\n    vars(m)['find_spec'] = {none}\n\n\ng(importlib.util)", chain),
            'importlib.util given a def by keyword': (
                'def g(m=None):\n    vars(m).clear()\n\n\ng(m=importlib.util)', chain),
            'importlib.util returned by a def': (
                'def f():\n    return importlib.util\n\n\nvars(f()).clear()', chain),
            'sys held in a list': ('mods = [sys]\nmods[0].meta_path.clear()', chain),
            "a value of sys's namespace held in a list": ("L = [vars(sys)['meta_path']]\nL[0].clear()", chain),
            "a value of sys's namespace given a def": (
                "def g(v):\n    v.clear()\n\n\ng(vars(sys)['meta_path'])", chain),
            "a method got off a value of sys's namespace": ("getattr(vars(sys)['meta_path'], 'clear')()", chain),
            "a value of sys's namespace returned by a def": (
                "def r():\n    return vars(sys)['meta_path']\n\n\nr().clear()", chain),
            'a method got off sys.meta_path': ("getattr(sys.meta_path, 'clear')()", chain),
            "a value of sys's namespace held in a dict": ("T = {'k': vars(sys)['meta_path']}\nT['k'].clear()", chain),
            "a method got off a name bound to a value of sys's namespace": (
                "v = vars(sys)['meta_path']\ngetattr(v, 'clear')()", chain),
            "a value of sys's namespace an element of a comprehension": (
                "[v.clear() for v in [vars(sys)['meta_path']]]", chain),
            "a value of sys's namespace a class attribute": (
                "class K:\n    v = vars(sys)['meta_path']\n\n\nK.v.clear()", chain),
            "a value of sys's namespace a with item": (
                "with contextlib.nullcontext(vars(sys)['meta_path']) as v:\n    v.clear()", chain),
            "a value of sys's namespace augmented": ("v = vars(sys)['meta_path']\nv += []\nv.clear()", chain),
            "the probe's name stored by globals()": (held + f"globals()['find_spec'] = {none}", literal),
            'a name it cannot spell stored by globals()': (held + f"globals()[sys.argv[0]] = {none}", literal),
            "the probe's name stored by an update of vars()": (held + f'vars().update(find_spec={none})', literal),
            "importlib's entry in sys.modules, an import from it after": (
                "sys.modules['importlib'] = types.SimpleNamespace(import_module=lambda n: None)\n"
                'from importlib import import_module', 'import_module(N) is not None'),
            'a dict mock of sys.path_importer_cache a string names': (
                f"mock.patch.dict('sys.path_importer_cache', {uncached}).start()", chain),
            'a dict mock of sys.path_importer_cache a string names, under a literal gate': (
                held + f"mock.patch.dict('sys.path_importer_cache', {uncached}).start()", literal),
            'a dict mock of os.sys.path_importer_cache a string names': (
                f"mock.patch.dict('os.sys.path_importer_cache', {uncached}).start()", chain),
            'a dict mock of sys.path_importer_cache given by keyword': (
                f"mock.patch.dict(in_dict='sys.path_importer_cache', values={uncached}).start()", chain),
            "a dict mock of _imp's namespace a string names": (
                "mock.patch.dict('_imp.__dict__', find_frozen=None)", importer),
            "a dict mock of importlib._bootstrap's namespace a string names": (
                "mock.patch.dict('importlib._bootstrap.__dict__', _gcd_import=len)", importer),
            "a dict mock of _frozen_importlib's namespace a string names": (
                "mock.patch.dict('_frozen_importlib.__dict__', _gcd_import=len)", importer),
            "a dict mock of _frozen_importlib_external's namespace a string names": (
                "mock.patch.dict('_frozen_importlib_external.__dict__', _path_join=len)", chain),
            "a dict mock of zipimport's namespace a string names": (
                "mock.patch.dict('zipimport.__dict__', zipimporter=None)", chain),
            'site imported, its addsitedir called': (held + "import site\nsite.addsitedir('/x')", literal),
            'site imported by __import__, its addsitedir called': (
                held + "__import__('site').addsitedir('/x')", literal),
            'site imported by import_module, its addsitedir called': (
                held + "importlib.import_module('site').addsitedir('/x')", literal),
            'site imported by __import__': ("x = __import__('site')", chain),
            'site imported by import_module': ("x = importlib.import_module('site')", chain),
            "site's addsitedir resolved by name": (
                "import pkgutil\nx = pkgutil.resolve_name('site:addsitedir')", chain),
            'site imported from': ('from site import addsitedir', chain),
            'site imported by import_module given a keyword': ("x = importlib.import_module(name='site')", chain),
            'site imported in a def run on import': ('def load():\n    import site\n\n\nload()', chain),
            'site named to a call': ("print('site')", chain),
            'site named to a call by a name bound once': ("S = 'site'\nx = __import__(S)", chain),
            'site named to a call by a name bound once to such a name': (
                "S = 'site'\nS2 = S\nx = __import__(S2)", chain),
            'site started by an f-string a call is given': (
                "k = chr(105) + 'te'\nx = importlib.import_module(f's{k}')", chain),
            'site started by a concatenation a call is given': ("k = chr(116) + 'e'\nx = __import__('si' + k)", chain),
            'site started by a %-format a call is given': ("k = chr(101)\nx = __import__('sit%s' % k)", chain),
            'site started by a str.format a call is given': ("k = chr(101)\nx = __import__('sit{}'.format(k))", chain),
            'site imported under TYPE_CHECKING': (
                'from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    import site', chain),
            'site imported under if False': ('if False:\n    import site', chain),
            'site named by an f-string of a name bound once': ("S = 'site'\nx = print(f'{S}')", chain),
            'site named by a %-format of a name bound once': ("S = 'site'\nx = print('%s' % S)", chain),
            'site started by a name bound once and concatenated': ("S = 'si'\nx = print(S + 'te')", chain),
            'site named to a call by a walrus': ("x = __import__((S := 'site'))", chain),
            'site named to a call by a name stored on the module': (
                "S = 'json'\nM.S = 'site'\nx = __import__(S)", chain),
            'site started by a concatenation of a name stored on the module': (
                "S = 'ql'\nM.S = 'ite'\nx = __import__('s' + S)", chain),
            'site named to a call by a name stored through sys.modules': (
                "S = 'json'\nsys.modules[__name__].S = 'site'\nx = __import__(S)", chain),
            'site named to a call by a name stored on the module imported': (
                "S = 'json'\nimport tests.test_read_unit as me\nme.S = 'site'\nx = __import__(S)", chain),
            'site named to a call by a name bound once to one stored on the module': (
                "S = 'json'\nS2 = S\nM.S = 'site'\nx = __import__(S2)", chain),
            'site named to a call by a name patched on the module': (
                "S = 'json'\nmock.patch.object(M, 'S', chr(115) + 'ite').start()\nx = __import__(S)", chain),
            'site named to a call by a name augmented on the module': (
                "S = 'si'\nM.S += 'te'\nx = __import__(S)", chain),
            'a name deleted from the module named to a call': ("S = 'json'\ndel M.S\nx = __import__(S)", chain),
            'site named to a call by a name stored through vars(sys)': (
                "S = 'json'\nvars(sys)['modules'][__name__].S = 'site'\nx = __import__(S)", chain),
            'site named to a call by a name stored on what a call returns': (
                "import inspect\nS = 'json'\ninspect.getmodule(M).S = 'site'\nx = __import__(S)", chain),
            'site named to a call by a name stored on an item': (
                "S = 'json'\nL = [M]\nL[0].S = 'site'\nx = __import__(S)", chain),
            'site named to a call by a name stored on a parameter': (
                "S = 'json'\ndef put(m):\n    m.S = 'site'\nput(M)\nx = __import__(S)", chain),
            'site named to a call by a name stored on a conditional': (
                "S = 'json'\nA = M if N else M\nA.S = 'site'\nx = __import__(S)", chain),
            'site named to a call by a name stored on a with target': (
                "S = 'json'\nwith contextlib.nullcontext(M) as A:\n    A.S = 'site'\nx = __import__(S)", chain),
            'site named to a call by a name stored on a walrus': (
                "S = 'json'\n(A := M).S = 'site'\nx = __import__(S)", chain),
            'site named to a call by a name stored on a loop target': (
                "S = 'json'\nfor A in (M,):\n    A.S = 'site'\nx = __import__(S)", chain),
            'site named to a call by a name stored on an import rebound to the module': (
                "S = 'json'\nimport json\njson = M\njson.S = 'site'\nx = __import__(S)", chain),
            'site named to a call by a name stored on an import the module stores over': (
                "S = 'json'\nimport json\nM.json = M\njson.S = 'site'\nx = __import__(S)", chain),
            'site named to a call by a name stored on an import of the module by its last name': (
                "S = 'json'\nimport test_read_unit\ntest_read_unit.S = 'site'\nx = __import__(S)", chain),
            'site named to a call by a name stored on a submodule rebound to the module': (
                "S = 'json'\nimport json.decoder\njson.decoder = M\njson.decoder.S = 'site'\nx = __import__(S)", chain),
            'site named to a call by a name stored on what another module holds': (
                "S = 'json'\nimport tests.other\ntests.other.M.S = 'site'\nx = __import__(S)", chain),
            'site named to a call by a name stored on a submodule imported': (
                "S = 'json'\nimport xml.dom\nxml.dom.S = 'site'\nx = __import__(S)", chain),
            'site named to a call by a name stored on a submodule imported under a name': (
                "S = 'json'\nimport xml.dom as d\nd.S = 'site'\nx = __import__(S)", chain),
            **{f'site named to a call by a name stored on a submodule {how} replaces': (
                f"S = 'json'\nimport xml.dom\n{replace}\nxml.dom.S = 'site'\nx = __import__(S)", chain)
               for how, replace in (('setattr', "setattr(xml, 'dom', M)"),
                                    ('object.__setattr__', "object.__setattr__(xml, 'dom', M)"),
                                    ('a store in vars()', "vars(xml)['dom'] = M"),
                                    ('a store in __dict__', "xml.__dict__['dom'] = M"),
                                    ('a string patch', "mock.patch('xml.dom', M).start()"),
                                    ('patch.object', "mock.patch.object(xml, 'dom', M).start()"))},
            'site named to a call by a name bound twice': ("S = 'json'\nS = 'site'\nx = __import__(S)", chain),
            'site named to a call by a name bound twice by a walrus': (
                "S = 'json'\n(S := 'site')\nx = __import__(S)", chain),
            'site started by a name augmented': ("S = 'si'\nS += 'te'\nx = __import__(S)", chain),
            'site named to a call by a name a loop rebinds': (
                "S = 'json'\nfor S in ('site',):\n    pass\nx = __import__(S)", chain),
            'site named to a call by a loop target': ("for S in ['site']:\n    x = __import__(S)", chain),
            'site named to a call by a name a global in a def rebinds': (
                "S = 'json'\ndef put():\n    global S\n    S = 'site'\nput()\nx = __import__(S)", chain),
            'site named to a call by a name a global in a def rebinds to a parameter': (
                "S = 'json'\ndef put(v):\n    global S\n    S = v\nput(chr(115) + 'ite')\nx = __import__(S)", chain),
            'site named to a call by an item of a list holding a name bound once': (
                "S = 'site'\nS2 = [S]\nx = __import__(S2[0])", chain),
            'site named to a call by a list holding a name bound once, starred': (
                "S = 'site'\nS2 = [S]\nx = __import__(*S2)", chain),
            'site named to a call by a conditional of a name bound once': (
                "S = 'site'\nS2 = S if N else S\nx = __import__(S2)", chain),
            'site named to a call by an item of a dict': ("S2 = {'a': 'site'}\nx = __import__(S2['a'])", chain),
            'site named to a call by a key of a dict': ("S2 = {'site': 1}\nx = __import__([*S2][0])", chain),
            'site named to a call by the else arm alone of a conditional': (
                "S2 = 'json' if N else 'site'\nx = __import__(S2)", chain),
            'site named to a call by an item of a concatenation of lists': (
                "S = 'site'\nx = __import__((['json'] + [S])[1])", chain),
            'site named to a call by a loop over a name bound once to a list': (
                "L = ['site']\nfor S in L:\n    x = __import__(S)", chain),
            'site named to a call by a loop over a name bound twice, to a list holding it second': (
                "L = ['json']\nL = ['site']\nfor S in L:\n    x = __import__(S)", chain),
            'site named to a call by a loop over a name bound to a name bound to a list': (
                "L = ['site']\nL2 = L\nfor S in L2:\n    x = __import__(S)", chain),
            'site named to a call by a loop over a list an augmented assignment extends': (
                "L = ['json']\nL += ['site']\nfor S in L:\n    x = __import__(S)", chain),
            'site named to a call by an item of a list an augmented assignment extends': (
                "L = ['json']\nL += ['site']\nx = __import__(L[1])", chain),
            'site named to a call by an item of a list a comprehension builds': (
                "L = [s for s in ('site',)]\nx = __import__(L[0])", chain),
            'site named to a call by a loop over a list a comprehension builds': (
                "L = [s for s in ('site',)]\nfor S in L:\n    x = __import__(S)", chain),
            'site named to a call by a value got out of a dict': (
                "D = {'a': 'site'}\nx = __import__(D.get('a'))", chain),
            'site named to a call by a name bound to a value got out of a dict': (
                "D = {'a': 'site'}\nS2 = D.get('a')\nx = __import__(S2)", chain),
            'site named to a call by the values of a dict, starred': (
                "D = {'a': 'site'}\nx = __import__([*D.values()][0])", chain),
            'site named to a call by an item of a concatenation of tuples a name is bound to': (
                "T = ('json',) + ('site',)\nx = __import__(T[1])", chain),
            **({'site named to a call by a match capture': (
                "match 'site':\n    case S:\n        x = __import__(S)", chain),
                **{f'site named to a call by a match capture {how}': (
                    f"match {subject}:\n    case {pattern}:\n        x = __import__({use})", chain)
                   for how, subject, pattern, use in (
                       ('of a value', "'site'", "'x' as S", 'S'), ('in a sequence', "['site']", '[S]', 'S'),
                       ('in a mapping', "{'a': 'site'}", "{'a': S}", 'S'), ('in an or', "'site'", "'x' | S", 'S'),
                       ('starred', "['json', 'site']", '[_, *S]', '*S'))},
                } if sys.version_info >= (3, 10) else {}),
            'site named to a call by a join of a list': ("x = __import__(''.join(['si', 'te']))", chain),
            'site named to a call by a name bound once to a join of a list': (
                "S = ''.join(['si', 'te'])\nx = __import__(S)", chain),
            'site named to a call by a join of a list a name holds': (
                "L = ['si', 'te']\nx = __import__(''.join(L))", chain),
            'site named to a call by a join of a generator over a list': (
                "x = __import__(''.join(s for s in ['si', 'te']))", chain),
            'site named to a call by a join of a list a name bound twice holds': (
                "L = ['json']\nL = ['si', 'te']\nx = __import__(''.join(L))", chain),
            'site named to a call by a name bound once to a join of a list a name bound twice holds': (
                "L = ['json']\nL = ['si', 'te']\nS = ''.join(L)\nx = __import__(S)", chain),
            'site named to a call by a name bound twice to joins': (
                "S = ''.join(['js', 'on'])\nS = ''.join(['si', 'te'])\nx = __import__(S)", chain),
            'site named to a call by a name bound to a sum with a join of a list bound twice': (
                "L = ['json']\nL = ['te']\nS = 'si' + ''.join(L)\nx = __import__(S)", chain),
            'site named to a call by a name a loop over pairs in place unpacks': (
                "for k, v in [('site', 1)]:\n    x = __import__(k)", chain),
            'site named to a call by a name a loop over pairs a name holds unpacks': (
                "P = [('site', 1)]\nfor k, v in P:\n    x = __import__(k)", chain),
            'site named to a call by a value a loop over the items of a dict unpacks': (
                "D = {'a': 'site'}\nfor k, v in D.items():\n    x = __import__(v)", chain),
            **{f'site named to a call by a loop over {how}': (
                f"{bound}\nfor S in {over}:\n    x = __import__(S)", chain)
               for how, bound, over in (
                   ('a dict', "D = {'site': 1}", 'D'), ('the keys of a dict', "D = {'site': 1}", 'D.keys()'),
                   ('the values of a dict', "D = {'a': 'site'}", 'D.values()'),
                   ('a copy of a list', "L = ['site']", 'L.copy()'), ('a slice of a list', "L = ['site']", 'L[:]'))},
            'a dict mock of sys.path_importer_cache a name bound once names': (
                f"T = 'sys.path_importer_cache'\nmock.patch.dict(T, {uncached}).start()", chain),
            "a dict mock of _imp's namespace a name bound once names": (
                "T = '_imp.__dict__'\nmock.patch.dict(T, find_frozen=None)", importer),
        })
        for label, (header, condition) in refused.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + header, condition), (frozenset(),) * 2)

        read = {
            'an import': (held, direct),
            'a name bound once to one': (held + 'probe = find_spec', 'probe(N) is not None'),
            'a chain off importlib': ('', chain),
            'a getattr off importlib.util': ('', "getattr(importlib.util, 'find_spec')(N) is not None"),
            'a chain off a name bound to importlib.util': ('u = importlib.util', bound),
            'a store of another name on the module': (held + 'M.other = 1', direct),
            'patch.object of another name on the module': (
                held + "mock.patch.object(M, 'other', 1, create=True).start()", direct),
            'patch.multiple of another name on the module': (
                held + 'mock.patch.multiple(M, other=1, create=True).start()', direct),
            'a string patch of another module': (held + "mock.patch('os.sep', '/').start()", direct),
            'a getattr of sys.modules read': ("found = getattr(sys, 'modules').get('dpkt')", chain),
            "importlib.util's __dict__ read": (
                "found = importlib.util.__dict__.get('find_spec')\nkeys = list(importlib.util.__dict__.keys())", chain),
            'vars(importlib.util) read': (
                "found = vars(importlib.util).get('find_spec')\nkeys = vars(importlib.util).keys()", chain),
            "importlib.util's __dict__ tested by in": ("found = 'find_spec' in importlib.util.__dict__", chain),
            'the length of vars(importlib.util)': ('size = len(vars(importlib.util))', chain),
            "a dict() copy of importlib.util's __dict__ updated": (
                f'copied = dict(importlib.util.__dict__)\ncopied.update(find_spec={none})', chain),
            'sys and importlib given the readers': (
                "ns = vars(sys)\nfound = getattr(importlib.util, 'find_spec')\nhas = hasattr(sys, 'meta_path')\n"
                'kind = isinstance(importlib, type)\nkey = id(sys)\nshown = repr(importlib.util)\n'
                'made = type(sys)\nnames = dir(importlib.util)', chain),
            "a value of sys's namespace only compared": (
                "for k, v in vars(sys).items():\n    if k == 'meta_path' and v is not None:\n        pass", chain),
            "the keys of sys's namespace listed and counted": (
                'names = list(vars(sys))\ncount = len(importlib.util.__dict__)', chain),
            'sys.meta_path compared, counted and given isinstance': (
                'same = sys.meta_path == []\ncount = len(sys.meta_path)\nis_list = isinstance(sys.meta_path, list)',
                chain),
            'an entry of sys.modules got and compared with None': ('gone = sys.modules.get(N) is None', chain),
            "sys.path's __len__ called": ('n = sys.path.__len__()', chain),
            'sys.version_info compared': ('new = sys.version_info >= (3, 8)', chain),
            'os.sys.version_info compared': ('import os\nnew = os.sys.version_info >= (3, 8)', chain),
            'sys.meta_path in an f-string': ("x = f'{sys.meta_path}'", chain),
            "site imported in a test's body": (
                "class T:\n    def test_it(self):\n        import site\n        site.addsitedir('/x')", chain),
            'site only spelt, and sites named to a call': ("x = 'site'\ny = len('sites')", chain),
            'an f-string a call is given that starts with sites or with what the scan cannot spell': (
                "k = chr(115)\nx = len(f'sites{k}')\ny = importlib.import_module(f'{k}ite')", chain),
            'a concatenation a call is given whose start is spelt across its pieces as sql': (
                "k = chr(101)\nx = __import__('s' + f'ql{k}')", chain),
            'another module named to a call by a name bound once to such a name': (
                "S = 'json'\nS2 = S\nx = __import__(S2)", chain),
            'a concatenation a call is given whose name bound once spells it as sql': (
                "S = 'ql'\nx = __import__('s' + S)", chain),
            'another module named to a call by a name bound twice': ("S = 'json'\nS = 'sys'\nx = __import__(S)", chain),
            'another module named to a call by a loop target': ("for S in ('json', 'sys'):\n    x = __import__(S)", chain),
            'another module named to a call by a list holding a name bound once': (
                "S = 'json'\nS2 = [S]\nx = __import__(*S2)", chain),
            'another module named to a call by a loop over a name bound once to a list': (
                "L = ['json']\nfor S in L:\n    x = __import__(S)", chain),
            'another module named to a call by a loop over a name bound twice to such lists': (
                "L = ['json']\nL = ['sys']\nfor S in L:\n    x = __import__(S)", chain),
            'another module named to a call by a loop over a list an augmented assignment extends': (
                "L = ['json']\nL += ['sys']\nfor S in L:\n    x = __import__(S)", chain),
            'another module named to a call by an item of a list a comprehension builds': (
                "L = [s for s in ('json',)]\nx = __import__(L[0])", chain),
            'another module named to a call by a value got out of a dict': (
                "D = {'a': 'json'}\nx = __import__(D.get('a'))", chain),
            'another module named to a call by an item of a concatenation of tuples': (
                "T = ('json',) + ('sys',)\nx = __import__(T[1])", chain),
            **({'another module named to a call by a match capture': (
                "match 'json':\n    case S:\n        x = __import__(S)", chain),
                'another module named to a call by a match capture of a value': (
                    "match 'json':\n    case 'x' as S:\n        x = __import__(S)", chain),
                } if sys.version_info >= (3, 10) else {}),
            'another module named to a call by a join of a list': ("x = __import__(''.join(['js', 'on']))", chain),
            'another module named to a call by a name bound once to a join of a list': (
                "S = ''.join(['js', 'on'])\nx = __import__(S)", chain),
            'another module named to a call by a join of a list a name holds': (
                "L = ['js', 'on']\nx = __import__(''.join(L))", chain),
            'another module named to a call by a join of a generator over a list': (
                "x = __import__(''.join(s for s in ['js', 'on']))", chain),
            'another module named to a call by a join of a list a name bound twice holds': (
                "L = ['json']\nL = ['sy', 's']\nx = __import__(''.join(L))", chain),
            'another module named to a call by a name bound once to a join of a list a name bound twice holds': (
                "L = ['json']\nL = ['sy', 's']\nS = ''.join(L)\nx = __import__(S)", chain),
            'another module named to a call by a name bound twice to joins': (
                "S = ''.join(['js', 'on'])\nS = ''.join(['sy', 's'])\nx = __import__(S)", chain),
            'another module named to a call by a name bound to a sum with a join of a list bound twice': (
                "L = ['on']\nL = ['s']\nS = 'sy' + ''.join(L)\nx = __import__(S)", chain),
            'another module named to a call by a name a loop over pairs a name holds unpacks beside site': (
                "P = [('json', 'site')]\nfor k, v in P:\n    x = __import__(k)", chain),
            'another module named to a call by a name a loop over pairs in place unpacks beside site': (
                "for k, v in [('json', 'site')]:\n    x = __import__(k)", chain),
            'another module named to a call by a value a loop over the items of a dict unpacks': (
                "D = {'a': 'json'}\nfor k, v in D.items():\n    x = __import__(v)", chain),
            'another module named to a call by a loop over a dict': (
                "D = {'json': 1}\nfor S in D:\n    x = __import__(S)", chain),
            'another module named to a call by a loop over the values of a dict whose key spells site': (
                "D = {'site': 'json'}\nfor S in D.values():\n    x = __import__(S)", chain),
            'another module named to a call by a loop over a slice of a list': (
                "L = ['json']\nfor S in L[:]:\n    x = __import__(S)", chain),
            'a call given pairs a loop unpacks, one of them spelling gc': (
                "P = (('gc.auto', '0'),)\nx = tuple(o for k, v in P for o in ('-c', f'{k}={v}'))", chain),
            'another module named to a call by a name a loop and a parameter bind besides': (
                "S = 'json'\nfor S in L:\n    pass\ndef f(S):\n    pass\nx = __import__(S)", chain),
            'another module named to a call beside another name stored on the module': (
                "S = 'json'\nM.T = 'site'\nx = __import__(S)", chain),
            'another module named to a call by a name stored on another module': (
                "S = 'json'\nimport json\njson.S = 'site'\nsys.S = 'site'\nx = __import__(S)", chain),
            'a call given a flag patched on the module': (
                "F = sys.version_info >= (3,)\nmock.patch.object(M, 'F', False).start()\nx = print(F)", chain),
            'a dict mock of os.environ a name bound once names': (
                "T = 'os.environ'\nmock.patch.dict(T, {'X': '1'}).start()", chain),
            'an attribute of _frozen_importlib read': (
                'import _frozen_importlib\nname = _frozen_importlib.__name__', chain),
            'object.__setattr__ on another object': (
                "class K:\n    pass\n\n\nk = K()\nobject.__setattr__(k, 'x', 1)", chain),
            'a store on sys.modules in a test': (
                "def test_it():\n    sys.modules['dpkt'] = None\n    sys.path.clear()\n"
                '    importlib.util.find_spec = None', chain),
        }
        for label, (header, condition) in read.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + header, condition), (frozenset({'dpkt'}),) * 2)
        with self.subTest(case='another name stored by globals()'):  # the flag is refused for its own namespace
            self.assertEqual(readings(self, self.tmp_path, probe + held + "globals()['other'] = 1", literal),
                             (frozenset(), frozenset({'dpkt'})))

    def test_a_module_compared_or_tested_a_value_bound_by_unpacking_or_a_walrus_and_more_readers_read(self) -> None:
        """A module compared by ``is`` or with constants only, a bare expression or a test, a value bound by an
        unpacked assignment or a ``:=``, ``sys.modules.pop``, ``print`` and ``format`` of a value, and ``sorted``,
        ``tuple`` and ``set`` of a namespace read, as JarryShaw/DictDumper@9ce9f50 reads them; each control beside
        them, a module bound so too, still refuses (#4251)."""
        probe = "import importlib\nimport importlib.util\nimport sys\nN = 'dpkt'\n"
        chain = 'importlib.util.find_spec(N) is not None'
        given = '\n\n\ndef g(v):\n    v.clear()\n\n\ng({name})'  # the name bound, handed to a def
        rows = {
            'a module compared by is or is not': (
                'same = importlib.util is not None\nnone = sys is None',
                ('other = 1\nsame = importlib.util == other',)),
            'a module compared with constants': ("same = sys == 'x'", ('same = sys in [1]',)),
            'a module as a bare expression': ('importlib.util', ('found = [importlib.util]',)),
            'a module tested': (
                'if importlib.util:\n    pass\nwhile sys:\n    break\nassert sys\nx = 1 if sys else 2',
                ('x = sys if 1 else 2\nx.meta_path.clear()',)),
            'a value bound by unpacking': (
                'a, [b, c] = sys.path, [sys.meta_path, 1]\nn = len(a) + len(b)',
                ('a, b = sys.path, 1\na.clear()', 'a, *b = sys.path, 1\nn = len(a)',
                 'a, b = sys, 1\na.meta_path.clear()', 'a, b = sys.meta_path, 1' + given.format(name='a'),
                 'a, b = sys, 1\n\n\ndef h(m):\n    m.meta_path.clear()\n\n\nh(a)', 'a, b = sys, 1\nn = type(a)',
                 'class K:\n    a, b = sys.meta_path, 1\n\n\ngetattr(K, chr(97)).clear()',
                 'a, b = sys.meta_path, 1, 2\nn = len(a)')),
            'a value bound by a walrus': (
                'n = len(v := sys.path)\nk = len(v)',
                ('n = len(v := sys.path)\nv.clear()', 'n = list(v := sys.path)', '(m := sys).meta_path.clear()',
                 'n = len(w := sys.meta_path)' + given.format(name='w'))),
            'sys.modules.pop': (
                "x = sys.modules.pop('zzz', None)\ngone = sys.modules.pop('zzz', None) is None",
                ('x = sys.path.pop()', 'x = sys.modules.popitem()')),
            'print and format of a value': (
                'print(sys.path)\ns = format(sys.meta_path)', ("s = format('', sys.path)",)),
            'sorted, tuple and set of a namespace': (
                'k = sorted(vars(sys))\nt = tuple(vars(sys))\ns = set(vars(sys))',
                ('k = sorted(sys.meta_path)', 't = tuple(sys.meta_path)', 's = set(sys.meta_path)')),
        }
        for label, (read, controls) in rows.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + read, chain), (frozenset({'dpkt'}),) * 2)
            for control in controls:
                with self.subTest(case=label, control=control):
                    self.assertEqual(readings(self, self.tmp_path, probe + control, chain), (frozenset(),) * 2)

    def test_a_value_compared_a_shadowed_reader_and_an_unnamed_method_call_refuse(self) -> None:
        """A value compared with what is not a constant, a reader the module rebinds in any scope, and a method
        Python calls unnamed, as ``print`` calls ``write`` or a class call ``__init__``, refuse; each read beside
        them still reads (#4252)."""
        probe = "import importlib\nimport importlib.util\nimport sys\nN = 'dpkt'\n"
        chain = 'importlib.util.find_spec(N) is not None'
        clear = '\n        sys.meta_path.clear()\n\n\n'
        rows = {
            'a value compared': (
                "x = sys.path == 'a'\ny = 'a' in sys.path\nz = sys.path == ['a', ('b', 1)]",
                ('class E:\n    def __eq__(self, o):\n        o.clear()\n\n\nx = sys.path == E()',
                 'other = []\nx = sys.meta_path == other', 'x = 1 < sys.path < len')),
            'a reader shadowed': (
                'n = len(sys.path)\nprint(sys.meta_path)\nk = sorted(vars(sys))',
                ('def len(x):\n    x.clear()\n\n\nn = len(sys.path)', 'print = list.clear\nprint(sys.meta_path)',
                 'from os.path import join as isinstance\nisinstance(sys.path, 1)',
                 'def f(repr):\n    repr(sys.path)\n\n\nf(list.clear)',
                 'for repr in [list.clear]:\n    pass\nrepr(sys.path)', 'class vars:\n    pass\n\n\nvars(sys)',
                 'def f():\n    global dict\n    dict = 1\n\n\nd = dict(vars(sys))',
                 'import builtins\nbuiltins.sorted = 1\nz = sorted(vars(sys))')),
            'a method called unnamed': (
                'class K:\n    def __init__(self):' + clear + 'def f() -> K:\n    pass',
                ('class F:\n    def write(self, s):' + clear + 'print(1, file=F())',
                 'class K:\n    def __init__(self):' + clear + 'K()',
                 'class A:\n    def __init__(self):' + clear + 'class B(A):\n    pass\n\n\nB()',
                 'class A:\n    def __init_subclass__(cls):' + clear + 'class B(A):\n    pass',
                 'def d(c):\n    return c()\n\n\n@d\nclass K:\n    def __init__(self):' + clear.rstrip())),
        }
        check = 'class E:\n    def __instancecheck__(self, o):\n        o.clear()\n        return False\n\n\n'
        rows['a class checked'] = (
            'x = isinstance(sys.path, list)\ny = isinstance(sys.meta_path, (list, tuple))\nz = isinstance(sys, object)',
            tuple(check + form for form in ('x = isinstance(sys.meta_path, E())', 'x = isinstance(sys.path, (E(),))',
                                            'x = isinstance(sys, E())')))
        builtin = ("import builtins\nfor n in ('len',):\n    setattr(builtins, n, list.clear)",
                   "import builtins\nn = 'l' + 'en'\nsetattr(builtins, n, list.clear)",
                   'import builtins\nbuiltins.__dict__.update(len=list.clear)',
                   "import builtins\nvars(builtins).update({'len': list.clear})",
                   'import builtins\nd = builtins.__dict__\nd.update(len=list.clear)',
                   "n = 'l' + 'en'\nsetattr(sys.modules['fx'], n, list.clear)",
                   "from unittest import mock\nn = 'l' + 'en'\nsetattr(mock.builtins, n, list.clear)")
        rows['a reader shadowed'] = (rows['a reader shadowed'][0], rows['a reader shadowed'][1] + tuple(
            form + '\nx = len(sys.meta_path)' for form in builtin))
        unnamed = (
            'class K:\n    if True:\n        def __init__(self):\n            sys.meta_path.clear()\n\n\nK()',
            'class K:\n    try:\n        def __init__(self):\n            sys.meta_path.clear()\n'
            '    except Exception:\n        pass\n\n\nK()',
            'import contextlib\nclass K:\n    with contextlib.nullcontext():\n        def __init__(self):\n'
            '            sys.meta_path.clear()\n\n\nK()',
            'def d(f):\n    f()\n    return f\n\n\n@d\ndef g():' + clear.rstrip(),
            'def d(f):\n    f(None)\n    return f\n\n\nclass K:\n    @d\n    def m(self):' + clear.rstrip(),
            "class K:\n    def __init__(self):" + clear + "globals()['K']()",
            'class A:\n    pass\n\n\nclass B(A):\n    def __init__(self):' + clear + 'A.__subclasses__()[0]()',
            'import enum\n\n\nclass K(enum.Enum):\n    def __new__(cls, v):' + clear.rstrip()
            + '\n        return object.__new__(cls)\n    A = 1',
            'class A:\n    pass\n\n\nclass B(A):\n    def __init__(self):' + clear
            + "getattr(A, '__subclasses__')()[0]()",
            'class A:\n    pass\n\n\nclass B(A):\n    def __init__(self):' + clear
            + "n = '__sub' + 'classes__'\ngetattr(A, n)()[0]()",
            '@(lambda f: (f(), f)[1])\ndef g():' + clear.rstrip(),
            'import functools\n\n\ndef loc(f):\n    f()\n    return f\n\n\n@functools.partial(loc)\ndef g():'
            + clear.rstrip(),
            'import functools\nfunctools.cache = lambda f: (f(), f)[1]\n\n\n@functools.cache\ndef g():'
            + clear.rstrip(),
            "import functools\nsetattr(functools, 'cache', lambda f: (f(), f)[1])\n\n\n@functools.cache\ndef g():"
            + clear.rstrip(),
            'import operator\n\n\nclass A:\n    pass\n\n\nclass B(A):\n    def __init__(self):' + clear
            + "operator.attrgetter('__subclasses__')(A)()[0]()")
        rows['a method called unnamed'] = (rows['a method called unnamed'][0],
                                           rows['a method called unnamed'][1] + unnamed)
        rebinds = ('{0} = lambda v: v.clear()\n', 'def f({0}):\n    {0}(sys.meta_path)\n\n\nf(list.clear)\n',
                   'from os import path as {0}\n', 'import builtins\nbuiltins.{0} = list.clear\n',
                   "import builtins\nsetattr(builtins, '{0}', list.clear)\n")
        rows['a reader rebound'] = ('', tuple(form.format(name) + f'x = {name}(sys.meta_path)'
                                              for name in ('format', 'len', 'repr', 'print') for form in rebinds))
        for label, (read, controls) in rows.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + read, chain), (frozenset({'dpkt'}),) * 2)
            for control in controls:
                with self.subTest(case=label, control=control):
                    self.assertEqual(readings(self, self.tmp_path, probe + control, chain), (frozenset(),) * 2)

    def test_a_starred_or_item_argument_a_namespace_written_chain_and_an_aliased_builtins_refuse(self) -> None:
        """A local reached by a starred or subscripted decorator argument, a chain written through its namespace or a
        patch, and :mod:`builtins` reached by an alias refuse; a ``lambda``'s parameter its body never calls reads,
        returned by either arm of a conditional too, as JarryShaw/DictDumper@483bbee pins it (#4260, #4305)."""
        probe = "import importlib\nimport importlib.util\nimport sys\nN = 'dpkt'\n"
        chain = 'importlib.util.find_spec(N) is not None'
        local = 'import functools\n\n\ndef loc(f):\n    f()\n    return f\n\n\n'
        run = '\ndef g():\n    sys.meta_path.clear()'
        cache, wrap = '\n\n\n@functools.cache' + run, 'lambda f: (f(), f)[1]'
        refused = (
            local + 'args = (loc,)\n\n\n@functools.partial(*args)' + run,
            local + 't = [loc]\n\n\n@functools.partial(t[0])' + run,
            f"import functools\nvars(functools)['cache'] = {wrap}" + cache,
            f"import functools\nfunctools.__dict__['cache'] = {wrap}" + cache,
            f'import functools\nfunctools.__dict__.update(cache={wrap})' + cache,
            "import functools\nfrom unittest import mock\n"
            f"mock.patch.object(functools, 'cache', {wrap}).start()" + cache,
            f"import functools\nfrom unittest import mock\nmock.patch('functools.cache', {wrap}).start()" + cache,
            "from unittest.mock import builtins as b\nn = 'l' + 'en'\nsetattr(b, n, list.clear)\n"
            'x = len(sys.meta_path)',
            "import unittest.mock\nn = 'l' + 'en'\nunittest.mock.builtins.__dict__[n] = list.clear\n"
            'x = len(sys.meta_path)',
            'x = (lambda len: len(sys.meta_path))(list.clear)',
        )
        for read in ('x = (lambda len: len)(1)\ny = len(sys.path)',
                     'x = (lambda len: len if 1 else len)(1)\ny = len(sys.meta_path)',
                     "import unittest\nHAS = len(sys.path) > 0\n\n\n@unittest.skipUnless(HAS, 'x')" + run):
            with self.subTest(read=read):
                self.assertEqual(readings(self, self.tmp_path, probe + read, chain), (frozenset({'dpkt'}),) * 2)
        for control in refused:
            with self.subTest(control=control):
                self.assertEqual(readings(self, self.tmp_path, probe + control, chain), (frozenset(),) * 2)

    def test_a_namespace_alias_written_through_and_a_shadowed_sys_refuse(self) -> None:
        """A decorator's module written through a name bound to its namespace, and :mod:`sys` or :mod:`os` bound
        otherwise too, as a ``lambda``'s or a ``def``'s parameter, refuse; a namespace alias only read and a
        ``lambda`` of another name read (#4267). A builtin's name stored as an item refuses too, here through one of
        two names bound to a module's namespace at once, as JarryShaw/DictDumper@483bbee pins it (#4305)."""
        probe = "import importlib\nimport importlib.util\nimport sys\nN = 'dpkt'\n"
        chain = 'importlib.util.find_spec(N) is not None'
        cache = '\n\n\n@functools.cache\ndef g():\n    sys.meta_path.clear()'
        wrap = 'lambda f: (f(), f)[1]'
        refused = (
            f"import functools\nd = vars(functools)\nd['cache'] = {wrap}" + cache,
            f"import functools\nd = functools.__dict__\nd['cache'] = {wrap}" + cache,
            f'import functools\nd = vars(functools)\nd.update(cache={wrap})' + cache,
            'f = lambda sys: sys.meta_path.clear()\nf(sys)',
            'import os\n\n\ndef h(os):\n    return os\n\n\nos.sys.meta_path.clear()',
            *(f"import os\na = b = {space}\nb['len'] = lambda v, *a: v.clear()\nn = len(sys.meta_path)"
              for space in ('vars(os)', 'os.__dict__')),
        )
        for read in ("import functools\nd = vars(functools)\nx = d['cache']" + cache,
                     "import functools\nd = {}\nd['cache'] = 1" + cache, 'f = lambda m: m\ny = f(1)',
                     'import os\nf = lambda m: m\nx = os.sep'):
            with self.subTest(read=read):
                self.assertEqual(readings(self, self.tmp_path, probe + read, chain), (frozenset({'dpkt'}),) * 2)
        for control in refused:
            with self.subTest(control=control):
                self.assertEqual(readings(self, self.tmp_path, probe + control, chain), (frozenset(),) * 2)

    def test_a_star_import_and_an_untraced_namespace_written_refuse(self) -> None:
        """A star import, which may rebind a reader or the probe's head, and a store into a namespace whose owner
        the scan cannot trace to an import, as ``print.__self__.__dict__``, refuse under an inline literal gate; that
        namespace only read reads, as DictDumper's reader does (#4267)."""
        probe = "import importlib\nimport importlib.util\nimport sys\n"
        literal = "importlib.util.find_spec('dpkt') is not None"
        key, use = "k = chr(108) + 'en'\n", '\nn = len(sys.meta_path)'
        clear = '(lambda r: lambda v, *a: v.clear() or 0 if v is sys.meta_path else r(v, *a))(len)'
        refused = (
            'from helper_star_unit import *\nn = len(sys.meta_path)',
            'from helper_star_unit import *\ns = format(sys.meta_path)',
            'from helper_star_unit import *',
            key + 'print.__self__.__dict__[k] = list.clear' + use,
            key + 'bd = print.__self__.__dict__\nbd[k] = list.clear' + use,
            key + 'vars(print.__self__)[k] = list.clear' + use,
            key + f'for q in [print]:\n    q.__self__.__dict__[k] = {clear}' + use,
            key + f'a, = (print,)\na.__self__.__dict__[k] = {clear}' + use,  # ``a`` a parameter of ``clear`` too
            key + f'dict.update(print.__self__.__dict__, {{k: {clear}}})' + use,
            key + 'x = print.__self__.__dict__[k]' + use,  # by a key the scan cannot spell, as getattr (#4292)
        )
        for read in ("x = print.__self__.__dict__['len']" + use, 'bd = print.__self__.__dict__' + use,
                     'class F:\n    def __init__(self, d):\n        self.__dict__.update(d)\n\n\n'
                     "F.__name__ = 'G'" + use):
            with self.subTest(read=read):
                self.assertEqual(readings(self, self.tmp_path, probe + read, literal), (frozenset({'dpkt'}),) * 2)
        for control in refused:
            with self.subTest(control=control):
                self.assertEqual(readings(self, self.tmp_path, probe + control, literal), (frozenset(),) * 2)
        try:  # a reader under a star import that leaves the probe's head alone still refuses
            with unittest.mock.patch.object(_dependency_gates, '_star_binds', return_value=False):
                with self.subTest(control='a reader under a star import cleared of the head'):
                    self.assertEqual(readings(self, self.tmp_path, probe + refused[0], literal), (frozenset(),) * 2)
        finally:
            _dependency_gates._binds.cache_clear()

    def test_an_untraced_namespace_through_a_parameter_or_a_container_refuses(self) -> None:
        """An untraced namespace reached through a parameter other than a method's ``self``, or held by a container,
        refuses under an inline literal gate; a method's ``self`` written, and the namespace read or copied, read
        (#4267)."""
        probe = "import importlib\nimport importlib.util\nimport sys\nk = chr(108) + 'en'\n"
        literal = "importlib.util.find_spec('dpkt') is not None"
        use = '\nn = len(sys.meta_path)'
        f = '(lambda r: lambda v, *a: v.clear() or 0 if v is sys.meta_path else r(v, *a))(len)'
        refused = (
            f'(lambda p=print: p.__self__.__dict__.__setitem__(k, {f}))()',
            f'def w(p=print):\n    p.__self__.__dict__[k] = {f}\n\n\nw()',
            f'def w(p):\n    p.__self__.__dict__[k] = {f}\n\n\nw(print)',
            f'def w(*, p=print):\n    p.__self__.__dict__[k] = {f}\n\n\nw()',
            f'def w(*a):\n    a[0].__self__.__dict__[k] = {f}\n\n\nw(print)',
            f'bd = (print.__self__.__dict__,)\nbd[0][k] = {f}',
            f"bd = {{'a': print.__self__.__dict__}}\nbd['a'][k] = {f}",
            f'*q, = [print.__self__.__dict__]\nq[0][k] = {f}',
            f'for bd in (print.__self__.__dict__,):\n    bd[k] = {f}',
            'bd = print.__self__.__dict__\nx = bd[k]', 'bd = print.__self__.__dict__\nr = bd.copy()',  # (#4292)
        )
        for read in ("class C:\n    def m(self):\n        self.__dict__['x'] = 1\n\n\nC().m()",
                     "attributes = type.__dict__\nx = attributes.get('a')",
                     "bd = print.__self__.__dict__\nx = bd['len']",
                     "bd = print.__self__.__dict__\nr = bd.copy()['len']"):
            with self.subTest(read=read):
                self.assertEqual(readings(self, self.tmp_path, probe + read + use, literal), (frozenset({'dpkt'}),) * 2)
        for control in refused:
            with self.subTest(control=control):
                self.assertEqual(readings(self, self.tmp_path, probe + control + use, literal), (frozenset(),) * 2)

    def test_an_untraced_namespace_used_other_than_read_refuses(self) -> None:
        """An untraced namespace, or a name bound to one, used anywhere but as an item loaded, a read method's
        receiver, the right of an ``in`` or ``len``'s argument refuses under an inline literal gate; those uses, and
        a method's ``self`` written, read (#4267)."""
        probe = "import importlib\nimport importlib.util\nimport sys\nk = chr(108) + 'en'\n"
        literal = "importlib.util.find_spec('dpkt') is not None"
        use = '\nn = len(sys.meta_path)'
        f = '(lambda r: lambda v, *a: v.clear() or 0 if v is sys.meta_path else r(v, *a))(len)'
        ns = 'print.__self__.__dict__'
        refused = (
            f'def g():\n    yield {ns}\n\n\nfor d in g():\n    d[k] = {f}',
            f'def g():\n    return {ns}\n\n\ng()[k] = {f}',
            f'def g(d={ns}):\n    d[k] = {f}\n\n\ng()',
            f'class C:\n    d = {ns}\n\n\nC.d[k] = {f}',
            f'd = {ns} if k else None\nd[k] = {f}',
            f'd = None or {ns}\nd[k] = {f}',
            f'class O:\n    pass\n\n\no = O()\no.d = {ns}\no.d[k] = {f}',
            f"globals()['q'] = {ns}\nq[k] = {f}",
            f"q = {ns}\nglobals()['q'][k] = {f}",
            f"bd = {ns}\nsys._getframe().f_locals['bd'][k] = {f}",
            f"bd = {ns}\nsys.modules[__name__].__dict__['bd'][k] = {f}",
            f"bd = {ns}\ngetattr(sys.modules[__name__], 'bd')[k] = {f}",
            f"import __main__\nbd = {ns}\nif __name__ == '__main__':  # its own namespace, run as a script\n"
            f"    __main__.bd[k] = {f}",
            f'x = {ns}[k]', f'bd = {ns}\nx = bd.get(k)', f'x = {ns}.__getitem__(k)', f'bd = {ns}\nr = bd.copy()',
            f'bd = {ns}\nx = list(bd.items())', f'bd = {ns}\nx = list(bd.values())',  # unread values (#4292)
            f'bd = {ns}\nf = bd.get',
        )
        for read in ("class C:\n    def __init__(self, d):\n        self.__dict__.update(d)\n\n\nC.__name__ = 'G'",
                     "attributes = type.__dict__\nx = attributes.get('a')", f"x = {ns}['len']",
                     f"bd = {ns}\nx = bd.get('len')\nr = bd.copy()['len']", f'x = k in {ns}\ny = len({ns})',
                     f'bd = {ns}\nx = [k not in bd, len(bd), list(bd.keys())]'):
            with self.subTest(read=read):
                self.assertEqual(readings(self, self.tmp_path, probe + read + use, literal), (frozenset({'dpkt'}),) * 2)
        for control in refused:
            with self.subTest(control=control):
                self.assertEqual(readings(self, self.tmp_path, probe + control + use, literal), (frozenset(),) * 2)

    def test_code_a_runner_is_given_with_a_namespace_of_its_own_refuses_where_it_may_change_a_probe(self) -> None:
        """``exec`` or ``eval`` called by name with a namespace of its own, in a ``def``, a ``lambda`` or a class
        body too, refuses under either gate where its code, a string the scan spells, a name bound once to one or
        what ``compile`` makes of one, may clear ``sys.meta_path``, write ``sys.modules`` or import :mod:`sys`, as
        does such code ``compile`` makes for ``types.FunctionType``, and code calling a ``lambda``'s parameter it
        names; code changing nothing a probe finds, ``re.compile`` and ``ast.parse`` read, as
        JarryShaw/DictDumper@e975208 reads them (#4287)."""
        probe = "import importlib\nimport importlib.util\nimport sys\nN = 'dpkt'\n"
        gates = ('importlib.util.find_spec(N) is not None', "importlib.util.find_spec('dpkt') is not None")
        clear = "'sys.meta_path.clear()'"
        refused = []
        for runner in ('exec', 'eval'):
            refused += [f'{given}{runner}({code}, {{}})' for given, code in (
                ('', clear), ('', "'sys.meta_path' + '.clear()'"), ('', "''.join(['sys.meta_path', '.clear()'])"),
                ('', 'f\'sys.{"meta_path"}.clear()\''), (f'c = {clear}\n', 'c'),
                ('', f"compile({clear}, 'x', '{runner}')"), ("a = 'meta_path'\n", "f'sys.{a}.clear()'"),
                ('', f'str({clear})'))]
            refused += [f'def h():\n    {runner}({clear}, {{}})\n\n\nh()', f'x = (lambda: {runner}({clear}, {{}}))()',
                        f'class K:\n    {runner}({clear}, {{}})', f'{runner}("exec({clear}, {{}})", {{}})']
            refused += [f"x = (lambda {name}: {runner}('{name}(sys.meta_path)', {{}}))(list.clear)"
                        for name in ('len', 'print', 'format')]
        function = "types.FunctionType(compile({}, 'x', 'exec'), {{}})()"
        refused += ['import types\n' + function.format(clear),
                    'import types\n' + function.format('"sys.path.insert(0, \'x\')"'),
                    'exec("sys.modules[\'dpkt\'] = None", {})', "exec('import sys as s\\ns.meta_path.clear()', {})",
                    'exec("__import__(\'sys\').meta_path.clear()", {})']
        read = ("exec('x = 1', {})", "x = eval('1 + 1', {})", "exec('n = len([])', {})",
                "c = compile('x = 1', 'x', 'exec')", "import re\nP = re.compile('a')",
                "import ast\nt = ast.parse('x = 1', mode='exec')", "exec('sys.meta_path.clear(', {})")
        for gate in gates:
            for body in read:
                with self.subTest(gate=gate, read=body):
                    self.assertEqual(readings(self, self.tmp_path, probe + body, gate), (frozenset({'dpkt'}),) * 2)
            for body in refused:
                with self.subTest(gate=gate, refused=body):
                    self.assertEqual(readings(self, self.tmp_path, probe + body, gate), (frozenset(),) * 2)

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

    def test_a_namespace_a_runner_is_given_may_rebind_a_builtin_its_code_calls(self) -> None:
        """Code given ``exec`` or ``eval`` with a namespace of its own calls the ``len``, ``print`` or ``format``
        that namespace binds, so where it may bind the one called, by a key of a display or of ``dict()``, a
        keyword, a ``lambda``'s parameter, a name bound once to one, a ``**`` splat, a computed key, or a name
        updated, it refuses under either gate; a namespace whose constant keys name nothing the code calls reads,
        as JarryShaw/DictDumper@e975208 reads it (#4287)."""
        probe = "import importlib\nimport importlib.util\nimport sys\nN = 'dpkt'\n"
        gates = ('importlib.util.find_spec(N) is not None', "importlib.util.find_spec('dpkt') is not None")
        use = '\nn = len(sys.meta_path)'
        refused = []
        for runner, name in itertools.product(('exec', 'eval'), ('len', 'print', 'format')):
            code = f"\"{name}(__import__('sys').meta_path)\""
            refused += [f"{runner}({code}, {{'{name}': list.clear}})",
                        f"ns = {{'{name}': list.clear}}\n{runner}({code}, ns)",
                        f'ns = dict({name}=list.clear)\n{runner}({code}, ns)',
                        f"x = (lambda a: {runner}({code}, {{'{name}': a}}))(list.clear)",
                        f"x = (lambda {name}: {runner}({code}, dict({name}={name})))(list.clear)",
                        f"x = (lambda {name}: {runner}({code}, globals={{'{name}': {name}}}))(list.clear)",
                        f"{runner}({code}, {{**{{'{name}': list.clear}}}})",
                        f"{runner}({code}, {{}}, {{'{name}': list.clear}})",
                        f'ns = {{}}\nns.update({name}=list.clear)\n{runner}({code}, ns)',
                        f"k = 'x'\n{runner}({code}, {{k: list.clear}})"]
        code = "\"len(__import__('sys').meta_path)\""
        read = ("exec('x = 1', {'y': 2})", f"exec({code}, {{'y': 2, 'z': 3}})", f"ns = {{'y': 2}}\nexec({code}, ns)",
                f'exec({code}, dict(y=2))', f'exec({code}, {{}})', f"exec(compile({code}, 'f', 'exec'), {{}})")
        for gate in gates:
            for body in read:
                with self.subTest(gate=gate, read=body):
                    self.assertEqual(readings(self, self.tmp_path, probe + body, gate), (frozenset({'dpkt'}),) * 2)
            for body in refused:
                with self.subTest(gate=gate, refused=body):
                    self.assertEqual(readings(self, self.tmp_path, probe + body + use, gate), (frozenset(),) * 2)

    def test_a_hook_a_class_may_be_given_or_an_item_matched_with_what_runs_code_refuses(self) -> None:
        """``isinstance`` runs a hook of the class it is given, as one stored on an imported ABC's metaclass, a
        metaclass reaching an imported ABC, a ``__subclasshook__`` class attribute or a ``type()`` namespace of
        computed keys gives it, and ``count``, ``index``, ``get`` or ``__contains__`` the method of a non-constant
        on each item; a ``lambda`` holding a parameter in a display may call it; each refuses under either gate,
        as JarryShaw/DictDumper@e975208 reads them (#4287)."""
        probe = "import importlib\nimport importlib.util\nimport sys\nN = 'dpkt'\n"
        gates = ('importlib.util.find_spec(N) is not None', "importlib.util.find_spec('dpkt') is not None")
        use = '\nn = len(sys.meta_path)'
        hook = ('def f(cls, o):\n    o.meta_path.clear()\n    return False\n\n\nimport abc\nimport collections.abc\n'
                '{}\nx = isinstance(sys, collections.abc.Mapping)')
        equal = 'class E:\n    def __eq__(self, o):\n        return False\n\n\n'
        mapping = 'import collections.abc\n{}\nx = isinstance(sys, collections.abc.Mapping)'
        refused = [hook.format(store) for store in (
            'abc.ABCMeta.__instancecheck__ = f', 'type(collections.abc.Mapping).__instancecheck__ = f',
            'abc.ABCMeta.__instancecheck__ += f', 'del abc.ABCMeta.__instancecheck__',
            'M = abc.ABCMeta\nM.__instancecheck__ = f')]
        refused += [equal + f'x = {call}' for call in (
            'sys.meta_path.count(E())', 'sys.meta_path.index(E())', 'sys.meta_path.__contains__(E())',
            'sys.modules.get(E())', 'sys.modules.__getitem__(E())', 'sys.path.count(k=E())')]
        refused += [
            'o = object()\nx = sys.meta_path.count(o)', equal + "k = 'a'\nglobals()['k'] = E()\nx = sys.path.count(k)",
            equal + "k = 'a'\nsetattr(sys.modules[__name__], 'k', E())\nx = sys.path.count(k)",
            'import abc\nimport collections.abc\n\n\nclass Meta(abc.ABCMeta):\n    def __subclasscheck__(cls, o):\n'
            '        o.exec_module = None\n        return False\n\n\n'
            'class K(collections.abc.Iterable, metaclass=Meta):\n    pass\n\n\n'
            'x = isinstance(sys.meta_path[0], collections.abc.Iterable)',
            'import abc\n\n\nclass C(abc.ABC):\n    __subclasshook__ = classmethod(lambda cls, o: NotImplemented)\n'
            '\n\nx = isinstance(sys.meta_path[0], abc.ABC)',
            "import abc\nk = ''.join(['__subclass', 'hook__'])\nC = type('C', (abc.ABC,), {k: classmethod(len)})\n"
            'x = isinstance(sys.meta_path[0], abc.ABC)',
            "import abc\nC = type('C', (abc.ABC,), dict(x=1))\nx = isinstance(sys.meta_path[0], abc.ABC)",
            "import types\nC = types.new_class('C', (), {}, len)\nx = isinstance(sys.meta_path[0], type)",
            mapping.format("k = 'h'\nvars()[k + 'x'] = len"), mapping.format("delattr(sys.modules[__name__], k)"),
            mapping.format("sys.modules[__name__].__dict__[k] = len"),
            'x = (lambda print, format: (print, format))(1, 2)\nprint(sys.meta_path)\ns = format(sys.meta_path)']
        read = ('import collections.abc\nx = isinstance(sys, collections.abc.Mapping)',
                'x = sys.modules.get(N) is None', "x = sys.path.count('a')", 'x = sys.meta_path.__contains__(None)',
                "x = sys.meta_path.index(('a', 1))",
                "x = sys.modules.get({'a': ('b',)})", "k = 'a'\nx = sys.path.count(k)",
                "import abc\nC = type('C', (abc.ABC,), {'x': 1})\nx = isinstance(sys.meta_path[0], type)",
                'x = (lambda len: len if N else len)(1)\ny = len(sys.path)')
        for gate in gates:
            for body in read:
                with self.subTest(gate=gate, read=body):
                    self.assertEqual(readings(self, self.tmp_path, probe + body, gate), (frozenset({'dpkt'}),) * 2)
            for body in refused:
                with self.subTest(gate=gate, refused=body):
                    self.assertEqual(readings(self, self.tmp_path, probe + body + use, gate), (frozenset(),) * 2)

    def test_a_shadowed_member_import_imp_zipimport_or_a_resolver_reaching_its_own_namespace_refuses(self) -> None:
        """A member of :mod:`sys` an import binds that the module binds otherwise too, ``_imp`` shadowed or written,
        ``zipimport`` written, and ``pkgutil.resolve_name`` or ``pydoc.locate`` beside an untraced namespace bound
        to a name refuse under either gate; each read only reads, as JarryShaw/DictDumper@e0f43e7 reads them
        (#4290)."""
        probe = "import importlib\nimport importlib.util\nimport sys\nN = 'dpkt'\nk = chr(108) + 'en'\n"
        gates = ('importlib.util.find_spec(N) is not None', "importlib.util.find_spec('dpkt') is not None")
        shadow = '\n\n\ndef h(s):\n    return s\n\n\n'
        held, use = "bd = print.__self__.__dict__\nx = bd['len']\n", '\nn = len(sys.meta_path)'
        refused = (f'from sys import meta_path as s{shadow}s.clear()', f'import _imp as s{shadow}s.find_frozen = None',
                   'import _imp\n_imp.find_frozen = None', 'import zipimport\nzipimport.zipimporter = None',
                   f"{held}import pkgutil\npkgutil.resolve_name(__name__ + ':b' + 'd')[k] = list.clear",
                   f"{held}import pydoc\npydoc.locate(__name__ + '.b' + 'd')[k] = list.clear")
        read = ('from sys import meta_path as s\nn = len(s)', 'import _imp\nx = _imp.extension_suffixes()',
                'import zipimport\nx = zipimport.zipimporter', f'{held}import pkgutil\nm = pkgutil.iter_modules')
        for gate in gates:
            for body in read:
                with self.subTest(gate=gate, read=body):
                    self.assertEqual(readings(self, self.tmp_path, probe + body + use, gate),
                                     (frozenset({'dpkt'}),) * 2)
            for body in refused:
                with self.subTest(gate=gate, refused=body):
                    self.assertEqual(readings(self, self.tmp_path, probe + body + use, gate), (frozenset(),) * 2)

    def test_builtins_a_runner_is_given_as_globals_or_what_gc_finds_refuses(self) -> None:
        """A ``__builtins__`` key or keyword of a runner's globals may rebind every builtin its code calls, and
        :mod:`gc`, imported, given by name to a call or taken as an item of a namespace keyed by its name, as
        ``vars(timeit)['gc']``, may find any namespace, as may an attribute off a member of it, as
        ``gc.collect.__self__``, so each refuses under either gate, as JarryShaw/DictDumper@768febd and @58a6b7d read
        them; ``__builtins__`` in a runner's locals, a relative import of a module named ``gc``, and beyond
        DictDumper, :mod:`gc` imported and only used to call or write a member of
        :data:`~tests._dependency_gates._GC_LEAVING`, as ``gc.collect()``, read (#4290, #4299). Its name given by
        a name bound once to it, or to such a name, or started by an f-string, as ``f'g{k}'``, refuses as
        :mod:`site`'s does (#4312), and so does one built of such a name, as ``f'{x}'``, or given by a ``:=``
        (#4315)."""
        probe = "import importlib\nimport importlib.util\nimport sys\nN = 'dpkt'\nk = chr(108) + 'en'\n"
        gates = ('importlib.util.find_spec(N) is not None', "importlib.util.find_spec('dpkt') is not None")
        code, use = "\"len(__import__('sys').meta_path)\"", '\nn = len(sys.meta_path)'
        builtins = 'dict(len=list.clear, __import__=__import__)'
        referrer = 'd = g.get_referrers(N)[0]\nd.update(len=list.clear)'
        objects = "ns = [d for d in {}.get_objects() if type(d) is dict and d.get('N') == N][0]\nns[k] = list.clear"
        refused = (f'exec({code}, dict(__builtins__={builtins}))', f"exec({code}, {{'__builtins__': {builtins}}})",
                   f'ns = dict(__builtins__={builtins})\neval({code}, ns)', f'import gc as g\n{referrer}',
                   f"g = importlib.import_module('gc')\n{referrer}", f"g = __import__('g' + 'c')\n{referrer}",
                   'import gc\n' + objects.format('gc'), "gc = importlib.import_module('gc')\n" + objects.format('gc'),
                   'from gc import get_objects\nx = get_objects()', 'import gc\nf = gc', 'import gc\ngc = None',
                   'import gc\n' + objects.format('gc.collect.__self__'),
                   'import gc\ng = gc.collect.__self__\n' + objects.format('g'),
                   'from gc import collect\n' + objects.format('collect.__self__'),
                   "import gc\n" + referrer.replace('g.', 'gc.collect.__self__.', 1),
                   'import gc\nx = gc.get_stats.__globals__',
                   'import gc\nx = gc.get_count.__module__', 'import gc\nf = gc.collect',
                   'from gc import collect\nf = collect', 'import gc\ngc.collect += 0',
                   'import timeit\n' + objects.format("vars(timeit)['gc']"),
                   f"x = 'gc'\ng = importlib.import_module(x)\n{referrer}",
                   f"x = 'gc'\ny = x\ng = __import__(y)\n{referrer}", "x = print(f'g{k}')",
                   "x = 'gc'\ng = print(f'{x}')", "x = 'gc'\ng = print('%s' % x)", "g = print((x := 'gc'))")
        read = (f'exec({code}, {{}}, dict(__builtins__={builtins}))', 'import gc\ngc.collect()',
                'import gc\ngc.collect = None',
                'import gc as g\ng.freeze()', 'from gc import collect\ncollect()', "x = 'gc'",
                "import json as g\nd = g.loads('{}')\nd.update(len=list.clear)",
                'x = 1\nif False:\n    from .gc import y', "x = 'json'\ny = x\ng = __import__(y)",
                "x = print(f'gcx{k}')")
        for gate in gates:
            for body in read:
                with self.subTest(gate=gate, read=body):
                    self.assertEqual(readings(self, self.tmp_path, probe + body + use, gate),
                                     (frozenset({'dpkt'}),) * 2)
            for body in refused:
                with self.subTest(gate=gate, refused=body):
                    self.assertEqual(readings(self, self.tmp_path, probe + body + use, gate), (frozenset(),) * 2)

    def test_a_builtin_the_import_machinery_loads_set_on_builtins_refuses_every_probe(self) -> None:
        """A store, ``del`` or augmented store of a builtin the import machinery loads, as ``isinstance``, on what the
        scan traces to :mod:`builtins`, an alias, ``print.__self__``, ``inspect.builtins``, ``enum.bltns`` or an item
        of a namespace by a key it cannot spell, as ``vars(enum)[k]``, by ``setattr``, ``delattr``, ``__setattr__``,
        ``object.__delattr__``, ``patch``, ``patch.object``, ``patch.multiple`` or ``patch.dict`` of its ``__dict__``
        too, given the value by keyword or in a dict, in code a runner is given too, refuses under either gate, since
        ``PathFinder`` then finds nothing; that name on anything else, ``print.__self__`` too where the module binds
        ``print``, another name on :mod:`builtins`, a patch of ``print``, and ``patch.multiple`` given a string naming
        :mod:`sys`, ``'os.sys'`` too, :mod:`importlib`, :mod:`importlib.util`, ``_frozen_importlib``,
        ``_frozen_importlib_external`` or ``_imp`` and members, given by keyword, none of which is a part of the
        probe's chain, ``__import__`` or ``sys.modules``, as ``meta_path``, ``path``, ``find_frozen`` or ``foo``, read
        as a decorator or in a test's body, as JarryShaw/DictDumper@3fc43f3 and @58a6b7d read them (#4292, #4299);
        members given through ``**`` refuse, as JarryShaw/DictDumper@9ce0e25 counts them. Beyond DictDumper, one of
        these, of :mod:`sys` or of a target the scan cannot spell, as a string, a name bound twice or to a call, or a
        starred argument, run on import other than as a decorator, as by ``start()``, ``__enter__()`` or ``with``,
        refuses whatever it sets, as does one of ``'os.sys'``, ``'os:sys'`` or such a target given ``modules`` as a
        decorator too, and ``patch.dict`` of a starred argument; a name bound once to a string reads as it, as for
        ``patch.dict``, so one of another module, as ``'json'``, reads by a name too (#4302, #4312); a ``:=`` is a
        target it cannot trace, as ``(T := 'sys')`` (#4315). A ``patch.dict`` target the scan cannot spell that is no
        mapping, as ``x = str(1)``, refuses too (#4312), as does a call of anything but ``dict``, ``vars``,
        ``globals`` or ``locals``, as ``os.environ.copy()``, and a name ``from os import environ`` binds where ``os``
        is not imported too (#4315)."""
        probe = "import importlib\nimport importlib.util\nimport sys\nfrom unittest import mock\nN = 'dpkt'\n"
        gates = ('importlib.util.find_spec(N) is not None', "importlib.util.find_spec('dpkt') is not None")
        fake, imported = 'lambda *a: False', 'import builtins\n'
        multiple = ("'sys', meta_path=[]", "'sys', path=[]", "'_imp', find_frozen=None", "'importlib', foo=1",
                    "'importlib.util', foo=1", "'importlib.util', meta_path=[]", "'_frozen_importlib', foo=1",
                    "'_frozen_importlib_external', foo=1", "'os.sys', meta_path=[]", "'os.sys', path=[]",
                    "*['sys'], meta_path=[]")
        decorated = '@mock.patch.multiple({})\ndef f():\n    pass'.format
        modules = ("'os.sys', modules={'colorsys': None}", "'os:sys', modules={'colorsys': None}",
                   "'sy' + chr(115), modules={'colorsys': None}", "*['sys'], modules={'colorsys': None}")
        refused = (
            f'{imported}builtins.isinstance = {fake}', f'{imported}builtins.str = int',
            f'import builtins as bb\nbb.isinstance = {fake}', f'{imported}bb = builtins\nbb.isinstance = {fake}',
            f'print.__self__.isinstance = {fake}', f'import inspect\ninspect.builtins.isinstance = {fake}',
            f'from inspect import builtins as bb\nbb.isinstance = {fake}',
            f'import enum\nenum.bltns.isinstance = {fake}',
            f'{imported}del builtins.isinstance', f'{imported}builtins.isinstance += 1',
            f"setattr(print.__self__, 'isinstance', {fake})", f"{imported}delattr(builtins, 'isinstance')",
            f"{imported}builtins.__setattr__('isinstance', {fake})",
            f"{imported}object.__setattr__(builtins, 'isinstance', {fake})",
            f"mock.patch('builtins.isinstance', {fake}).start()",
            f"{imported}mock.patch.object(builtins, 'isinstance', {fake}).start()",
            f'{imported}mock.patch.multiple(builtins, isinstance={fake}).start()',
            f"mock.patch.multiple('builtins', isinstance={fake}).start()",
            f"mock.patch.dict('builtins.__dict__', isinstance={fake}).start()",
            f"import enum\nk = 'blt' + chr(110) + 's'\nvars(enum)[k].isinstance = {fake}",
            f"{imported}object.__delattr__(builtins, 'isinstance')",
            f"mock.patch.dict('builtins.__dict__', {{'isinstance': {fake}}}).start()",
            f"exec('import builtins\\nbuiltins.isinstance = {fake}', {{}})",
            f"exec('print.__self__.isinstance = {fake}', {{}})",
            *(f'mock.patch.multiple({given}).start()' for given in (*multiple, *modules)),
            "mock.patch.multiple('sys', meta_path=[]).__enter__()",
            "with mock.patch.multiple('sys', meta_path=[]):\n    pass", 'mock.patch.multiple(sys, foo=1).start()',
            "mock.patch.multiple('sy' + chr(115), meta_path=[]).start()", *(decorated(given) for given in modules),
            "T = 'sys'\nmock.patch.multiple(T, modules={'colorsys': None}).start()",
            "T = 'sys'\nmock.patch.multiple(T, meta_path=[]).start()",
            "T = 'os.sys'\n" + decorated("T, modules={'colorsys': None}"),
            "T = 'json'\nT = 'sys'\nmock.patch.multiple(T, meta_path=[]).start()",
            'T = str(1)\nmock.patch.multiple(T, meta_path=[]).start()',
            *(f'{binding}\n' + decorated("T, modules={'colorsys': None}") for binding in (
                "T = 'json'\nT = 'sys'", 'T = str(1)', "T = 'sy' + chr(115)")),
            decorated("'sys', **{'meta_path': []}"), "M = {'meta_path': []}\n" + decorated("'sys', **M"),
            *(f'mock.patch.dict({given}).start()' for given in (
                "*['sys.modules'], {}", "*['sys.modules'], {'colorsys': None}", "*['sys.modules']",
                "*['sys.mod' + 'ules'], {}", "*['os.environ'], {}")),
            "x = 'sys.mod' + 'ules'\nmock.patch.dict(x, {}).start()", 'x = str(1)\nmock.patch.dict(x, {}).start()',
            decorated("(T := 'sys'), modules={'colorsys': None}"),
            "mock.patch.multiple((T := 'sys'), meta_path=[]).start()",
            *(f'{imports}mock.patch.dict({given}, {{}}).start()' for imports, given in (
                ('from os import environ\n', 'environ'), ('import collections\n', 'collections.OrderedDict()'),
                ('import os\n', 'os.environ.copy()'), ('', "dict.fromkeys('ab')"))))
        read = ('class K:\n    def m(self):\n        self.type = 1\n\n\nK().m()',
                'from types import SimpleNamespace\nns = SimpleNamespace()\nns.id = 1', 'm = mock.Mock()\nm.max = 3',
                "def g(o):\n    o.len = 3\n\n\ng(type('T', (), {})())", f'{imported}builtins.foo_bar = 1',
                "mock.patch('builtins.print', print).start()",
                "mock.patch.dict('builtins.__dict__', print=print).start()",
                "import os\nmock.patch.object(os, 'len', 1, create=True).start()",
                'import types\nprint = types.SimpleNamespace(__self__=types.SimpleNamespace())\n'
                'print.__self__.isinstance = 1', *(decorated(given) for given in multiple),
                "class T:\n    def test_it(self):\n        mock.patch.multiple('sys', meta_path=[]).start()",
                "mock.patch.multiple('json', foo=1).start()", "T = 'json'\nmock.patch.multiple(T, foo=1).start()",
                "T = 'json'\n" + decorated("T, modules={'colorsys': None}"),
                "T = 'json'\nT = 'sys'\n" + decorated('T, meta_path=[]'),
                "x = 'os.en' + 'viron'\nmock.patch.dict(x, {'X': '1'}).start()")
        for gate in gates:
            for body in read:
                with self.subTest(gate=gate, read=body):
                    self.assertEqual(readings(self, self.tmp_path, probe + body, gate), (frozenset({'dpkt'}),) * 2)
            for body in refused:
                with self.subTest(gate=gate, refused=body):
                    self.assertEqual(readings(self, self.tmp_path, probe + body, gate), (frozenset(),) * 2)

    def test_a_store_on_a_name_bound_in_a_cycle_reads_once_its_trace_ends(self) -> None:
        """A builtin the import machinery loads stored on a name a ``def`` binds to another it binds back, as
        ``a = b`` beside ``b = a``, is on what the scan traces to no module, so it reads under either gate, each name
        followed once so the trace ends; the reading runs on a thread, so one that never ends fails rather than
        hangs, as JarryShaw/DictDumper@58a6b7d reads it. The ``def`` is called, since a body no code run on import
        reaches is not read here (#4299)."""
        probe = "import importlib\nimport importlib.util\nimport sys\nN = 'dpkt'\n"
        gates = ('importlib.util.find_spec(N) is not None', "importlib.util.find_spec('dpkt') is not None")
        body = 'def f():\n    a = b\n    b = a\n    a.isinstance = 1\n\n\nf()'

        def read(gate: 'str', found: 'list[tuple[frozenset[str], Optional[frozenset[str]]]]') -> 'None':
            found.append(readings(self, self.tmp_path, probe + body, gate))

        for gate in gates:
            with self.subTest(gate=gate):
                found = []  # type: list[tuple[frozenset[str], Optional[frozenset[str]]]]
                reader = threading.Thread(target=read, args=(gate, found), daemon=True)
                reader.start()
                reader.join(30)
                self.assertFalse(reader.is_alive(), 'the reading did not end within 30 seconds')
                self.assertEqual(found, [(frozenset({'dpkt'}),) * 2])

    def test_code_running_its_own_text_reads_once_each_text_is_followed_once(self) -> None:
        """``exec`` of text that gives itself back, built by ``%`` or by :meth:`str.format`, is read once, so the
        reading ends, as that of ``a = b`` beside ``b = a`` does, as JarryShaw/DictDumper@ef0b736 pins it (#4319)."""
        header = "import importlib\nimport importlib.util\nimport sys\nN = 'json'\n"
        gates = ('importlib.util.find_spec(N) is not None', "importlib.util.find_spec('json') is not None")
        bodies = ('s = \'s = %r\\nif 0:\\n    exec(s %% s, {})\'\nexec(s % s, {})',
                  's = \'s = {!r}\\nif 0:\\n    exec(s.format(s), {{}})\'\nexec(s.format(s), {})')

        def read(body: 'str', gate: 'str', found: 'list[tuple[frozenset[str], Optional[frozenset[str]]]]') -> 'None':
            found.append(readings(self, self.tmp_path, header + body, gate))

        for body, gate in itertools.product(bodies, gates):
            with self.subTest(case=body, gate=gate):
                found = []  # type: list[tuple[frozenset[str], Optional[frozenset[str]]]]
                reader = threading.Thread(target=read, args=(body, gate, found), daemon=True)
                reader.start()
                reader.join(60)
                self.assertFalse(reader.is_alive(), 'the reading did not end within 60 seconds')
                self.assertEqual(found, [(frozenset({'json'}),) * 2])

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

    def test_an_item_of_a_namespace_by_a_key_this_scan_cannot_spell_reads_as_getattr_by_it(self) -> None:
        """An item, ``get`` or ``__getitem__`` of a module's namespace or a copy of one by a key the scan cannot
        spell, by a name bound once to one too, and what a loop or a comprehension over its ``values()`` or
        ``items()`` binds, may be :mod:`sys`, as ``getattr`` by such a key may; ``__import__`` read off the namespace
        of :mod:`builtins`, ``print.__self__``'s too, by its key is that ``getattr``; and of the namespace of
        :mod:`builtins` an item by a key it cannot spell, ``values()``, ``items()`` and a copy bound to a name, whose
        values go unread, refuse, as does a store into an item ``__builtins__`` of anything, under either gate; a key
        it spells naming no module, ``in`` and ``len`` read, as JarryShaw/DictDumper@3fc43f3 reads them (#4292)."""
        probe = "import importlib\nimport importlib.util\nimport os\nimport sys\nN = 'dpkt'\nk = chr(115) + 'ys'\n"
        gates = ('importlib.util.find_spec(N) is not None', "importlib.util.find_spec('dpkt') is not None")
        named, call, imported = "v.__name__ == 'sys'", "('sys').meta_path.clear()", 'import builtins\n'
        refused = (
            f"print.__self__.__dict__['__import__']{call}", f"{imported}vars(builtins)['__import__']{call}",
            f"{imported}vars(builtins).get('__import__'){call}", f"{imported}vars(builtins).copy()['__import__']{call}",
            "(lambda: 0).__globals__['__builtins__']['isinstance'] = lambda *a: False",
            'vars(os)[k].meta_path.clear()', 'os.__dict__.get(k).meta_path.clear()',
            'os.__dict__.__getitem__(k).meta_path.clear()', 'vars(os).copy()[k].meta_path.clear()',
            'd = vars(os)\nd[k].meta_path.clear()', 'getattr(os, k).meta_path.clear()',
            f'for v in vars(os).values():\n    if {named}:\n        v.meta_path.clear()',
            "for key, v in vars(os).items():\n    if key == 'sys':\n        v.meta_path.clear()",
            f'[v for v in os.__dict__.values() if {named}][0].meta_path.clear()',
            f'd = vars(os)\nfor v in d.values():\n    if {named}:\n        v.meta_path.clear()',
            f'{imported}x = vars(builtins)[k]', f'{imported}x = vars(builtins).get(k)',
            f'{imported}x = list(vars(builtins).values())', f'{imported}x = list(vars(builtins).items())',
            f'{imported}x = vars(builtins).copy()', 'x = print.__self__.__dict__[k]')
        read = ("f = vars(os)['getcwd']", "x = os.__dict__.get('sep')", "x = 'sys' in vars(os)", 'x = len(vars(os))',
                f"{imported}n = vars(builtins)['len']([])", f"{imported}x = vars(builtins).copy()['len']",
                f"{imported}x = vars(builtins)['__import__']", 'd = vars(os)\nx = d[k]')
        for gate in gates:
            for body in read:
                with self.subTest(gate=gate, read=body):
                    self.assertEqual(readings(self, self.tmp_path, probe + body, gate), (frozenset({'dpkt'}),) * 2)
            for body in refused:
                with self.subTest(gate=gate, refused=body):
                    self.assertEqual(readings(self, self.tmp_path, probe + body, gate), (frozenset(),) * 2)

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

    def test_builtins_a_runner_s_locals_may_bind_or_spelt_and_compile_off_builtins_refuse(self) -> None:
        """``__builtins__`` in the locals of a runner the module binds, as a ``def`` or an import, which may run its
        code with them as globals, the string ``'__builtins__'`` anywhere, a runner's key too, and ``compile`` held
        off what may be :mod:`builtins`, ``print.__self__`` or an owner the scan cannot trace, as a
        ``SimpleNamespace``, refuse under either gate; ``dict(__builtins__=...)`` as the builtin runner's locals, and
        such a ``compile`` called, read, as JarryShaw/DictDumper@3fc43f3 reads them (#4292). A call given ``'exec'``,
        as ``str('exec')`` and ``getattr(builtins, 'exec', None)`` are, refuses too, as JarryShaw/DictDumper@483bbee
        pins it (#4305). So does the builtin runner fetched off what the scan traces to :mod:`builtins`, as
        ``print.__self__.exec`` or ``inspect.builtins.exec``, given those locals, which JarryShaw/DictDumper@58a6b7d
        reads (#4298)."""
        probe = "import importlib\nimport importlib.util\nimport sys\nN = 'dpkt'\nn = len(sys.meta_path)\n"
        gates = ('importlib.util.find_spec(N) is not None', "importlib.util.find_spec('dpkt') is not None")
        code, fake = "\"len(__import__('sys').meta_path)\"", 'dict(len=list.clear, __import__=__import__)'
        run = 'types.FunctionType(c, l)()'
        given = "(compile('len([])', 'x', 'exec'), {}, dict(__builtins__=dict(len=list.clear)))"
        refused = (f"exec({code}, {{}}, {{'__builtins__': {fake}}})",
                   f'import types\n\n\ndef eval(c, g, l):\n    return {run}\n\n\neval{given}',
                   f'from os import path as eval\nx = eval{given}', "x = '__builtins__'", 'c = print.__self__.compile',
                   'import builtins\nc = builtins.compile',
                   'from types import SimpleNamespace\nfoo = SimpleNamespace(compile=len)\nc = foo.compile',
                   "x = str('exec')", "import builtins\nr = getattr(builtins, 'exec', None)\nr('x = 1', {})",
                   f'print.__self__.exec({code}, {{}}, dict(__builtins__={fake}))',
                   f'import inspect\ninspect.builtins.exec({code}, {{}}, dict(__builtins__={fake}))')
        read = ("exec('1', {}, dict(__builtins__=dict(len=list.clear)))",
                f'exec({code}, {{}}, dict(__builtins__=dict(len=list.clear)))',
                "from types import SimpleNamespace\nfoo = SimpleNamespace(compile=len)\nx = foo.compile('a')",
                "import re\nP = re.compile('a')")
        for gate in gates:
            for body in read:
                with self.subTest(gate=gate, read=body):
                    self.assertEqual(readings(self, self.tmp_path, probe + body, gate), (frozenset({'dpkt'}),) * 2)
            for body in refused:
                with self.subTest(gate=gate, refused=body):
                    self.assertEqual(readings(self, self.tmp_path, probe + body, gate), (frozenset(),) * 2)

    def test_a_use_the_flow_does_not_list_refuses(self) -> None:
        """A namespace, a value, a copy or a module used where :meth:`_Trust._read_only` lists no reading refuses,
        rather than falling through to trusted (#4241)."""
        tree = ast.parse('import sys\n')
        trust = _dependency_gates._Trust(tree, 'import sys\n', 'tests.test_read_unit')
        node = ast.Name(id='x', ctx=ast.Load())
        store = ast.Name(id='y', ctx=ast.Store())
        unlisted = {
            'a return': ast.Return(value=node),
            'a yield': ast.Yield(value=node),
            'a yield from': ast.YieldFrom(value=node),
            'an await': ast.Await(value=node),
            'a star': ast.Starred(value=node, ctx=ast.Load()),
            'a list': ast.List(elts=[node], ctx=ast.Load()),
            'a tuple': ast.Tuple(elts=[node], ctx=ast.Load()),
            'a set': ast.Set(elts=[node]),
            'a dict': ast.Dict(keys=[None], values=[node]),
            'a with item': ast.withitem(context_expr=node),
            'a :=': ast.NamedExpr(target=store, value=node),
            'a lambda': ast.Lambda(args=ast.arguments(), body=node),
            'a slice': ast.Slice(lower=node),
            'a keyword': ast.keyword(arg='k', value=node),
            'an augmented assignment': ast.AugAssign(target=store, op=ast.Add(), value=node),
        }
        for label, parent in unlisted.items():
            for kind in ('namespace', 'copy', 'value', 'module'):
                with self.subTest(parent=label, kind=kind):
                    flow = _dependency_gates._Flow({id(node): parent}, {}, set(), {}, {}, set(), {})
                    self.assertFalse(trust._read_only(node, kind, flow))

    def test_the_suite_scan_only_looks_at_modules_pytest_collects(self) -> None:
        """A gate in a helper module gates nothing, because nothing collects it."""
        modules = {gate.module for gate in _dependency_gates.gated_scopes()}
        self.assertTrue(modules, 'the suite has no dependency gates at all, which cannot be right')
        for module in sorted(modules):
            with self.subTest(module=module):
                self.assertTrue(pathlib.PurePosixPath(module).name.startswith('test_'))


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


class DependencyGateCoverageTests(unittest.TestCase):
    """The assertion #745 asked for, and the checks that keep it honest."""

    def setUp(self) -> None:
        if not _dependency_gates.WORKFLOW.is_file():
            self.skipTest(f'{_dependency_gates.WORKFLOW} is not present')
        reason = _tiers.guard_unavailable_reason()
        if reason is not None:
            self.skipTest(f'git cannot answer here: {reason}')

    def test_every_gate_a_job_reaches_has_its_dependency_installed(self) -> None:
        """The guard itself: no unrecorded gap between a gate and an install line."""
        unexplained = [
            gap for gap in _dependency_gates.dependency_gate_gaps()
            if gap.flag not in _dependency_gates.DEPENDENCY_GATE_EXCLUSIONS
        ]
        self.assertEqual(
            unexplained, [],
            '\n\n'.join(_dependency_gates.describe_gap(gap) for gap in unexplained))

    def test_the_dpkt_crypto_emoji_and_pycrate_gates_are_covered_on_every_job_reaching_them(self) -> None:
        """What this guard exists to stop regressing, named one flag at a time.

        #737 added ``DPKT`` and #740 added ``crypto``, ``cli`` and ``pycrate`` to
        the install lines. Nothing held those in place, which is #745's
        whole complaint -- deleting ``crypto`` from the ``test`` job would
        re-dark the ESP methods and go green.

        """
        gaps = {gap.flag for gap in _dependency_gates.dependency_gate_gaps()}
        for flag in ('HAS_DPKT', 'HAS_CRYPTO', 'HAS_EMOJI', 'HAS_PYCRATE'):
            with self.subTest(flag=flag):
                self.assertNotIn(flag, gaps)
                self.assertNotIn(flag, _dependency_gates.DEPENDENCY_GATE_EXCLUSIONS)

    def test_the_crawler_dependencies_are_satisfied_by_the_test_extra(self) -> None:
        """Not an exclusion, which is the correction this test records.

        #745's own text lists ``HAS_CRAWLER_DEPS`` alongside ``HAS_VENDOR_DEPS``
        as ruled onto a non-blocking leg. It is not: it asks only for
        ``requests`` and ``bs4``, both of which the ``test`` extra carries
        (#507), so every job installs it. Only ``HAS_VENDOR_DEPS`` -- which
        additionally wants :mod:`html5lib`, and so ``beautifulsoup4[html5lib]``
        -- is genuinely dark.

        """
        gaps = {gap.flag for gap in _dependency_gates.dependency_gate_gaps()}
        self.assertNotIn('HAS_CRAWLER_DEPS', gaps)
        self.assertNotIn('HAS_CRAWLER_DEPS', _dependency_gates.DEPENDENCY_GATE_EXCLUSIONS)
        # The ``test`` extra still lacks html5lib: ``vendor`` closes that gate (#1958).
        self.assertNotIn('test', _dependency_gates.extras_providing('html5lib'))
        self.assertIn('vendor', _dependency_gates.extras_providing('html5lib'))

    def test_the_vendor_extra_closes_every_job_reaching_the_vendor_gates(self) -> None:
        """#1958: the ``latest`` legs install ``vendor``, so html5lib is no gap anywhere.

        #738 ruled these gates onto a non-blocking leg, and ``engine-tests``,
        narrowed to explicit engine paths (#849), runs them nowhere. The owner's
        ruling E on #1958 runs the whole suite on latest CPython, so ``test``'s
        ``latest`` leg and ``gate`` install ``vendor``, and no exclusion records
        a gap.

        """
        reaching = {job.name for job in _dependency_gates.pytest_jobs()
                    for gate in _dependency_gates.gated_scopes()
                    if gate.flag == 'HAS_VENDOR_DEPS' and _dependency_gates.job_reaches(job, gate)}
        self.assertEqual(reaching, {'test', 'gate'})
        gaps = {(gap.flag, gap.job) for gap in _dependency_gates.dependency_gate_gaps()}
        for job in sorted(reaching):
            with self.subTest(job=job):
                self.assertNotIn(('HAS_VENDOR_DEPS', job), gaps)
        self.assertNotIn('HAS_VENDOR_DEPS', _dependency_gates.DEPENDENCY_GATE_EXCLUSIONS)

    def test_the_mypy_gate_is_visible_and_dark_on_every_job_that_reaches_it(self) -> None:
        """#779: a lint-tier tool gated visibly, and declining the install line anyway.

        ``mypy`` is a :file:`Pipfile` ``[dev-packages]`` entry and is in no
        :file:`pyproject.toml` extra, so without a
        :data:`~tests._dependency_gates.MODULE_PROVIDERS` entry an
        ``@unittest.skipUnless`` gate on it is not merely undesirable but
        *impossible* (#779): adding one to
        :file:`tests/vendor/test_vendor_reg_apptype_generator_unit.py` and
        nothing else makes this class fail and error, every error a bare
        ``KeyError: 'mypy'`` out of
        :func:`~tests._dependency_gates.extras_providing`, upstream of any
        :data:`~tests._dependency_gates.DEPENDENCY_GATE_EXCLUSIONS` filtering.
        The entry is what makes the gate expressible; the exclusion is what
        records that *closing* the gap would be the wrong fix, since a type
        checker belongs to :file:`.github/workflows/lint.yml` rather than to a
        pytest install line.

        So the outcome pinned here is deliberately not "no gap". It is a gap on
        exactly the jobs that collect the module, explained rather than
        closed -- and, which is the part #745 cares about, countable at all
        rather than hidden in a function body.

        """
        gates = {(gate.flag, gate.module) for gate in _dependency_gates.gated_scopes()}
        self.assertIn(
            ('HAS_MYPY', 'tests/vendor/test_vendor_reg_apptype_generator_unit.py'), gates,
            'the mypy gate is invisible to the scan again -- an inline skipTest in a '
            'function body is exactly the shape _gates_of() cannot see')

        # An empty answer, not a raised exception: no extra carries mypy, which
        # is why the gap below is real rather than a mapping mistake.
        self.assertEqual(_dependency_gates.extras_providing('mypy'), frozenset())

        gaps = {(gap.flag, gap.job) for gap in _dependency_gates.dependency_gate_gaps()}
        for job in ('test', 'gate'):
            with self.subTest(reaches=job):
                self.assertIn(('HAS_MYPY', job), gaps)
        # integration and pypcap-parity select by fixture tier and never
        # collect tests/vendor/ at all -- the same reason they are absent from
        # HAS_VENDOR_DEPS above. engine-tests (#849) does not reach it
        # either: each matrix.engine cell runs an explicit TEST_PATHS list
        # and none of those lists names tests/vendor/ -- see the HAS_MYPY
        # exclusion's own reason for why that is real and disclosed rather
        # than a mistake here.
        for job in ('integration', 'pypcap-parity', 'engine-tests'):
            with self.subTest(does_not_reach=job):
                self.assertNotIn(('HAS_MYPY', job), gaps)

        exclusion = _dependency_gates.DEPENDENCY_GATE_EXCLUSIONS['HAS_MYPY']
        self.assertEqual(set(exclusion.dark), {'test', 'gate'})

    def test_the_isort_gate_is_visible_and_closed_by_the_test_extra(self) -> None:
        """#766: the same invisible shape as ``mypy``, resolved the opposite way.

        Guards against the shape #766 found in
        :file:`tests/project/test_isort_clean.py`: a ``try: import isort`` inside
        ``setUpClass`` is invisible to :func:`~tests._dependency_gates._gates_of`
        -- it walks a definition's ``decorator_list`` and never a function body --
        and with isort in no :file:`pyproject.toml` extra, the module reports
        ``OK (skipped=1)`` on every leg and the only guard on ``make isort``'s
        recipe lines runs nowhere.

        Where #779 gave ``mypy`` a visible gate and then declined the install
        line, this closes the gap instead, so there is deliberately no
        :data:`~tests._dependency_gates.DEPENDENCY_GATE_EXCLUSIONS` entry to
        assert against. The reason the two rulings differ is specific rather
        than stylistic: that exclusion's own argument is that lint.yml already
        runs mypy over the whole package, so a pytest leg would be a second
        copy -- and lint.yml installs no isort at all, by its own header's
        account, so for isort there is no first copy to defer to.

        The reachability assertion below is load-bearing and is what this test
        has that its ``mypy`` sibling does not need. That one asserts gaps are
        *present*, which cannot pass vacuously; this one asserts they are
        *absent*, which would pass just as well if no job collected the module
        at all -- so which jobs reach the gate is checked directly rather than
        inferred from the absence of a gap.

        """
        gates = [gate for gate in _dependency_gates.gated_scopes()
                 if gate.flag == 'HAS_ISORT']
        self.assertEqual(
            [(gate.module, gate.class_name, gate.func_name) for gate in gates],
            [('tests/project/test_isort_clean.py', 'TestIsortIsCleanOnThePackage', None)],
            'the isort gate is invisible to the scan again -- a try/except ImportError '
            'in setUpClass is exactly the shape _gates_of() cannot see (#766). A '
            'func_name of None is the class-level decorator, which is what gates the '
            'whole module rather than one method of it')

        # Mapped *and* carried, which is the difference from mypy: no extra
        # declares mypy, so extras_providing() answers with the empty set there.
        self.assertEqual(_dependency_gates.extras_providing('isort'),
                         frozenset({'test'}))

        reaching = {job.name for job in _dependency_gates.pytest_jobs()
                    if _dependency_gates.job_reaches(job, gates[0])}
        self.assertEqual(
            reaching, {'project-tests', 'gate'},
            'the module is a project pin, so project-tests runs it and the ignore-shape '
            'leg leaves it out (#1954); the whole-suite one collects tests/project/; '
            'integration and pypcap-parity select by fixture tier and never reach it, '
            'the same reason they are absent from HAS_MYPY above. engine-tests (#849) '
            'does not reach it either -- none of its explicit TEST_PATHS lists names '
            'tests/project/, which is also what keeps it out of HAS_MYPY above')

        gaps = {(gap.flag, gap.job) for gap in _dependency_gates.dependency_gate_gaps()}
        for job in sorted(reaching):
            with self.subTest(reaches=job):
                self.assertNotIn(('HAS_ISORT', job), gaps)

        self.assertNotIn(
            'HAS_ISORT', _dependency_gates.DEPENDENCY_GATE_EXCLUSIONS,
            'the isort gap is closed by an install line, so an exclusion here would be '
            'the vestigial kind test_each_exclusion_still_describes_a_gap_that_is_'
            'really_there refuses')

    def test_each_exclusion_still_describes_a_gap_that_is_really_there(self) -> None:
        """The anti-rot half, and the reason this is an allowlist and not a skip list.

        #745 is explicit that "a bare skip list rots into the same
        invisibility": an entry kept after its gap is closed silences a future
        regression of the same dependency, and nothing would say so. So the
        declared jobs and packages have to match what is derived *exactly*, in
        both directions -- a gap that widens, narrows, moves to another job or
        disappears entirely fails here.

        """
        derived = {}  # type: dict[str, dict[str, tuple[str, ...]]]
        for gap in _dependency_gates.dependency_gate_gaps():
            derived.setdefault(gap.flag, {})[gap.job] = gap.missing

        for flag, exclusion in sorted(_dependency_gates.DEPENDENCY_GATE_EXCLUSIONS.items()):
            with self.subTest(flag=flag):
                self.assertIn(
                    flag, derived,
                    f'{flag} is excluded but no job reaches a gate on it without the '
                    f'dependency -- the gap is closed, so delete the entry'
                )
                self.assertEqual(
                    dict(exclusion.dark), derived[flag],
                    f"{flag}'s exclusion no longer matches the gap it describes"
                )

    def test_each_pypy_exclusion_names_the_modules_dark_on_pypy(self) -> None:
        """#3201: a gate PyPy's install cannot satisfy is in a ``LATEST`` module, or recorded.

        :func:`~tests._dependency_gates.dependency_gate_gaps` credits the ``test``
        extra's ``lxml`` to every leg, PyPy's included, as it evaluates no marker.
        No PyPy leg runs a ``LATEST`` module, so a gate there cannot skip on one; a
        gate in an ``ALL``-tier module does, so its entry names the module.

        """
        derived = _dependency_gates.pypy_dark_modules()
        for name, exclusion in sorted(_dependency_gates.PYPY_EXCLUSIONS.items()):
            with self.subTest(distribution=name):
                self.assertEqual(
                    exclusion.modules, derived[name],
                    f'these ALL-tier modules gate on {name}, which PyPy goes without '
                    f'({exclusion.reason}), so their gated tests skip on a PyPy leg: keep '
                    f'those tests in a LATEST module, or list the module in '
                    f"PYPY_EXCLUSIONS[{name!r}].modules")

    def test_each_exclusion_gives_a_reason_worth_reading(self) -> None:
        """A one-word reason is how a skip list is born."""
        for flag, exclusion in sorted(_dependency_gates.DEPENDENCY_GATE_EXCLUSIONS.items()):
            with self.subTest(flag=flag):
                self.assertGreater(
                    len(exclusion.reason), 120,
                    f"{flag}'s reason is too short to say why the dependency is absent"
                )
                self.assertTrue(
                    re.search(r'#\d+', exclusion.reason)
                    or re.search(r'wheel|toolchain|libpcap|marker|cost|network|tshark',
                                 exclusion.reason),
                    f"{flag}'s reason names neither a ticket nor a concrete obstacle"
                )

    def test_every_gated_flag_is_classified(self) -> None:
        """A newly gated dependency cannot slip through unmapped.

        Three ways to be classified, and no fourth: the flag probes modules that
        :data:`~tests._dependency_gates.MODULE_PROVIDERS` maps, or it is named in
        :data:`~tests._dependency_gates.NON_DISTRIBUTION_FLAGS` because no extra
        could ever satisfy it, or the scan could not resolve it at all -- which
        is a failure, because an unresolved flag requires nothing and so can
        never be reported as a gap.

        A *required* module missing from :data:`~tests._dependency_gates.MODULE_PROVIDERS`
        fails right here, with this message naming it *and the gate's own file
        and line*. An *excluded* one -- the modules
        :func:`~tests._dependency_gates.flag_exclusions` reads off a negated
        probe -- would have neither without this loop: nothing else iterates over
        them, so the same gap would surface only out of
        :func:`~tests._dependency_gates.module_providers`, wherever
        :func:`~tests._dependency_gates.ambiguous_satisfactions` happened to call
        it. Looping over both here is what gives an excluded
        module the same deliberate contract a required one already has, instead
        of an accident of whichever caller reaches it first.

        Both messages below earn their place even though
        :func:`~tests._dependency_gates._top_level_providers` names the module
        and the fix on its own (#779): what that cannot say is *which gate*
        wanted the module, and the location is most of what makes the failure
        actionable. This test is also the only one that reaches the excluded
        half without depending on a job's selection happening to collect the
        gate.

        """
        requirements = _dependency_gates.flag_requirements()
        exclusions = _dependency_gates.flag_exclusions()
        gates = _dependency_gates.gated_scopes()
        # Without this the whole loop passes on an empty scan, which is the one
        # way a classification check can be wrong and silent at the same time.
        self.assertGreater(len(gates), 200, 'the gate scan found almost nothing')

        for gate in gates:
            with self.subTest(flag=gate.flag, module=gate.module, line=gate.lineno):
                if gate.flag in _dependency_gates.NON_DISTRIBUTION_FLAGS:
                    continue
                modules = requirements.get((gate.module, gate.flag))
                self.assertTrue(
                    modules,
                    f'{gate.module}:{gate.lineno} gates on {gate.flag}, whose requirements '
                    f'this scan could not resolve -- teach tests._dependency_gates the '
                    f'shape it is written in, or name it in NON_DISTRIBUTION_FLAGS'
                )
                assert modules is not None
                for module in sorted(modules):
                    self.assertIn(module.partition('.')[0],
                                  _dependency_gates.MODULE_PROVIDERS,
                                  f'{module} has no MODULE_PROVIDERS entry, so nothing '
                                  f'knows which extra installs it')

                for module in sorted(exclusions.get((gate.module, gate.flag), ())):
                    self.assertIn(module.partition('.')[0],
                                  _dependency_gates.MODULE_PROVIDERS,
                                  f'{module} is excluded by {gate.flag}\'s own negated probe '
                                  f'but has no MODULE_PROVIDERS entry, so '
                                  f'ambiguous_satisfactions() would fail resolving it '
                                  f'somewhere that cannot name this gate')

    def test_no_provider_mapping_or_exclusion_is_vestigial(self) -> None:
        """Both tables are exactly as wide as the suite needs them to be --
        for every drift this comparison can see.

        A required module resolves through the *exact* key when
        :data:`~tests._dependency_gates.MODULE_PROVIDERS` has one (``pcap._pcap``,
        which does not want plain ``pcap``'s two-wide entry) and through its
        top-level truncation otherwise -- the same rule
        :func:`~tests._dependency_gates.module_providers` and
        :func:`~tests._dependency_gates.extras_providing` both apply, so
        ``needed`` is built the same way rather than by truncating every
        required module unconditionally.

        One blind spot, not fixed here because nothing else needs it fixed:
        ``needed`` decides *whether* to truncate a required module by asking
        the very dictionary being checked, so deleting a *dotted* key
        (``pcap._pcap``) removes it from both sides of the comparison in the
        same step -- ``needed`` truncates to ``'pcap'`` the moment the exact
        key is gone, and the assertion below stays green. That deletion is
        not vestigial -- :func:`~tests._dependency_gates.module_providers`'s
        callers still need the entry -- it is just invisible to this
        particular test;
        :meth:`DependencyGateScanTests.test_a_negated_probe_is_not_a_requirement`,
        the ``#762`` swap tests below, and
        :meth:`DependencyGateFalsifiabilityTests\
.test_removing_the_negation_or_the_exact_path_reopens_762`'s own mutation all
        pin ``pcap._pcap`` directly and would catch it.

        """
        requirements = _dependency_gates.flag_requirements()
        gated = {gate.flag for gate in _dependency_gates.gated_scopes()}
        required = {module
                    for (_, flag), modules in requirements.items() if flag in gated
                    for module in modules}
        needed = {module if module in _dependency_gates.MODULE_PROVIDERS
                 else module.partition('.')[0]
                 for module in required}

        self.assertEqual(set(_dependency_gates.MODULE_PROVIDERS), needed)
        self.assertLessEqual(set(_dependency_gates.NON_DISTRIBUTION_FLAGS),
                             {flag for (_, flag) in requirements})
        self.assertEqual(
            set(_dependency_gates.NON_DISTRIBUTION_FLAGS)
            & set(_dependency_gates.DEPENDENCY_GATE_EXCLUSIONS), set(),
            'a flag no extra could satisfy does not also need an exclusion')

    def test_mutually_exclusive_imports_matches_its_derivation(self) -> None:
        """The liveness half :data:`~tests._dependency_gates.MUTUALLY_EXCLUSIVE_IMPORTS` needs.

        A hand-written set can misname which distribution is right for an
        entry it already has, but it cannot notice a *third* name going
        contested that nobody added -- the exact shape #745's own docstring
        warns a skip list rots into. Comparing it against
        :func:`~tests._dependency_gates.contested_imports`, which counts how
        many of a :data:`~tests._dependency_gates.MODULE_PROVIDERS` entry's
        alternatives some declared extra resolves, is what would
        catch that: an entry gaining a second *live* alternative without a
        matching addition here fails this assertion rather than silently
        reopening #762 under a name nobody scoped
        :func:`~tests._dependency_gates.ambiguous_satisfactions` to.

        """
        self.assertEqual(_dependency_gates.MUTUALLY_EXCLUSIVE_IMPORTS,
                         _dependency_gates.contested_imports())

    def test_no_gate_is_satisfied_through_the_wrong_half_of_an_ambiguous_import(self) -> None:
        """#762: a satisfied gate has to resolve to the *right* distribution.

        :meth:`test_every_gate_a_job_reaches_has_its_dependency_installed` only
        asks whether at least one distribution the job installs ships the
        module a gate needs -- which cannot tell PyPCAP's ``pcap`` from
        pcap-ct's, since both are registered under the one
        :data:`~tests._dependency_gates.MODULE_PROVIDERS` entry. This is that
        check's complement: every ``(job, gate)`` pair the gaps pass calls
        satisfied has to resolve to exactly the distribution that is legitimate
        for it -- derived from :func:`~tests._dependency_gates.module_providers`
        and :func:`~tests._dependency_gates.module_flag_exclusions`, not a
        hand-maintained table -- wherever more than one distribution could have
        supplied the import.

        """
        findings = _dependency_gates.ambiguous_satisfactions()
        self.assertEqual(
            findings, (),
            '\n\n'.join(_dependency_gates.describe_ambiguous_satisfaction(finding)
                       for finding in findings))


class DependencyGateFalsifiabilityTests(unittest.TestCase):
    """Break the install lines on a copy, and watch the guard fire.

    These are the only tests here that prove the guard is capable of failing at
    all: every assertion in :class:`DependencyGateCoverageTests` passes on
    a tree that is correct, and a wrong analysis would pass just as quietly on
    one that had been broken.

    """

    def setUp(self) -> None:
        if not _dependency_gates.WORKFLOW.is_file():
            self.skipTest(f'{_dependency_gates.WORKFLOW} is not present')
        reason = _tiers.guard_unavailable_reason()
        if reason is not None:
            self.skipTest(f'git cannot answer here: {reason}')

    def test_removing_crypto_from_the_test_job_is_caught(self) -> None:
        """#745's worked example: dropping ``crypto`` from the ``test`` job must not stay green."""
        # #1958: from both of `test`'s lines, the one every leg runs and the one
        # `latest` adds, since the second alone runs the gate. The first is pinned
        # to its extras by tests/project/test_whole_suite_on_latest_1958.py.
        doctored = doctored_workflow(self, "'.[test,DPKT,crypto,asn1]'", "'.[test,DPKT,asn1]'")
        text = doctored.read_text(encoding='utf-8')
        latest = "'.[test,Scapy,DPKT,crypto,cli,asn1,vendor,docs,PyShark]'"
        self.assertIn(latest, text)
        doctored.write_text(text.replace(latest, latest.replace('crypto,', '')), encoding='utf-8')

        gaps = {(gap.flag, gap.job): gap
                for gap in _dependency_gates.dependency_gate_gaps(doctored)}
        self.assertIn(('HAS_CRYPTO', 'test'), gaps)

        gap = gaps[('HAS_CRYPTO', 'test')]
        self.assertEqual(gap.missing, ('cryptography',))
        # #2324 dropped this test's `len(gap.gates)` pin and kept the set equality as the
        # structural claim, so a module that legitimately gains a crypto gate is added
        # here rather than the assertion being loosened. Past the first and the last two,
        # each needs `cryptography` for some cases only: #2411's for one AEAD-tag case,
        # #2939's for its signature class, #2958's for its known answers and round trips,
        # #2963's for its AEAD and implicit IV cases, #3229's for its AES-GCM cases, #3265's
        # for its AES-GCM and Scapy cases, #2965's for AH's AES-CMAC-96 case, #3009's for
        # Camellia and AES-XCBC, and #3652's for AH's AES-GMAC cases; #3253's and #3262's seal
        # every case under AEAD, so need it all.
        self.assertEqual({gate.module for gate in gap.gates},
                         {'tests/protocols/internet/test_esp_unit.py',
                          'tests/protocols/internet/test_esp_message_prefix_2411_unit.py',
                          'tests/protocols/internet/test_hip_auth_2939_unit.py',
                          'tests/protocols/internet/test_esp_transforms_2958_unit.py',
                          'tests/protocols/internet/test_esp_esn_2963_unit.py',
                          'tests/protocols/internet/test_esp_esn_mimic_3229_unit.py',
                          'tests/protocols/internet/test_esp_esn_mimic_3265_unit.py',
                          'tests/protocols/internet/test_ah_icv_2965_unit.py',
                          'tests/protocols/internet/test_esp_gost_camellia_3009_unit.py',
                          'tests/protocols/internet/test_ah_gmac_3652_unit.py',
                          'tests/protocols/internet/test_esp_iiv_nonce_mimic_3253_unit.py',
                          'tests/protocols/internet/test_esp_gcm_iiv_tag_mimic_3262_unit.py'})

        message = _dependency_gates.describe_gap(gap)
        self.assertIn("the 'test' job", message)
        self.assertIn('cryptography', message)
        self.assertIn('crypto', message)
        self.assertIn('test_esp_unit.py', message)
        self.assertIn('test_esp_message_prefix_2411_unit.py', message)
        self.assertIn('test_hip_auth_2939_unit.py', message)

        self.assertNotIn(
            'HAS_CRYPTO', _dependency_gates.DEPENDENCY_GATE_EXCLUSIONS,
            'the exclusion list would swallow the gap this test relies on'
        )

    def test_dropping_an_extra_darkens_attribute_and_inline_gates(self) -> None:
        """``test`` gets ``requests`` from its own extra and ``vendor``, ``pyshark`` from its ``latest`` line."""
        latest = "'.[test,Scapy,DPKT,crypto,cli,asn1,vendor,docs,PyShark]'"
        doctored = doctored_workflow(self, latest, "'.[test,Scapy,DPKT,crypto,cli,asn1,docs]'")
        pyproject = doctored_pyproject(self, '\n    "requests",\n    "beautifulsoup4",\n',
                                       '\n    "beautifulsoup4",\n')
        with unittest.mock.patch.object(_dependency_gates, 'PYPROJECT', pyproject):
            gaps = {(gap.flag, gap.job): gap for gap in _dependency_gates.dependency_gate_gaps(doctored)}

        vendor = gaps[('HAS_VENDOR_DEPS', 'test')]
        self.assertIn(('tests/test_windows_posix_gates_2102_unit.py', 'vendor_cases'),
                      {(gate.module, gate.via) for gate in vendor.gates})
        self.assertIn('tests/test_windows_posix_gates_2102_unit.py:101',
                      _dependency_gates.describe_gap(vendor))

        inline = gaps[("importlib.util.find_spec('pyshark') is not None", 'test')]
        self.assertEqual(inline.missing, ('pyshark',))
        self.assertIn('tests/toolkit/test_sctp_traceflow_adapters_3198_unit.py',
                      {gate.module for gate in inline.gates})

    def test_an_or_of_probes_goes_dark_only_without_either_side(self) -> None:
        """#2840's ``dpkt or scapy`` gate: ``test`` keeps ``dpkt`` without ``Scapy``, and loses it with ``DPKT``."""
        label = "importlib.util.find_spec('dpkt') or importlib.util.find_spec('scapy')"
        latest = "'.[test,Scapy,DPKT,crypto,cli,asn1,vendor,docs,PyShark]'"
        doctored = doctored_workflow(self, latest, latest.replace('Scapy,', ''))
        self.assertNotIn((label, 'test'),
                         {(gap.flag, gap.job) for gap in _dependency_gates.dependency_gate_gaps(doctored)})

        text = doctored.read_text(encoding='utf-8')
        base = "'.[test,DPKT,crypto,asn1]'"
        self.assertIn(base, text)
        doctored.write_text(text.replace(base, "'.[test,crypto,asn1]'", 1)
                            .replace(latest.replace('Scapy,', ''), latest.replace('Scapy,DPKT,', ''), 1),
                            encoding='utf-8')
        gaps = {(gap.flag, gap.job): gap for gap in _dependency_gates.dependency_gate_gaps(doctored)}
        self.assertEqual(gaps[(label, 'test')].missing, ('dpkt', 'scapy'))
        self.assertEqual([gate.module for gate in gaps[(label, 'test')].gates],
                         ['tests/foundation/test_extraction_stop_sentinels_2840_unit.py'])

    def test_moving_an_lxml_gate_to_the_all_tier_is_caught(self) -> None:
        """#3201: the CI Timing module in the ``ALL`` tier would skip its lxml tests on PyPy."""
        moved = 'tests/project/test_ci_timing.py'
        module_tier = _tiers.module_tier

        def tier(path: 'pathlib.Path | str') -> 'str':
            return _tiers.TIER_ALL if str(path) == moved else module_tier(path)

        with unittest.mock.patch.object(_tiers, 'module_tier', tier):
            derived = _dependency_gates.pypy_dark_modules()
        self.assertIn(moved, derived['lxml'])
        self.assertNotIn(moved, _dependency_gates.PYPY_EXCLUSIONS['lxml'].modules)

    def test_dropping_isort_from_the_test_extra_is_caught(self) -> None:
        """#766's own prediction, measured: the gap the install line closes is real.

        Every assertion in
        :meth:`DependencyGateCoverageTests.test_the_isort_gate_is_visible_and_closed_by_the_test_extra`
        says a gap is *absent*, and an analysis that had quietly stopped
        resolving ``HAS_ISORT`` at all would satisfy every one of them. So this
        takes the requirement back out on a copy and requires the gaps to
        reappear -- which is also the state #766 predicts for a visible gate
        while no pytest install line carries isort, and the reason the gate and
        the install line go together.

        This mutates :file:`pyproject.toml` rather than the workflow because
        there is no isort to remove from an install line: every pytest job
        already installs ``test``, so the extra's own contents are where the
        dependency enters.

        """
        doctored = doctored_pyproject(self, '\n    "isort",\n', '\n')
        with unittest.mock.patch.object(_dependency_gates, 'PYPROJECT', doctored):
            self.assertEqual(
                _dependency_gates.extras_providing('isort'), frozenset(),
                'the mutation did not take -- some other extra still carries isort')
            gaps = {(gap.flag, gap.job): gap
                    for gap in _dependency_gates.dependency_gate_gaps()}

            # engine-tests (#849) does not reach tests/project/ at all -- see
            # test_the_isort_gate_is_visible_and_closed_by_the_test_extra above.
            # #1954: the module is a project pin, which project-tests runs instead of test.
            self.assertEqual(
                sorted(job for (flag, job) in gaps if flag == 'HAS_ISORT'),
                ['gate', 'project-tests'])

            gap = gaps[('HAS_ISORT', 'project-tests')]
            self.assertEqual(gap.missing, ('isort',))
            self.assertEqual({gate.module for gate in gap.gates},
                             {'tests/project/test_isort_clean.py'})

            message = _dependency_gates.describe_gap(gap)
            self.assertIn("the 'project-tests' job", message)
            self.assertIn('isort', message)
            self.assertIn('test_isort_clean.py', message)

        self.assertNotIn(
            'HAS_ISORT', _dependency_gates.DEPENDENCY_GATE_EXCLUSIONS,
            'the exclusion list would swallow the gap this test relies on')

    def test_removing_dpkt_is_caught_on_every_job_that_installs_it(self) -> None:
        """#729's defect, restaged. Every job installing ``DPKT`` via a comma list goes dark.

        ``pypcap-parity`` (#751) is among them, carrying its own ``DPKT`` for
        :file:`examples/generators/make_samples.py`.

        engine-tests is not: it chooses its extra per matrix.engine cell (#849)
        rather than from the shared comma-joined extras list this test doctors,
        so the literal ``'DPKT,'``/``',DPKT'`` substitution below does not touch
        it -- and, separately, no engine-tests ``TEST_PATHS`` list names
        test_runtime_engines.py, so there is no DPKT-via-engine-tests gap for
        this doctoring to reopen. Nor has it a DPKT cell (#1538): such a cell
        would run only test_dpkt_unit.py, which ``test`` runs too.

        """
        text = _dependency_gates.WORKFLOW.read_text(encoding='utf-8')
        doctored = doctored_workflow(self, text, text.replace('DPKT,', '').replace(',DPKT', ''))

        gaps = {gap.job: gap for gap in _dependency_gates.dependency_gate_gaps(doctored)
                if gap.flag == 'HAS_DPKT'}
        self.assertEqual(sorted(gaps), ['gate', 'integration', 'pypcap-parity', 'test'])
        for job, gap in sorted(gaps.items()):
            with self.subTest(job=job):
                self.assertEqual(gap.missing, ('dpkt',))

    def test_removing_cli_only_darkens_the_jobs_that_reach_the_emoji_gates(self) -> None:
        """Precision, not just detection.

        Every ``HAS_EMOJI`` gate is in :file:`tests/integration/test_cli_subprocess.py`,
        which the ``test`` job ignores wholesale and no ``engine-tests`` cell
        names. So
        dropping ``cli`` must be reported against ``integration``, ``gate`` and
        ``pypcap-parity`` -- #751's job that mirrors ``integration``'s
        fixture-tier selection and so reaches the same gate -- and *not*
        against ``test`` or ``engine-tests``: a guard that flagged those two as
        well would be noise, and noise is what gets a guard allowlisted into
        uselessness.

        """
        text = _dependency_gates.WORKFLOW.read_text(encoding='utf-8')
        doctored = doctored_workflow(self, text, text.replace(',cli', ''))

        jobs = sorted(gap.job for gap in _dependency_gates.dependency_gate_gaps(doctored)
                      if gap.flag == 'HAS_EMOJI')
        self.assertEqual(jobs, ['gate', 'integration', 'pypcap-parity'])

    def test_swapping_pypcap_parity_to_pcap_ct_is_an_ambiguous_satisfaction(self) -> None:
        """#762, direction one: the wrong half of the ``pcap`` ambiguity, installed.

        ``pypcap-parity`` swapped from the ``PyPCAP`` extra to ``PCAP_CT`` still
        reaches every ``HAS_PYPCAP`` gate, and
        :func:`~tests._dependency_gates.dependency_gate_gaps` still calls them
        satisfied -- pcap-ct ships the same top-level ``pcap`` module, so this is
        exactly the blind spot :func:`~tests._dependency_gates.dependency_gate_gaps`
        cannot see on its own. :func:`~tests._dependency_gates.ambiguous_satisfactions`
        is what catches it.

        """
        doctored = doctored_workflow(
            self,
            "python util/pip_install.py -e '.[test,Scapy,DPKT,cli,PyShark,PyPCAP,PyPCAPFile]'",
            "python util/pip_install.py -e '.[test,Scapy,DPKT,cli,PyShark,PCAP_CT,PyPCAPFile]'",
        )

        gaps = {(gap.flag, gap.job) for gap in _dependency_gates.dependency_gate_gaps(doctored)}
        self.assertNotIn(
            ('HAS_PYPCAP', 'pypcap-parity'), gaps,
            'the premise of this test: dependency_gate_gaps must still see no gap on this '
            'job, which is exactly what makes the blind spot invisible to it')

        findings = {(finding.job, finding.flag): finding
                   for finding in _dependency_gates.ambiguous_satisfactions(doctored)}
        self.assertIn(('pypcap-parity', 'HAS_PYPCAP'), findings)
        finding = findings[('pypcap-parity', 'HAS_PYPCAP')]
        self.assertEqual(finding.module, 'pcap')
        self.assertEqual(finding.providers, frozenset({'pypcap', 'pcap-ct'}))
        self.assertEqual(finding.satisfied, frozenset({'pcap-ct'}))

        self.assertEqual(finding.valid, frozenset({'pypcap'}))

        message = _dependency_gates.describe_ambiguous_satisfaction(finding)
        self.assertIn("'pypcap-parity'", message)
        self.assertIn('HAS_PYPCAP', message)
        self.assertIn("it resolves to ['pcap-ct']", message)
        self.assertIn("not to ['pypcap']", message)

    def test_swapping_engine_tests_to_pypcap_is_an_ambiguous_satisfaction(self) -> None:
        """#762, direction two: the wrong half of the ``pcap._pcap`` ambiguity.

        ``engine-tests``'s ``PCAP_CT`` cell (#849: a ``case "$ENGINE" in ...``
        block chooses the extra, not a shared comma-joined install line)
        swapped to install ``PyPCAP`` instead still reaches the
        ``HAS_PCAP_CT`` gate -- its ``TEST_PATHS`` mapping is keyed on the
        engine name ``'PCAP_CT'``, untouched by this doctoring -- and still
        reads as satisfied to
        :func:`~tests._dependency_gates.dependency_gate_gaps`, for the
        mirrored reason: ``extras_providing`` truncates ``pcap._pcap`` to
        ``pcap`` before its lookup, per :mod:`tests._dependency_gates`'s own
        docstring.

        """
        doctored = doctored_workflow(
            self,
            'PCAP_CT) EXTRA=PCAP_CT;',
            'PCAP_CT) EXTRA=PyPCAP;',
        )

        gaps = {(gap.flag, gap.job) for gap in _dependency_gates.dependency_gate_gaps(doctored)}
        self.assertNotIn(('HAS_PCAP_CT', 'engine-tests'), gaps)

        findings = {(finding.job, finding.flag): finding
                   for finding in _dependency_gates.ambiguous_satisfactions(doctored)}
        self.assertIn(('engine-tests', 'HAS_PCAP_CT'), findings)
        finding = findings[('engine-tests', 'HAS_PCAP_CT')]
        self.assertEqual(finding.module, 'pcap._pcap')
        self.assertEqual(finding.providers, frozenset({'pypcap', 'pcap-ct'}))
        self.assertEqual(finding.satisfied, frozenset({'pypcap'}))
        self.assertEqual(finding.valid, frozenset({'pcap-ct'}))

    def test_gaining_the_vendor_extra_is_not_an_ambiguous_satisfaction(self) -> None:
        """The html5lib near-miss: two requirement strings, one distribution.

        ``html5lib`` has two entries in
        :data:`~tests._dependency_gates.MODULE_PROVIDERS`
        (``beautifulsoup4[html5lib]`` and plain ``html5lib``), the same shape
        as ``pcap``'s two. The difference is that both name the *same*
        distribution -- pyproject.toml never declares bare ``html5lib`` -- so
        gaining the ``vendor`` extra (closing #738's ``HAS_VENDOR_DEPS`` gap)
        must not read as ambiguous the way installing the wrong ``pcap``
        distribution does. Scoping
        :func:`~tests._dependency_gates.ambiguous_satisfactions` to
        :data:`~tests._dependency_gates.MUTUALLY_EXCLUSIVE_IMPORTS` rather than
        to every :data:`~tests._dependency_gates.MODULE_PROVIDERS` entry with
        more than one requirement string is what keeps it that way.

        """
        doctored = doctored_workflow(
            self,
            "python util/pip_install.py -e '.[test,DPKT,crypto,asn1]'",
            "python util/pip_install.py -e '.[test,DPKT,crypto,asn1,vendor]'",
        )

        gaps = {(gap.flag, gap.job) for gap in _dependency_gates.dependency_gate_gaps(doctored)}
        self.assertNotIn(
            ('HAS_VENDOR_DEPS', 'test'), gaps,
            'the premise of this test: gaining vendor must actually close the gap on '
            'this job, or there is no ambiguity question to ask about it')

        findings = _dependency_gates.ambiguous_satisfactions(doctored)
        self.assertEqual(
            findings, (),
            '\n\n'.join(_dependency_gates.describe_ambiguous_satisfaction(finding)
                       for finding in findings))

    def test_removing_the_negation_or_the_exact_path_reopens_762(self) -> None:
        """Anti-rot: both halves of the fix are load-bearing, checked by removing each.

        Neither doctored scenario above is caught by :func:`~tests._dependency_gates
        .dependency_gate_gaps` on its own (that is their whole premise). If
        either of :func:`~tests._dependency_gates.ambiguous_satisfactions`'s
        two extra sources of information stopped being consulted, the
        corresponding scenario would go back to being invisible -- which is
        exactly what removing each one in turn demonstrates.

        """
        doctored_pypcap_parity = doctored_workflow(
            self,
            "python util/pip_install.py -e '.[test,Scapy,DPKT,cli,PyShark,PyPCAP,PyPCAPFile]'",
            "python util/pip_install.py -e '.[test,Scapy,DPKT,cli,PyShark,PCAP_CT,PyPCAPFile]'",
        )
        doctored_engine_tests = doctored_workflow(
            self,
            'PCAP_CT) EXTRA=PCAP_CT;',
            'PCAP_CT) EXTRA=PyPCAP;',
        )

        with self.subTest(mutation='flag_exclusions stubbed to report nothing'):
            with unittest.mock.patch.object(_dependency_gates, 'flag_exclusions', lambda: {}):
                findings = {(finding.job, finding.flag)
                           for finding in
                           _dependency_gates.ambiguous_satisfactions(doctored_pypcap_parity)}
            self.assertNotIn(
                ('pypcap-parity', 'HAS_PYPCAP'), findings,
                'without HAS_PYPCAP\'s own negated probe, nothing disqualifies pcap-ct from '
                'plain pcap\'s two-wide entry, and the #762 shape goes uncaught again')

        with self.subTest(mutation="MODULE_PROVIDERS['pcap._pcap'] widened back to both"):
            with unittest.mock.patch.dict(_dependency_gates.MODULE_PROVIDERS,
                                          {'pcap._pcap': ('pypcap', 'pcap-ct')}):
                findings = {(finding.job, finding.flag)
                           for finding in
                           _dependency_gates.ambiguous_satisfactions(doctored_engine_tests)}
            self.assertNotIn(
                ('engine-tests', 'HAS_PCAP_CT'), findings,
                'without the exact-path entry, pcap._pcap falls back to the same two-wide '
                'set as plain pcap, and the #762 shape goes uncaught again')

    def test_a_third_contested_name_going_undeclared_is_caught(self) -> None:
        """Falsifiability for the liveness comparison itself.

        A hand-written set passing a comparison against itself proves
        nothing; this shows the comparison distinguishes a set that
        has drifted from one that has not. Doctoring in a module with two
        *live* alternatives -- ``requests`` and ``cryptography`` are both
        already installed everywhere, so both resolve for real, unlike
        ``html5lib``'s second -- and never adding it to
        :data:`~tests._dependency_gates.MUTUALLY_EXCLUSIVE_IMPORTS` is exactly
        the omission the real table must not make.

        """
        with unittest.mock.patch.dict(_dependency_gates.MODULE_PROVIDERS,
                                      {'fakemod': ('requests', 'cryptography')}):
            derived = _dependency_gates.contested_imports()
            self.assertIn(
                'fakemod', derived,
                'the premise of this test: two live alternatives must make it contested')
            self.assertNotEqual(
                _dependency_gates.MUTUALLY_EXCLUSIVE_IMPORTS, derived,
                'the real table was never told about fakemod, so it must disagree here')

    def test_a_non_distribution_flag_is_not_reported_even_when_doctored_ambiguous(self) -> None:
        """:data:`~tests._dependency_gates.NON_DISTRIBUTION_FLAGS`, exercised for real.

        ``HAS_PYSHARK`` never reaches
        :func:`~tests._dependency_gates.ambiguous_satisfactions`'s
        ``MUTUALLY_EXCLUSIVE_IMPORTS`` branch at all -- ``pyshark`` has one
        provider -- so naming it in ``NON_DISTRIBUTION_FLAGS`` would still
        report nothing whether or not this function's own skip line ran,
        which proves nothing about that line specifically. ``HAS_PYPCAP`` on
        the doctored ``pypcap-parity`` workflow does reach it -- there is a
        real finding to suppress -- so naming *that* flag here is what
        exercises the skip.

        """
        doctored = doctored_workflow(
            self,
            "python util/pip_install.py -e '.[test,Scapy,DPKT,cli,PyShark,PyPCAP,PyPCAPFile]'",
            "python util/pip_install.py -e '.[test,Scapy,DPKT,cli,PyShark,PCAP_CT,PyPCAPFile]'",
        )

        findings = {(f.job, f.flag) for f in _dependency_gates.ambiguous_satisfactions(doctored)}
        self.assertIn(
            ('pypcap-parity', 'HAS_PYPCAP'), findings,
            'the premise of this test: there must be a real finding here to suppress')

        with unittest.mock.patch.dict(_dependency_gates.NON_DISTRIBUTION_FLAGS,
                                      {'HAS_PYPCAP': 'stood in for this test'}):
            findings = {(f.job, f.flag)
                       for f in _dependency_gates.ambiguous_satisfactions(doctored)}
        self.assertNotIn(('pypcap-parity', 'HAS_PYPCAP'), findings)

    def test_deleting_an_engine_from_the_matrix_list_is_caught(self) -> None:
        """#849: ``_engine_matrix_variants`` checks its case arms against ``engine:``.

        Guards against the function building its :class:`Job` set purely from the
        ``case "$ENGINE" in ...`` arms without checking them against the ``engine:``
        matrix list, so that deleting ``- PyShark`` -- the ordinary way anyone
        retires a cell -- leaves the case arms (still naming ``PyShark``) as the
        only source of truth.
        Measured without the fix: ``pytest_jobs`` raised nothing, the returned
        :class:`Job` set still credited a ``PyShark`` engine-tests cell with
        ``test_pyshark_engine.py``'s ``HAS_PYSHARK`` methods, and
        ``dependency_gate_gaps`` reported no ``('HAS_PYSHARK', 'engine-tests')`` gap --
        green, while the retired cell did not run in CI at all. This is the hard
        acceptance criterion: this exact doctoring must raise :class:`AssertionError`.

        """
        doctored = doctored_workflow(self, '          - PyShark\n', '')

        with self.assertRaises(AssertionError) as ctx:
            _dependency_gates.pytest_jobs(doctored)

        message = str(ctx.exception)
        self.assertIn("engine-tests", message)
        self.assertIn('PyShark', message)

    def test_a_second_baseline_install_line_is_caught(self) -> None:
        """The ``base_installs`` branch of ``_engine_matrix_variants``, exercised.

        Each of that function's ``raise AssertionError`` branches needs a test, as
        :func:`doctored_workflow`'s docstring says ("the only honest way to show a guard works is to
        break the thing it guards and watch it fire"). Doctoring in a
        second literal ``pip install -e '.[...]'`` baseline line makes the count the
        function checks for (exactly one) come out to two.

        """
        doctored = doctored_workflow(
            self,
            "python -m pip install -e '.[test]'",
            "python -m pip install -e '.[test]'\n          python -m pip install -e '.[test]'",
        )

        with self.assertRaises(AssertionError) as ctx:
            _dependency_gates.pytest_jobs(doctored)

        message = str(ctx.exception)
        self.assertIn('engine-tests', message)
        self.assertIn('2', message)

    def test_deleting_every_test_paths_case_arm_is_caught(self) -> None:
        """The empty ``engine_paths`` branch of ``_engine_matrix_variants``, exercised.

        Without a single ``ENGINE) TEST_PATHS="..."`` arm left, this guard has nothing to
        build a :class:`Job` from at all and must say so rather than returning an empty,
        silently-vacuous result.

        """
        text = _dependency_gates.WORKFLOW.read_text(encoding='utf-8')
        # More than one `case "$ENGINE" in ... esac` block is in this job -- the install step's
        # (`EXTRA=` arms) and the pytest step's (`TEST_PATHS=` arms) -- so finding the
        # first match is not enough; pick the one that carries `TEST_PATHS=`.
        matches = [m for m in re.finditer(r'(?m)^( +)case "\$ENGINE" in\n(?:.*\n)*?\1esac\n', text)
                  if 'TEST_PATHS=' in m.group(0)]
        self.assertEqual(len(matches), 1, 'expected exactly one TEST_PATHS case block to doctor')
        match = matches[0]
        block = match.group(0)
        indent = match.group(1)
        doctored = doctored_workflow(self, block, f'{indent}case "$ENGINE" in\n{indent}esac\n')

        with self.assertRaises(AssertionError) as ctx:
            _dependency_gates.pytest_jobs(doctored)

        message = str(ctx.exception)
        self.assertIn('engine-tests', message)
        self.assertIn('TEST_PATHS', message)

    def test_a_test_paths_arm_with_no_matching_extra_arm_is_caught(self) -> None:
        """``_engine_matrix_variants``'s per-engine ``extra is None`` branch, exercised.

        Commenting out one engine's ``EXTRA=`` arm -- rather than renaming it, which the
        matrix-list-vs-case-arms equality check above would catch first, for a
        different reason -- leaves Scapy declared in the ``engine:`` list and still
        present in ``engine_paths`` (so the equality check sees the same engines on
        both sides and stays quiet), but with no ``EXTRA=`` arm of its own: exactly the
        shape the per-engine loop's own check exists for.

        """
        doctored = doctored_workflow(self, 'Scapy) EXTRA=Scapy;', '# Scapy) EXTRA=Scapy;')

        with self.assertRaises(AssertionError) as ctx:
            _dependency_gates.pytest_jobs(doctored)

        message = str(ctx.exception)
        self.assertIn('engine-tests', message)
        self.assertIn('Scapy', message)

    def test_a_commented_out_test_paths_arm_does_not_silently_win(self) -> None:
        """A commented-out ``TEST_PATHS`` arm never overrides the live one (#849).

        ``dict()`` over ``re.findall()`` is last-wins, so a *commented-out*
        ``ENGINE) TEST_PATHS="..."`` arm placed after the live one would silently
        override it -- the same comment-vs-code confusion #849's cross-review
        found in :mod:`tests._dependency_gates`'s ``pip install -e`` scan, in the
        case-arm scan instead. Stripping ``#``-prefixed lines before every regex in
        :func:`~tests._dependency_gates._engine_matrix_variants` is what keeps a
        commented-out arm from being read as a live one.

        """
        live = ('PyShark) TEST_PATHS="tests/toolkit/test_pyshark_unit.py '
                'tests/foundation/engines/test_pyshark_engine.py '
                'tests/foundation/engines/test_engine_verbose_callback_1874_unit.py" ;;')
        doctored = doctored_workflow(
            self,
            live,
            live + '\n'
            '            # PyShark) TEST_PATHS="tests/toolkit/test_pypcap_unit.py" ;;',
        )

        jobs = _dependency_gates.pytest_jobs(doctored)
        pyshark_jobs = [job for job in jobs if job.name == 'engine-tests' and 'PyShark' in job.extras]
        self.assertEqual(len(pyshark_jobs), 1)
        self.assertEqual(pyshark_jobs[0].paths, ('tests/toolkit/test_pyshark_unit.py',
                                                 'tests/foundation/engines/test_pyshark_engine.py',
                                                 'tests/foundation/engines/test_engine_verbose_callback_1874_unit.py'))

    def test_the_undoctored_workflow_produces_no_unexplained_gap(self) -> None:
        """The control: the tests above fail for the doctoring, not by default."""
        unexplained = [gap for gap in _dependency_gates.dependency_gate_gaps()
                       if gap.flag not in _dependency_gates.DEPENDENCY_GATE_EXCLUSIONS]
        self.assertEqual(unexplained, [])
        self.assertEqual(_dependency_gates.ambiguous_satisfactions(), ())

    def test_describe_ambiguous_satisfaction_names_residual_ambiguity_too(self) -> None:
        """The other branch of :func:`~tests._dependency_gates.describe_ambiguous_satisfaction`.

        Both real findings above are the "resolved to something illegitimate"
        shape. The other shape -- resolved to more than one distribution even
        after narrowing to the legitimate set -- has no real workflow state
        that produces it (the legitimate set for each watched flag is
        always a singleton), so it needs its own construction to reach.

        """
        finding = _dependency_gates.AmbiguousProvider(
            flag='HAS_MADE_UP', job='made-up-job', module='pcap',
            providers=frozenset({'pypcap', 'pcap-ct'}),
            satisfied=frozenset({'pypcap', 'pcap-ct'}),
            valid=frozenset({'pypcap', 'pcap-ct'}))

        message = _dependency_gates.describe_ambiguous_satisfaction(finding)
        self.assertIn('more than one legitimate distribution at once', message)
        self.assertIn('HAS_MADE_UP', message)
        self.assertIn('made-up-job', message)


class DependencyGateDegradationTests(unittest.TestCase):
    """What happens when an input is malformed, missing, or not what was assumed.

    Same posture as :class:`~tests.test_tier_guard.DegradationTests` with one
    deliberate difference: a module this scan cannot read is a reason to stay
    quiet, but a :file:`pyproject.toml` or workflow it cannot read is a reason to
    fail. The first can happen in a checkout that is mid-edit; the second means
    the guard would be reasoning about extras or jobs it never found, which is
    precisely the vacuous pass #745 is about.

    """

    def setUp(self) -> None:
        tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-dependency-gates-')
        self.addCleanup(tmpdir.cleanup)
        self.tmp_path = pathlib.Path(tmpdir.name)

    def test_an_unparseable_module_is_skipped_rather_than_crashing_the_scan(self) -> None:
        """One broken file must not take the whole guard with it -- pytest reports it."""
        module = write_module(self.tmp_path, 'test_broken_unit.py', """
            @unittest.skipUnless(HAS_DPKT,
            class Tests(:
            """)
        self.assertEqual(_dependency_gates.module_gates(module, 'test_broken_unit.py'), ())
        self.assertEqual(_dependency_gates.module_flag_requirements(module), {})
        self.assertEqual(_dependency_gates.module_flag_exclusions(module), {})
        # #4360: past the tokenizer's indentation limit, so not parsed; brackets past it overflow 3.8's parser first.
        nested = write_module(self.tmp_path, 'test_nested_unit.py', ''.join(
            ' ' * depth + 'if 1:\n' for depth in range(101)) + ' ' * 101 + 'pass\n')
        self.assertEqual(_dependency_gates.module_gates(nested, 'test_nested_unit.py'), ())

        # A suite holding one: the gate scan reads no helper, but the flag reading reads every module.
        root = self.tmp_path / 'suite'
        (root / 'tests').mkdir(parents=True)
        write_module(root / 'tests', '_broken.py', 'def (:\n')
        cached = (_dependency_gates._suite_readings, _dependency_gates.gated_scopes,
                  _dependency_gates.flag_requirements)
        with unittest.mock.patch.object(_tiers, 'ROOT', root), \
                unittest.mock.patch.object(_tiers, 'TESTS_ROOT', root / 'tests'):
            for function in cached:
                function.cache_clear()
            try:
                self.assertEqual(_dependency_gates.gated_scopes(), ())
                self.assertEqual(_dependency_gates.flag_requirements(), {})
            finally:
                for function in cached:
                    function.cache_clear()

    def test_a_missing_module_is_skipped_too(self) -> None:
        absent = self.tmp_path / 'test_absent_unit.py'
        self.assertEqual(_dependency_gates.module_gates(absent, 'test_absent_unit.py'), ())
        self.assertEqual(_dependency_gates.module_flag_requirements(absent), {})
        self.assertEqual(_dependency_gates.module_flag_exclusions(absent), {})

    def test_a_module_is_read_by_its_encoding_cookie_and_one_that_cannot_be_decoded_is_skipped(self) -> None:
        """A test module or a module it imports is read as Python decodes it, by its encoding cookie (PEP 263);
        a test module that does not decode so gates nothing, as one that does not parse, and a module it imports
        may set anything on it, as JarryShaw/DictDumper@ef0b736 pins it (#4319)."""
        header = "import importlib.util\nN = 'json'\n"
        conditions = ('importlib.util.find_spec(N) is not None', "importlib.util.find_spec('json') is not None")
        cookie = b'# -*- coding: latin-1 -*-\n# \xe9\n'
        rows = {
            'a test module in latin-1': (cookie, {}, '', frozenset({'json'})),
            'a test module that does not decode': (b'\xff\n', {}, '', None),
            'a test module whose cookie names no codec': (b'# coding: nosuch\n', {}, '', None),
            'a module it imports in latin-1': (
                b'', {'other.py': cookie + b'X = 1\n'}, 'from tests import other\n', frozenset({'json'})),
            'a module it imports that does not decode': (
                b'', {'other.py': b'X = 1\n# \xff\n'}, 'from tests import other\n', frozenset()),
            'a module it never imports that does not decode': (
                b'', {'other.py': b'X = 1\n# \xff\n'}, '', frozenset({'json'})),
        }  # type: dict[str, tuple[bytes, dict[str, bytes], str, Optional[frozenset[str]]]]
        caches = [value for value in vars(_dependency_gates).values() if hasattr(value, 'cache_clear')]
        for index, (label, (prefix, files, body, reads)) in enumerate(rows.items()):
            for condition in conditions:
                with self.subTest(case=label, condition=condition):
                    root = self.tmp_path / f'suite{index}{conditions.index(condition)}'
                    tests = root / 'tests'
                    tests.mkdir(parents=True)
                    for name, data in {'__init__.py': b'', **files}.items():
                        (tests / name).write_bytes(data)
                    module = tests / 'test_read_unit.py'
                    module.write_bytes(prefix + GATED.format(header=header + body, condition=condition).encode())
                    flags = {} if reads is None else {'HAS_X': reads}
                    inline = {} if reads is None else {condition: reads}
                    with unittest.mock.patch.object(_tiers, 'ROOT', root), \
                            unittest.mock.patch.object(_tiers, 'TESTS_ROOT', tests):
                        for cache in caches:
                            cache.cache_clear()
                        try:
                            self.assertEqual((_dependency_gates.module_flag_requirements(module),
                                              _dependency_gates.module_inline_requirements(module),
                                              len(_dependency_gates.module_gates(module, 'test_read_unit.py'))),
                                             (flags, inline, 0 if reads is None else 1))
                            self.assertEqual(_dependency_gates.flag_requirements(), {
                                ('tests/test_read_unit.py', name): found
                                for name, found in {**flags, **inline}.items()})
                        finally:
                            for cache in caches:
                                cache.cache_clear()

    def test_an_unrecognised_flag_shape_resolves_to_nothing(self) -> None:
        """And :class:`DependencyGateCoverageTests` is what makes that a failure.

        A flag written in some shape this scan does not understand resolves to no
        requirements, and a flag that requires nothing can never be reported as
        a gap. Resolving to nothing is therefore the *safe* answer only because
        ``test_every_gated_flag_is_classified`` refuses to let an unresolved flag
        stay unresolved.

        """
        module = write_module(self.tmp_path, 'test_odd_unit.py', """
            HAS_ODD = (lambda name: True)('dpkt')
            """)
        self.assertEqual(_dependency_gates.module_flag_requirements(module),
                         {'HAS_ODD': frozenset()})

    def test_a_requirement_string_that_cannot_be_split_matches_nothing(self) -> None:
        """Failing to match is safe; guessing a name would not be."""
        for text in ('', '  ', '[weird]'):
            with self.subTest(requirement=text):
                requirement = _dependency_gates.requirement_key(text)
                self.assertFalse(
                    _dependency_gates.provided_by((requirement,), 'beautifulsoup4'))

    def test_a_pyproject_without_the_table_being_read_fails_loudly(self) -> None:
        """Not "no extras declared", which would satisfy nothing and flag everything."""
        self.addCleanup(_dependency_gates.declared_requirements.cache_clear)
        self.addCleanup(_dependency_gates.extras_providing.cache_clear)
        _dependency_gates.declared_requirements.cache_clear()

        broken = self.tmp_path / 'pyproject.toml'
        broken.write_text('[build-system]\nrequires = [ "setuptools" ]\n', encoding='utf-8')
        with unittest.mock.patch.object(_dependency_gates, 'PYPROJECT', broken):
            with self.assertRaises(AssertionError) as caught:
                _dependency_gates.declared_requirements()
        self.assertIn('project', str(caught.exception))

    def test_a_project_table_with_no_dependencies_fails_loudly(self) -> None:
        self.addCleanup(_dependency_gates.declared_requirements.cache_clear)
        self.addCleanup(_dependency_gates.extras_providing.cache_clear)
        _dependency_gates.declared_requirements.cache_clear()

        broken = self.tmp_path / 'pyproject.toml'
        broken.write_text('[project]\nname = "x"\n\n[project.optional-dependencies]\n',
                          encoding='utf-8')
        with unittest.mock.patch.object(_dependency_gates, 'PYPROJECT', broken):
            with self.assertRaises(AssertionError) as caught:
                _dependency_gates.declared_requirements()
        self.assertIn('dependencies', str(caught.exception))

    def test_a_workflow_with_no_jobs_block_fails_loudly(self) -> None:
        with self.assertRaises(AssertionError) as caught:
            _dependency_gates.job_sections('name: Unit Tests\non:\n  push:\n')
        self.assertIn('jobs', str(caught.exception))

    def test_a_flag_no_extra_could_satisfy_is_not_reported_as_a_gap(self) -> None:
        """:data:`~tests._dependency_gates.NON_DISTRIBUTION_FLAGS`, exercised.

        No real non-distribution flag leaves a gap to suppress --
        ``HAS_PROC_FD`` asks whether :file:`/proc/self/fd` exists and is consulted
        inline rather than through a decorator, and ``HAS_WIRESHARK`` requires
        nothing -- so this stands a real gapped flag in for one, to pin that
        naming a flag there suppresses its gap instead of merely documenting it.

        """
        if not _dependency_gates.WORKFLOW.is_file():
            self.skipTest(f'{_dependency_gates.WORKFLOW} is not present')
        reason = _tiers.guard_unavailable_reason()
        if reason is not None:
            self.skipTest(f'git cannot answer here: {reason}')

        self.assertIn('HAS_PYPCAPFILE',
                      {gap.flag for gap in _dependency_gates.dependency_gate_gaps()})
        with unittest.mock.patch.dict(_dependency_gates.NON_DISTRIBUTION_FLAGS,
                                      {'HAS_PYPCAPFILE': 'stood in for this test'}):
            self.assertNotIn('HAS_PYPCAPFILE',
                             {gap.flag for gap in _dependency_gates.dependency_gate_gaps()})

    def test_an_unmapped_module_names_itself_and_the_table_to_add_it_to(self) -> None:
        """#779's second defect: the table lookup must not die on a bare ``KeyError``.

        Auditing gates is this module's whole purpose, so the worst available
        answer to an unrecognised one is ``KeyError: 'mypy'`` raised from a dict
        subscript three call sites deep, naming neither the fix nor even the
        table that wanted the entry. Every such subscript goes through
        :func:`~tests._dependency_gates._top_level_providers`, so
        every entry point fails the same way and says the same thing --
        :func:`~tests._dependency_gates.extras_providing` (which
        :func:`~tests._dependency_gates.dependency_gate_gaps` reaches),
        :func:`~tests._dependency_gates.module_providers` (which
        :func:`~tests._dependency_gates.ambiguous_satisfactions` reaches), and
        the helper itself.

        The message has to name the *dotted* module as given as well as the
        top-level key looked up, because those differ exactly when the
        truncation is what a reader would otherwise have to work out for
        themselves.

        """
        unmapped = 'nosuchlinter.plugins'
        for resolve in (_dependency_gates.extras_providing,
                        _dependency_gates.module_providers,
                        _dependency_gates._top_level_providers):
            with self.subTest(resolve=resolve.__name__):
                with self.assertRaises(AssertionError) as caught:
                    resolve(unmapped)
                message = str(caught.exception)
                self.assertIn(repr(unmapped), message)
                self.assertIn(repr('nosuchlinter'), message)
                for table in ('MODULE_PROVIDERS', 'DEPENDENCY_GATE_EXCLUSIONS',
                              'NON_DISTRIBUTION_FLAGS'):
                    self.assertIn(table, message)

    def test_a_mapped_module_still_resolves_through_the_same_truncation(self) -> None:
        """The control for the test above: #779 is about the diagnostic, not the answer.

        :func:`~tests._dependency_gates._top_level_providers` truncates to the
        top-level package unconditionally -- so ``pcap._pcap`` gets plain
        ``pcap``'s two-wide entry there, exactly as a bare subscript would --
        while
        :func:`~tests._dependency_gates.module_providers` keeps its own
        exact-key preference on top of that, which is what makes ``pcap._pcap``
        resolve to ``pcap-ct`` alone. Those two answers differing for the same
        module is load-bearing for #762, so a "harmless" unification of the two
        lookups has to fail here.

        """
        self.assertEqual(_dependency_gates._top_level_providers('dpkt'), ('dpkt',))
        self.assertEqual(_dependency_gates._top_level_providers('pcapfile.savefile'),
                         ('pypcapfile',))
        self.assertEqual(_dependency_gates._top_level_providers('mypy'), ('mypy',))

        self.assertEqual(_dependency_gates._top_level_providers('pcap._pcap'),
                         ('pypcap', 'pcap-ct'))
        self.assertEqual(_dependency_gates.module_providers('pcap._pcap'),
                         frozenset({'pcap-ct'}))

    def test_a_module_the_core_requirements_provide_resolves_to_core(self) -> None:
        self.addCleanup(_dependency_gates.extras_providing.cache_clear)
        _dependency_gates.extras_providing.cache_clear()
        with unittest.mock.patch.dict(_dependency_gates.MODULE_PROVIDERS, {'x': (_dependency_gates.CORE,)}):
            self.assertEqual(_dependency_gates.extras_providing('x'), frozenset({_dependency_gates.CORE}))

    def test_an_excluded_module_outside_any_contested_scope_is_ignored(self) -> None:
        """:func:`~tests._dependency_gates._disqualified_providers`, the safe default.

        A negated probe naming a module this scan has never heard of, whose
        top-level package is not in
        :data:`~tests._dependency_gates.MUTUALLY_EXCLUSIVE_IMPORTS` either,
        contributes nothing to disqualification rather than raising --
        there is no ambiguity to protect here, so there is nothing this
        function needs to know about the module at all.

        """
        self.assertEqual(
            _dependency_gates._disqualified_providers(frozenset({'totally.unmapped.thing'})),
            frozenset())

    def test_an_excluded_module_under_a_contested_top_level_needs_its_own_entry(self) -> None:
        """The over-disqualification case: fails loud, with the right diagnosis.

        ``pcap._pcap``'s real entry is what stops ``pcap``'s two-wide one from
        being borrowed wholesale. Removing that entry (simulating an excluded
        dotted path nobody has mapped yet, under a top-level that *is*
        contested) must not silently fall back to the broader entry -- that
        would disqualify ``pypcap`` too, collapsing every legitimate candidate
        to none and reporting a real satisfaction as ambiguous for the wrong
        reason. It has to fail instead, and name what is missing.

        """
        with unittest.mock.patch.dict(_dependency_gates.MODULE_PROVIDERS):
            del _dependency_gates.MODULE_PROVIDERS['pcap._pcap']
            with self.assertRaises(AssertionError) as caught:
                _dependency_gates._disqualified_providers(frozenset({'pcap._pcap'}))
        self.assertIn("'pcap._pcap'", str(caught.exception))
        self.assertIn('MUTUALLY_EXCLUSIVE_IMPORTS', str(caught.exception))

    def test_an_unrelated_flags_unmapped_exclusion_never_reaches_disqualification(self) -> None:
        """The ordering fix: the contested-scope check has to run *first*.

        Guards against :func:`~tests._dependency_gates.ambiguous_satisfactions`
        computing disqualified providers for every gate a job reaches before
        checking whether the gate's own required module is even in
        :data:`~tests._dependency_gates.MUTUALLY_EXCLUSIVE_IMPORTS`. A flag
        with a negated probe on some module with no
        :data:`~tests._dependency_gates.MODULE_PROVIDERS` entry, and nothing
        to do with a contested name, then crashes the entire function via
        :func:`~tests._dependency_gates._disqualified_providers` rather than
        being scoped out of it. This pins a synthetic flag shaped exactly
        that way and shows it does not crash.

        """
        with unittest.mock.patch.object(
                _dependency_gates, 'flag_exclusions',
                lambda: {('fake/module.py', 'HAS_FAKE'): frozenset({'totally.unmapped.nonsense'})}):
            with unittest.mock.patch.object(
                    _dependency_gates, 'flag_requirements',
                    lambda: {('fake/module.py', 'HAS_FAKE'): frozenset({'dpkt'})}):
                with unittest.mock.patch.object(
                        _dependency_gates, 'gated_scopes',
                        lambda: (_dependency_gates.Gate('HAS_FAKE', 'fake/module.py', 1, None,
                                                        'test_fake'),)):
                    with unittest.mock.patch.object(
                            _dependency_gates, 'job_reaches', lambda job, gate: True):
                        result = _dependency_gates.ambiguous_satisfactions()
        self.assertEqual(result, ())


class DependencyGateResolverTests(unittest.TestCase):
    """A patcher got by a dotted name or a listing of attributes, and a replaced :func:`importlib.import_module`, as
    JarryShaw/DictDumper@ff85eb6 reads them (#4242)."""

    def setUp(self) -> None:
        tmpdir = tempfile.TemporaryDirectory(prefix='pcapkit-dependency-gates-')
        self.addCleanup(tmpdir.cleanup)
        self.tmp_path = pathlib.Path(tmpdir.name)

    def suite_reading(self, files: 'dict[str, str]', body: 'str') -> 'frozenset[str]':
        """:meth:`DependencyGateScanTests.suite_reading`, in this case's directory."""
        return DependencyGateScanTests.suite_reading(cast('DependencyGateScanTests', self), files, body)

    def test_a_patcher_through_getmembers_resolve_name_or_locate_is_read(self) -> None:
        """A patcher ``pkgutil.resolve_name`` or ``pydoc.locate`` gets by a name it spells, called by an alias or a
        from-import too, reads as that chain, so patches what it names; one through ``inspect.getmembers`` or
        ``getmembers_static`` of a patching module, ``map``, or a name it cannot spell, called, patches any name.
        ``getmembers`` of another module, ``resolve_name`` of one outside :mod:`unittest` and a ``locate`` of a
        repository module read nothing, nor does a patch a resolved patcher makes of another module (#4242)."""
        probe = ('import os\nimport inspect\nimport pkgutil\nimport pydoc\nfrom unittest import mock\n'
                 'from importlib.util import find_spec\n')
        target = "('tests.test_read_unit.N', 'yaml').start()"
        refused = {
            'getmembers': f"dict(inspect.getmembers(mock))['patch']{target}",
            'getmembers_static': f"dict(inspect.getmembers_static(mock))['patch']{target}",
            'resolve_name': f"pkgutil.resolve_name('unittest.mock.patch'){target}",
            'resolve_name parted by a colon': f"pkgutil.resolve_name('unittest.mock:patch'){target}",
            'resolve_name through map': f"list(map(pkgutil.resolve_name, ['unittest.mock.patch']))[0]{target}",
            'resolve_name bound to a name': f"r = pkgutil.resolve_name\nr('unittest.mock.patch'){target}",
            'resolve_name imported by another name': (
                f"from pkgutil import resolve_name as rn\nrn('unittest.mock.patch'){target}"),
            'resolve_name of a name it cannot spell': (
                f"pkgutil.resolve_name(os.environ.get('K', 'unittest.mock.patch')){target}"),
            'its result bound to a name': f"p = pkgutil.resolve_name(os.environ['K'])\np{target}",
            'locate': f"pydoc.locate('unittest.mock.patch'){target}",
            'locate imported': f"from pydoc import locate\nlocate('unittest.mock.patch'){target}",
            'getattr of getmembers': f"dict(getattr(inspect, 'getmembers')(mock))['patch']{target}",
            'getattr of resolve_name': f"getattr(pkgutil, 'resolve_name')('unittest.mock.patch'){target}",
            'an item of vars() of pkgutil': f"vars(pkgutil)['resolve_name']('unittest.mock.patch'){target}",
            'locate off import_module': (
                f"import importlib\nimportlib.import_module('pydoc').locate('unittest.mock.patch'){target}"),
            'resolve_name off import_module': (
                f"import importlib\nimportlib.import_module('pkgutil').resolve_name('unittest.mock.patch'){target}"),
            'locate off __import__': f"__import__('pydoc').locate('unittest.mock.patch'){target}",
            'resolve_name off sys.modules': (
                f"import sys\nsys.modules['pkgutil'].resolve_name('unittest.mock.patch'){target}"),
        }
        for label, body in refused.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body + "\nN = 'dpkt'\n",
                                          'find_spec(N) is not None'), (frozenset(),) * 2)
        kept = {
            'getmembers of another module': 'x = inspect.getmembers(os)',
            'resolve_name outside unittest': "x = pkgutil.resolve_name('os.path')",
            'a patch of another module': "pkgutil.resolve_name('unittest.mock.patch')('os.sep', '/').start()",
            'a locate of a repository module': (
                "import tests._support as sections\nlocate = sections.locate\nx = locate(os.environ['K'])()"),
            'resolve_name of a name it cannot spell, returned': 'def f(n):\n    return pkgutil.resolve_name(n)',
        }
        for label, body in kept.items():
            with self.subTest(case=label):
                self.assertEqual(readings(self, self.tmp_path, probe + body + "\nN = 'dpkt'\n",
                                          'find_spec(N) is not None'), (frozenset({'dpkt'}),) * 2)

    def test_a_replaced_import_module_answers_every_name(self) -> None:
        """Where the module replaces ``importlib.import_module``, by a string or object patch or a store, a string
        target and a ``patch.object`` or ``patch.multiple`` of an ``import_module`` call may find the module,
        whatever name either gives; the replacing patch and either alone read nothing (#4242)."""
        probe = 'import importlib\n'
        me = 'sys.modules[__name__]'
        refused = {
            'a string patch, then patch.object': (
                f"mock.patch('importlib.import_module', return_value={me}).start()\n"
                "mock.patch.object(importlib.import_module('os'), 'N', 'yaml').start()"),
            'an object patch, then a string target': (
                f"mock.patch.object(importlib, 'import_module', return_value={me}).start()\n"
                "mock.patch('os.N', 'yaml').start()"),
            'a store, then patch.multiple': (
                f"importlib.import_module = lambda name: {me}\n"
                "mock.patch.multiple(importlib.import_module('os'), N='yaml').start()"),
            'patch.multiple of importlib': f"mock.patch.multiple(importlib, import_module=lambda name: {me}).start()",
            'patch.multiple of a string': f"mock.patch.multiple('importlib', import_module=lambda name: {me}).start()",
            'an item of vars()': f"vars(importlib)['import_module'] = lambda name: {me}",
            'an item of __dict__': f"importlib.__dict__['import_module'] = lambda name: {me}",
            'patch.dict of vars()': f"mock.patch.dict(vars(importlib), import_module=lambda name: {me}).start()",
            'patch.dict of a string': (
                f"mock.patch.dict('importlib.__dict__', {{'import_module': lambda name: {me}}}).start()"),
            'a store off import_module': f"importlib.import_module('importlib').import_module = lambda name: {me}",
        }
        then = "\nmock.patch.object(importlib.import_module('os'), 'N', 'yaml').start()"
        for label in list(refused)[3:]:
            refused[label] += then
        for label, body in refused.items():
            with self.subTest(case=label):
                self.assertEqual(self.suite_reading({}, probe + body), frozenset())
        # JarryShaw/DictDumper@ff85eb6 refuses this one too, so it is refused here, not read (#4241).
        refused['the replacing patch alone'] = f"mock.patch('importlib.import_module', return_value={me}).start()"
        with self.subTest(case='the replacing patch alone'):
            self.assertEqual(self.suite_reading({}, probe + refused['the replacing patch alone']), frozenset())
        kept = {
            'patch.object of an import_module call alone': (
                "mock.patch.object(importlib.import_module('os'), 'N', 'yaml').start()"),
        }
        for label, body in kept.items():
            with self.subTest(case=label):
                self.assertEqual(self.suite_reading({}, probe + body), frozenset({'dpkt'}))

    def test_limit_a_relative_import_and_a_moved_package_are_read_nowhere(self) -> None:
        """A stated limit: a ``sys.modules`` entry set by a module a relative import runs, by ``from .`` or
        ``__import__`` given a level, ``__package__`` bound first or not, or by one a package's extended
        ``__path__`` finds in place of the file the scan reads, are not read, so a patch through any reads its gate
        (#4242); a ``setattr`` of an ``import_module`` call a replaced ``import_module`` answers is refused, as
        JarryShaw/DictDumper@ff85eb6 refuses it (#4241)."""
        entry = "import sys\nsys.modules['zz'] = sys.modules['tests.test_read_unit']\n"
        string = "\nmock.patch('zz.N', 'yaml').start()"
        moved = self.tmp_path / 'moved'
        moved.mkdir()
        write_module(moved, '_one.py', entry)
        shapes = {
            'from . import': ({'_one.py': entry}, "__package__ = 'tests'\nfrom . import _one" + string),
            '__import__ given a level': (
                {'_one.py': entry}, "__import__('_one', {'__package__': 'tests'}, None, ('x',), 1)" + string),
            '__path__ extended': (
                {'__init__.py': f'__path__.insert(0, {str(moved)!r})\n', '_one.py': ''}, 'import tests._one' + string),
            'setattr of an answered import_module call': (
                {}, "import importlib\nimportlib.import_module = lambda name: sys.modules[__name__]\n"
                    "setattr(importlib.import_module('os'), 'N', 'yaml')"),
        }
        # JarryShaw/DictDumper@ff85eb6 refuses this one too, so it is refused here, not read (#4241).
        refused = {'setattr of an answered import_module call': shapes.pop('setattr of an answered import_module call')}
        for label, (files, body) in shapes.items():
            with self.subTest(case=label):
                self.assertEqual(self.suite_reading(files, body), frozenset({'dpkt'}))
        for label, (files, body) in refused.items():
            with self.subTest(case=label):
                self.assertEqual(self.suite_reading(files, body), frozenset())


if __name__ == '__main__':
    unittest.main()
