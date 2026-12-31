# -*- coding: utf-8 -*-
"""#745: the gates every job reaches are covered, the guard fires on a doctored input, and it degrades.

The coverage, falsifiability and degradation cases of
:mod:`tests.project.test_dependency_gates_745_b_scan`, which says what the three
modules check and why on ``latest`` alone (#4415).

"""
from __future__ import annotations

import pathlib
import re
import tempfile
import unittest
import unittest.mock
from typing import TYPE_CHECKING

from tests import _dependency_gates, _tiers
from tests._support import write_module
from tests.project._dependency_gate_cases import GATED, doctored_pyproject, doctored_workflow

if TYPE_CHECKING:
    from typing import Optional

#: Test tier (#1958): reads the repository's text, the same on every interpreter,
#: on ``latest`` alone (#3547).
__tier__ = 'LATEST'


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
        :meth:`~tests.project.test_dependency_gates_745_b_scan.DependencyGateScanTests\
.test_a_negated_probe_is_not_a_requirement`,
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


if __name__ == '__main__':
    unittest.main()
