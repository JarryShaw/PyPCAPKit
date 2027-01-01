# -*- coding: utf-8 -*-
"""Claims the split *House Conventions* pages make that the tree can be asked about.

The pages under :file:`docs/source/contributing/conventions/` record settled
rulings, mostly as reasoning no test can check. The checkable parts -- a per-class
classification, a forbidden role, an exception type -- rot silently, because Sphinx
builds without ``-W`` or ``nitpicky``, so a page whose every factual claim is stale
still renders and CI still passes.

GitHub issue #918 part 1 harvested the rulings onto one page; part 2 split it into
:file:`docs/source/contributing/conventions/`, one file per ``.. _label:`` anchor
plus an :file:`index.rst` carrying the ``.. important::`` preamble and the toctree.
This file pins the checkable claims and the split's structure:

* :class:`ConventionAnchorTests` -- every anchor exists, lives in exactly its own
  file and is in the index's toctree, and :file:`docs/source/index.rst` points at
  the index page rather than a bare ``contributing/conventions`` path. A reader
  slicing one page *between* two anchors cannot work on this layout -- GitHub issue
  #930 named that slice the split's blocker -- so each reader takes an anchor's
  file whole.
* :class:`PhaseTwoRemainderTests` -- what the page says about
  `#877 <https://github.com/JarryShaw/PyPCAPKit/issues/877>`__'s phase 2 and the
  population its audit covers, measured: unchecked, a claim such as the phase *"has
  not happened yet"* outlives the work that falsifies it (#921). The page states no
  counts (#1103's ruling, #1811), so each claim is checked over the whole
  population.
* :class:`ExtensionHeaderClassificationTests` -- the page's bases-per-header table
  against the declarations. ``tests/protocols/internet/test_ipv6_ext_unit.py`` pins
  the *code* to the ruling; this pins the *page* to the code, the half that goes
  stale when a new header lands.
* :class:`FailedLookupExceptionTests` -- the page's name-miss example names
  :exc:`~pcapkit.utilities.exceptions.EnumKeyError`, not the true but unspecific
  :exc:`KeyError` (#918).
* :class:`GetOverrideContractTests` -- what a ``get`` override owes the base:
  ``@classmethod`` for delegation, which Python forces (#913's precedent, followed
  by #908), plus the rulings part 1 harvested -- ``quiet=True`` on the raise
  (#933), no suppression standing in for an honoured signature (#935), and deletion
  rather than repair when the override only reimplements the base (#940). Also
  guards against an audit row claiming overrides that do not exist, as the one #940
  falsified did while rendering fine.
* :class:`AenumRoleExclusionTests` -- GitHub issue #934 part C's ruling that
  ``aenum`` cannot be cross-referenced (``conf.py`` excludes it: its
  ``objects.inv`` carries no ``py:`` objects), so it is a plain literal, not a role;
  a forbidden role needs a test or it comes back. Also pins that the sentinel
  references #934 part B qualified stay qualified, since none of ``AbsentType``,
  ``NoValueType`` or ``ABSENT`` resolves unqualified outside
  :file:`docs/source/pcapkit/corekit/sentinels.rst`'s module context. Both scan
  every split page, since either could land on any of them.
* :class:`ProcessConventionTests` -- the *process* rulings #918 harvested onto
  :file:`process.rst`: what the ``all`` extra carries (#910), what a changelog entry
  is, and what the issue and pull request labels mean. Grounded in
  :file:`pyproject.toml`, :file:`docs/source/changelog/1.5.0.rst` and
  :file:`.github/PULL_REQUEST_TEMPLATE.md` rather than in the owner's phrasing,
  which that page paraphrases.
* :class:`PackageInitLayoutTests` -- the ``__init__`` layout
  :file:`protocol-family-grouping.rst` shows: the protocol class's import, then the
  ``schema`` aliases under their heading, then the ``data`` aliases under theirs,
  each block in :program:`isort`'s own order, which :program:`isort` then skips.
  Every protocol package's ``__init__`` is read against the page's example, and the
  example against its source package (#2534).

Deliberately **not** checked: whether the pages' cross-references resolve. That is a
property of the built inventory, not the source, for the reason
:file:`tests/project/test_documentation_claims.py` gives, and the honest check is the
rendered HTML.

"""

from __future__ import annotations

import ast
import enum
import importlib
import importlib.util
import inspect
import pathlib
import pkgutil
import re
import subprocess  # nosec: B404
import sys
import textwrap
import unittest

import aenum

#: Test tier (#1958): checks the conventions pages' claims against the tree.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: The directory GitHub issue #918 part 2 split the single-page
#: :file:`conventions.rst` into. Hard-coded, not discovered:
#: ``pcapkit/corekit/sentinels.py`` and ``tests/corekit/test_sentinel_exports_unit.py``
#: hard-code it too, so a move must update them together, which a discovering test
#: would hide.
CONVENTIONS_DIR = ROOT / 'docs' / 'source' / 'contributing' / 'conventions'

#: The index page that carries the toctree and the ``.. important::`` preamble.
INDEX = CONVENTIONS_DIR / 'index.rst'

#: Every ``.. _label:`` anchor, in the index's toctree order. Each is the bare file
#: stem, which :data:`PAGES` depends on. ``process`` holds the settled *process*
#: rulings on a page of their own, on the owner's ruling, rather than on a
#: code-convention page; ``protocol-layer-placement`` sits beside the other
#: class-hierarchy page. GitHub issues #719, #1203 and #1712 settled the rulings on
#: ``documentation``, ``test-coverage`` and ``utilities-or-corekit`` respectively.
ANCHORS = (
    'mint-criterion',
    'sentinel-convention',
    'registry-protocol',
    'extension-header-subclassing',
    'protocol-family-grouping',
    'protocol-member-order',
    'protocol-layer-placement',
    'process',
    'documentation',
    'test-coverage',
    'utilities-or-corekit',
    'reassembly-integration',
    'const-vendor-pairing',
    'public-signatures',
    'rfc-conformance',
)

#: Each anchor's own file, one-to-one -- there is no shared page to slice between
#: two of them.
PAGES = {anchor: CONVENTIONS_DIR / f'{anchor}.rst' for anchor in ANCHORS}

def _page(anchor: 'str') -> 'str':
    """``anchor``'s own page, whole.

    Each anchor is the whole of its own file, rather than a range between two
    markers in one shared page, so no anchor-to-anchor slice is needed.
    ``tests/corekit/test_sentinel_exports_unit.py``'s ``_sentinel_section`` reads
    its page whole for the same reason.

    Args:
        anchor: One of :data:`ANCHORS`.

    Returns:
        The page's text.

    Raises:
        AssertionError: If the page is not where the split put it.

    """
    path = PAGES[anchor]
    if not path.is_file():  # pragma: no cover
        raise AssertionError(
            f'{path.name} not found at {path}; GitHub issue #918 part 2 split it '
            'out of the single-page conventions.rst -- pcapkit/corekit/sentinels.py '
            'and tests/corekit/test_sentinel_exports_unit.py both name paths under '
            'this directory too'
        )
    return path.read_text(encoding='utf-8')


def _every_page() -> 'str':
    """Every split page's text, concatenated, index included.

    For the checks that scan across every section plus the preamble -- a forbidden
    role, a qualified reference -- since either could in principle land on any of
    them.

    """
    return '\n'.join([INDEX.read_text(encoding='utf-8')]
                     + [_page(anchor) for anchor in ANCHORS])


def _toctree_entries(text: 'str') -> 'list[str]':
    """The entries of the first ``.. toctree::`` directive in ``text``.

    Parsed structurally -- skip the directive's own options (``:maxdepth:`` and the
    like), then collect non-blank lines until the entry block ends -- rather than
    searched for a literal substring, following
    ``tests/project/test_sentinels_doc_page_934_unit.py``'s own copy of this helper,
    so a reordering or an added option does not misreport what the toctree actually
    names.

    """
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.strip() == '.. toctree::':
            break
    else:
        raise AssertionError('no ".. toctree::" directive found')

    entries = []  # type: list[str]
    started = False
    for line in lines[index + 1:]:
        stripped = line.strip()
        if not stripped:
            if started:
                break
            continue
        if stripped.startswith(':'):
            continue
        started = True
        entries.append(stripped)
    return entries


def _every_enumeration() -> 'dict[type, str]':
    """Every enumeration :mod:`pcapkit` defines, nested ones included.

    Both the :mod:`enum` and :mod:`aenum` flavours, because the tree uses both and a
    walk over one of them silently under-reports. Nested classes are walked too: the
    ``Flags`` enumerations under
    :mod:`pcapkit.protocols.application.httpv2.schema` are all nested, so a walk
    that skipped nested classes would under-report the non-registry population.

    :mod:`pcapkit.vendor` is skipped. Its modules are crawlers whose classes are
    :class:`~pcapkit.vendor.default.Vendor` subclasses named after registries rather
    than enumerations themselves, so nothing there is in scope and importing them is
    only cost.

    Returns:
        Each enumeration mapped to its dotted qualified name.

    """
    import pcapkit

    for module in pkgutil.walk_packages(pcapkit.__path__, 'pcapkit.'):
        if module.name.startswith('pcapkit.vendor'):
            continue
        # Not guarded: every module under pcapkit imports cleanly, and swallowing an
        # ImportError here would let this walk go quietly partial -- which is the one
        # failure mode that would make every check below pass vacuously.
        importlib.import_module(module.name)

    found = {}  # type: dict[type, str]
    visited = set()  # type: set[type]

    def walk(container: 'type') -> 'None':
        """Recurse through ``container``'s own attributes.

        Into **every** nested class, not only the enumerations: the ``Flags``
        enumerations are nested inside schema classes, which are not enumerations
        themselves, so a recursion that only followed enumerations would never reach
        them -- and would under-report the non-registry population by exactly those.

        """
        if container in visited:
            return
        visited.add(container)
        for value in vars(container).values():
            if not isinstance(value, type):
                continue
            if not getattr(value, '__module__', '').startswith('pcapkit'):
                continue
            if issubclass(value, (enum.Enum, aenum.Enum)):
                found.setdefault(value, f'{value.__module__}.{value.__qualname__}')
            walk(value)

    import sys

    for name, module in list(sys.modules.items()):
        if not name.startswith('pcapkit') or name.startswith('pcapkit.vendor'):
            continue
        for value in vars(module).values():
            if not isinstance(value, type):
                continue
            if not getattr(value, '__module__', '').startswith('pcapkit'):
                continue
            if issubclass(value, (enum.Enum, aenum.Enum)):
                found.setdefault(value, f'{value.__module__}.{value.__qualname__}')
            walk(value)
    return found


class ConventionAnchorTests(unittest.TestCase):
    """The labels other files cross-reference, one per file."""

    def test_every_page_exists(self) -> 'None':
        """Every page :data:`ANCHORS` names, plus the index, is on disk."""
        for path in [INDEX] + [PAGES[anchor] for anchor in ANCHORS]:
            with self.subTest(page=path.name):
                self.assertTrue(path.is_file(), f'{path} does not exist')

    def test_every_cross_referenced_anchor_is_present(self) -> 'None':
        """A missing anchor is a dead ``:ref:`` that renders as plain text.

        Sphinx is run here without ``-W`` and without ``nitpicky``, so an unresolved
        reference is not a build failure -- it is a plain word where a link belongs.
        Checked against each anchor's own file, its one home.

        """
        for anchor in ANCHORS:
            with self.subTest(anchor=anchor):
                text = _page(anchor)
                # ``assertTrue`` rather than ``assertIn``: the latter dumps the
                # whole page into the failure and buries the one line that says
                # which anchor went missing.
                self.assertTrue(f'.. _{anchor}:' in text,
                                f'.. _{anchor}: is no longer on {PAGES[anchor].name}')

    def test_no_page_carries_a_different_page_s_anchor(self) -> 'None':
        """Each anchor lives in exactly one file -- the split's whole point.

        A reader that slices one shared page between ``.. _sentinel-convention:``
        and ``.. _registry-protocol:`` -- ``text.index('.. _sentinel-convention:')``
        through ``text.index('.. _registry-protocol:', start)`` -- raises
        :exc:`ValueError` from :meth:`str.index` once those anchors sit in different
        files, which is why GitHub issue #930 named that slice the split's concrete
        blocker. ``tests/corekit/test_sentinel_exports_unit.py``'s
        ``_sentinel_section`` reads :file:`sentinel-convention.rst` whole instead
        (#918 part 2). One anchor per file is pinned here, so a later merge back into
        one page, or a bad copy-paste across two of them, fails here rather than
        silently.

        """
        for anchor in ANCHORS:
            text = _page(anchor)
            for other in ANCHORS:
                if other == anchor:
                    continue
                with self.subTest(page=anchor, other_anchor=other):
                    self.assertNotIn(f'.. _{other}:', text,
                                     f'{PAGES[anchor].name} carries .. _{other}:, '
                                     f'which belongs in {PAGES[other].name}')

    def test_the_index_toctree_lists_every_page_in_order(self) -> 'None':
        """The index's toctree is what keeps every page from being an orphan.

        An orphan page still resolves cross-references -- Sphinx's reference
        inventory does not care whether a page is reachable from a toctree -- but it
        produces a distinct "document isn't included in any toctree" warning. Order
        matches :data:`ANCHORS`.

        """
        entries = _toctree_entries(INDEX.read_text(encoding='utf-8'))
        self.assertEqual(entries, list(ANCHORS),
                         f'{INDEX} toctree lists {entries!r}, expected '
                         f'{list(ANCHORS)!r}')

    def test_the_top_level_index_points_at_the_new_index_page(self) -> 'None':
        """:file:`docs/source/index.rst` has to name a document, not a directory.

        ``.. toctree::`` entries are docnames, and a bare ``contributing/conventions``
        entry is not one, that path being a directory -- Sphinx would report
        "unknown document" for it, silently, since the build here runs without
        ``-W``/``-n``. Checked structurally rather than trusted to a nitpicky build
        alone.

        """
        text = (ROOT / 'docs' / 'source' / 'index.rst').read_text(encoding='utf-8')
        self.assertIn('contributing/conventions/index', text,
                      'docs/source/index.rst no longer points at the split index '
                      'page')
        self.assertNotRegex(text, r'(?m)^\s+contributing/conventions\s*$',
                            'docs/source/index.rst still names the retired bare '
                            '"contributing/conventions" path, which is now a '
                            'directory rather than a document')

    def test_the_index_preamble_does_not_claim_to_be_a_ruling_page_itself(self) -> 'None':
        """The index's own prose has to read true of a hub, not of a page.

        Preamble prose written for a single page -- *"This page records design
        rulings"*, and a future one *"is written onto this page"* -- reads false on
        :data:`INDEX`, which carries no ruling of its own; its children do. The
        second is worse than stale, because it is the standing instruction #918
        part 3 exists to keep alive, and on the index it tells a contributor to
        write onto the wrong file. A preamble moved across from a page unedited
        fails this.

        Checked as a ban on the self-referential singular ``"this page"`` rather
        than against those exact sentences, so a rewrite that makes the same
        mistake in different words still trips this -- the index legitimately
        never needs that phrase, since every true statement about ruling content
        here names a child page, or says "the pages below" / "here" for the set of
        them. Paired with a positive check that the standing-instruction phrase is
        present, rather than merely that the single-page one is absent.

        """
        text = INDEX.read_text(encoding='utf-8')
        self.assertNotIn('this page', text.lower(),
                         f'{INDEX} claims something about "this page" -- the '
                         'index carries no ruling of its own, so nothing on it '
                         'should read as self-referential')
        self.assertIn('the page that covers it', text,
                      f'{INDEX} no longer points a future ruling at "the page '
                      'that covers it"; the standing #918 instruction to '
                      'document a ruling in the same change that implements it '
                      'is pointing at the wrong target again')


#: The enumerations the page carves out of the hierarchy, by name (#4368).
CARVE_OUT = (
    'pcapkit.corekit.registry.RegistryName',
    'pcapkit.dumpkit.common.DumpFormat',
    'pcapkit.foundation.engines.engine.ExtractorEngine',
    'pcapkit.foundation.reassembly.reassembly.ReassemblyName',
    'pcapkit.foundation.traceflow.traceflow.TraceFlowName',
    'pcapkit.protocols.protocol.Layer',
    'pcapkit.protocols.protocol.ProtocolName',
    'pcapkit.utilities.config.MimicEngine',
    'pcapkit.utilities.conformance.MimicVerdict',
    'pcapkit.utilities.conformance.ReportVerdict',
    'pcapkit.utilities.conformance.Verdict',
)


class PhaseTwoRemainderTests(unittest.TestCase):
    """The page's claims about GitHub issue #877's phase 2, measured."""

    def setUp(self) -> 'None':
        from pcapkit.corekit.enum import EnumLookup, EnumRegistry

        self.enumerations = _every_enumeration()
        self.non_registry = {cls: name for cls, name in self.enumerations.items()
                             if not issubclass(cls, EnumRegistry)}
        self.outside = {cls: name for cls, name in self.non_registry.items()
                        if not issubclass(cls, EnumLookup)}
        # Whitespace-normalised, because the page wraps its prose at 88 columns and a
        # sentence this reads a figure out of is routinely split across lines.
        self.note = ' '.join(_page('registry-protocol').split())

    def test_the_walk_found_something_to_count(self) -> 'None':
        """Guards every check below from passing on an empty discovery."""
        self.assertGreater(len(self.enumerations), 100,
                           'the enumeration walk collapsed; the counts below would '
                           'pass vacuously')

    def test_the_page_says_phase_two_is_complete_and_the_walk_agrees(self) -> 'None':
        """*"No enumeration remains outside the hierarchy"* -- against a runtime walk.

        GitHub issue #930 finished phase 2, so the page says it landed for every
        non-registry enumeration. No figure is checked for how many remain outside or
        how many of the total landed (#1811): it would say no more than the walk
        finding none outside -- and that is what fails here once an enumeration is
        added outside :class:`~pcapkit.corekit.enum.EnumLookup`. The walk finds only
        the page's carve-out, :data:`CARVE_OUT` (#4368).
        """
        for claim in ('the phase landed for every non-registry enumeration',
                      '**No enumeration remains outside the hierarchy**'):
            with self.subTest(claim=claim):
                self.assertIn(claim, self.note,
                              'the page no longer says phase 2 is complete; the wording '
                              'this test reads has changed')
        self.assertEqual(sorted(self.outside.values()), sorted(CARVE_OUT),
                         'enumerations outside EnumLookup, which the page says are only its carve-out')

    def test_the_page_names_every_enumeration_outside_the_hierarchy(self) -> 'None':
        """The page names each enumeration outside the hierarchy.

        GitHub issue #930 emptied :attr:`self.outside`, and #4368's carve-out
        refilled it, so this checks that the page names each member of
        :data:`CARVE_OUT`. ``test_the_page_says_phase_two_is_complete_and_the_walk_agrees``
        is what pins the set itself. Were it empty again, the loop below would have
        nothing to iterate, and :meth:`~unittest.TestCase.skipTest` says so
        explicitly rather than passing silently.
        """
        if not self.outside:
            self.skipTest('self.outside is empty (GitHub issue #930); nothing to check')
        for name in sorted(self.outside.values()):
            with self.subTest(enumeration=name):
                self.assertIn(name.rsplit('.', maxsplit=1)[-1], self.note)

    def test_the_audit_population_claims_hold_for_the_whole_population(self) -> 'None':
        """*The Audit, Per Class*'s own population, against the same runtime walk.

        The section gives no figures for the registries, their files, the
        :class:`int`-valued, flag and ``aenum.StrEnum`` splits or the grand total
        (#1811; #1103's ruling: a count drifts). What it claims of the whole
        population is checked here: every registry is :class:`int`- or
        ``str``-valued, and every one of them is under :mod:`pcapkit.const`.

        """
        from pcapkit.corekit.enum import EnumRegistry

        registries = {cls: name for cls, name in self.enumerations.items()
                      if issubclass(cls, EnumRegistry) and cls is not EnumRegistry}
        # ``issubclass(cls, int)`` rather than a check on ``_member_type_``: the flag
        # registries are ``IntFlag`` subclasses and belong inside the int tier, which
        # is where the page's parenthetical "(the flag registries among them)" puts
        # them.
        int_valued = {c: n for c, n in registries.items() if issubclass(c, int)}
        str_valued = {c: n for c, n in registries.items() if issubclass(c, str)}

        # Guards the rest from passing on a collapsed walk, as
        # ``test_the_walk_found_something_to_count`` does for the checks above.
        self.assertGreater(len(registries), 100,
                           'the registry half of the walk collapsed; the checks below '
                           'would pass vacuously')
        neither = sorted(name for cls, name in registries.items()
                         if not issubclass(cls, (int, str)))
        self.assertEqual(len(int_valued) + len(str_valued), len(registries),
                         'a registry is neither int- nor str-valued, so the page\'s '
                         f'two-tier split no longer partitions the population: {neither}')

        # "every one of them under pcapkit.const" is a claim about the *whole*
        # population, so the walk is asked about every registry.
        self.assertIn('every one of them under :mod:`pcapkit.const`', self.note,
                      'the page no longer claims every registry lives under '
                      'pcapkit.const, so this check is pinning a claim it has dropped')
        stray = sorted(name for cls, name in registries.items()
                       if not cls.__module__.startswith('pcapkit.const'))
        self.assertEqual(stray, [],
                         'a registry now lives outside pcapkit.const, which the page '
                         f'says none do: {stray}')

    def test_the_case_differing_hip_parameters_both_resolve(self) -> 'None':
        """The page's worked reason for never renaming a member to make a lookup work.

        ``R1_Counter`` and ``R1_COUNTER`` are two IANA-registered HIP parameters
        differing only in case, and the page names both values. Executed rather than
        read off the page: the claim that matters is that a case-sensitive ``get``
        keeps both *resolvable*, which a substring match cannot establish.

        """
        from pcapkit.const.hip.parameter import Parameter

        for name, value in (('R1_Counter', 128), ('R1_COUNTER', 129)):
            with self.subTest(member=name):
                self.assertEqual(Parameter.get(name).value, value,
                                 f'{name} no longer resolves to {value}, so the page\'s '
                                 'worked example for case-sensitivity is stale')
                self.assertIn(f'``{name} = {value}``', self.note,
                              f'the page no longer states {name} = {value}, the '
                              'collision that makes renaming a member unacceptable')
        self.assertNotEqual(Parameter['R1_Counter'], Parameter['R1_COUNTER'],
                            'the two HIP parameters have collapsed into one member, so '
                            'the page\'s example of a case-significant registry is gone')


class ExtensionHeaderClassificationTests(unittest.TestCase):
    """The page's bases-per-header table against the declarations themselves."""

    def setUp(self) -> 'None':
        import pcapkit.protocols.internet as internet

        # NOTE: the package imports each protocol on first use (#2730), so reach
        # every one, which populates __subclasses__.
        for name in internet.__all__:
            getattr(internet, name)

        from pcapkit.protocols.internet.internet import Internet
        from pcapkit.protocols.internet.ipv6_ext.protocol import IPv6_Ext

        self.internet = Internet
        self.ipv6_ext = IPv6_Ext
        self.family = {}  # type: dict[str, type]
        stack = list(IPv6_Ext.__subclasses__())
        while stack:
            klass = stack.pop()
            if klass.__qualname__ in self.family:
                continue
            self.family[klass.__qualname__] = klass
            stack.extend(klass.__subclasses__())
        self.rows = self._table_rows()

    @staticmethod
    def _table_rows() -> 'list[list[str]]':
        """The classification table, one list of cells per row, header row included.

        Parsed from the ``.. list-table::`` markup rather than from a rendered build,
        so this runs without the docs toolchain. Cell text is joined on whitespace, so
        reflowing a cell across lines does not change what is asserted.

        Returns:
            One list of cell strings per row.

        """
        section = _page('extension-header-subclassing')
        lines = section[section.index('.. list-table::'):].splitlines()

        rows = []  # type: list[list[str]]
        for line in lines[1:]:
            if line.startswith('   * - '):
                rows.append([line[len('   * - '):]])
            elif line.startswith('     - ') and rows:
                rows[-1].append(line[len('     - '):])
            elif line.strip() and line.startswith('       ') and rows:
                rows[-1][-1] += ' ' + line.strip()
            elif line.strip() and not line.startswith(' '):
                break  # back at column 0: the table is over
        return [[' '.join(cell.split()) for cell in row] for row in rows]

    @staticmethod
    def _named(cell: 'str') -> 'tuple[str, ...]':
        """Every class the cell names, whether as a ``:class:`` role or a literal."""
        roles = re.findall(r':class:`~[\w.]*\.(\w+)`', cell)
        return tuple(roles) if roles else tuple(re.findall(r'``(\w+)``', cell))

    def test_the_table_was_parsed(self) -> 'None':
        """Guards the assertions below from passing on an unparsed table."""
        self.assertTrue(self.rows, 'the classification table did not parse; the page '
                                   'markup this test reads has changed')
        self.assertEqual(self.rows[0], ['Header', 'Bases', 'Classification'],
                         'the table header changed, so the column order the '
                         'assertions below assume may no longer hold')

    def test_the_table_covers_the_whole_family_and_nothing_else(self) -> 'None':
        """A new extension header has to reach the page, not only the code."""
        listed = {name for row in self.rows[1:] for name in self._named(row[0])}
        self.assertEqual(listed, set(self.family),
                         'the page and IPv6_Ext.__subclasses__() disagree about which '
                         'headers exist')

    def test_the_table_records_the_declared_bases_in_order(self) -> 'None':
        """``__bases__``, not ``__mro__``.

        Every member reaches
        :class:`~pcapkit.protocols.internet.internet.Internet` transitively through
        :class:`~pcapkit.protocols.internet.ipv6_ext.protocol.IPv6_Ext`, so what the convention
        encodes is the declaration. Asserting the cell against ``__bases__`` is
        therefore asserting the thing the ruling is about.

        """
        for row in self.rows[1:]:
            documented = self._named(row[1])
            for header in self._named(row[0]):
                with self.subTest(header=header):
                    actual = tuple(base.__name__
                                   for base in self.family[header].__bases__)
                    self.assertEqual(actual, documented)

    def test_the_table_agrees_with_the_standalone_classification(self) -> 'None':
        """*"also standalone"* on the page means a second ``Internet``-derived base."""
        for row in self.rows[1:]:
            standalone = 'also standalone' in row[2]
            for header in self._named(row[0]):
                with self.subTest(header=header):
                    named = {base for base in self.family[header].__bases__
                             if base is not self.ipv6_ext
                             and issubclass(base, self.internet)}
                    self.assertEqual(bool(named), standalone)

    def test_the_page_agrees_with_the_test_that_pins_the_code(self) -> 'None':
        """The page and ``STANDALONE_MEMBERS`` are two records of one ruling.

        Read out of the test module rather than re-derived, so the two cannot drift
        apart in the direction where the code changes and only one record follows.

        """
        from tests.protocols.internet.test_ipv6_ext_unit import (
            IPv6ExtSharedBaseContractTests)

        documented = {name for row in self.rows[1:] if 'also standalone' in row[2]
                      for name in self._named(row[0])}
        self.assertEqual(documented,
                         set(IPv6ExtSharedBaseContractTests.STANDALONE_MEMBERS))


class FailedLookupExceptionTests(unittest.TestCase):
    """The worked example the page gives for a lookup that does not resolve."""

    def test_the_page_names_the_exception_the_code_actually_raises(self) -> 'None':
        """It names ``EnumKeyError``, not the true but unspecific :exc:`KeyError`.

        ``EnumKeyError`` is what ``get`` raises (GitHub issue #923), and it *is* a
        :exc:`KeyError` -- which is why a page naming :exc:`KeyError` fails nothing
        else.

        """
        from pcapkit.const.ftp.command import FEATCode
        from pcapkit.utilities.exceptions import EnumKeyError

        with self.assertRaises(EnumKeyError) as caught:
            FEATCode.get('ZZ-NOT-REAL')
        self.assertIsInstance(caught.exception, KeyError)

        section = ' '.join(_page('registry-protocol').split())
        at = section.index("``FEATCode.get('ZZ-NOT-REAL')``")
        self.assertIn('EnumKeyError', section[at:at + 300],
                      'the page still describes the name miss without naming '
                      'EnumKeyError')

    def test_a_declared_but_unassigned_value_still_resolves_through_the_constructor(
            self) -> 'None':
        """The other half of the asymmetry the page records, so it stays a pair."""
        from pcapkit.const.ftp.command import FEATCode

        self.assertNotIn('ZZ-NOT-REAL', FEATCode._member_map_)
        self.assertEqual(FEATCode('ZZ-NOT-REAL').value, 'ZZ-NOT-REAL')


class AenumRoleExclusionTests(unittest.TestCase):
    """GitHub issue #934 part C's ruling: ``aenum`` cannot be cross-referenced.

    ``docs/source/conf.py`` excludes ``aenum`` from ``intersphinx_mapping``
    deliberately -- its ``objects.inv`` carries no ``py:`` objects, so no
    ``:mod:``/``:class:``/``:func:``/etc. role naming it could ever resolve. The
    pages write it as a plain double-backtick literal instead, rather than as a
    role promising a link that can never exist. A forbidden role needs a test,
    or a later edit reintroduces one without noticing.

    The other half of the same fix is pinned alongside it: the references to
    ``AbsentType``, ``NoValueType`` and ``ABSENT`` that part B qualified to their
    real dotted path under ``pcapkit.corekit.sentinels`` have to stay qualified,
    since none of them resolves by its bare name outside
    :file:`docs/source/pcapkit/corekit/sentinels.rst`'s own ``.. module::``
    context.

    """

    #: Any Sphinx py-domain role whose target starts with ``aenum``, tilde-prefixed
    #: or not. Matches ``:mod:`aenum``` and ``:class:`~aenum.Enum``` alike; would
    #: also catch a role type never seen on this page (``:func:`aenum.something```),
    #: since the ban is on naming ``aenum`` in a role at all, not on the specific
    #: roles #934 part C found.
    FORBIDDEN_AENUM_ROLE = re.compile(r':(?:mod|class|meth|func|attr|exc|obj|data):`~?aenum\b')

    #: The qualified sentinel references part B's fix relies on: the role,
    #: the dotted target, and how many times that exact pairing has to appear.
    QUALIFIED_SENTINEL_REFS = (
        (':class:', '~pcapkit.corekit.sentinels.AbsentType', 3),
        (':class:', '~pcapkit.corekit.sentinels.NoValueType', 2),
        (':data:', '~pcapkit.corekit.sentinels.ABSENT', 1),
    )

    def test_no_aenum_role_appears(self) -> 'None':
        """A reintroduced ``:mod:`aenum``` or ``:class:`~aenum.X``` fails here.

        Checked as a role, not as the bare word: ``aenum`` still appears as a
        plain double-backtick literal (``` ``aenum.Enum`` ```) and in prose
        (*"the aenum flavours"*) throughout these pages, which is exactly the
        point of the fix -- only the unresolvable *role* form is banned. Scanned
        across every split page plus the index, since the roles #934 part C
        found could each have landed in any of them.

        """
        text = _every_page()
        offenders = self.FORBIDDEN_AENUM_ROLE.findall(text)
        self.assertEqual(offenders, [],
                         f'the split conventions pages name aenum in a role '
                         f'again: {offenders!r}; GitHub issue #934 part C ruled '
                         'this unresolvable (conf.py excludes aenum -- zero py: '
                         'objects in its objects.inv) and converted every such '
                         'role to a plain literal')

    def test_the_qualified_sentinel_targets_stay_qualified(self) -> 'None':
        """A later edit unqualifying one of these reintroduces #934 part B's miss.

        ``AbsentType``, ``NoValueType`` and ``ABSENT`` each resolve only against
        the sentinels page's own module context (GitHub pull request #936); written bare
        anywhere on these pages, none of them resolves at all. The qualified
        references happen to live in
        :file:`sentinel-convention.rst`, but this scans every split page plus the
        index so a later move of one does not go unnoticed.

        """
        text = _every_page()
        for role, target, count in self.QUALIFIED_SENTINEL_REFS:
            with self.subTest(target=target):
                needle = f'{role}`{target}`'
                actual = text.count(needle)
                self.assertEqual(actual, count,
                                 f'{needle!r} appears {actual} time(s) across '
                                 f'the split conventions pages, expected {count}')


class GetOverrideContractTests(unittest.TestCase):
    """What a ``get`` override owes the base, as recorded onto *The
    Registry Protocol* by GitHub issue #918 part 1.

    All but one of the items are rulings the owner gave on their own threads -- #933
    on ``quiet=True``, #935 on an advertised signature that is refused, #940 on
    deleting an override that only reimplements the base. The remaining one, the
    ``@classmethod`` requirement for delegation, is **not** a ruling and is not
    presented as one: it is forced by the language, since zero-argument :func:`super`
    inside a ``@staticmethod`` has nothing to bind, and #913 set the shape that #908
    then followed. Each states something the tree can be asked about. The page's half
    is what rots: the same claims are already pinned in ``tests/corekit`` and
    ``tests/protocols`` against the *code*, so a later change that moves the code
    fails there, while a page still describing the old shape fails nothing. This
    class is the other direction: it is what catches a stale audit row such as *"Two
    of them define a ``get`` of their own"*, which #940 made false.

    """

    @staticmethod
    def _flat() -> 'str':
        """:meth:`_page`'s ``registry-protocol`` text, whitespace-normalised.

        Runs of whitespace are collapsed so a claim can be matched across the line
        wraps reStructuredText puts in mid-sentence -- the same normalisation
        :class:`FailedLookupExceptionTests` uses.

        """
        return ' '.join(_page('registry-protocol').split())

    def test_a_delegating_override_is_a_classmethod(self) -> 'None':
        """A delegating override is a ``@classmethod``, because the language says so.

        Not a ruling: zero-argument :func:`super` binds the enclosing function's
        first positional parameter, so in ``get(key, ...)`` it binds the lookup key
        and raises :exc:`TypeError` -- ``RuntimeError: super(): no arguments`` needs a
        function with no parameters at all, which no real override has.
        #913 set the shape and #908 followed it, producing ``Method.get``; #1824
        followed it again for ``Command.get``, which delegates a non-``str`` key.
        ``OptionType.get``, the surviving ``@staticmethod`` override, is the stated
        exception -- it never calls ``super()``, so it does not meet the condition.
        Read through :func:`vars` rather than by attribute access, since both
        descriptor kinds answer ``Cls.get('X')`` identically, which is the page's own
        point about callers not seeing the switch.

        """
        from pcapkit.const.ftp.command import Command
        from pcapkit.const.http.method import Method
        from pcapkit.const.pcapng.option_type import OptionType

        # Membership before indexing, for each class. `vars(klass)['get']` raises a bare
        # `KeyError: 'get'` when a class folds its own override into the inherited base
        # -- which is exactly what GitHub pull request #940 did to the mh/ngap helpers,
        # so it is a live failure mode rather than a hypothetical one. The KeyError
        # fails the test either way, so nothing regressed silently; what it does not do
        # is say *which* class stopped defining `get`, or that the page is then wrong to
        # list it. The sibling at `test_the_mh_helpers_define_no_get_override` already
        # does this the right way round, with `assertNotIn('get', vars(klass))`.
        # Deliberately *not* under `subTest`: a subTest records its failure and lets
        # the method run on, so the bare `KeyError` this guard exists to pre-empt
        # would still be raised by the indexing below and reported alongside it. A
        # plain assertion aborts here, which is the whole point.
        for klass in (Method, Command, OptionType):
            self.assertIn('get', vars(klass),
                          f'{klass.__name__} defines no get of its own, so '
                          'the page is wrong to name it among the overrides -- an '
                          'override folded into the inherited base is what #940 did '
                          'to the mh/ngap helpers')

        for klass in (Method, Command):
            with self.subTest(klass=klass.__name__):
                self.assertIsInstance(vars(klass)['get'], classmethod,
                                      'a delegating override has to be a classmethod -- '
                                      'zero-argument super() in a staticmethod binds the '
                                      'first positional parameter, so get(key) raises '
                                      'TypeError; #913 set the shape, #908 and #1824 '
                                      'followed it')
                self.assertIn('return super().get(key)',
                              inspect.getsource(vars(klass)['get'].__func__),
                              f'{klass.__name__}.get does not delegate to super().get(key), '
                              'so the page is wrong to give it as a delegating override')
        self.assertIsInstance(vars(OptionType)['get'], staticmethod)
        self.assertNotIn('super()', inspect.getsource(vars(OptionType)['get'].__func__),
                         'OptionType.get delegates to super(), so the page is wrong to list it '
                         'as the surviving staticmethod')

        # Execute the outcomes rather than assert the page names them. A grep
        # for the error string cannot tell a wrong one -- a page claiming
        # `RuntimeError: super(): no arguments` for a shape that actually raises
        # `TypeError` passes a prose-only assertion.
        class _Base:
            @classmethod
            def get(cls, key, default=None):  # noqa: D102
                return f'base:{key}'

        class _WithParam(_Base):
            @staticmethod
            def get(key, default=None):  # noqa: D102
                return super().get(key)  # type: ignore[misc]

        class _NoParams(_Base):
            @staticmethod
            def get():  # type: ignore[override]  # noqa: D102
                return super().get('x')  # type: ignore[misc]

        with self.assertRaises(TypeError) as caught:
            _WithParam.get('BASELINE-CONTROL')
        # Substring chosen to survive CPython's own rewording: 3.10-3.12 say "obj must be
        # an instance or subtype of type" while 3.13+ say "obj (instance of str) is not
        # an instance or subtype of type (Cls)". Only `instance or subtype of type` is
        # common to both, and pinning either full sentence would fail the required Compat
        # legs that word it the other way -- invisible on a local run under one
        # interpreter.
        self.assertIn('instance or subtype of type', str(caught.exception),
                      'zero-argument super() in a staticmethod binds the first '
                      'positional parameter -- the lookup key -- as its instance')

        with self.assertRaises(RuntimeError) as caught_runtime:
            _NoParams.get()
        self.assertIn('super(): no arguments', str(caught_runtime.exception),
                      'the no-parameter case is the one that raises RuntimeError; '
                      'the page must not attribute it to a get(key) override')

        # And the case that makes a staticmethod override actively unsafe rather
        # than merely broken: an instance first argument delegates silently.
        self.assertEqual(_WithParam.get(_WithParam()).split(':')[0], 'base',
                         'a staticmethod override cannot be relied on to fail '
                         'loudly, which is why the page says so')

        flat = self._flat()
        # Each wording pinned by a needle unique to it. The shared substring
        # ``instance or subtype of type`` occurs more than once on the page -- in both
        # quoted errors and in the sentence explaining what they share -- so asserting it
        # pins neither: a 3.13+ quote corrupted to something false still passes.
        #
        # **A recurring defect shape**, shared with a bare ``labels: bug`` token matched
        # elsewhere and a ``quiet=True`` with several occurrences. The rule, stated once
        # here: **an assertIn whose needle appears more than once on the page pins
        # nothing** -- a later occurrence satisfies it and the claim it guards can be
        # inverted freely. Count occurrences before asserting, and anchor to something
        # unique.
        self.assertIn('is not an instance or subtype of type', flat,
                      'the page no longer shows the 3.13+ wording of what a '
                      'staticmethod delegation raises')
        self.assertIn('must be an instance or subtype of type', flat,
                      'the page no longer records the 3.10-3.12 wording, so a '
                      'reader on those versions cannot match what they see')
        self.assertIn('silently succeeds', flat,
                      'the page no longer records that the TypeError is not '
                      'guaranteed')
        self.assertIn('forced by Python rather than decided', flat,
                      'the page no longer says the classmethod requirement is a '
                      'language constraint rather than a ruling')
        self.assertIn("Command`'s override made the same switch on :issue:`1824`", flat,
                      'the page no longer records that Command.get became a '
                      'classmethod once it delegated, so it reads as a surviving '
                      'staticmethod again')

    def test_the_base_raises_a_name_miss_quietly(self) -> 'None':
        """#933: the owner ruled that overrides follow the base and stay quiet.

        Measured rather than read off the source, because the cost the ruling turns
        on is the side effect: a loud :class:`BaseError` logs at
        :data:`logging.CRITICAL` -- without #983's fix it also sets
        :data:`sys.tracebacklimit` to ``0`` for the whole process (#362) -- and a
        quiet one does neither.

        """
        import sys

        from pcapkit.const.ftp.command import FEATCode
        from pcapkit.utilities.exceptions import EnumKeyError

        had = hasattr(sys, 'tracebacklimit')
        before = getattr(sys, 'tracebacklimit', None)

        def _restore() -> 'None':
            if had:
                sys.tracebacklimit = before  # type: ignore[assignment]
            elif hasattr(sys, 'tracebacklimit'):
                del sys.tracebacklimit

        self.addCleanup(_restore)

        # Run the behavioural check unconditionally. Guarded with `if not had:`, a
        # test that had already set sys.tracebacklimit would turn this into a
        # prose-only check that still reports pass -- silent degradation under
        # test-order pollution rather than a failure. Clearing it first is safe
        # because _restore puts whatever was there back.
        if had:
            del sys.tracebacklimit
        with self.assertRaises(EnumKeyError):
            FEATCode.get('ZZ-NOT-REAL')
        self.assertFalse(hasattr(sys, 'tracebacklimit'),
                         'a name miss set sys.tracebacklimit process-wide, so the '
                         "base's raise is no longer quiet -- GitHub issue #933 "
                         'ruled overrides follow the base here, not the reverse')

        flat = self._flat()
        # The *claim*, not his wording (GitHub issue #949): a fragment of the sentence he
        # typed on the issue is not anything the ruling turns on; the substance is that
        # the first answer on #933 is not the ruling and the second one is. Occurs once
        # on the page, checked.
        self.assertIn('first declined, then reversed', flat,
                      "the page no longer records that #933's ruling is the owner's "
                      'reversal rather than his first answer, which is the whole reason '
                      'both answers are on the issue')
        # Anchored to the headline sentence, not the bare token. `quiet=True` occurs
        # more than once on the page, so `assertIn('``quiet=True``')` is satisfied by a
        # later mention -- inverting the ruling itself to `quiet=False` would fail
        # nothing. The same shape as a bare `labels: bug` assertion, so the rule is
        # explicit -- never assert a token that appears more than once on the page it
        # is meant to pin.
        self.assertIn('Raise the way the base raises, which means** ``quiet=True``', flat,
                      'the page no longer states the ruling as its headline, so a '
                      'later mention of quiet=True is doing the work of pinning it')

    def test_the_mh_helpers_define_no_get_override(self) -> 'None':
        """#940: the owner ruled for deleting the redundant overrides, not widening them.

        Several things at once, because the ruling is only settled if they all hold:
        neither class defines ``get``, the module defines none at all, and no
        ``[override]``/``arguments-differ`` pair, which such signatures need, is
        left behind. Scoped to that exact pair rather than to ``arguments-differ`` alone,
        which mh.py carries for ``read`` and ``__post_init__`` --
        unrelated to any ``get``, and measured before asserting on it.

        """
        from pcapkit.protocols.internet.mh import protocol as mh
        from pcapkit.protocols.internet.mh.protocol import (FastBindingAcknowledgmentStatus,
                                                   IPv6AddressPrefixCode)

        for klass in (FastBindingAcknowledgmentStatus, IPv6AddressPrefixCode):
            with self.subTest(klass=klass.__name__):
                self.assertNotIn('get', vars(klass),
                                 f'{klass.__name__} defines get again; GitHub pull '
                                 'request #940 deleted it as redundant with '
                                 'EnumLookup.get')

        source = pathlib.Path(mh.__file__).read_text(encoding='utf-8')
        self.assertNotIn('def get(', source,
                         'pcapkit/protocols/internet/mh/protocol.py defines a get override '
                         'again, which the page says it does not')
        self.assertNotIn('type: ignore[override] # pylint: disable=arguments-differ',
                         source,
                         'the signature-mismatch suppression pair is back in mh.py; '
                         '#935 ruled a suppression is not an answer to a refused '
                         'signature')

        flat = self._flat()
        self.assertIn('deleting them outright', flat,
                      'the page no longer records that #940 ruled for deletion '
                      'rather than widening')
        self.assertIn('the first was the ruling', flat,
                      'the page no longer records which of #935\'s three options '
                      'was taken')
        self.assertNotIn('**Two** of them define a ``get`` of their own', flat,
                         'the audit row claims two mh helpers still override get, '
                         'which #940 made false')

    def test_a_non_string_key_raises_a_value_miss_on_every_helper(self) -> 'None':
        """No divergence between the helpers (#940), which is the page's worked reason.

        The base branches on ``isinstance(key, str)`` and treats everything else as
        a value, so ``get(None)`` is a *value* miss. Without #940's deletion, the two
        mh overrides branch on :class:`int` and fall through to the name path, making
        it a ``KeyError`` on those two and a ``ValueError`` on the other helpers. The
        page names the helpers rather than counting them (#1811), so each name is
        checked against the derived population below.

        """
        from pcapkit.utilities.exceptions import EnumValueError

        # Derived, not listed: the population is every EnumLookup subclass those
        # modules *define* -- re-exports from pcapkit.const.* are not helpers of
        # theirs. A hard-coded tally can disagree with both its own name and the
        # page, so the set is measured here and asserted by name.
        import inspect

        from pcapkit.corekit.enum import EnumLookup
        import pcapkit.protocols.application.ap.protocol as ap_mod
        import pcapkit.protocols.application.f1ap.protocol as f1ap_mod
        import pcapkit.protocols.application.nbap.protocol as nbap_mod
        import pcapkit.protocols.internet.mh.protocol as mh_mod

        # The AP family's helpers live on its base and on the members that extend its
        # PDU (#3012).
        helpers = tuple(
            obj for mod in (mh_mod, ap_mod, nbap_mod, f1ap_mod) for obj in vars(mod).values()
            if inspect.isclass(obj) and issubclass(obj, EnumLookup)
            and obj is not EnumLookup and obj.__module__ == mod.__name__)
        self.assertEqual(
            sorted(f'{k.__module__.split(".")[-2]}.{k.__name__}' for k in helpers),
            ['ap.Criticality', 'ap.PDUKind', 'f1ap.PDUKind', 'mh.FastBindingAcknowledgmentStatus',
             'mh.IPv6AddressPrefixCode', 'mh.LMAAddressCode', 'mh.LocalizedRoutingStatus', 'nbap.DDMode',
             'nbap.MessageDiscriminator', 'nbap.PDUKind'])

        # The page's own row, which measurement alone does not pin. It names each
        # helper rather than a count, which can disagree with the measured one, so a
        # helper added without its name on the row fails here.
        page = _page('registry-protocol')
        head = '   * - The :mod:`~pcapkit.protocols.internet.mh.protocol` and'
        self.assertIn(head, page, 'the audit table has no mh and AP family helper row')
        start = page.index(head)
        row = page[start:page.index('\n   * - ', start)]
        for klass in helpers:
            with self.subTest(named=klass.__name__):
                self.assertIn(f':class:`~{klass.__module__}.{klass.__name__}`', row,
                              'the audit table\'s helper row no longer names this helper')

        for klass in helpers:
            for key in (None, 1.5):
                with self.subTest(klass=klass.__name__, key=key):
                    with self.assertRaises(EnumValueError):
                        klass.get(key)  # type: ignore[arg-type]

        flat = self._flat()
        self.assertIn('``isinstance(key, str)`` and treats everything else as a '
                      '*value*', flat,
                      "the page no longer records the base's own key dispatch, which "
                      "is the reason #940's deletion converged the helpers")


def _optional_dependencies() -> 'dict[str, list[str]]':
    """``pyproject.toml``'s ``[project.optional-dependencies]``, without a TOML library.

    :mod:`tomllib` is 3.11+ and CI tests 3.8-3.10 (#1633), where importing it fails
    with ``ModuleNotFoundError`` although a local run on 3.11 or later passes.
    ``tomli``, the usual backport, is not a dependency here either
    (``grep -n tomli pyproject.toml`` finds nothing), so there is nothing to fall back to
    and adding one for a docs-claims test is not worth it.

    **Verified against** :mod:`tomllib` **rather than asserted.** Matching arrays
    with a non-greedy bracket pattern, which stops at the first literal ``]``,
    mis-parses an extra silently: ``vendor`` comes back **empty**, because the ``]``
    inside ``"requests[socks]"`` closes the match early, and ``dev`` drops its trailing
    entries for the same reason; a ``]`` inside a *comment* truncates an extra the same
    way, and a quoted example in the comment prose then reads as a dependency.
    ``dev`` and ``vendor`` are both described in the page's own prose, so an assertion
    checking either would get wrong data with nothing raised -- precisely the "renders
    fine and fails nothing" failure this suite exists to close.

    So: strip ``#`` comments, then track bracket **depth** rather than matching to the
    first ``]``. Nested brackets inside requirement strings and comments containing ``]``
    are both handled; anything else in TOML is not attempted, and
    :meth:`ProcessConventionTests.test_the_extras_reader_agrees_with_tomllib` pins the
    agreement wherever a real parser is available.

    """
    text = (ROOT / 'pyproject.toml').read_text(encoding='utf-8')
    block = re.search(r'^\[project\.optional-dependencies\]\n(.*?)^\[',
                      text, re.MULTILINE | re.DOTALL)
    if block is None:  # pragma: no cover
        raise AssertionError(
            'pyproject.toml has no [project.optional-dependencies] section, so the '
            "page's extras claims have nothing to be checked against")

    # Comments first: a comment may contain ``]`` or a quoted string, and both fool a
    # bracket match. A ``#`` inside a requirement string is not a comment, so quoted
    # spans are skipped rather than blindly cut at the first ``#``.
    stripped = []
    for line in block.group(1).splitlines():
        out, quote = [], None
        for char in line:
            if quote:
                out.append(char)
                if char == quote:
                    quote = None
            elif char in '"\'':
                quote = char
                out.append(char)
            elif char == '#':
                break
            else:
                out.append(char)
        stripped.append(''.join(out))
    body = '\n'.join(stripped)

    extras = {}
    for match in re.finditer(r'^([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*\[', body, re.MULTILINE):
        name = match.group(1)
        depth, index, quote = 1, match.end(), None
        while index < len(body) and depth:
            char = body[index]
            if quote:
                if char == quote:
                    quote = None
            elif char in '"\'':
                quote = char
            elif char == '[':
                depth += 1
            elif char == ']':
                depth -= 1
            index += 1
        extras[name] = re.findall(r'"([^"]*)"', body[match.end():index - 1])
    return extras


class ProcessConventionTests(unittest.TestCase):
    """The process rulings :file:`process.rst` carries, against the tree.

    Each check pins the *claim the page makes* next to the *fact behind it*, and
    deliberately pins neither against the owner's own phrasing. Quoting him is what
    the page is forbidden to do here -- his instruction on GitHub issue #918 was to
    paraphrase -- and asserting a quoted sentence is separately a trap: pinning an
    off-hand reply of his as a literal string makes a sentence typed into a GitHub
    thread a CI build dependency (GitHub issue #949).
    Attribution lives in the issue number the page cites; the tests check substance.

    """

    #: The page whose claims this class checks.
    ANCHOR = 'process'

    #: The changelog entry file the changelog ruling is about. Named rather than
    #: discovered: this is the 1.5.0 cycle's file, which is the one GitHub pull
    #: request #657 accumulated into and the one the page cites.
    CHANGELOG = ROOT / 'docs' / 'source' / 'changelog' / '1.5.0.rst'

    #: ``.github/PULL_REQUEST_TEMPLATE.md``'s commit-type tickbox list is the tree's
    #: own manifest of the type labels, so the page is checked against that rather
    #: than against a list retyped here -- which would only pin this file's memory of
    #: it.
    TEMPLATE = ROOT / '.github' / 'PULL_REQUEST_TEMPLATE.md'

    def setUp(self) -> 'None':
        # Whitespace-normalised, because the page wraps at 88 columns and every
        # sentence a claim is read out of is routinely split across lines.
        self.flat = ' '.join(_page(self.ANCHOR).split())

    def test_the_extras_reader_agrees_with_tomllib(self) -> 'None':
        """:func:`_optional_dependencies` matches a real TOML parser, key for key.

        The reader exists because :mod:`tomllib` is 3.11+ and CI tests 3.8-3.10
        (#1633's KTLO legs), so the assertions above cannot use it. That makes the reader itself an
        unverified dependency of every extras claim on the page -- and a reader that
        matches to the first ``]`` mis-parses several extras silently, reading a
        quoted example in comment prose as a requirement.

        So wherever a real parser *is* available -- which is every interpreter from 3.11
        up, including the one this suite usually runs on -- the two are compared
        directly. Below 3.11 there is nothing to compare against and the test skips, which
        is honest: the reader is then unverified on the versions it was written for,
        and the supported tier, 3.11-3.15, covers it.

        """
        try:
            import tomllib
        except ModuleNotFoundError:  # pragma: no cover
            self.skipTest('tomllib is 3.11+; no parser available to compare against')

        oracle = tomllib.loads(
            (ROOT / 'pyproject.toml').read_text(encoding='utf-8')
        )['project']['optional-dependencies']
        mine = _optional_dependencies()

        self.assertEqual(
            set(mine), set(oracle),
            'the extras reader found a different set of extras than tomllib does')
        for name in sorted(oracle):
            with self.subTest(extra=name):
                self.assertEqual(
                    mine[name], oracle[name],
                    f'the extras reader mis-parses {name!r}, so every page claim '
                    'resting on it is unverified -- nested brackets inside a '
                    'requirement string and a comment containing "]" are the two '
                    'shapes that broke it before')

    def test_the_all_extra_is_exactly_the_core_addon_extras(self) -> 'None':
        """``all`` carries core addons only, and the page's listing says what it is.

        Two halves, because either can rot without the other. The tree half asks
        :file:`pyproject.toml` whether ``all`` is the union of ``cli``,
        ``crypto`` and ``asn1`` and nothing else -- the shape GitHub issue #910's
        ruling produced, narrowed to the core addons. The page half asks whether
        the ``toml`` block on the page shows that same list, since a page that
        prints a stale ``all =`` line is worse than one that prints none.

        """
        extras = _optional_dependencies()

        core = [requirement for extra in ('cli', 'crypto', 'asn1')
                for requirement in extras[extra]]
        self.assertEqual(sorted(extras['all']), sorted(core),
                         f"all is {extras['all']!r}, which is not the union of "
                         f'cli/crypto/asn1 {core!r} -- #910 narrowed it to the core '
                         'addons, so a change here is a change to that ruling')

        # The page prints the literal list, so the literal list is what is checked.
        listing = 'all    = [ ' + ', '.join(f'"{req}"' for req in extras['all']) + ' ]'
        self.assertIn(listing, _page(self.ANCHOR),
                      f'process.rst does not show {listing!r}; its toml block has '
                      "drifted from pyproject.toml's own all extra")

    def test_the_page_keeps_the_engine_and_installability_exclusions_apart(self) -> 'None':
        """The two exclusion reasons are the part a reader collapses into one.

        #910 excluded the third-party engines **by kind** -- they are not core
        addons -- where ``PyPCAP`` and ``PCAP_CT`` were already out for
        *installability*, which the ruling did not touch. Reading those as one reason
        is what lets the list drift, so the page has to state both. The
        tree half checks the engine extras still exist to be excluded from, since
        a prose distinction about extras that no longer exist is not a distinction.

        """
        extras = _optional_dependencies()

        for extra in ('DPKT', 'Scapy', 'PyShark', 'PyPCAPFile', 'PyPCAP', 'PCAP_CT'):
            with self.subTest(extra=extra):
                self.assertIn(extra, extras,
                              f'the {extra} extra is gone, so the page names an '
                              'extra a user cannot install')
                # Compare *requirements*, not the extra's name against them. Asking
                # whether 'DPKT' is an element of ['emoji', 'cryptography>=3.4',
                # 'pycrate'] is element equality against a requirement string, which can
                # never be true, so the regression its own message names would be
                # unreachable. Measured: with that form, widening `all` to take the
                # engine extras back left this green while the sibling assertEqual
                # caught it.
                self.assertFalse(
                    set(extras[extra]) & set(extras['all']),
                    f"{extra}'s requirements are back inside all, which #910 excluded: "
                    f"{sorted(set(extras[extra]) & set(extras['all']))}")

        self.assertIn('excluded by kind', self.flat,
                      'the page no longer says the engines are excluded by kind, '
                      'which is the half of #910 that changed the list')
        self.assertIn('installability', self.flat,
                      'the page no longer separates the installability exclusion '
                      'the ruling left untouched from the by-kind one it introduced')

    def test_the_page_denies_one_changelog_entry_per_commit(self) -> 'None':
        """The ruling's substance, in the page's words rather than the owner's.

        The claim is narrow on purpose: entries are grouped by topic and are **not**
        one per commit. The grouping scheme is ruled too -- a section per top-level
        module, with the kind headings nested inside -- so the page records the scheme
        and this checks for it. What is unruled is narrower: which module an
        entry spanning several belongs under.

        """
        self.assertIn('not one line per commit', self.flat,
                      'the page no longer denies one entry per commit, which is the '
                      'whole of what the changelog ruling settled')
        self.assertIn('a section per top-level', self.flat,
                      'the page no longer records the module grouping the changelog '
                      'was ruled into')
        for module in ('const', 'corekit', 'foundation', 'protocols', 'vendor'):
            with self.subTest(module=module):
                self.assertTrue((ROOT / 'pcapkit' / module).is_dir(),
                                f'the page names {module} as a top-level module the '
                                'changelog groups by, but no such package exists')
        self.assertIn('spans modules', self.flat,
                      'the page no longer flags that an entry touching several '
                      'modules has no ruled home -- without it the scheme reads as '
                      'more complete than it is')

    def test_the_changelog_file_is_not_shaped_one_entry_per_commit(self) -> 'None':
        """The tree half: the file already groups, and already merges issues.

        Structural rather than counted. An entry count would be pinned to whatever
        the file held on the day, and would fail on the next entry for no reason a
        reader could act on -- so what is checked is that
        the kind headings are all present and that at least one entry cites two or
        more issues, which is the property that makes "one entry per commit" false of
        the file rather than merely discouraged.

        """
        text = self.CHANGELOG.read_text(encoding='utf-8')

        # The kinds are ``~``-underlined subsections inside each module section, not
        # inline bold ``* **{kind}** --`` labels, so the subsection heading is what is
        # read.
        for kind in ('Added', 'Changed', 'Fixed'):
            with self.subTest(kind=kind):
                self.assertRegex(
                    text, rf'(?m)^{kind}\n~+$',
                    f'{self.CHANGELOG.name} no longer groups entries under a '
                    f'{kind} subsection, which the page describes as its grouping')

        multi = [entry for entry in re.findall(r'(?ms)^\* .*?(?=^\* |\Z)', text)
                 if len(re.findall(r'#\d+', entry)) > 1]
        self.assertTrue(multi,
                        f'no entry in {self.CHANGELOG.name} cites more than one '
                        'issue, so the file is now consistent with one entry per '
                        'commit and the page describes something else')

    def test_the_page_names_every_commit_type_the_template_ticks(self) -> 'None':
        """The type labels come from the commit prefixes, so check the manifest.

        :file:`.github/PULL_REQUEST_TEMPLATE.md` is where a contributor actually meets
        the list, so it is the ground truth rather than a list retyped into this file.
        The check runs one way, template to page, by design: it would not catch a page
        label gaining no tickbox, only a tickbox naming no label.

        A label that goes on alongside the type, such as ``const``, has an *Also tick
        if* box outside the type list, so the page has to say it is not a type.

        """
        text = self.TEMPLATE.read_text(encoding='utf-8')
        types = re.findall(r'^- \[ \] `([a-z]+)` ', text, re.MULTILINE)
        self.assertGreaterEqual(len(types), 8,
                                f'only {types!r} parsed out of the pull request '
                                'template; the check below would pass vacuously')
        for commit_type in types:
            with self.subTest(commit_type=commit_type):
                self.assertIn(f'``{commit_type}``', self.flat,
                              f'process.rst does not name the {commit_type} type '
                              'label, which the pull request template asks every '
                              'contributor to tick')

        additive = re.findall(r'^- \[ \] Also tick if [^`\n]*`([a-z]+)`', text, re.MULTILINE)
        self.assertTrue(additive,
                        'no "Also tick if" box parsed out of the pull request '
                        'template; the check below would pass vacuously')
        for label in additive:
            with self.subTest(additive=label):
                self.assertNotIn(label, types,
                                 f'the pull request template ticks {label} both as a '
                                 'commit type and as a label alongside one')
                self.assertIn(f'``{label}`` is not a type', self.flat,
                              f'process.rst does not say {label} is not a type, though '
                              'the pull request template ticks it outside the type list')

    def test_the_page_names_what_the_tree_has(self) -> 'None':
        """Every claim the page makes that has local ground truth.

        A batch of claims on these pages can be corrupted at once with the suite
        green wherever no check reads them. This closes the subset that has local
        ground truth: a path the page cites, a module it names. The page states no
        entry count (#1103's ruling, #1811), so none is pinned.

        **What stays unpinned, and why, so the gap is stated rather than implied.**
        Every claim whose ground truth is a GitHub query -- the label count, which
        default labels are in live use, the ``breaking`` census, the issue and pull
        request numbers -- cannot be checked here, because this repository's CI has no
        network. Those are why the page gives the *command* instead of a figure: the
        command is the pin, run by a reader rather than by CI. Inverting the page's
        live-use claim about GitHub's default labels still passes this suite, measured,
        and no offline test can change that.

        """
        import re as _re

        # The module list the page prints as the by-module target. The tree half is
        # test_the_page_denies_one_changelog_entry_per_commit's; this is the page half,
        # which catches a non-existent module inserted into the listing.
        packages = sorted(d.name for d in (ROOT / 'pcapkit').iterdir()
                          if d.is_dir() and not d.name.startswith('__'))
        for name in packages:
            with self.subTest(module=name):
                self.assertIn(name, self.flat,
                              f'pcapkit/{name}/ exists but the page does not name it '
                              'among the modules the changelog groups by')
        # Only the ``ls -d`` comment block, not the whole page: elsewhere the page
        # legitimately writes the *distribution* name (``pip install
        # pypcapkit[Scapy]``), which is not a module and which a looser sweep flags.
        listing = _re.search(r'ls -d pcapkit/\*/.*?(?=\n\n\S)',
                             _page(self.ANCHOR), _re.DOTALL)
        self.assertIsNotNone(
            listing, 'the page no longer prints the module listing command, so the '
                     'by-module target names no modules at all')
        named = set(_re.findall(r'\b([a-z]{4,12})\b', listing.group(0))) - {
            'pcapkit', 'sed'}
        self.assertFalse(
            named - set(packages),
            f'the module listing names something that is not a package under '
            f'pcapkit/: {sorted(named - set(packages))}')

        # Every workflow and config file the page cites by path.
        for cited in ('.github/workflows/lint.yml', '.github/release.yml',
                      '.github/ISSUE_TEMPLATE/bug_report.md',
                      '.github/ISSUE_TEMPLATE/feature_request.md',
                      '.github/dependabot.yml', 'pyproject.toml'):
            if cited.rsplit('/', 1)[-1] in self.flat:
                with self.subTest(path=cited):
                    self.assertTrue((ROOT / cited).is_file(),
                                    f'the page cites {cited}, which does not exist')

    def test_the_page_says_the_labels_are_set_by_hand(self) -> 'None':
        """The one statement the page was asked for outright.

        The owner asked on GitHub issue #918 for the labelling scheme to be explained
        here, and the thing repeatedly got wrong is agency: several agents have
        independently reported these labels as automation and acted on that. Nothing
        in the tree sets them -- :file:`.github/dependabot.yml` configures no
        ``labels:`` key, so even dependabot's are its own default rather than this
        repository's instruction -- and a reader who believes otherwise treats a
        ``review:`` label as evidence instead of as an assertion someone made.

        """
        self.assertNotIn('labels', (ROOT / '.github' / 'dependabot.yml')
                         .read_text(encoding='utf-8'),
                         'dependabot.yml now configures labels, so the page is wrong '
                         'to say dependabot uses its own defaults')
        self.assertIn('no labels: key', self.flat.replace('`', ''),
                      'process.rst no longer says dependabot.yml configures no labels: key, '
                      'which the check above holds the YAML to')
        self.assertIn('applied by hand', self.flat,
                      'process.rst no longer states that the labels are applied by '
                      'hand, which is the correction it was asked to carry')

        # The issue templates are the second automated path: a check reading only
        # dependabot.yml passes while the page claims dependabot is the *single*
        # exception. Every template that
        # sets a label in its front matter has to be named on the page, or the page
        # understates how many labels arrive without judgement behind them.
        templated = {}
        for template in sorted((ROOT / '.github' / 'ISSUE_TEMPLATE').glob('*.md')):
            for line in template.read_text(encoding='utf-8').splitlines():
                if line.startswith('labels:'):
                    templated[template.name] = line.split(':', 1)[1].strip()

        # The dependabot attribution: .github/dependabot.yml configures ``pip`` and
        # ``github-actions`` (#1968), so ``github_actions`` is dependabot's on a
        # workflow bump and hand-applied everywhere else. Getting either half wrong is
        # this section's own point stated backwards, and so is the page's mentions of
        # it disagreeing with each other about ``python``.
        dependabot = (ROOT / '.github' / 'dependabot.yml').read_text(encoding='utf-8')
        ecosystems = re.findall(r'package-ecosystem:\s*"([^"]+)"', dependabot)

        self.assertEqual(
            ecosystems, ['pip', 'github-actions'],
            'dependabot now watches a different set of ecosystems, so the page\'s claim '
            f'about which labels it applies needs re-deriving: {ecosystems}')
        # Derived rather than pinned to one phrasing. Asserting the single literal
        # ``dependencies`` and ``github_actions`` lets a re-attribution worded any other
        # way -- "dependabot applies ``github_actions``", a comma for the "and", the two
        # labels in the other order -- slip straight past, which is the weakness GitHub
        # issue #949 asked to be looked at. Every sentence pairing the tool with the
        # label is checked instead, so the phrasing does not matter.
        #
        # Proximity is not the test (#949): a sentence stating, deliberately, that a
        # label is *not* dependabot's names the tool and the label together too.
        # Distinguishing an attribution from a denial by looking for a negation nearby
        # fails as well -- an attributing sentence can carry one, such as one ending
        # "so it never opens a workflow bump here", so the negation is present in the
        # sentence that makes the claim as well as in those that deny it.
        #
        # So the page's attribution is *parsed* instead: the one clause that says what
        # dependabot puts on its pull requests is located, the labels named inside it are
        # read out, and the set is compared against what the configured ecosystems could
        # actually produce. Set comparison is what makes it phrasing-independent -- a
        # comma for the "and", the labels in the other order, a third label added, all
        # compare the same -- and locating the clause is asserted rather than assumed, so
        # a rewording that this can no longer read fails loudly instead of passing.
        ECOSYSTEM_LABELS = {'pip': {'dependencies', 'python'},
                            'github-actions': {'dependencies', 'github_actions'}}
        expected = set().union(*(ECOSYSTEM_LABELS[eco] for eco in ecosystems))

        # `findall`, not `search`: a first-match-only read checks one attributing
        # clause and lets a second, contradicting one through. That is the same
        # walk-past-the-check defect the parse exists to remove, so every
        # clause matching the shape is required to name the same set.
        clauses = re.findall(r'\*\*dependabot\*\* puts (.+?) on its own pull requests',
                             self.flat)
        self.assertTrue(
            clauses,
            'the page no longer states which labels dependabot puts on its own pull '
            'requests in the shape this test reads, so the attribution is unpinned -- '
            're-derive it rather than dropping the check, because naming a hand-applied '
            "label as dependabot's is this section's own point stated backwards")
        for claimed in clauses:
            self.assertEqual(
                set(re.findall(r'``([^`]+)``', claimed)), expected,
                'the page attributes a different set of labels to dependabot than the '
                f'configured ecosystems {ecosystems} can produce. Claimed: '
                f'{claimed!r}')

        # And the positive half, which the set comparison above cannot reach: the page
        # has to say outright that ``github_actions`` is hand-applied on every pull
        # request dependabot did not open. Without this, a page that simply stopped
        # mentioning the label would satisfy everything above.
        self.assertIn('hand-applied', self.flat,
                      'the page no longer says github_actions is hand-applied, so a '
                      'reader is left to assume the label arrives automatically')

        self.assertTrue(templated,
                        'no issue template sets a label any more, so the page is now '
                        'wrong in the other direction -- it names a path that is gone')
        for name, label in sorted(templated.items()):
            with self.subTest(template=name):
                self.assertIn(name, self.flat,
                              f'{name} applies a label from its front matter, but the '
                              'page does not name it among the automated paths')
                # Anchored to the template's own sentence, not a bare substring.
                # `assertIn('bug', flat)` passes against a page saying `labels:
                # defect`, because the word `bug` occurs elsewhere ("alongside ``bug``,
                # ``enhancement``").
                self.assertIn(f'``labels: {label}``', self.flat,
                              f'{name} applies {label!r} automatically, but the page '
                              'does not state that label next to the template that '
                              'applies it')

    def test_the_dependabot_prefixes_follow_its_configuration(self) -> 'None':
        """Dependabot's subjects take either prefix while nothing pins one (#4347).

        :file:`process.rst` and :file:`CONTRIBUTING.md` say its subjects read
        ``build(deps):`` or ``chore(deps):``, as :file:`.github/dependabot.yml` sets no
        ``commit-message``. A ``commit-message`` key on any update entry fixes the
        prefix, so both pages are then wrong.

        """
        text = (ROOT / '.github' / 'dependabot.yml').read_text(encoding='utf-8')
        try:
            import yaml  # pylint: disable=import-outside-toplevel
        except ImportError:  # pragma: no cover
            keyed = [line.strip() for line in text.splitlines()
                     if line.split('#', 1)[0].strip().lstrip('- ').startswith('commit-message:')]
        else:
            keyed = [entry.get('package-ecosystem') for entry in yaml.safe_load(text)['updates']
                     if 'commit-message' in entry]

        contributing = ' '.join((ROOT / 'CONTRIBUTING.md').read_text(encoding='utf-8').split())
        for name, flat in (('process.rst', self.flat), ('CONTRIBUTING.md', contributing)):
            # Backticks dropped, so the reST and the Markdown literals read alike.
            plain = flat.replace('`', '')
            with self.subTest(page=name):
                self.assertIn('dependabot.yml sets no commit-message', plain,
                              f'{name} no longer says dependabot.yml sets no commit-message, '
                              'so its claim about Dependabot\'s prefixes is unpinned')
                self.assertFalse(keyed,
                                 f'dependabot.yml now sets commit-message on {keyed}, so '
                                 f'{name} is wrong to say it sets none and that Dependabot\'s '
                                 'subjects take either prefix')
                for prefix in ('build(deps):', 'chore(deps):'):
                    self.assertIn(prefix, plain,
                                  f'{name} no longer names {prefix}, one of the two prefixes '
                                  'Dependabot\'s subjects take while nothing pins one')

    def test_every_issue_link_number_matches_its_own_url(self) -> 'None':
        """A ``#NNN`` label and the issue or pull number in its own URL must agree.

        Purely local, needing no network, and it closes the largest single class of
        unpinned claim on these pages: a run of link numbers corrupted across these
        files goes uncaught unless something compares the displayed number against the
        target. A mismatch is invisible to a reader --
        the text says #918 and the link goes to #919 -- and Sphinx cannot warn, since
        both halves are well-formed.

        Scans every page rather than one, since a link can land on any of them.

        The pages also cite with the ``:issue:``/``:pr:`` roles configured in
        ``docs/source/conf.py``. A role carries no second number, so there is nothing
        to disagree with itself -- the mismatch class this check exists for cannot
        arise there, and Sphinx errors on a role name it does not know. So the floor
        counts both forms, and the pairwise comparison runs over whatever explicit
        links remain.

        """
        pattern = re.compile(
            r'`#(\d+)\s*<https://github\.com/JarryShaw/PyPCAPKit/'
            r'(?:issues|pull)/(\d+)>`__')
        text = _every_page()
        found = pattern.findall(text)
        roles = re.findall(r':(?:issue|pr|discussion):`(\d+)`', text)

        # A floor, because `assertEqual([], [])` is what an emptied page produces. This
        # check disables itself silently on any citation-style change -- a
        # single-underscore named reference, or any form other than these two,
        # takes both patterns to zero while the docstring goes on claiming it closes
        # the largest class of unpinned claim -- the shape the module's other floors
        # guard against too.
        self.assertGreater(
            len(found) + len(roles), 40,
            f'only {len(found)} explicit links and {len(roles)} role citations matched '
            'the pinned forms, so this check is no longer examining the pages -- the '
            'citation style changed and the test went quiet rather than red')

        mismatched = [(shown, target) for shown, target in found if shown != target]

        self.assertEqual(
            mismatched, [],
            'a link shows one issue number and points at another, which no reader '
            f'can see and no build can warn about: {mismatched}')

    def test_the_page_describes_the_changelog_grouping_as_it_is(self) -> 'None':
        """The shape of ``1.5.0.rst``, counted rather than eyeballed.

        What is checked is the file's shape: one ``-`` underlined section per
        top-level module plus one for what belongs to none, each carrying ``~``
        underlined kind subsections, with no inline kind label anywhere. The page
        states the shape rather than a section count (#1103's ruling, #1811), so what
        is checked is its one-to-one claim:
        the sections are the packages under :file:`pcapkit/` and *Project
        infrastructure*, nothing more and nothing less.

        """
        changelog = (ROOT / 'docs' / 'source' / 'changelog' / '1.5.0.rst') \
            .read_text(encoding='utf-8')
        lines = changelog.splitlines()

        sections = [lines[i] for i in range(len(lines) - 1)
                    if lines[i].strip() and set(lines[i + 1]) == {'-'}
                    and len(lines[i + 1]) == len(lines[i])]
        kinds = [lines[i] for i in range(len(lines) - 1)
                 if lines[i].strip() and set(lines[i + 1]) == {'~'}
                 and len(lines[i + 1]) == len(lines[i])]

        self.assertGreater(
            len(sections), 1,
            'the changelog no longer carries per-module sections, so the by-module '
            'restructure the page describes has been undone')
        self.assertGreater(
            len(kinds), len(sections),
            'there are no more kind subsections than module sections, so the kinds '
            'are not nested inside the modules the way the page describes')
        self.assertEqual(
            [], [k for k in kinds if k not in ('Added', 'Changed', 'Fixed')],
            'a kind subsection is named something other than Added/Changed/Fixed')

        # No inline form. This is the half that makes the claim falsifiable in the
        # direction that matters: an entry written the inline way would fail it.
        self.assertEqual(
            [], re.findall(r'(?m)^\* \*\*(?:Added|Changed|Fixed)\*\*', changelog),
            'an entry carries an inline kind label again, so the file is back to the '
            'shape the page says it left')

        packages = {f'pcapkit.{d.name}' for d in (ROOT / 'pcapkit').iterdir()
                    if d.is_dir() and not d.name.startswith('__')}
        # A module title is a ``:mod:`` reference (#3094), so the package is the
        # role's target; test_every_module_section_title_is_a_mod_role pins the role.
        sections = [re.sub(r'^:mod:`([^`]+)`$', r'\1', s) for s in sections]
        self.assertEqual(sorted(sections), sorted(packages | {'Project infrastructure'}),
                         'the changelog sections are not one per package plus Project '
                         'infrastructure, which is the map the page says they follow')
        for claim in ('one-to-one with the package list', '*Project infrastructure*'):
            with self.subTest(claim=claim):
                self.assertIn(claim, self.flat,
                              'the page no longer states the map this test checks')
        self.assertNotIn('separate runs', self.flat,
                         'the page still describes the entries as kind-label runs, '
                         'which the restructure removed')

    def test_every_module_section_title_is_a_mod_role(self) -> 'None':
        """A module section title links to its module page (#3094).

        Every changelog page grouped by module titles each section
        ``:mod:`pcapkit.x```; only *Project infrastructure* stays plain text. The
        page records the rule.

        """
        pages = [p for p in sorted((ROOT / 'docs' / 'source' / 'changelog').glob('*.rst'))
                 if re.search(r'(?m)^(?::mod:`)?pcapkit\.[a-z]+`?\n-{3,}$',
                              p.read_text(encoding='utf-8'))]
        self.assertGreaterEqual(len(pages), 3, 'no module-grouped changelog page found')
        for page in pages:
            lines = page.read_text(encoding='utf-8').splitlines()
            for i in range(len(lines) - 1):
                if re.fullmatch(r'(?::mod:`)?pcapkit\.[a-z]+`?', lines[i]) \
                        and re.fullmatch(r'-{3,}', lines[i + 1]):
                    with self.subTest(page=page.name, title=lines[i]):
                        self.assertRegex(
                            lines[i], r'^:mod:`pcapkit\.[a-z]+`$',
                            f'{page.name} titles a module section as plain text')
                        self.assertGreaterEqual(len(lines[i + 1]), len(lines[i]))
        self.assertIn('``:mod:`` reference', self.flat,
                      'the page no longer says module section titles use :mod:')

    def test_the_page_keeps_breaking_additive_and_its_coverage_honest(self) -> 'None':
        """``breaking`` stacks on a type label, and its history is uneven.

        Both halves are prose claims with no local ground truth -- the label census is
        a GitHub query, which is why the page gives the command rather than a figure.
        What is checkable here is that the page has not quietly dropped either point:
        that the label is additive rather than a category of its own, and that its
        absence on an old item is weak evidence. The exception type the page cites as
        its worked example *is* local, so that much is verified rather than described.

        """
        from pcapkit.utilities.exceptions import BaseError, ProtocolError

        # Not `issubclass(ProtocolError, Exception)`, which every exception class
        # satisfies and which therefore verifies nothing. The page claims that a
        # *library* `ProtocolError` escapes rather than a bare `struct.error` (#811),
        # so what is checkable locally is that the type is the library's own.
        self.assertEqual(ProtocolError.__module__, 'pcapkit.utilities.exceptions',
                         'the page cites ProtocolError as an in-library exception '
                         'type, but it no longer comes from '
                         'pcapkit.utilities.exceptions')
        self.assertTrue(issubclass(ProtocolError, BaseError),
                        'ProtocolError no longer descends from the library base, so '
                        "the page's worked example no longer illustrates what it says")

        self.assertIn('additive', self.flat,
                      'the page no longer says breaking is additive; its own label '
                      'description is explicit that it goes alongside the type label')
        self.assertIn('not applied uniformly', self.flat,
                      'the page no longer warns that breaking is applied unevenly '
                      'across history, which is what makes an absence weak evidence')


#: The heading over the ``schema`` imports of a protocol package's ``__init__``, as the
#: page shows it.
SCHEMA_HEADING = '# Header Schemas'

#: The heading over its ``data`` imports.
DATA_HEADING = '# Data Models'

#: A Python code block at the left margin, capturing its body: a ``code-block``, ``sourcecode`` or
#: ``code`` directive, as Sphinx renders each, and any option lines; as docutils reads a directive,
#: its name matches in any case, spaces follow the ``..`` and one may precede the ``::``.
PYTHON_BLOCK = re.compile(r'^\.\.[ ]+(?:code-block|sourcecode|code)[ ]?::[ ]+python[ ]*\n'
                          r'(?:   :[\w-]+:.*\n)*\n((?:   [^\n]*\n|\n)+)', re.IGNORECASE | re.MULTILINE)


def _examples(page: 'str') -> 'list[str]':
    """Each :data:`PYTHON_BLOCK` on ``page``, dedented."""
    return [textwrap.dedent(match.group(1)) for match in PYTHON_BLOCK.finditer(page)]


def _init_layout(text: 'str', package: 'str') -> 'list[str]':
    """The blocks a protocol package's ``__init__`` imports in, in order, read from its source.

    Each logical line after the docstring becomes ``protocol``, ``schema`` or
    ``data`` -- a run of imports from one module counts once -- ``schema-heading``
    or ``data-heading``, ``blank``, or ``__all__``, where reading stops. Anything
    else is kept whole, so it shows in the comparison. ``...`` on the page's
    example stands for more imports of the block it sits in.

    """
    lines = text.split('\n')
    tree = ast.parse(text)
    docstring = tree.body[0] if tree.body and isinstance(tree.body[0], ast.Expr) else None
    start = docstring.end_lineno if docstring is not None else 0
    logical = []  # type: list[str]
    for line in lines[start:]:
        if logical and logical[-1].endswith('\\'):
            logical[-1] = logical[-1][:-1] + line.strip()
        else:
            logical.append(line.strip())
    blocks = []  # type: list[str]
    roles = {'protocol': rf'from {re.escape(package)}\.protocol import \w+',
             'schema': rf'from {re.escape(package)}\.schema import (\w+) as Schema_\1',
             'data': rf'from {re.escape(package)}\.data import (\w+) as Data_\1'}
    for line in logical:
        if line.startswith('__all__'):
            blocks.append('__all__')
            break
        kind = next((role for role, pattern in roles.items() if re.fullmatch(pattern, line)), None)
        if kind is None:
            kind = {'': 'blank', SCHEMA_HEADING: 'schema-heading', DATA_HEADING: 'data-heading'}.get(line, line)
        if line == '...' or (blocks and blocks[-1] == kind and kind in roles):
            continue
        blocks.append(kind)
    return blocks


class PackageInitLayoutTests(unittest.TestCase):
    """A protocol package's ``__init__`` imports in the blocks the page's example shows (#2534)."""

    @classmethod
    def setUpClass(cls) -> 'None':
        found = [example for example in _examples(_page('protocol-family-grouping')) if SCHEMA_HEADING in example]
        cls.example = found[0] if len(found) == 1 else ''
        cls.inits = {
            '.'.join(path.parent.relative_to(ROOT).parts): path.parent / '__init__.py'
            for path in sorted((ROOT / 'pcapkit' / 'protocols').rglob('protocol.py'))
            if path.parent != ROOT / 'pcapkit' / 'protocols'
        }

    def test_each_code_block_spelling_is_read(self) -> 'None':
        """An example is read in each spelling Sphinx renders as a Python code block, options and all."""
        page = ('.. Code-Block:: python\n\n   a = 1\n\n'
                '.. code-block:: python\n   :caption: Example\n   :emphasize-lines: 1\n\n   b = 2\n\n'
                '..  sourcecode :: python\n\n   c = 3\n\n.. code:: Python\n\n   d = 4\n\n'
                '.. code-block:: rst\n\n   e\n')
        self.assertEqual([example.strip() for example in _examples(page)], ['a = 1', 'b = 2', 'c = 3', 'd = 4'])

    def test_the_page_shows_the_layout_once(self) -> 'None':
        """One example on the page carries the headings, in the order it states."""
        self.assertTrue(self.example, 'protocol-family-grouping.rst has no single __init__ layout example')
        self.assertEqual(_init_layout(self.example, 'pcapkit.protocols.internet.ipv4'),
                         ['protocol', 'blank', 'schema-heading', 'schema', 'blank', 'data-heading', 'data',
                          'blank', '__all__'])

    def test_the_example_is_the_tree(self) -> 'None':
        """Every import line the example shows is in the package ``__init__`` it is taken from."""
        text = (ROOT / 'pcapkit' / 'protocols' / 'internet' / 'ipv4' / '__init__.py').read_text(encoding='utf-8')
        for line in self.example.splitlines():
            if line.startswith(('from ', '#', '__all__')):
                with self.subTest(line=line):
                    self.assertIn(line + '\n', text)

    def test_every_package_init_follows_the_layout(self) -> 'None':
        """Each ``__init__`` has the example's blocks, less any role it binds nothing from."""
        expected = _init_layout(self.example, 'pcapkit.protocols.internet.ipv4')
        self.assertTrue(self.inits)
        for package, path in self.inits.items():
            with self.subTest(package=package):
                text = path.read_text(encoding='utf-8')
                found = _init_layout(text, package)
                want = list(expected)
                for role in ('schema', 'data'):
                    if role not in found:
                        index = want.index(f'{role}-heading')
                        del want[index - 1:index + 2]
                self.assertEqual(found, want)

    @unittest.skipUnless(importlib.util.find_spec('isort') is not None, 'isort is not installed')
    def test_isort_leaves_every_init_alone(self) -> 'None':
        """A direct :program:`isort` run, at ``make isort``'s width, skips every ``__init__``.

        The ``[tool.isort]`` section of :file:`pyproject.toml` skips them, with
        ``filter_files`` so that naming them skips them too. Sorted as one run the
        blocks would merge, as :program:`isort` does to ``ipv4``'s, so the skip is
        what keeps the layout.

        """
        import isort  # pylint: disable=import-outside-toplevel

        paths = [str(path.relative_to(ROOT)) for path in self.inits.values()]
        command = [sys.executable, '-m', 'isort', '--check-only', '-l100', '-ppcapkit', *paths]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False)  # nosec: B603
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f'Skipped {len(paths)} files', result.stdout)
        text = self.inits['pcapkit.protocols.internet.ipv4'].read_text(encoding='utf-8')
        config = isort.Config(line_length=100, known_first_party=frozenset({'pcapkit'}))
        self.assertNotEqual(isort.code(text, config=config), text)


if __name__ == '__main__':
    unittest.main()
