# -*- coding: utf-8 -*-
"""Tests for :file:`util/pyshark_encap_map.py`, the pyshark table generator (#851).

``ENCAP_TYPE_TO_LINKTYPE`` and ``FILTER_NAME_TO_LINKTYPE`` in :mod:`pcapkit.toolkit.pyshark`
were measured by sweeping every encapsulation :program:`editcap` accepts through
:program:`editcap`/:program:`tshark` 4.6.9 and 5.0.0; this generator is that sweep. These tests
pin its two traps (a PDML ``showname`` holding a ``/``, and the bogus token in
``editcap -T``'s help banner), the byte-stable formatting a re-run relies on, how one
release's sweep is laid over the rows another measured (#3596), and the
two exclusion rules (an unmapped DLT, an ambiguous filter name) against the real
:class:`~pcapkit.const.reg.linktype.LinkType` registry, whose ``_missing_`` answers any
unknown value with an unregistered placeholder rather than raising (#575).

Most tests run the parsing and formatting helpers on fabricated PDML, help text and
measurements. The classes that shell out are gated on :data:`HAS_WIRESHARK`, a real
``HAS_*`` flag rather than a :func:`shutil.which` check under another name, so the AST
scan in :file:`tests/_dependency_gates.py` sees the gate and its skips get reported. It
is declared in :data:`~tests._dependency_gates.NON_DISTRIBUTION_FLAGS` beside
``HAS_PROC_FD``, and
:meth:`tests.project.test_dependency_gates_745_a_coverage.DependencyGateCoverageTests.test_every_gated_flag_is_classified`
fails without it.

* :class:`RealSweepTests` asserts the sweep arithmetic ``EXPECTED_SWEEPS`` records for
  the local Wireshark and byte-identical reproduction of the committed tables. It
  requires a release that table records, since those counts belong to it: Wireshark
  4.2.2 accepts 224 (PR #853's first CI run).
* :class:`VersionIndependentInvariantTests` runs the real sweep on whatever Wireshark
  is on ``PATH``: no ``frame.encap_type`` key resolves to two DLTs, no DLT to two keys,
  and every key or filter name it measured agrees with the committed table, a key
  whose DLT moved between releases as resolved for that Wireshark (#3592).
* :class:`StrictPdmlTests` checks the hardened lxml parser the PDML is read with
  (#1894), against stand-ins for editcap and tshark.

The first two skip in CI: a runner's Wireshark is its Ubuntu release's, and the jobs
that install :program:`tshark` run selections that leave this module out. All three are
gated on :data:`HAS_LXML` too, since the generator has no laxer parser to fall back to.

"""

from __future__ import annotations

import importlib.util
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from pcapkit.const.reg.linktype import LinkType as Enum_LinkType
from tests._support import load_source

#: Test tier (#1958): drives util/pyshark_encap_map.py, which runs on one interpreter.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]


encap_map = load_source(ROOT / 'util' / 'pyshark_encap_map.py', 'pyshark_encap_map')

#: The real :program:`editcap`/:program:`tshark` paths, resolved once, which
#: :func:`~pyshark_encap_map.list_encap_types` and
#: :func:`~pyshark_encap_map.measure_encap` invoke.
_EDITCAP = shutil.which('editcap')
_TSHARK = shutil.which('tshark')

#: Whether Wireshark is on ``PATH``. The ``HAS_`` prefix is what
#: ``tests/_dependency_gates.py``'s AST scan keys on inside a ``skipUnless(...)``
#: call, so it sees this gate skip the real-sweep classes. Declared in
#: :data:`~tests._dependency_gates.NON_DISTRIBUTION_FLAGS` rather than
#: :data:`~tests._dependency_gates.MODULE_PROVIDERS`, since no ``pyproject.toml``
#: extra can install a Wireshark binary.
HAS_WIRESHARK = _EDITCAP is not None and _TSHARK is not None

#: Whether lxml, which the generator parses PDML with (#1894), is installed. The
#: test extra installs it on CPython only, as PyPy and GraalPy have no wheel; with
#: no laxer parser to fall back to, everything here that parses PDML skips there.
HAS_LXML = importlib.util.find_spec('lxml') is not None
NO_LXML = 'lxml, from the test extra, is not installed'

#: The local :program:`tshark`'s version, resolved once. A string, not a ``HAS_*``
#: flag: it drives a membership check inside a :func:`unittest.skipUnless`, and
#: :data:`HAS_WIRESHARK` is the gate the dependency-gate scan sees.
_TSHARK_VERSION = encap_map.detect_tshark_version(_TSHARK)

#: The same version as release numbers, which a ``frame.encap_type`` key whose DLT
#: moved between releases resolves by (#3592).
_TSHARK_RELEASE = (None if _TSHARK_VERSION is None
                   else tuple(int(part) for part in _TSHARK_VERSION.split('.')))


class ParseParenthesisedNumberTests(unittest.TestCase):
    """:func:`~pyshark_encap_map.parse_parenthesised_number`'s own robustness.

    **Not pinned:** #851/#850's real defect, lost rows including ``null``, was in
    how the original script extracted the *name* from a PDML ``showname`` such as
    ``"Encapsulation type: NULL/Loopback (15)"``. This generator never extracts it:
    a key is ``frame.encap_type``'s number and a filter name is the PDML
    ``<proto name=...>`` attribute. #850's naive ``r'(\\w+) \\((\\d+)\\)'`` with
    :func:`re.search`, in place of :data:`~pyshark_encap_map._PAREN_NUMBER`, passes
    every test below too, since an unanchored ``\\w+`` matches ``Loopback`` past the
    ``/``.

    **Pinned:** the number is anchored to the *end* of the string, not to a word run
    before it. :meth:`test_a_name_with_no_word_boundary_before_the_number_still_matches`
    tells the two apart: a name ending in a bare ``/`` leaves the naive search nothing
    to match, so it returns :obj:`None` and the row is dropped, while this function
    never looks at the name.

    """

    def test_a_slash_in_the_name_does_not_stop_the_match(self) -> None:
        # The real showname tshark 4.6.9 renders for ``editcap -T null``; the
        # naive regex passes it too (see the class docstring).
        self.assertEqual(
            encap_map.parse_parenthesised_number('Encapsulation type: NULL/Loopback (15)'),
            15,
        )

    def test_a_name_with_no_word_boundary_before_the_number_still_matches(self) -> None:
        # Distinguishes this function from #850's ``r'(\w+) \((\d+)\)'``: with only
        # ``/`` before the number, the naive search returns None, while the
        # end-anchored pattern ignores what precedes it.
        naive = re.compile(r'(\w+) \((\d+)\)')
        showname = 'Encapsulation type: NULL/ (15)'
        self.assertIsNone(naive.search(showname), 'test premise: the naive regex must fail here')

        self.assertEqual(encap_map.parse_parenthesised_number(showname), 15)

    def test_a_plain_name_still_matches(self) -> None:
        self.assertEqual(
            encap_map.parse_parenthesised_number('Encapsulation type: Ethernet (1)'),
            1,
        )

    def test_several_slashes_still_match(self) -> None:
        self.assertEqual(
            encap_map.parse_parenthesised_number('Encapsulation type: A/B/C (99)'),
            99,
        )

    def test_no_trailing_number_is_an_error(self) -> None:
        with self.assertRaises(ValueError):
            encap_map.parse_parenthesised_number('Encapsulation type: Ethernet')


class ListEncapTypesTests(unittest.TestCase):
    """The second trap: ``editcap -T ''``'s own banner contributes a bogus token."""

    #: Shaped like the real ``editcap -T ''`` output: an error line with no
    #: leading whitespace (the trap), a blank line, a banner line that itself
    #: reads ``editcap: ...`` with no leading whitespace either, then the
    #: indented ``<token> - <description>`` listing the real parser wants.
    LISTING = (
        'editcap: "" isn\'t a valid encapsulation type\n'
        '\n'
        'editcap: The available encapsulation types for the "-T" flag are:\n'
        '    alp - ATSC Link-Layer Protocol (A/330) packets\n'
        '    ap1394 - Apple IP-over-IEEE 1394\n'
        '    fddi-swapped - FDDI with bit-swapped MAC addresses\n'
    )

    def test_banner_lines_are_not_mistaken_for_tokens(self) -> None:
        # A split on the first run of whitespace reads the banner's own
        # ``editcap:`` as a token; only the indented shape excludes it.
        names = encap_map._ENCAP_LINE
        matches = [names.match(line) for line in self.LISTING.splitlines()]
        found = [match.group(1) for match in matches if match]

        self.assertNotIn('editcap:', found)
        self.assertEqual(found, ['alp', 'ap1394', 'fddi-swapped'])

    def test_list_encap_types_reads_a_fabricated_binary(self) -> None:
        # A fake "editcap" printing the fixture listing to stderr and exiting
        # non-zero, as the real ``-T ''`` does, exercises the subprocess plumbing.
        fake = make_tmp_dir(self) / 'fake-editcap'
        fake.write_text(
            '#!/bin/sh\n'
            f'printf %s {shell_quote(self.LISTING)} >&2\n'
            'exit 1\n',
            encoding='utf-8',
        )
        fake.chmod(0o755)

        names = encap_map.list_encap_types(str(fake))

        self.assertEqual(names, ['alp', 'ap1394', 'fddi-swapped'])

    def test_a_listing_with_no_tokens_is_an_error(self) -> None:
        fake = make_tmp_dir(self) / 'fake-editcap'
        fake.write_text('#!/bin/sh\nprintf %s "nothing indented here" >&2\nexit 1\n',
                         encoding='utf-8')
        fake.chmod(0o755)

        with self.assertRaises(encap_map.EncapSweepError):
            encap_map.list_encap_types(str(fake))


def shell_quote(text: str) -> str:
    """A single-quoted, shell-safe literal for *text* -- no embedded quotes here."""
    return "'" + text.replace("'", "'\\''") + "'"


def make_tmp_dir(case: unittest.TestCase) -> pathlib.Path:
    """A scratch directory that cleans itself up when *case* finishes.

    :meth:`unittest.TestCase.enterContext` would do this in one line, but it
    is Python 3.11+ and this repository supports back to
    ``requires-python = ">=3.8"`` (:file:`pyproject.toml`) -- the oldest
    CI leg to run the suite is ``Python 3.8 (KTLO)``, where ``enterContext`` does not
    exist at all (``AttributeError``). ``TemporaryDirectory.cleanup`` plus
    :meth:`~unittest.TestCase.addCleanup` is the same "clean up after the
    test regardless of outcome" guarantee, built from APIs 3.8 already has
    (``cleanup`` since 3.2, ``addCleanup`` since 3.1).

    """
    tmp = tempfile.TemporaryDirectory()
    case.addCleanup(tmp.cleanup)
    return pathlib.Path(tmp.name)


#: The PDML :program:`tshark` 4.6.9 writes for ``editcap -T null``'s first
#: packet, cut to what :func:`~pyshark_encap_map.measure_encap` reads, with the
#: declaration, stylesheet instruction and comment it opens with.
PDML = '''<?xml version="1.0" encoding="utf-8"?>
<?xml-stylesheet type="text/xsl" href="pdml2html.xsl"?>
<!-- You can find pdml2html.xsl in /usr/share/doc/wireshark. -->
<pdml version="0" creator="wireshark/4.6.9" capture_file="null.pcap">
<packet>
  <proto name="geninfo" pos="0" showname="General information" size="86">
    <field name="num" pos="0" show="1" showname="Number" value="1" size="86"/>
  </proto>
  <proto name="frame" showname="Frame 1: Packet, 86 bytes on wire" size="86" pos="0">
    <field name="frame.encap_type" showname="Encapsulation type: NULL/Loopback (15)" size="0" pos="0" show="15"/>
    {frame}
  </proto>
  <proto name="null" showname="Null/Loopback" size="4" pos="0"/>
</packet>
</pdml>
'''


@unittest.skipUnless(HAS_LXML, NO_LXML)
class StrictPdmlTests(unittest.TestCase):
    """#1894: the PDML is parsed by lxml with a hardened parser, not by ElementTree.

    Through :func:`~pyshark_encap_map.measure_encap`, against stand-ins for
    :program:`editcap` and :program:`tshark`: the first writes a pcap header
    naming DLT 0, the second prints the document the test chose, as bytes.

    """

    def setUp(self) -> None:
        from lxml import etree  # pylint: disable=import-outside-toplevel
        self.etree = etree
        self.tmp = make_tmp_dir(self)
        self.editcap = self.tmp / 'fake-editcap'
        self.editcap.write_text(
            f'#!{sys.executable}\n'
            'import struct, sys\n'
            "open(sys.argv[-1], 'wb').write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 0))\n",
            encoding='utf-8')
        self.tshark = self.tmp / 'fake-tshark'
        self.document = self.tmp / 'pdml.xml'
        self.tshark.write_text(
            f'#!{sys.executable}\n'
            'import sys\n'
            f'sys.stdout.buffer.write(open({str(self.document)!r}, "rb").read())\n',
            encoding='utf-8')
        for fake in (self.editcap, self.tshark):
            fake.chmod(0o755)

    def measure(self, document: 'bytes') -> 'object':
        self.document.write_bytes(document)
        return encap_map.measure_encap(str(self.editcap), str(self.tshark), self.tmp / 'in.pcap', 'null', self.tmp)

    def test_tsharks_pdml_is_read_as_bytes(self) -> None:
        """It declares its encoding, which lxml will not be handed a decoded string with."""
        self.assertEqual(self.measure(PDML.format(frame='').encode('utf-8')),
                         encap_map.Measurement(name='null', dlt=0, encap_type=15, root_name='null'))

    def test_malformed_pdml_is_refused(self) -> None:
        with self.assertRaises(self.etree.XMLSyntaxError):
            self.measure(PDML.format(frame='<field name="unclosed">').encode('utf-8'))

    def test_nesting_past_the_depth_limit_is_refused(self) -> None:
        """``huge_tree=False`` keeps libxml2's limit on depth; ElementTree has none."""
        deep = '<field name="f">' * 300 + '</field>' * 300
        with self.assertRaisesRegex(self.etree.XMLSyntaxError, 'depth'):
            self.measure(PDML.format(frame=deep).encode('utf-8'))

    def test_an_attribute_naming_an_external_entity_is_refused(self) -> None:
        """An attribute cannot hold an entity node, so libxml2 refuses it rather than read the file."""
        document = PDML.format(frame='').replace(
            '<pdml ', '<!DOCTYPE pdml [<!ENTITY outer SYSTEM "file:///nonexistent/canary.txt">]>\n<pdml ', 1
        ).replace('NULL/Loopback (15)', '&outer;')
        with self.assertRaisesRegex(self.etree.XMLSyntaxError, 'external entity'):
            self.measure(document.encode('utf-8'))

    def test_an_entity_in_text_is_neither_expanded_nor_read(self) -> None:
        canary = self.tmp / 'canary.txt'
        canary.write_text('READ', encoding='utf-8')
        document = PDML.format(frame='<field name="note">&inner;&outer;</field>').replace(
            '<pdml ', f'<!DOCTYPE pdml [<!ENTITY inner "INJECTED"><!ENTITY outer SYSTEM "{canary.as_uri()}">]>\n<pdml ',
            1).encode('utf-8')
        root = encap_map.parse_pdml(document)
        note = root.find(".//field[@name='note']")
        self.assertEqual([(child.tag is self.etree.Entity, child.name) for child in note],
                         [(True, 'inner'), (True, 'outer')])
        text = self.etree.tostring(root)
        self.assertNotIn(b'INJECTED', text)
        self.assertNotIn(b'READ', text)
        self.assertEqual(self.measure(document),
                         encap_map.Measurement(name='null', dlt=0, encap_type=15, root_name='null'))


class RenderDictTests(unittest.TestCase):
    """The formatting has to be byte-stable, or a re-run is not idempotent."""

    def test_comment_column_is_two_past_the_longest_entry(self) -> None:
        entries = {
            1: (Enum_LinkType.ETHERNET, ['ether']),
            2: (Enum_LinkType.IEEE802_5, ['tr']),
        }
        block = encap_map.render_dict('ENCAP_TYPE_TO_LINKTYPE', entries, 'int')
        # Entry lines only -- the closing "}  # type: ..." line carries a "#"
        # of its own, at a column that has nothing to do with entry alignment.
        entry_lines = [line for line in block.split('\n') if line.startswith('    ')]

        codes = [line[:line.index('#')].rstrip() for line in entry_lines]
        columns = {line.index('#') for line in entry_lines}

        self.assertEqual(len(columns), 1, f'comments are not aligned: {entry_lines}')
        self.assertEqual(next(iter(columns)), max(len(code) for code in codes) + 2)

    def test_multiple_sources_are_comma_joined_in_order(self) -> None:
        entries = {6: (Enum_LinkType.FDDI, ['fddi', 'fddi-nettl', 'fddi-swapped'])}
        block = encap_map.render_dict('ENCAP_TYPE_TO_LINKTYPE', entries, 'int')

        self.assertIn('# fddi,fddi-nettl,fddi-swapped', block)

    def test_string_keys_are_quoted_like_the_committed_table(self) -> None:
        entries = {'eth': (Enum_LinkType.ETHERNET, ['ether'])}
        block = encap_map.render_dict('FILTER_NAME_TO_LINKTYPE', entries, 'str')

        self.assertIn("    'eth': Enum_LinkType.ETHERNET,", block)
        self.assertTrue(block.startswith("FILTER_NAME_TO_LINKTYPE = cast('dict[str, Enum_LinkType]', {\n"))
        self.assertTrue(block.rstrip('\n').endswith('})  # a cast, as mypy reads aenum members as int (#2145)'))

    def test_empty_table_still_closes_correctly(self) -> None:
        block = encap_map.render_dict('EMPTY', {}, 'int')

        self.assertEqual(block, "EMPTY = cast('dict[int, Enum_LinkType]', {\n})  # a cast, as mypy reads aenum members as int (#2145)\n")


class ReplaceBlockTests(unittest.TestCase):
    """Only the two dict bodies move; everything else in the file is untouched."""

    TEXT = (
        'BEFORE = 1\n'
        '\n'
        "ENCAP_TYPE_TO_LINKTYPE = cast('dict[int, Enum_LinkType]', {\n"
        '    1: Enum_LinkType.ETHERNET,  # ether\n'
        '})  # a cast, as mypy reads aenum members as int (#2145)\n'
        '\n'
        "FILTER_NAME_TO_LINKTYPE = cast('dict[str, Enum_LinkType]', {\n"
        "    'eth': Enum_LinkType.ETHERNET,  # ether\n"
        '})  # a cast, as mypy reads aenum members as int (#2145)\n'
        '\n'
        'AFTER = 2\n'
    )

    def test_surrounding_text_survives_the_swap(self) -> None:
        replacement = encap_map.render_dict('ENCAP_TYPE_TO_LINKTYPE', {2: (Enum_LinkType.SLIP, ['slip'])}, 'int')

        updated = encap_map._replace_block(self.TEXT, 'ENCAP_TYPE_TO_LINKTYPE', replacement)

        self.assertIn('BEFORE = 1', updated)
        self.assertIn('AFTER = 2', updated)
        self.assertIn('Enum_LinkType.SLIP', updated)
        # ETHERNET is gone from the ENCAP_TYPE_TO_LINKTYPE block specifically --
        # it legitimately survives in FILTER_NAME_TO_LINKTYPE, untouched by this
        # replacement, which is the point of the assertion just above.
        encap_block = updated[updated.index('ENCAP_TYPE_TO_LINKTYPE'):
                               updated.index('FILTER_NAME_TO_LINKTYPE')]
        self.assertNotIn('Enum_LinkType.ETHERNET', encap_block)

    def test_a_missing_block_is_an_error(self) -> None:
        with self.assertRaises(encap_map.EncapSweepError):
            encap_map._replace_block('NOTHING_HERE = 1\n', 'ENCAP_TYPE_TO_LINKTYPE', 'x')

    def test_rewrite_is_idempotent(self) -> None:
        entries = {1: (Enum_LinkType.ETHERNET, ['ether'])}
        once = encap_map.rewrite(self.TEXT, entries, {})
        twice = encap_map.rewrite(once, entries, {})

        self.assertEqual(once, twice)


class ExpectedSweepTests(unittest.TestCase):
    """#3596: the sweep arithmetic is recorded per Wireshark release, and checked by the local one."""

    def test_each_recorded_release_balances(self) -> None:
        for version, (accepted, writable, refused) in encap_map.EXPECTED_SWEEPS.items():
            with self.subTest(version=version):
                self.assertEqual(accepted, writable + refused)
                self.assertEqual(encap_map.expected_sweep(version), (accepted, writable, refused))

    def test_both_measured_releases_are_recorded(self) -> None:
        self.assertIn('4.6.9', encap_map.EXPECTED_SWEEPS)
        self.assertIn('5.0.0', encap_map.EXPECTED_SWEEPS)

    def test_an_unrecorded_release_is_refused(self) -> None:
        with self.assertRaisesRegex(encap_map.EncapSweepError, "reports 4.2.2;"):
            encap_map.expected_sweep('4.2.2')

    def test_no_release_at_all_is_refused(self) -> None:
        with self.assertRaisesRegex(encap_map.EncapSweepError, 'reports no X.Y.Z release;'):
            encap_map.expected_sweep('')


class ParseBlockTests(unittest.TestCase):
    """:func:`~pyshark_encap_map.parse_block` reads back what :func:`~pyshark_encap_map.render_dict` wrote."""

    def test_render_then_parse_is_identity(self) -> None:
        for name, value_type, entries in (
            ('ENCAP_TYPE_TO_LINKTYPE', 'int', {1: (Enum_LinkType.ETHERNET, ['ether']),
                                               6: (Enum_LinkType.FDDI, ['fddi', 'fddi-nettl'])}),
            ('FILTER_NAME_TO_LINKTYPE', 'str', {'ipmi.trace': (Enum_LinkType.IPMI_HPM_2, ['ipmi-trace']),
                                                'silabs-dch': (Enum_LinkType.SILABS_DEBUG_CHANNEL, ['silabs-dch'])}),
        ):
            with self.subTest(name=name):
                text = 'BEFORE = 1\n' + encap_map.render_dict(name, entries, value_type) + 'AFTER = 2\n'
                self.assertEqual(encap_map.parse_block(text, name, Enum_LinkType), entries)

    def test_the_committed_blocks_read_back_as_the_module_tables(self) -> None:
        from pcapkit.toolkit import pyshark as toolkit

        text = encap_map.TARGET.read_text(encoding='utf-8')
        for name in ('ENCAP_TYPE_TO_LINKTYPE', 'FILTER_NAME_TO_LINKTYPE'):
            with self.subTest(name=name):
                parsed = encap_map.parse_block(text, name, Enum_LinkType)
                self.assertEqual({key: member for key, (member, _) in parsed.items()}, getattr(toolkit, name))
                self.assertEqual(encap_map.rewrite(text, *(
                    encap_map.parse_block(text, table, Enum_LinkType)
                    for table in ('ENCAP_TYPE_TO_LINKTYPE', 'FILTER_NAME_TO_LINKTYPE'))), text)

    def test_a_row_the_generator_does_not_write_is_an_error(self) -> None:
        text = ("ENCAP_TYPE_TO_LINKTYPE = cast('dict[int, Enum_LinkType]', {\n"
                '    1: Enum_LinkType.ETHERNET,\n'  # no source comment
                '})  # a cast, as mypy reads aenum members as int (#2145)\n')
        with self.assertRaisesRegex(encap_map.EncapSweepError, 'does not write'):
            encap_map.parse_block(text, 'ENCAP_TYPE_TO_LINKTYPE', Enum_LinkType)


class MergeTablesTests(unittest.TestCase):
    """#3596: one release's sweep laid over the rows the recorded releases measured.

    The rows are 4.6.9's and 5.0.0's: 5.0.0 adds keys 228 to 230, and reads key 212 from
    DLT 305 where 4.6.9 reads 290, which :data:`~pcapkit.toolkit.pyshark._ENCAP_TYPE_MOVED`
    gates (#3592).

    """

    COMMITTED = {
        1: (Enum_LinkType.ETHERNET, ['ether']),
        212: (Enum_LinkType.ETW, ['etw']),
        228: (Enum_LinkType.ZWAVE_TAP, ['zwave-tap']),
    }

    def test_a_4_6_9_sweep_keeps_the_keys_5_0_0_adds(self) -> None:
        entries = {1: (Enum_LinkType.ETHERNET, ['ether']), 212: (Enum_LinkType.ETW, ['etw'])}
        self.assertEqual(encap_map.merge_tables(self.COMMITTED, entries, {1, 212}, {1, 212}), self.COMMITTED)

    def test_a_key_the_sweep_measured_takes_its_row(self) -> None:
        entries = {1: (Enum_LinkType.IEEE802_5, ['tr', 'ether'])}
        merged = encap_map.merge_tables(self.COMMITTED, entries, {1})
        self.assertEqual(merged[1], (Enum_LinkType.IEEE802_5, ['tr', 'ether']))
        self.assertEqual(merged[228], self.COMMITTED[228])

    def test_a_key_the_sweep_measured_and_left_out_loses_its_row(self) -> None:
        # as build_tables leaves out a key whose DLT has no LinkType member
        self.assertNotIn(228, encap_map.merge_tables(self.COMMITTED, {}, {228}))

    def test_a_kept_key_keeps_its_committed_member_with_the_measured_sources(self) -> None:
        entries = {212: (Enum_LinkType.ETW2, ['etw', 'etw2'])}
        self.assertEqual(encap_map.merge_tables(self.COMMITTED, entries, {212}, {212})[212],
                         (Enum_LinkType.ETW, ['etw', 'etw2']))
        self.assertEqual(encap_map.merge_tables(self.COMMITTED, entries, {212})[212],
                         (Enum_LinkType.ETW2, ['etw', 'etw2']))

    def test_rows_come_out_in_key_order(self) -> None:
        entries = {230: (Enum_LinkType.GSMTAP_UM, ['gsmtap_um']), 2: (Enum_LinkType.IEEE802_5, ['tr'])}
        self.assertEqual(list(encap_map.merge_tables(self.COMMITTED, entries, {2, 230})), [1, 2, 212, 228, 230])
        names = {'tr': (Enum_LinkType.IEEE802_5, ['tr'])}
        merged = encap_map.merge_tables({'eth': (Enum_LinkType.ETHERNET, ['ether'])}, names, {'tr'})
        self.assertEqual(list(merged), ['eth', 'tr'])

    def test_a_moved_key_is_settled_from_its_move_on(self) -> None:
        from pcapkit.toolkit.pyshark import _encap_linktype

        entries = {1: (Enum_LinkType.ETHERNET, ['ether']), 212: (Enum_LinkType.ETW2, ['etw']),
                   229: (Enum_LinkType.DECT_NR_TAP, ['dect_nr_tap'])}
        for release, settled in (((5, 0, 0), {1, 212}), ((4, 6, 9), {1})):
            with self.subTest(release=release):
                def resolve(key: int, release: 'tuple[int, ...]' = release) -> Enum_LinkType:
                    return _encap_linktype(key, lambda: release)

                self.assertEqual(encap_map.settled_keys(self.COMMITTED, entries, resolve), settled)

    def test_a_changed_member_is_not_settled(self) -> None:
        entries = {1: (Enum_LinkType.IEEE802_5, ['ether'])}
        self.assertEqual(encap_map.settled_keys(self.COMMITTED, entries, lambda key: self.COMMITTED[key][0]),
                         set())


class BuildTablesExclusionTests(unittest.TestCase):
    """The two exclusion rules, against the real, mutable ``LinkType`` registry.

    ``LinkType``'s own ``_missing_`` answers with an unregistered ``Unassigned`` member
    for *any* value in range rather than raising (#575) -- so a naive
    ``try: linktype(dlt) except ValueError`` never fires, and would silently
    invent a table entry for a DLT the registry never actually named. These
    exercise :func:`~pyshark_encap_map.build_tables` against a DLT (121) picked
    because the registry does not name it, which is what makes the
    assertion meaningful rather than assumed.

    """

    def setUp(self) -> None:
        self.assertNotIn(
            121, [member.value for member in Enum_LinkType],
            'DLT 121 has gained a LinkType member; this test needs a value the '
            'registry does not define yet to prove build_tables does not mint one',
        )

    def test_an_unmapped_dlt_is_left_out_and_noted(self) -> None:
        # frame.encap_type 32, editcap -T hhdlc, DLT 121 -- the one entry #850
        # deliberately left out of ENCAP_TYPE_TO_LINKTYPE.
        measurements = [encap_map.Measurement(name='hhdlc', dlt=121, encap_type=32,
                                               root_name='fake-field-wrapper')]

        encap_entries, filter_entries, notes = encap_map.build_tables(
            measurements, Enum_LinkType)

        self.assertEqual(encap_entries, {})
        self.assertEqual(filter_entries, {})
        self.assertTrue(any('32' in note and '121' in note for note in notes), notes)

        # And the lookup must not have minted Unassigned_121 as a side effect.
        self.assertNotIn(121, [member.value for member in Enum_LinkType])

    def test_an_ambiguous_filter_name_is_left_out_and_noted(self) -> None:
        measurements = [
            encap_map.Measurement(name='null', dlt=0, encap_type=15, root_name='null'),
            encap_map.Measurement(name='loop', dlt=108, encap_type=15, root_name='null'),
        ]

        encap_entries, filter_entries, notes = encap_map.build_tables(
            measurements, Enum_LinkType)

        self.assertNotIn('null', filter_entries)
        self.assertTrue(any('null' in note and 'ambiguous' in note for note in notes), notes)

    def test_pseudo_protocol_roots_are_never_candidates(self) -> None:
        measurements = [
            encap_map.Measurement(name='hhdlc', dlt=1, encap_type=99,
                                   root_name='fake-field-wrapper'),
        ]

        _, filter_entries, _ = encap_map.build_tables(measurements, Enum_LinkType)

        self.assertEqual(filter_entries, {})

    def test_an_unambiguous_name_is_kept_with_its_sources_in_order(self) -> None:
        # DLT 10 is FDDI's; frame.encap_type 6 is what tshark 4.6.9 reports for
        # it -- the two numbers are unrelated registries and the table's own
        # comment (#850) is explicit that a WTAP_ENCAP_* number is not a DLT.
        measurements = [
            encap_map.Measurement(name='fddi', dlt=10, encap_type=6, root_name='fddi'),
            encap_map.Measurement(name='fddi-nettl', dlt=10, encap_type=6, root_name='fddi'),
        ]

        encap_entries, filter_entries, _ = encap_map.build_tables(measurements, Enum_LinkType)

        self.assertEqual(encap_entries[6], (Enum_LinkType.FDDI, ['fddi', 'fddi-nettl']))
        self.assertEqual(filter_entries['fddi'], (Enum_LinkType.FDDI, ['fddi', 'fddi-nettl']))


class DetectTsharkVersionTests(unittest.TestCase):
    """:func:`~pyshark_encap_map.detect_tshark_version`, which picks the sweep arithmetic
    the generator checks, and whether :class:`RealSweepTests` runs.

    Unit-tier and binary-free: each case fabricates the *text* a real
    ``tshark --version`` would print, rather than requiring a second Wireshark
    install to prove the parser handles more than one release. The 4.2.2 case
    is the banner of Ubuntu noble's ``libwireshark-data 4.2.2-1.1build3``, the
    packaged release PR #853's CI run measured -- "the simulated older
    version" a local run cannot otherwise be.

    """

    def test_the_local_4_6_9_style_banner_parses(self) -> None:
        fake = make_tmp_dir(self) / 'fake-tshark'
        fake.write_text(
            '#!/bin/sh\n'
            'printf %s '
            + shell_quote('TShark (Wireshark) 4.6.9 (Git commit 2d548b197c75).\n')
            + '\n',
            encoding='utf-8',
        )
        fake.chmod(0o755)

        self.assertEqual(encap_map.detect_tshark_version(str(fake)), '4.6.9')

    def test_the_local_5_0_0_banner_parses(self) -> None:
        # the banner of the Homebrew build #3596 was measured with
        fake = make_tmp_dir(self) / 'fake-tshark'
        fake.write_text(
            '#!/bin/sh\n'
            'printf %s '
            + shell_quote('TShark (Wireshark) 5.0.0 (Git commit ee5c496dbbd8).\n')
            + '\n',
            encoding='utf-8',
        )
        fake.chmod(0o755)

        self.assertEqual(encap_map.detect_tshark_version(str(fake)), '5.0.0')
        self.assertIn('5.0.0', encap_map.EXPECTED_SWEEPS)

    def test_ubuntu_noble_4_2_2_style_banner_parses_and_mismatches(self) -> None:
        # The exact banner shape apt's packaged tshark prints, per the CI log
        # PR #853's cross-review quoted: libwireshark-data 4.2.2-1.1build3.
        fake = make_tmp_dir(self) / 'fake-tshark'
        fake.write_text(
            '#!/bin/sh\n'
            'printf %s '
            + shell_quote('TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).\n')
            + '\n',
            encoding='utf-8',
        )
        fake.chmod(0o755)

        version = encap_map.detect_tshark_version(str(fake))

        self.assertEqual(version, '4.2.2')
        self.assertNotIn(version, encap_map.EXPECTED_SWEEPS)

    def test_no_binary_is_none(self) -> None:
        self.assertIsNone(encap_map.detect_tshark_version(None))

    def test_unparseable_output_is_none(self) -> None:
        fake = make_tmp_dir(self) / 'fake-tshark'
        fake.write_text('#!/bin/sh\nprintf %s "no version number here"\n', encoding='utf-8')
        fake.chmod(0o755)

        self.assertIsNone(encap_map.detect_tshark_version(str(fake)))


@unittest.skipUnless(HAS_WIRESHARK, 'editcap/tshark not found on PATH')
@unittest.skipUnless(HAS_LXML, NO_LXML)
@unittest.skipUnless(
    _TSHARK_VERSION in encap_map.EXPECTED_SWEEPS,
    f'tshark reports {_TSHARK_VERSION!r}, and this class only trusts the exact '
    f'sweep arithmetic EXPECTED_SWEEPS records, for '
    f'{", ".join(encap_map.EXPECTED_SWEEPS)} -- the releases ENCAP_TYPE_TO_LINKTYPE '
    f'and FILTER_NAME_TO_LINKTYPE were measured against -- see '
    f'VersionIndependentInvariantTests for what still runs here',
)
class RealSweepTests(unittest.TestCase):
    """The full sweep, for real, against the committed source capture.

    Skipped -- via :data:`HAS_WIRESHARK` and a version check stacked on top of
    it -- on any host without Wireshark installed, or whose Wireshark is not a
    release ``EXPECTED_SWEEPS`` records. Where it does run, it is the
    executable form of #851's acceptance criteria: the sweep arithmetic
    and byte-identical reproduction of the committed tables. It skips in CI
    and runs only locally, on a pinned Homebrew/self-built Wireshark -- see the
    module docstring and
    :file:`util/pyshark_encap_map.py`'s own docstring for why that is the
    right trade rather than a gap.

    """

    def test_sweep_arithmetic_matches_the_committed_comment(self) -> None:
        accepted = encap_map.list_encap_types(_EDITCAP)
        self.assertEqual(len(accepted), encap_map.EXPECTED_SWEEPS[_TSHARK_VERSION][0])

    def test_check_mode_reports_the_committed_file_as_current(self) -> None:
        # examples/captures/in.pcap is git-tracked (not gitignored), so this is
        # a unit-tier-legal read per tests/_tiers.py -- it is one of the
        # captures committed rather than one only make_samples.py produces.
        source = ROOT / 'examples' / 'captures' / 'in.pcap'
        if not source.is_file():
            self.skipTest(f'{source} is absent')

        completed = subprocess.run(
            [sys.executable, '-B', str(ROOT / 'util' / 'pyshark_encap_map.py'), '--check'],
            capture_output=True, text=True, check=False, cwd=str(ROOT),
        )

        self.assertEqual(
            completed.returncode, 0,
            f'pcapkit/toolkit/pyshark.py has drifted from the sweep:\n'
            f'{completed.stdout}\n{completed.stderr}',
        )
        accepted, writable, refused = encap_map.EXPECTED_SWEEPS[_TSHARK_VERSION]
        self.assertIn(f'sweep: {accepted} accepted, {writable} writable, {refused} refused',
                      completed.stdout)


@unittest.skipUnless(HAS_WIRESHARK, 'editcap/tshark not found on PATH')
@unittest.skipUnless(HAS_LXML, NO_LXML)
class VersionIndependentInvariantTests(unittest.TestCase):
    """Properties of a real sweep that hold on any Wireshark, not only 4.6.9.

    Where :class:`RealSweepTests` skips -- any Wireshark that is not
    :data:`MEASURED_WIRESHARK_VERSION` -- this still runs the real sweep
    against whatever :program:`editcap`/:program:`tshark` *is* on ``PATH``
    (224 accepted on 4.2.2, which ``EXPECTED_SWEEPS`` does not record)
    and checks structure
    instead of counts: no ``frame.encap_type`` key or DLT is ambiguous within
    this sweep, and every key or filter name this sweep *did* measure agrees
    with what is committed, a key whose DLT moved between releases as
    :func:`~pcapkit.toolkit.pyshark._encap_linktype` resolves it for this
    Wireshark (#3592). It does not require the committed table to be
    complete for this Wireshark -- only that it is not wrong about what this
    Wireshark actually reports, which is a property completeness on the
    recorded releases does not by itself establish.

    """

    @classmethod
    def setUpClass(cls) -> None:
        source = ROOT / 'examples' / 'captures' / 'in.pcap'
        if not source.is_file():
            raise unittest.SkipTest(f'{source} is absent')

        # The same value-must-already-be-registered guard build_tables() uses
        # (#575): Enum_LinkType(dlt) answers with a placeholder member for any value
        # in range rather than raising, so "is this DLT really in the table"
        # has to be answered by membership, never by calling the constructor
        # first and asking forgiveness.
        cls.known_dlts = frozenset(member.value for member in Enum_LinkType)

        accepted = encap_map.list_encap_types(_EDITCAP)
        measurements = []  # type: list[encap_map.Measurement]
        with tempfile.TemporaryDirectory(prefix='pyshark_encap_map_invariants_') as tmp:
            tmp_dir = pathlib.Path(tmp)
            for name in accepted:
                result = encap_map.measure_encap(_EDITCAP, _TSHARK, source, name, tmp_dir)
                if isinstance(result, encap_map.Measurement):
                    measurements.append(result)
        cls.measurements = measurements

    def test_no_encap_type_key_resolves_to_two_dlts(self) -> None:
        by_key = {}  # type: dict[int, set[int]]
        for item in self.measurements:
            by_key.setdefault(item.encap_type, set()).add(item.dlt)

        ambiguous = {key: dlts for key, dlts in by_key.items() if len(dlts) > 1}
        self.assertEqual(ambiguous, {}, f'this Wireshark disagrees with itself: {ambiguous}')

    def test_no_dlt_resolves_to_two_encap_type_keys(self) -> None:
        by_dlt = {}  # type: dict[int, set[int]]
        for item in self.measurements:
            by_dlt.setdefault(item.dlt, set()).add(item.encap_type)

        ambiguous = {dlt: keys for dlt, keys in by_dlt.items() if len(keys) > 1}
        self.assertEqual(ambiguous, {}, f'this Wireshark disagrees with itself: {ambiguous}')

    def test_measured_encap_type_keys_agree_with_the_committed_table(self) -> None:
        from pcapkit.toolkit.pyshark import ENCAP_TYPE_TO_LINKTYPE, _encap_linktype

        def release() -> 'tuple[int, ...]':
            # read only for a key whose DLT moved, which resolves by this tshark's release (#3592)
            if _TSHARK_RELEASE is None:
                self.skipTest('tshark reports no X.Y.Z version to resolve a moved key by')
            return _TSHARK_RELEASE

        mismatches = []
        for item in self.measurements:
            if item.encap_type not in ENCAP_TYPE_TO_LINKTYPE or item.dlt not in self.known_dlts:
                continue  # committed table may simply not cover this key -- not this test's job
            measured = Enum_LinkType(item.dlt)
            committed = _encap_linktype(item.encap_type, release)
            if measured != committed:
                mismatches.append((item.name, item.encap_type, item.dlt, committed))

        self.assertEqual(mismatches, [],
                          f'committed ENCAP_TYPE_TO_LINKTYPE disagrees with a live '
                          f'measurement: {mismatches}')

    def test_measured_filter_names_agree_with_the_committed_table(self) -> None:
        from pcapkit.toolkit.pyshark import FILTER_NAME_TO_LINKTYPE

        by_root = {}  # type: dict[str, set[int]]
        for item in self.measurements:
            if item.root_name is not None:
                by_root.setdefault(item.root_name, set()).add(item.dlt)

        mismatches = []
        for name, dlts in by_root.items():
            # Ambiguous within this sweep, or the committed table simply does
            # not cover this name -- either way, not what this test checks.
            if name not in FILTER_NAME_TO_LINKTYPE or len(dlts) != 1:
                continue
            dlt, = dlts
            if dlt not in self.known_dlts:
                continue
            measured = Enum_LinkType(dlt)
            committed = FILTER_NAME_TO_LINKTYPE[name]
            if measured != committed:
                mismatches.append((name, dlt, committed))

        self.assertEqual(mismatches, [],
                          f'committed FILTER_NAME_TO_LINKTYPE disagrees with a live '
                          f'measurement: {mismatches}')


if __name__ == '__main__':
    unittest.main()
