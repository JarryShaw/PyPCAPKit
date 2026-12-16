# -*- coding: utf-8 -*-
"""The crawlers' comment wrappers emit text that renders as written.

Sphinx renders each ``#:`` comment in :mod:`pcapkit.const` as a reST paragraph,
with its continuation lines joined by a space, and an AppType ``list-table`` cell
the same way.

* GitHub issue #1846: guards against ``[http://ele2.io][Damir Franusic]``
  autolinking ``http://ele2.io][Damir``, since docutils reads ``]`` and ``[`` as
  URL characters, and against ``(S) flag`` rendering as an enumerated list.
  :meth:`~pcapkit.vendor.default.Vendor.wrap_comment` spaces a URL reference
  off the bracket after it and backslash-escapes a leading enumerator.
* GitHub issue #1847: guards against :mod:`textwrap` breaking lines at
  hyphens, under which the docs read ``run- time`` and a URL split that way in
  a cell loses the rest of its autolink. Neither wrapper breaks at a hyphen.
* GitHub issue #3049: guards against DNS's ``* -- A request ...`` rendering as a
  bullet list. The wrapper backslash-escapes any leading marker that opens a
  list, a block, a table or a transition, and no committed comment opens one,
  AppType's multi-transport bullets aside.
* GitHub issue #3741: guards against a wrapped comment in a generated
  ``_missing_`` continuing at a member comment's four spaces, out of line with
  its first line. :func:`~pcapkit.vendor.default.render_missing` gives each
  continuation its comment's indent, and no committed comment leaves it.

The committed :mod:`pcapkit.const` files are rendered by the same wrappers, so
the last cases check the tree as well as the generators.
Nothing here makes a network call.

"""
from __future__ import annotations

import importlib.util
import pathlib
import re
import textwrap
import unittest

from tests.vendor._crawler import make_crawler

#: Test tier (#1958): checks the vendor scripts' comment wrapper and the comments of
#: the committed constant modules.
__tier__ = 'LATEST'

#: Repository root, i.e. the grandparent of the directory holding this file.
ROOT = pathlib.Path(__file__).resolve().parents[2]

#: Every distribution importing :mod:`pcapkit.vendor` needs -- see
#: :mod:`tests.vendor.test_ipx_packet_unit` for why all three are checked.
VENDOR_DEPS = ('requests', 'bs4', 'html5lib')

#: Whether the crawlers are importable at all.
HAS_VENDOR_DEPS = all(importlib.util.find_spec(name) is not None for name in VENDOR_DEPS)

#: Whether docutils, which Sphinx renders the comments with, is installed.
HAS_DOCUTILS = importlib.util.find_spec('docutils') is not None

#: ``pcapkit/const/http/status_code.py``'s ``CODE_104`` text, whose draft name
#: sits across the end of the second line.
RESUMABLE = ('Upload Resumption Supported (TEMPORARY - registered 2024-11-13, extension '
             'registered 2025-09-15, expires 2026-11-13) [draft-ietf-httpbis-resumable-upload-05]')

#: ``pcapkit/const/reg/apptype/tcp.py``'s ``rads`` text.
RADS = ('[TCP] Remote Administration Daemon (RAD) is a system service that offers secure, '
        'remote, programmatic access to Solaris system configuration and run-time state')

#: ``pcapkit/const/reg/apptype/tcp.py``'s ``boardgame`` cell.
BOARDGAME = ('[TCP] Two-player board game play '
             '[https://github.com/chentianren0/MiniXiangqi/blob/main/docs/boardgame-protocol.md]')

#: textwrap's own test for a break after a hyphen: two letters before it, and a
#: letter, an optional hyphen and a letter after it.
HYPHEN_BREAK = re.compile(r'(?:[^\d\W]{2}|[^\d\W]-[^\d\W])-\n *#:(?: - | +)?[^\d\W]-?[^\d\W]')

#: ``pcapkit/const/mpls/extended_label.py``'s ``256-1048575`` range text, which
#: wraps once.
RESERVED = ('Reserved. Not to be made available for allocation without a new Standards Track RFC '
            'to define an allocation policy.')

#: IANA's service name CSV header, for an AppType range row.
APPTYPE_HEADER = ('Service Name,Port Number,Transport Protocol,Description,Assignee,Contact,'
                  'Registration Date,Modification Date,Reference,Service Code,'
                  'Unauthorized Use Reported,Assignment Notes')


#: Texts docutils opens a list, a block, a table or a transition with, which the
#: wrapper must escape: bullets, line blocks, explicit markup, doctests, anonymous
#: targets, field and option lists, transitions and table tops.
MARKERS = ('*', '- one', '+ one', '\u2022 one', '\u2023 one', '\u2043 one', '| one', '.. one', '>>> one',
           '__ one', ':a: b', ':a:', ':Field Name: value', '-v  verbose', '--long  x', '/V  x', '-f FILE  x',
           '--long=arg  x', '-a, -b  x', '+o  x', '-1 one  two', '----', '=====', '****', '+---+---+',
           '=== ===')

#: Texts close to one of :data:`MARKERS` that docutils reads as a paragraph,
#: which the wrapper must leave alone.
PLAIN = ('*emphasis* one', '-1 one', '+5V', '|sub|', '..one', '>>>one', 'one * two', '# of users',
         '-v verbose', '-v', '--long x', '/V x', ':rfc:`1035` one', ':a:b', 'a:b: c', '__init__ one',
         '---', '-- one', '=== one', '+---+ one', '----one')


def _lines(wrapped: 'str') -> 'list[str]':
    """The text of each line of a wrapped comment, without its ``#:`` prefix."""
    return [re.sub(r'^ *#: *', '', line) for line in wrapped.split('\n')]


def _continuations(source: 'str') -> 'list[tuple[int, int, int]]':
    """Each ``#:`` line right below another: its line number, the indent above and its own."""
    lines = source.split('\n')
    return [(number, len(above) - len(above.lstrip()), len(line) - len(line.lstrip()))
            for number, (above, line) in enumerate(zip(lines, lines[1:]), start=2)
            if above.lstrip().startswith('#:') and line.lstrip().startswith('#:')]


def _comments(source: 'str') -> 'list[str]':
    """The text of each ``#:`` comment in ``source``, as Sphinx reads it."""
    comments = []  # type: list[str]
    block = []  # type: list[str]
    for line in source.splitlines() + ['']:
        match = re.match(r' *#: ?(.*)$', line)
        if match is not None:
            block.append(match.group(1))
        elif block:
            comments.append(textwrap.dedent('\n'.join(block)))
            block = []
    return comments


@unittest.skipUnless(HAS_VENDOR_DEPS, f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class WrapCommentTests(unittest.TestCase):
    """:meth:`Vendor.wrap_comment` and AppType's wrappers."""

    def setUp(self) -> None:
        import pcapkit.vendor.default as default

        resolved = pathlib.Path(default.__file__).resolve()
        if ROOT not in resolved.parents:
            self.skipTest(f'{default.__name__} was imported from {resolved}, which is '
                          f'outside {ROOT}; install this checkout with `pip install -e .`')

    def test_url_reference_is_spaced_off_the_next_bracket(self) -> None:
        from pcapkit.vendor.default import Vendor

        self.assertEqual(Vendor.wrap_comment('ELE2 Lawful Interception [http://ele2.io][Damir Franusic]'),
                         'ELE2 Lawful Interception [http://ele2.io] [Damir Franusic]')
        self.assertEqual(Vendor.wrap_comment('X [see https://example.com/a-b][RFC 1]'),
                         'X [see https://example.com/a-b] [RFC 1]')
        # Narrow: a bracket that holds no URL keeps its neighbour, and so does a
        # URL reference with no bracket after it.
        for text in ('REQUEST [:rfc:`826`][:rfc:`5227`]',
                     'ICTP [TR-352][Inter-Channel-Termination protocol]',
                     'NAME [http://ele2.io], [Damir Franusic]',
                     'NAME [http://ele2.io]'):
            with self.subTest(text=text):
                self.assertEqual(Vendor.wrap_comment(text), text)

    def test_leading_enumerator_is_escaped(self) -> None:
        from pcapkit.vendor.default import Vendor

        self.assertEqual(Vendor.wrap_comment('(S) flag [:rfc:`5844`]'), r'\(S) flag [:rfc:`5844`]')
        for text, expected in (('1. one', r'\1. one'), ('a) one', r'\a) one'),
                               ('(iv) one', r'\(iv) one'), ('#. one', r'\#. one'), ('(S)', r'\(S)')):
            with self.subTest(text=text):
                self.assertEqual(Vendor.wrap_comment(text), expected)
        # Only an enumerator, and only at the start of the text.
        for text in ('(S)flag', '(SS) flag', 'S flag', 'the (S) flag', 'Unassigned', '3GPP TS 38.463'):
            with self.subTest(text=text):
                self.assertEqual(Vendor.wrap_comment(text), text)

    def test_leading_block_marker_is_escaped(self) -> None:
        from pcapkit.vendor.default import Vendor

        self.assertEqual(Vendor.wrap_comment('* -- A request for some or all records [RFC1035]'),
                         r'\* -- A request for some or all records [RFC1035]')
        for text in MARKERS:
            with self.subTest(text=text):
                self.assertEqual(Vendor.wrap_comment(text), '\\' + text)
        for text in PLAIN:
            with self.subTest(text=text):
                self.assertEqual(Vendor.wrap_comment(text), text)

    def test_no_line_is_broken_at_a_hyphen(self) -> None:
        from pcapkit.vendor.default import Vendor

        # At the same width, a plain textwrap.wrap splits this one there.
        self.assertIn('[draft-ietf-httpbis-resumable-', textwrap.wrap(RESUMABLE, 76)[1])

        lines = _lines(Vendor.wrap_comment(RESUMABLE))
        self.assertEqual(lines, [
            'Upload Resumption Supported (TEMPORARY - registered 2024-11-13, extension',
            'registered 2025-09-15, expires 2026-11-13)',
            '[draft-ietf-httpbis-resumable-upload-05]',
        ])
        self.assertTrue(all(len(line) <= 76 for line in lines))

    def test_apptype_comment_is_broken_only_at_whitespace(self) -> None:
        from pcapkit.vendor.reg.apptype.apptype import AppType

        self.assertEqual(AppType.wrap_comment(RADS), (
            '[TCP] Remote Administration Daemon (RAD) is a system service that offers\n'
            '    #:   secure, remote, programmatic access to Solaris system configuration and\n'
            '    #:   run-time state'))
        # It escapes what the base escapes.
        self.assertEqual(AppType.wrap_comment('[TCP] X [http://a.example][B]'),
                         '[TCP] X [http://a.example] [B]')

    def test_apptype_cell_keeps_a_hyphenated_url_whole(self) -> None:
        from pcapkit.vendor.reg.apptype.apptype import AppType

        table = AppType.tabulate('Title', (30, 70), ('Service Name', 'Description'),
                                 [('``boardgame``', BOARDGAME)])
        # A continuation is indented by the docstring's four spaces and the
        # cell's seven.
        self.assertIn('\n' + ' ' * 11 +
                      '[https://github.com/chentianren0/MiniXiangqi/blob/main/docs/boardgame-protocol.md]\n',
                      table + '\n')
        self.assertNotRegex(table, r'-\n')

    def test_missing_comment_continuation_keeps_its_indent(self) -> None:
        from pcapkit.vendor.default import Vendor, render_missing

        comment = Vendor.wrap_comment(RESERVED)
        ret = "return cls._unregistered_member(value, 'Reserved')"
        # A range's comment, one in the body itself, and one two blocks down.
        for fields, indent in ((['if 16 <= value <= 255:', f'    #: {comment}', f'    {ret}'], 12),
                               ([f'#: {comment}', ret], 8),
                               (['if value > 16:', '    if value < 255:', f'        #: {comment}',
                                 f'        {ret}'], 16)):
            with self.subTest(indent=indent):
                self.assertEqual([pair[1:] for pair in _continuations(' ' * 8 + render_missing(fields))],
                                 [(indent, indent)])
        # One-line fields are joined under the body as they are, and a field's
        # other lines keep their indent there.
        fields = ['if 0 <= value <= 15:', '    #: Unassigned', f'    {ret}', ret]
        self.assertEqual(render_missing(fields), '\n        '.join(fields))
        self.assertEqual(render_missing([f'if 0 <= value <= 15:\n    {ret}']),
                         f'if 0 <= value <= 15:\n            {ret}')

    def test_generated_missing_keeps_a_wrapped_comment_level(self) -> None:
        from pcapkit.vendor.default import Vendor
        from pcapkit.vendor.http.status_code import StatusCode
        from pcapkit.vendor.reg.apptype.apptype import AppType

        class Registry(Vendor):
            """Registry"""

            FLAG = 'isinstance(value, int) and 0 <= value <= 255'

        # The base template, and the two that render a ``_missing_`` of their own.
        for klass, text in ((Registry, f'Value,Description,Reference\r\n0,Zero,\r\n1-255,{RESERVED},[RFC 7274]'),
                            (StatusCode, f'Value,Description,Reference\r\n100,Continue,\r\n101-599,{RESERVED},'),
                            (AppType, f'{APPTYPE_HEADER}\r\nexp,1-2,tcp,{RESERVED},,,,,,,,')):
            with self.subTest(crawler=klass.__name__):
                vendor, data = make_crawler(klass, text)
                source = vendor.context(data)
                compile(source, klass.__name__, 'exec')
                self.assertEqual([pair[1:] for pair in _continuations(source[source.index('def _missing_('):])],
                                 [(12, 12)])

    @unittest.skipUnless(HAS_DOCUTILS, 'docutils not installed')
    def test_fixed_comments_render_as_plain_paragraphs(self) -> None:
        from docutils import nodes
        from docutils.core import publish_doctree

        from pcapkit.vendor.default import Vendor

        settings = {'report_level': 5, 'halt_level': 5}
        tree = publish_doctree(Vendor.wrap_comment('(S) flag [:rfc:`5844`]'), settings_overrides=settings)
        self.assertEqual([type(node) for node in tree.children], [nodes.paragraph])
        self.assertTrue(tree.astext().startswith('(S) flag'))

        tree = publish_doctree(Vendor.wrap_comment('ELE2 Lawful Interception [http://ele2.io][Damir Franusic]'),
                               settings_overrides=settings)
        self.assertEqual([type(node) for node in tree.children], [nodes.paragraph])
        self.assertEqual([node['refuri'] for node in tree.findall(nodes.reference)], ['http://ele2.io'])

        for text in MARKERS:
            with self.subTest(text=text):
                tree = publish_doctree(Vendor.wrap_comment(text), settings_overrides=settings)
                self.assertEqual([type(node) for node in tree.children], [nodes.paragraph])
                self.assertEqual(tree.astext(), text)
        for text in PLAIN:
            with self.subTest(text=text):
                tree = publish_doctree(Vendor.wrap_comment(text), settings_overrides=settings)
                self.assertEqual([type(node) for node in tree.children], [nodes.paragraph])


class CommittedConstTests(unittest.TestCase):
    """The committed :mod:`pcapkit.const` files carry the re-rendered text."""

    def _read(self, *parts: 'str') -> 'str':
        return ROOT.joinpath('pcapkit', 'const', *parts).read_text(encoding='utf-8')

    def test_issue_1846_lines(self) -> None:
        self.assertIn('    #: \\(S) flag [:rfc:`5844`]\n    S_flag = 0x1\n',
                      self._read('mh', 'dhcp_support_mode.py'))
        self.assertIn('    #: ELE2 Lawful Interception [http://ele2.io] [Damir Franusic]\n',
                      self._read('sctp', 'payload_protocol_identifier.py'))

    def test_issue_1847_lines(self) -> None:
        self.assertIn('    #: [draft-ietf-httpbis-resumable-upload-05]\n', self._read('http', 'status_code.py'))
        tcp = self._read('reg', 'apptype', 'tcp.py')
        self.assertIn('    #: run-time state\n', tcp)
        self.assertIn('    #: (NG-PON2) system', tcp)
        self.assertIn('           [https://github.com/chentianren0/MiniXiangqi/blob/main/docs/boardgame-protocol.md]\n',
                      tcp)

    def test_issue_3049_lines(self) -> None:
        self.assertIn('    #: \\* -- A request for some or all records the server has available\n'
                      '    #: [:rfc:`1035`][:rfc:`6895`][:rfc:`8482`]\n    ANY = 255\n',
                      self._read('dns', 'rr_type.py'))

    @unittest.skipUnless(HAS_DOCUTILS, 'docutils not installed')
    def test_no_comment_opens_a_list_or_a_block(self) -> None:
        from docutils import nodes
        from docutils.core import publish_doctree

        settings = {'report_level': 5, 'halt_level': 5}
        for path in sorted(ROOT.joinpath('pcapkit', 'const').rglob('*.py')):
            # AppType's multi-transport comments are bullet lists by design.
            comments = [text for text in _comments(path.read_text(encoding='utf-8'))
                        if not text.startswith('- [')]
            tree = publish_doctree('\n\n'.join(comments), settings_overrides=settings)
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertEqual([node.astext()[:76] for node in tree.children
                                  if not isinstance(node, (nodes.paragraph, nodes.system_message))], [])
                # A Sphinx role is unknown to bare docutils, and is no fault.
                self.assertEqual([node.astext()[:76] for node in tree.findall(nodes.system_message)
                                  if node['level'] >= 2 and 'Unknown interpreted text role' not in node.astext()],
                                 [])

    def test_no_comment_or_cell_is_broken_at_a_hyphen(self) -> None:
        cell = re.compile(r'(?:[^\d\W]{2}|[^\d\W]-[^\d\W])-\n {11}[^\d\W]-?[^\d\W]')
        for path in sorted(ROOT.joinpath('pcapkit', 'const').rglob('*.py')):
            source = path.read_text(encoding='utf-8')
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertIsNone(HYPHEN_BREAK.search(source))
                if path.parent.name == 'apptype':
                    self.assertIsNone(cell.search(source))

    def test_no_comment_continuation_leaves_its_indent(self) -> None:
        for path in sorted(ROOT.joinpath('pcapkit', 'const').rglob('*.py')):
            continuations = _continuations(path.read_text(encoding='utf-8'))
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertEqual([number for number, above, own in continuations if own != above], [])


if __name__ == '__main__':
    unittest.main()
