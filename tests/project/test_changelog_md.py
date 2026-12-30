# -*- coding: utf-8 -*-
"""Tests for :file:`util/changelog_md.py`, the ``CHANGELOG.md`` generator.

``CHANGELOG.md`` is the newest :file:`docs/source/changelog/<version>.rst` entry
converted to Markdown, so the ``Create Release`` workflow's release body and the
source distribution get Markdown without a second, hand-kept copy of the history.

Each conversion rule over the small reStructuredText subset has tests of its own,
asserting both that the Markdown form arrived *and* that the reStructuredText form
is gone: a rule firing in the wrong place and one not firing at all both leave
markup in a published release body, and checking only the new spelling misses the
second.

Others cover which entry counts as newest (the toctree's first line, not a sort of
the version strings) and ``--check``, the CI gate, which is worthless if it cannot
fail.

One class covers the guard's *message*, since that is all a blocked author gets. It
asserts against the entry file rather than the wording: a cited line is read back
out of the entry and must hold the construct it was cited for.

Almost every test builds its own two-file changelog tree in a temporary directory,
so each entry exercises one rule instead of relying on the real changelog, and the
tests pass on a source tarball, where :file:`docs/` is pruned.

"""

from __future__ import annotations

import contextlib
import io
import pathlib
import re
import shutil
import tempfile
import textwrap
import unittest
from unittest import mock

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

from tests._support import load_source

ROOT = pathlib.Path(__file__).resolve().parents[2]


#: :file:`util/changelog_md.py`, which has no import-time side effects.
changelog_md = load_source(ROOT / 'util' / 'changelog_md.py', 'changelog_md')


#: One entry exercising every rule at once: a setext heading, a wrapped
#: paragraph, ``*`` bullets whose text wraps, an ``:rfc:`` role, a double-backtick
#: literal, and a footnote reference with its definition.
ENTRY = """\
9.9.9 -- 2026-01-02
===================

An entry whose prose is wrapped across
two source lines, so that rule 6 has
something to collapse.

* **Added** -- ESP parsing [:rfc:`4303`], with a ``literal`` in it
  and a continuation line.
* **Fixed** -- PCAP-NG support [1]_.

.. [1] PCAP-NG is specified by a draft, not by an RFC.
"""

INDEX = """\
=========
Changelog
=========

Preamble.

.. toctree::
   :maxdepth: 1

   changelog/9.9.9
"""


def padded_entry(*tail: str, padding: int = 60) -> str:
    """An entry whose single bullet wraps over *padding* source lines, then *tail*.

    Rule 6 joins the lot onto one output line, so the converted body is a handful
    of lines while the entry file is dozens of them. That gap is the whole of
    #588: a line number counted in the body cannot reach most of the file, so a
    construct written in *tail* is at a line the body does not have.

    """
    lines = [
        '9.9.9 -- 2026-01-02',
        '===================',
        '',
        '* **Added** -- a bullet whose prose wraps over many source lines, so that',
    ]
    lines += [f'  padding line {number} of the wrapped bullet.'
              for number in range(1, padding + 1)]
    lines += [f'  {line}' for line in tail]
    return '\n'.join(lines) + '\n'


class ChangelogTreeMixin:
    """Builds a throwaway changelog tree for one test."""

    def make_tree(self, entry: str = ENTRY, index: str = INDEX,
                  version: str = '9.9.9') -> pathlib.Path:
        """Write *index* and *entry* into a temporary tree; return the index path."""
        root = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)

        (root / 'changelog').mkdir()
        (root / 'changelog' / f'{version}.rst').write_text(entry, encoding='utf-8')
        index_path = root / 'changelog.rst'
        index_path.write_text(index, encoding='utf-8')
        return index_path

    def convert(self, entry: str = ENTRY) -> str:
        """Convert *entry* through the generator, as ``render`` would."""
        return changelog_md.convert(entry)


class ConversionRuleTests(ChangelogTreeMixin, unittest.TestCase):
    """One test per conversion rule."""

    def test_rule_1_setext_heading_becomes_atx(self) -> None:
        markdown = self.convert()

        self.assertTrue(
            markdown.startswith('## 9.9.9 -- 2026-01-02\n'),
            f'expected an ATX heading first, got {markdown[:60]!r}',
        )
        # The underline must be consumed, not merely followed by a heading.
        self.assertNotRegex(markdown, r'(?m)^=+$')

    def test_rule_1_a_mod_role_in_a_module_title_renders_as_a_code_span(self) -> None:
        title = ':mod:`pcapkit.const`'
        markdown = self.convert(f'\n{title}\n{"-" * len(title)}\n\nProse.\n')

        self.assertIn('### `pcapkit.const`\n', markdown)
        self.assertEqual([], changelog_md.residual(markdown))

    def test_rule_2_rfc_role_becomes_a_datatracker_link(self) -> None:
        markdown = self.convert()

        self.assertIn('[RFC 4303](https://datatracker.ietf.org/doc/html/rfc4303)', markdown)
        self.assertNotIn(':rfc:', markdown)

    def test_rule_2_rfc_role_with_a_section_anchor_becomes_a_deep_link(self) -> None:
        # #592: a ``(\d+)`` between the backticks accepts digits and nothing else,
        # so the anchored spelling Sphinx also accepts falls past rule 2 to the
        # guard -- which then reports the *role* as uncovered when only the
        # spelling is. The fragment has to reach the target, or the link
        # lands at the top of a 100-page RFC.
        markdown = self.convert(ENTRY.replace(':rfc:`4303`', ':rfc:`4303#section-2.1`'))

        self.assertIn(
            '[RFC 4303 Section 2.1](https://datatracker.ietf.org/doc/html/rfc4303#section-2.1)',
            markdown,
        )
        self.assertNotIn(':rfc:', markdown)

    def test_rule_2_anchor_titles_follow_sphinx(self) -> None:
        # The link text is Sphinx's, not one invented here, so an entry reads the
        # same in CHANGELOG.md as in the rendered history. Measured against
        # ``sphinx.roles._format_rfc_target``: it titles three anchor prefixes and
        # leaves every other anchor as written.
        base = 'https://datatracker.ietf.org/doc/html/rfc'
        cases = {
            '6554#section-3': f'[RFC 6554 Section 3]({base}6554#section-3)',
            '8200#section-4.5': f'[RFC 8200 Section 4.5]({base}8200#section-4.5)',
            '6275#appendix-B': f'[RFC 6275 Appendix B]({base}6275#appendix-B)',
            '793#page-5': f'[RFC 793 Page 5]({base}793#page-5)',
            '9293#introduction': f'[RFC 9293#introduction]({base}9293#introduction)',
            '9293#section': f'[RFC 9293 Section]({base}9293#section)',
            '4303': f'[RFC 4303]({base}4303)',
        }

        for target, expected in cases.items():
            self.assertEqual(self.convert(f':rfc:`{target}`\n').strip(), expected,
                             f'rule 2 mis-rendered :rfc:`{target}`')

    def test_rule_2_leaves_an_anchor_it_cannot_read_to_the_guard(self) -> None:
        # Rule 2's pattern is deliberately not "anything between the backticks".
        # An anchor it cannot read has to reach the guard and be reported, rather
        # than being carried into a link whose text nobody checked.
        markdown = self.convert(ENTRY + '\nSee :rfc:`6554#section 3` for more.\n')

        self.assertIn(':rfc:', markdown)
        self.assertTrue(
            any('role' in problem for problem in changelog_md.residual(markdown)),
            'an unreadable anchor was neither converted nor reported',
        )

    def test_rule_3_double_backtick_literal_becomes_a_code_span(self) -> None:
        markdown = self.convert()

        self.assertIn('`literal`', markdown)
        self.assertNotIn('``', markdown)

    def test_rule_4_star_bullets_become_dash_bullets(self) -> None:
        markdown = self.convert()

        bullets = [line for line in markdown.split('\n') if line.startswith('- ')]
        self.assertEqual(len(bullets), 2, f'expected two dash bullets, got {bullets!r}')
        self.assertNotRegex(markdown, r'(?m)^\*[ \t]')

    def test_rule_4_converts_a_bullet_at_any_indent(self) -> 'None':
        self.assertEqual(self.convert('* outer\n\n  * inner\n'), '- outer\n\n  - inner\n')

    def test_rule_5_footnotes_become_github_footnotes(self) -> None:
        markdown = self.convert()

        self.assertIn('[^1]', markdown)
        self.assertRegex(markdown, r'(?m)^\[\^1\]: PCAP-NG is specified by a draft')
        self.assertNotIn('[1]_', markdown)
        self.assertNotRegex(markdown, r'(?m)^\.\. \[1\]')

    def test_rule_6_paragraphs_and_bullets_are_unwrapped(self) -> None:
        markdown = self.convert()

        # A GitHub release body renders a single newline as a hard break, so every
        # block has to be one line: the source's own wrapping must be gone.
        self.assertIn(
            'An entry whose prose is wrapped across two source lines, so that '
            'rule 6 has something to collapse.',
            markdown,
        )
        self.assertIn('with a `literal` in it and a continuation line.', markdown)

        # Nothing but blank lines separates the blocks, so no line may be a bare
        # continuation of the one above it.
        for line in markdown.split('\n'):
            if line and not line.startswith(('## ', '- ', '[^')):
                self.assertTrue(
                    line[0].isupper() or line.startswith('---'),
                    f'{line[:50]!r} looks like a wrapped continuation line',
                )

    def test_rule_6_ends_a_block_at_a_heading_and_at_a_footnote(self) -> None:
        self.assertEqual(self.convert('Intro\n\nSection\n-------\nText under it\nwraps.\n'),
                         'Intro\n\n### Section\nText under it wraps.\n')
        self.assertEqual(self.convert('9.9.9\n=====\nText under it\nwraps.\n'), '## 9.9.9\nText under it wraps.\n')
        self.assertEqual(self.convert('Added\n~~~~~\nText under it\nwraps.\n'), '#### Added\nText under it wraps.\n')
        self.assertEqual(self.convert('.. [1] One\n   wraps.\n.. [2] Two.\n'), '[^1]: One wraps.\n[^2]: Two.\n')

    def test_rule_1_converts_a_title_only_where_it_starts_a_block(self) -> None:
        # docutils reads a title under a line of prose as part of the paragraph, so the guard refuses it.
        markdown = self.convert('Intro\nSection\n-------\nText under it.\n')

        self.assertEqual(markdown, 'Intro Section ------- Text under it.\n')
        self.assertEqual([problem.split(': ')[1] for problem in changelog_md.residual(markdown)],
                         ['a setext underline joined into the prose above it'])

    def test_rule_6_collapses_blank_runs_and_drops_a_leading_one(self) -> None:
        # Carrying the source map through rule 6 means the blank rows are counted
        # structurally rather than collapsed afterwards by a ``\n{3,}`` substitution
        # over the joined text. Same answer between blocks -- a run of blank lines
        # is one paragraph break however long it is -- and a better one before the
        # first block, where such a substitution leaves two empty lines.
        markdown = self.convert(
            '\n\n9.9.9 -- 2026-01-02\n===================\n\n\n\n'
            'One paragraph.\n\n\nAnother.\n'
        )

        self.assertEqual(
            markdown,
            '## 9.9.9 -- 2026-01-02\n\nOne paragraph.\n\nAnother.\n',
        )

    def test_rule_7_escapes_a_hash_quote_or_tag_opening_a_paragraph_or_a_bullet(self) -> None:
        # docutils reads each as prose; Markdown, unescaped, as a heading, a block quote or
        # HTML. An autolink is a link to both, and GitHub breaks it once escaped.
        cases = {
            '## two hashes\nwraps.\n': '\\## two hashes wraps.\n',
            '# one hash\n': '\\# one hash\n',
            '> a quote\n': '\\> a quote\n',
            '<div>\n': '\\<div>\n',
            'Intro\n\n## after a blank line\n': 'Intro\n\n\\## after a blank line\n',
            'Section\n-------\n# under its title\n': '### Section\n\\# under its title\n',
            '* ## a bullet\n': '- \\## a bullet\n',
            '* # a bullet\n': '- \\# a bullet\n',
            '* > a bullet\n': '- \\> a bullet\n',
            '* <div> a bullet\n': '- \\<div> a bullet\n',
            '<https://example.com> opens it\n': '<https://example.com> opens it\n',
            '* <mailto:a@example.com> opens it\n': '- <mailto:a@example.com> opens it\n',
            # CommonMark's scheme is 2 to 32 characters, so one letter is no autolink.
            '<a:b> x\n': '\\<a:b> x\n',
            '<ab:c> x\n': '<ab:c> x\n',
        }
        wrong = {entry: self.convert(entry) for entry in cases}

        self.assertEqual(wrong, cases)

    def test_rule_7_leaves_a_line_joined_onto_another_as_written(self) -> None:
        # Mid-line, Markdown reads each as text, and rule 6 joins a ``## `` line as docutils does.
        cases = {
            'A paragraph\n## two hashes\n': 'A paragraph ## two hashes\n',
            'A paragraph\n# one hash\n': 'A paragraph # one hash\n',
            'A paragraph\n> a quote\n': 'A paragraph > a quote\n',
            '* a bullet\n  # one hash\n': '- a bullet # one hash\n',
            '* a bullet\n  > a quote\n': '- a bullet > a quote\n',
        }
        wrong = {entry: self.convert(entry) for entry in cases}

        self.assertEqual(wrong, cases)

    def test_rule_4_opens_a_bullet_only_where_docutils_does(self) -> None:
        # docutils reads a ``*`` or ``-`` line under a paragraph's line, or deeper under a
        # bullet's or a footnote's with no blank line between, as part of it, and one
        # shallower than its block's first line as a new list item.
        cases = {
            'A paragraph line\n* continues it\n': 'A paragraph line * continues it\n',
            'A paragraph line\n- continues it\n': 'A paragraph line - continues it\n',
            '* one\n* two\n- three\n': '- one\n- two\n- three\n',
            '* one wraps\n  on\n* two\n': '- one wraps on\n- two\n',
            '* A bullet line\n  * deeper continues it\n': '- A bullet line * deeper continues it\n',
            '* A bullet line\n  - deeper continues it\n': '- A bullet line - deeper continues it\n',
            '.. [1] A note.\n* a bullet\n': '[^1]: A note.\n- a bullet\n',
            '.. [1] A note line\n   * deeper continues it\n': '[^1]: A note line * deeper continues it\n',
            '.. [1] A note line\n   - deeper continues it\n': '[^1]: A note line - deeper continues it\n',
            '* a\n\n  later para\n* b\n': '- a\n\n  later para\n- b\n',
            '* outer\n\n  * inner\n* next\n': '- outer\n\n  - inner\n- next\n',
            '* a\n\n  * b\n\n    later\n  * c\n': '- a\n\n  - b\n\n    later\n  - c\n',
            # docutils warns that explicit markup ends without a blank line, and still opens the bullet.
            '.. [1] A note.\n\n   More of it.\n* a bullet\n': '[^1]: A note.\n\n    More of it.\n- a bullet\n',
        }
        wrong = {entry: self.convert(entry) for entry in cases}

        self.assertEqual(wrong, cases)
        self.assertEqual([problem for entry in cases for problem in changelog_md.residual(self.convert(entry))], [])

    def test_rule_6_nests_a_block_at_its_bullets_text(self) -> None:
        # After a blank line, docutils nests a bullet or a paragraph at a bullet's text, and
        # Markdown nests one at that indent.
        cases = {
            '* A bullet\n\n  * nested after a blank line\n': '- A bullet\n\n  - nested after a blank line\n',
            '* One\n\n  * two in one\n\n    * three in two\n\n  * four beside two\n\n* five beside one\n':
                '- One\n\n  - two in one\n\n    - three in two\n\n  - four beside two\n\n- five beside one\n',
            '* A bullet\n\n  * nested\n  * and its sibling\n': '- A bullet\n\n  - nested\n  - and its sibling\n',
            '* A bullet\n\n  Its later paragraph\n\n  * nested after it\n':
                '- A bullet\n\n  Its later paragraph\n\n  - nested after it\n',
            '* A bullet\n\n  * # nested, rule 7 escapes it\n': '- A bullet\n\n  - \\# nested, rule 7 escapes it\n',
        }
        wrong = {entry: self.convert(entry) for entry in cases}

        self.assertEqual(wrong, cases)
        self.assertEqual([problem for entry in cases for problem in changelog_md.residual(self.convert(entry))], [])

    def test_rule_6_moves_a_footnotes_later_blocks_to_four_columns(self) -> None:
        # docutils reads each indented block as part of footnote 1 and a flush one as body
        # text, and GitHub continues a footnote only through lines indented four columns.
        cases = {
            '.. [1] A note.\n\n   More of it.\n': '[^1]: A note.\n\n    More of it.\n',
            '.. [1] A note.\n\n   More of it.\n\nAfter.\n': '[^1]: A note.\n\n    More of it.\n\nAfter.\n',
            '.. [1] A note.\n\n   More of it\n   wraps onto here.\n': '[^1]: A note.\n\n    More of it wraps onto here.\n',
            '.. [1] A note.\n\n     Indented five.\n': '[^1]: A note.\n\n    Indented five.\n',
            '.. [1] A note.\n\n   * a bullet\n\n     its later paragraph\n':
                '[^1]: A note.\n\n    - a bullet\n\n      its later paragraph\n',
            '.. [1] A note.\n\n   * a bullet\n\n     its later paragraph\n\n   Back in the note.\n':
                '[^1]: A note.\n\n    - a bullet\n\n      its later paragraph\n\n    Back in the note.\n',
            '.. [1] A note\n       wraps.\n\n.. [2] B\n   wraps.\n\n   Later.\n':
                '[^1]: A note wraps.\n\n[^2]: B wraps.\n\n    Later.\n',
            '.. [1] A note.\n\n   More of it.\n\n* a bullet\n\n  its later paragraph\n':
                '[^1]: A note.\n\n    More of it.\n\n- a bullet\n\n  its later paragraph\n',
        }
        wrong = {entry: self.convert(entry) for entry in cases}

        self.assertEqual(wrong, cases)
        self.assertEqual([problem for entry in cases for problem in changelog_md.residual(self.convert(entry))], [])


class NewestEntryTests(ChangelogTreeMixin, unittest.TestCase):
    """How the generator decides which entry is the current release."""

    def test_newest_is_the_toctree_head_not_a_version_sort(self) -> None:
        index = self.make_tree(
            index=textwrap.dedent("""\
                =========
                Changelog
                =========

                .. toctree::
                   :maxdepth: 1

                   changelog/1.10.0
                   changelog/1.9.0
                """),
            version='1.10.0',
        )
        (index.parent / 'changelog' / '1.9.0.rst').write_text(ENTRY, encoding='utf-8')

        version, entry = changelog_md.newest(index)

        # ``1.9.0`` sorts above ``1.10.0`` lexically and below it under PEP 440;
        # the toctree settles it without the generator having to know either rule.
        self.assertEqual(version, '1.10.0')
        self.assertEqual(entry.name, '1.10.0.rst')

    def test_toctree_options_and_blank_lines_are_not_entries(self) -> None:
        index = self.make_tree()

        self.assertEqual(changelog_md.read_toctree(index), ['changelog/9.9.9'])

    def test_a_dedented_line_ends_the_toctree(self) -> None:
        index = self.make_tree(index=INDEX + '\nchangelog/9.9.8 is prose here, not an entry.\n\n.. note::\n\n'
                               '   changelog/9.9.7 is in the body of another directive.\n')

        self.assertEqual(changelog_md.read_toctree(index), ['changelog/9.9.9'])

    def test_explicit_title_form_is_reduced_to_the_docname(self) -> None:
        index = self.make_tree(index=INDEX.replace(
            '   changelog/9.9.9', '   The 9.9.9 release <changelog/9.9.9>'))

        self.assertEqual(changelog_md.read_toctree(index), ['changelog/9.9.9'])

    def test_dotted_version_is_not_mistaken_for_a_file_extension(self) -> None:
        # ``pathlib.Path.with_suffix`` would turn ``changelog/9.9.9`` into
        # ``changelog/9.9.rst``, because a version string ends in what looks like
        # an extension.
        version, entry = changelog_md.newest(self.make_tree())

        self.assertEqual(version, '9.9.9')
        self.assertEqual(entry.name, '9.9.9.rst')

    def test_missing_toctree_is_an_error(self) -> None:
        index = self.make_tree(index='=========\nChangelog\n=========\n')

        with self.assertRaises(ValueError) as caught:
            changelog_md.read_toctree(index)
        self.assertEqual(str(caught.exception), f'no toctree directive in {index}')

    def test_empty_toctree_is_an_error(self) -> None:
        index = self.make_tree(index='.. toctree::\n   :maxdepth: 1\n')

        with self.assertRaises(ValueError):
            changelog_md.read_toctree(index)

    def test_toctree_head_naming_a_missing_file_is_an_error(self) -> None:
        index = self.make_tree(index=INDEX.replace('9.9.9', '9.9.8'))

        with self.assertRaises(FileNotFoundError):
            changelog_md.newest(index)


class ExtlinksRoleTests(ChangelogTreeMixin, unittest.TestCase):
    """Rule 2's ``extlinks`` half: the ``EXTLINKS`` table, pinned to ``docs/source/conf.py``."""

    def body(self, line: str) -> str:
        return self.convert(ENTRY + f'\n{line}\n')

    def test_each_configured_role_becomes_a_link(self) -> None:
        gh = 'https://github.com/JarryShaw/PyPCAPKit'
        cases = {
            ':issue:`29`': f'[#29]({gh}/issues/29)',
            ':pr:`30`': f'[#30]({gh}/pull/30)',
            ':discussion:`31`': f'[#31]({gh}/discussions/31)',
            ':wikipedia:`Ethernet`': '[Ethernet](https://en.wikipedia.org/wiki/Ethernet)',
            ':iana:`protocols`': '[protocols](https://www.iana.org/assignments/protocols)',
        }
        for role, expected in cases.items():
            with self.subTest(role=role):
                markdown = self.body(f'See {role} here.')
                self.assertIn(f'See {expected} here.', markdown)
                self.assertEqual(changelog_md.residual(markdown), [])

    def test_an_explicit_title_is_the_text_and_the_bracket_the_target(self) -> None:
        markdown = self.body('See :issue:`the parsing bug <591>` now.')

        self.assertIn(
            'See [the parsing bug](https://github.com/JarryShaw/PyPCAPKit/issues/591) now.',
            markdown)

    def test_a_slug_argument_is_carried_into_text_and_target(self) -> None:
        markdown = self.body(
            ':iana:`arp-parameters/arp-parameters.xhtml` and :wikipedia:`Ethernet_frame`')

        self.assertIn('[arp-parameters/arp-parameters.xhtml]'
                      '(https://www.iana.org/assignments/arp-parameters/arp-parameters.xhtml)',
                      markdown)
        self.assertIn('[Ethernet_frame](https://en.wikipedia.org/wiki/Ethernet_frame)', markdown)

    def test_a_slug_with_an_explicit_title(self) -> None:
        markdown = self.body(':iana:`ARP parameters <arp-parameters/arp-parameters.xhtml>`')

        self.assertIn('[ARP parameters](https://www.iana.org/assignments/'
                      'arp-parameters/arp-parameters.xhtml)', markdown)

    def test_a_role_inside_a_wrapped_bullet_is_converted_in_place(self) -> None:
        markdown = self.convert(ENTRY.replace('continuation line.', 'see :pr:`30`.'))

        self.assertIn('see [#30](https://github.com/JarryShaw/PyPCAPKit/pull/30).', markdown)

    def test_the_conf_py_reader_parses_without_executing(self) -> None:
        conf = pathlib.Path(tempfile.mkdtemp()) / 'conf.py'
        self.addCleanup(shutil.rmtree, conf.parent, True)
        conf.write_text(
            "raise SystemExit('executed')\n"
            "extlinks = {'bug': ('https://example.org/b/%s', 'bug %s'),"
            " 'raw': ('https://example.org/r/%s', None)}\n", encoding='utf-8')

        table = changelog_md.read_extlinks(conf)

        self.assertEqual(set(table), {'bug', 'raw'})
        self.assertEqual(changelog_md.extlink('bug', '7', table), '[bug 7](https://example.org/b/7)')
        # no caption template: Sphinx titles the link with its own URL.
        self.assertEqual(changelog_md.extlink('raw', '7', table),
                         '[https://example.org/r/7](https://example.org/r/7)')

    def test_the_conf_py_reader_finds_a_table_assigned_with_other_names(self) -> None:
        conf = pathlib.Path(tempfile.mkdtemp()) / 'conf.py'
        self.addCleanup(shutil.rmtree, conf.parent, True)
        conf.write_text("extlinks = links = {'bug': ('https://example.org/b/%s', 'bug %s')}\n", encoding='utf-8')

        self.assertEqual(changelog_md.read_extlinks(conf), {'bug': ('https://example.org/b/%s', 'bug %s')})

    def test_the_constant_has_not_drifted_from_conf_py(self) -> None:
        self.assertEqual(changelog_md.CONF, ROOT / 'docs' / 'source' / 'conf.py')
        if not changelog_md.CONF.is_file():
            self.skipTest(f'{changelog_md.CONF} is absent (docs/ is pruned from a source tarball)')

        self.assertEqual(changelog_md.EXTLINKS, changelog_md.read_extlinks())

    def test_conversion_does_not_need_conf_py(self) -> None:
        # A source distribution carries the entries and this script but not
        # ``docs/source/conf.py``; conversion must not go looking for it.
        missing = pathlib.Path('/nonexistent/conf.py')
        with mock.patch.object(changelog_md, 'CONF', missing):
            markdown = self.body('See :issue:`29`.')

        self.assertIn('[#29](https://github.com/JarryShaw/PyPCAPKit/issues/29)', markdown)
        self.assertEqual(changelog_md.residual(markdown), [])

    def test_markdown_metacharacters_are_escaped_in_text_and_target(self) -> None:
        # A deliberate deviation from Sphinx, which emits HTML and needs none of
        # this: an unescaped ``]`` ends the link text early, and a space or ``)``
        # ends the destination early, so the link would silently break.
        markdown = self.body(':wikipedia:`a [b] <Foo_(bar) baz>`')

        self.assertIn(r'[a \[b\]](https://en.wikipedia.org/wiki/Foo_%28bar%29%20baz)', markdown)

    def test_an_unknown_role_is_still_fatal(self) -> None:
        # The guard refuses a role it does not know: the ``:ref:`` half is left
        # unconverted and raises, and the ``:issue:`` half converts, so only
        # ``:ref:`` is named in the error.
        index = self.make_tree(
            entry=ENTRY + '\nSee :issue:`29` and :ref:`changelog` for more.\n')

        with self.assertRaises(changelog_md.ResidualMarkupError) as error:
            changelog_md.render(index)

        self.assertIn('role', str(error.exception))
        self.assertIn(':ref:', str(error.exception))
        self.assertNotIn(':issue:', str(error.exception))


class PythonRoleTests(ChangelogTreeMixin, unittest.TestCase):
    """Rule 2's Python-domain half: ``:class:``, ``:meth:`` and the rest become code spans.

    #1941: the 1.5.0 entry links its names to the API, so each Python-domain role
    has to reach the Markdown as the name Sphinx displays -- not as raw role text,
    which the guard refuses, and not as the link target when the two differ.

    """

    def body(self, line: str) -> str:
        return self.convert(ENTRY + f'\n{line}\n')

    def test_each_role_becomes_a_code_span_of_its_name(self) -> None:
        cases = {
            ':class:`pcapkit.foundation.extraction.Extractor`':
                '`pcapkit.foundation.extraction.Extractor`',
            ':exc:`pcapkit.utilities.exceptions.ProtocolError`':
                '`pcapkit.utilities.exceptions.ProtocolError`',
            ':attr:`pcapkit.foundation.extraction.Extractor.engine`':
                '`pcapkit.foundation.extraction.Extractor.engine`',
            ':data:`pcapkit.interface.core.PCAPKit`': '`pcapkit.interface.core.PCAPKit`',
            ':mod:`pcapkit.const`': '`pcapkit.const`',
            ':meth:`pcapkit.foundation.extraction.Extractor.run`':
                '`pcapkit.foundation.extraction.Extractor.run()`',
            ':func:`pcapkit.interface.extract`': '`pcapkit.interface.extract()`',
        }
        # One assertion over every role rather than a ``subTest`` per role: under
        # this repository's pytest a failing subtest leaves its parent ``PASSED``.
        markdown = self.body('\n\n'.join(f'See {role} here.' for role in cases))
        missing = [role for role, expected in cases.items()
                   if f'See {expected} here.' not in markdown]

        self.assertEqual(missing, [])
        self.assertEqual(changelog_md.residual(markdown), [])

    def test_a_tilde_keeps_only_the_last_component(self) -> None:
        markdown = self.body(':class:`~pcapkit.foundation.extraction.Extractor` and '
                             ':meth:`~pcapkit.foundation.extraction.Extractor.run`.')

        self.assertIn('`Extractor` and `run()`.', markdown)
        self.assertNotIn('pcapkit.foundation', markdown)

    def test_a_leading_dot_is_dropped_from_the_name(self) -> None:
        markdown = self.body(':exc:`.ProtocolError`, :meth:`.Extractor.run` and '
                             ':class:`~.Extractor`.')

        self.assertIn('`ProtocolError`, `Extractor.run()` and `Extractor`.', markdown)

    def test_an_explicit_title_is_shown_as_written(self) -> None:
        markdown = self.body(':meth:`AppType.get <pcapkit.const.reg.apptype.apptype.AppType.get>`'
                             ' and :class:`TCP() <pcapkit.protocols.transport.tcp.protocol.TCP>`.')

        self.assertIn('`AppType.get` and `TCP()`.', markdown)
        self.assertNotIn('<pcapkit', markdown)

    def test_a_callable_already_ending_in_parentheses_gains_no_more(self) -> None:
        markdown = self.body(':meth:`.Extractor.run()` and :func:`!print`.')

        self.assertIn('`Extractor.run()` and `print()`.', markdown)
        self.assertNotIn('()()', markdown)

    def test_a_suppressed_link_keeps_the_rest_as_written(self) -> None:
        # Sphinx does no tilde or dot processing behind a ``!``.
        markdown = self.body(':class:`!~pcapkit.Extractor`.')

        self.assertIn('`~pcapkit.Extractor`.', markdown)

    def test_the_domain_prefixed_spelling_is_converted_too(self) -> None:
        markdown = self.body(':py:class:`~pcapkit.foundation.extraction.Extractor`.')

        self.assertIn('`Extractor`.', markdown)
        self.assertNotIn(':py:', markdown)

    def test_a_role_entry_renders_without_residual_markup(self) -> None:
        index = self.make_tree(
            entry=ENTRY + '\n* raises :exc:`~pcapkit.utilities.exceptions.ProtocolError`\n'
                          '  from :meth:`.Extractor.run`.\n')

        rendered = changelog_md.render(index)

        self.assertIn('- raises `ProtocolError` from `Extractor.run()`.', rendered)
        self.assertNotIn(':exc:', rendered)
        self.assertNotIn(':meth:', rendered)


class ResidualMarkupTests(ChangelogTreeMixin, unittest.TestCase):
    """The guard against the regexes quietly copying through what they cannot convert."""

    def test_an_unconvertible_directive_is_fatal(self) -> None:
        index = self.make_tree(entry=ENTRY + '\n.. note::\n\n   Not in the subset.\n')

        with self.assertRaises(changelog_md.ResidualMarkupError) as error:
            changelog_md.render(index)

        self.assertIn('directive', str(error.exception))

    def test_an_unconverted_role_is_fatal(self) -> None:
        index = self.make_tree(entry=ENTRY + '\nSee :ref:`changelog` for more.\n')

        with self.assertRaises(changelog_md.ResidualMarkupError) as error:
            changelog_md.render(index)

        self.assertIn('role', str(error.exception))

    def _reject(self, tail: str, expected: str) -> str:
        """Assert an entry ending in *tail* is refused, naming *expected*."""
        index = self.make_tree(entry=ENTRY + tail)

        with self.assertRaises(changelog_md.ResidualMarkupError) as error:
            changelog_md.render(index)

        message = str(error.exception)
        self.assertIn(expected, message)
        return message

    def test_an_inline_hyperlink_reference_is_fatal(self) -> None:
        # The worst of these: GFM renders ```text <url>`_`` as broken inline
        # code followed by a stray underscore, so the link target vanishes
        # silently rather than merely looking wrong.
        self._reject('\nSee `the RFC index <https://www.rfc-editor.org/>`_ for more.\n',
                     'hyperlink reference')

    def test_an_anonymous_hyperlink_reference_is_fatal(self) -> None:
        self._reject('\nSee `the RFC index <https://www.rfc-editor.org/>`__ for more.\n',
                     'hyperlink reference')

    def test_a_substitution_reference_is_fatal(self) -> None:
        self._reject('\nShipped in |version| of the library.\n', 'substitution')

    def test_a_field_list_is_fatal(self) -> None:
        self._reject('\n:Author: Jarry Shaw\n:Version: 9.9.9\n', 'field list')

    def test_a_line_block_is_fatal(self) -> None:
        # Rule 6 joins these into ``| One line | Another line``, which GFM can
        # read as a table row.
        self._reject('\n| One line\n| Another line\n', 'line block')

    def test_a_grid_table_is_fatal(self) -> None:
        self._reject(
            '\n'
            '+----------+----------+\n'
            '| Column A | Column B |\n'
            '+==========+==========+\n'
            '| a        | b        |\n'
            '+----------+----------+\n',
            'grid table',
        )

    def test_a_simple_table_is_fatal(self) -> None:
        self._reject(
            '\n'
            '========  ========\n'
            'Column A  Column B\n'
            '========  ========\n'
            'a         b\n'
            '========  ========\n',
            'simple table',
        )

    def test_an_unconverted_bullet_is_fatal(self) -> 'None':
        self._reject('\n*\tA tabbed bullet.\n', 'unconverted bullet')

    def test_a_setext_underline_left_on_its_own_line_is_fatal(self) -> 'None':
        for line in ('=' * 8, '~' * 8):
            with self.subTest(line=line[0]):
                self._reject(f'\nSome prose.\n\n{line}\n\nMore prose.\n', 'leftover setext underline')

    def test_a_sub_heading_underline_joined_into_the_prose_is_fatal(self) -> None:
        # ``^``, not ``-``: an underline rule 1 does not convert is joined onto its
        # heading text by rule 6 and would vanish into a paragraph, which is what this
        # rejects. The by-module changelog makes ``-`` and ``~`` real heading levels
        # that rule 1 converts, so a ``-`` sub-heading converts cleanly and would leave
        # ``_reject``, built on ``assertRaises(ResidualMarkupError)``, with nothing to
        # raise. ``^`` is outside rule 1's level map while remaining in
        # ``_RESIDUAL``'s alternation, so it exercises the guard on a character the
        # converter genuinely does not handle.
        self._reject('\nA sub heading\n^^^^^^^^^^^^^\n\nSome prose.\n',
                     'setext underline joined')

    def test_dash_and_tilde_sub_headings_become_atx_headings(self) -> None:
        # The other half: ``-`` and ``~`` *convert* rather than being rejected, one
        # ATX level deeper each, so that the by-module sections and their
        # Added/Changed/Fixed subsections survive into ``CHANGELOG.md``. Against a
        # converter that handles ``=`` alone this does not reach the assertions at
        # all -- ``render()`` raises ``ResidualMarkupError`` on the joined
        # ``A module --------`` first, which is what makes this a real check
        # rather than a restatement of whatever the converter emits.
        index = self.make_tree(
            entry=ENTRY + '\nA module\n--------\n\nAdded\n~~~~~\n\nSome prose.\n')

        rendered = changelog_md.render(index)

        self.assertIn('### A module', rendered)
        self.assertIn('#### Added', rendered)
        self.assertNotIn('A module --------', rendered)
        self.assertNotIn('Added ~~~~~', rendered)

    def test_an_over_long_sub_heading_underline_is_fatal(self) -> None:
        # ``_RESIDUAL``'s comment claims ``=``, ``-`` and ``~`` all need to stay in
        # its alternation, because rule 1 fires only on an *exact* length match while
        # reStructuredText merely requires the underline to be no shorter. The test
        # below pins ``=``; this pins the other two, so no part of that claim rides on
        # the comment alone.
        for underline in ('-' * 18, '~' * 18):
            with self.subTest(underline=underline[0]):
                self._reject(f'\nA sub heading\n{underline}\n\nSome prose.\n',
                             'setext underline joined')

    def test_an_over_long_equals_underline_is_fatal(self) -> None:
        # Rule 1 fires only when the underline is exactly as long as the title,
        # but reStructuredText merely requires it to be no shorter -- so an
        # over-long one falls past rule 1 and is joined like any other underline.
        self._reject('\nA sub heading\n==================\n\nSome prose.\n',
                     'setext underline joined')

    def test_a_definition_list_is_fatal(self) -> None:
        # docutils reads a line indented under a paragraph's line as a definition, which no rule converts.
        self._reject('\nA term\n  its definition.\n', 'definition list')
        self._reject('\n.. [2] A note.\n\n   A term\n     its definition.\n', 'definition list')

    def test_an_indented_block_is_fatal(self) -> None:
        # docutils reads a block indented other than to a bullet's text or a footnote's body as a block
        # quote or a definition list, which no rule converts.
        cases = {
            'an indented paragraph': '\nA paragraph.\n\n  An indented one.\n',
            'an indented bullet under a paragraph': '\nA paragraph.\n\n  * An indented bullet.\n',
            "a paragraph deeper than a bullet's text": '\n* A bullet.\n\n    A deeper paragraph.\n',
            "a paragraph deeper than a footnote's body": '\n.. [2] A note\n   wraps.\n\n     A deeper paragraph.\n',
            'four columns under [^a]:, since only a digit label is a footnote': '\n[^a]: A note.\n\n    later\n',
            "a paragraph shallower than a footnote's first indented line":
                '\n.. [2] A note.\n\n       Later.\n\n   Shallower.\n',
            "a footnote's wrapped line deeper than its later paragraph":
                '\n.. [2] A note\n       wraps.\n\n   Later.\n',
        }
        for name, tail in cases.items():
            with self.subTest(name):
                self._reject(tail, 'block quote')

    def test_an_indented_continuation_of_a_bullet_or_a_footnote_is_not_a_leftover(self) -> None:
        cases = {
            'a wrapped bullet': '* A bullet\n  wraps onto here.\n',
            'a wrapped footnote': '.. [1] A note\n   wraps onto here.\n',
            "a footnote's later paragraph": '.. [1] A note.\n\n   More of it.\n',
            'a flush paragraph': 'A paragraph\nwraps onto here.\n',
        }
        found = {name: changelog_md.residual(self.convert(entry)) for name, entry in cases.items()}

        self.assertEqual(found, dict.fromkeys(cases, []))

    def test_the_generated_files_own_trailer_is_not_a_leftover(self) -> None:
        # The trailer's ``---`` sits alone on its line, and the joined-underline
        # pattern requires text before the run, so the guard cannot fire on the
        # file it is protecting. Checked on the whole rendered output, trailer
        # included, rather than on the body render() already checks.
        self.assertEqual(changelog_md.residual(changelog_md.render(self.make_tree())), [])

    def test_markup_quoted_inside_a_code_span_is_not_a_leftover(self) -> None:
        # The real 1.5.0 entry says ``a Sphinx-only ``:mod:`` role``, which
        # converts to the code span ```:mod:```. That is prose about a role, not a
        # role that escaped rule 2, and it must not trip the guard.
        markdown = self.convert(
            ENTRY + '\nPyPI rejected a Sphinx-only ``:mod:`` role in ``README.rst``.\n')

        self.assertEqual(changelog_md.residual(markdown), [])

    def test_an_rfc_role_with_an_anchor_is_not_a_leftover(self) -> None:
        # The gate-level half of #592: rule 2 covers the ``:rfc:`` role, so an entry
        # citing a section of an RFC must pass rather than be refused as markup the
        # rules do not cover.
        markdown = self.convert(ENTRY.replace(':rfc:`4303`', ':rfc:`4303#section-2.1`'))

        self.assertEqual(changelog_md.residual(markdown), [])

    def test_the_real_entries_are_all_within_the_subset(self) -> None:
        directory = changelog_md.INDEX.parent / 'changelog'
        if not directory.is_dir():
            self.skipTest(f'{directory} is absent (docs/ is pruned from a source tarball)')

        for entry in sorted(directory.glob('*.rst')):
            with self.subTest(entry=entry.name):
                self.assertEqual(
                    changelog_md.residual(changelog_md.convert(
                        entry.read_text(encoding='utf-8'))),
                    [],
                )


class ComplaintLocationTests(ChangelogTreeMixin, unittest.TestCase):
    """Where the guard says a leftover construct is -- #588.

    The guard blocks merges, so its message is the whole of the author's
    experience of it. These do not check the wording; they check that a cited line
    read back out of the entry holds the construct it was cited for, which a
    number counted against the converted body cannot do.

    No ``subTest`` here on purpose: under this repository's pytest a failing
    subtest gets a ``SUBFAILED`` line of its own while its parent's line still
    reads ``PASSED``.

    """

    def complaints(self, entry: str) -> list[str]:
        """Render *entry*, which must be refused, and return the cited complaints."""
        index = self.make_tree(entry=entry)

        with self.assertRaises(changelog_md.ResidualMarkupError) as error:
            changelog_md.render(index)

        return [line.strip() for line in str(error.exception).split('\n')
                if line.strip().startswith('line ')]

    def cited(self, complaints: list[str]) -> list[int]:
        """The line numbers *complaints* point at."""
        numbers = []
        for complaint in complaints:
            found = re.match(r'line (\d+):', complaint)
            self.assertIsNotNone(found, f'{complaint!r} cites no line')
            assert found is not None
            numbers.append(int(found.group(1)))
        return numbers

    def test_a_block_quote_cites_its_own_line(self) -> None:
        entry = ENTRY + '\nA paragraph.\n\n  Quoted.\n\nMore prose.\n'

        number, = self.cited(self.complaints(entry))

        self.assertEqual(entry.split('\n')[number - 1], '  Quoted.')

    def test_a_cited_line_holds_the_construct_it_was_cited_for(self) -> None:
        entry = padded_entry('and then :term:`sys.modules` at the very end.')

        number, = self.cited(self.complaints(entry))

        self.assertIn(':term:`sys.modules`', entry.split('\n')[number - 1],
                      f'line {number} of the entry does not hold the cited construct')

    def test_a_cited_line_can_lie_past_the_end_of_the_converted_body(self) -> None:
        # The bound that makes body-counted line numbers provably wrong: counted in
        # the body, they could never reach a construct written below it.
        entry = padded_entry('and then :term:`sys.modules` at the very end.')
        body = changelog_md.convert(entry)

        number, = self.cited(self.complaints(entry))

        self.assertGreater(
            number, len(body.split('\n')),
            'the cited line is inside the converted body, so it is a body line '
            'number rather than a line of the entry the message names',
        )
        self.assertLessEqual(number, len(entry.split('\n')))

    def test_constructs_joined_onto_one_line_keep_their_own_lines(self) -> None:
        entry = padded_entry(
            'first :term:`sys.modules`,',
            'then :envvar:`importlib.import_module`,',
            'and last :ref:`dict`.',
        )
        joined = [line for line in changelog_md.convert(entry).split('\n')
                  if ':term:' in line]
        self.assertEqual(len(joined), 1, 'the three roles were meant to be joined')
        self.assertIn(':ref:', joined[0], 'the three roles were meant to be joined')

        numbers = self.cited(self.complaints(entry))

        self.assertEqual(len(set(numbers)), 3,
                         f'three constructs on three source lines cited {numbers}')
        for number, role in zip(numbers, (':term:', ':envvar:', ':ref:')):
            self.assertIn(role, entry.split('\n')[number - 1],
                          f'line {number} does not hold {role}')

    def test_a_construct_opening_a_paragraph_cites_its_own_line(self) -> None:
        # Its offset is the start of its own line, not past the end of the one before.
        entry = ENTRY + '\n:term:`sys.modules` opens a paragraph.\n'

        number, = self.cited(self.complaints(entry))

        self.assertEqual(entry.split('\n')[number - 1], ':term:`sys.modules` opens a paragraph.')

    def test_complaints_arrive_in_the_entrys_order(self) -> None:
        # Separate paragraphs, so the two are on different lines in either frame.
        # What changes is the order: the patterns are listed with the hyperlink
        # before the substitution, and a reader walks the file, not the pattern list.
        entry = ENTRY + (
            '\nA |substitution| reference.\n'
            '\nA `link <https://example.invalid/>`_ reference.\n'
        )

        numbers = self.cited(self.complaints(entry))

        self.assertEqual(len(numbers), 2, 'expected one substitution and one link')
        self.assertEqual(numbers, sorted(numbers), 'complaints are out of order')
        self.assertIn('|substitution|', entry.split('\n')[numbers[0] - 1])
        self.assertIn('`link <https://example.invalid/>`_', entry.split('\n')[numbers[1] - 1])

    def test_complaints_follow_the_line_numbers_not_their_text(self) -> None:
        complaints = changelog_md.residual('A |sub| here.\n' + '\n' * 8 + 'A `link <https://example.invalid/>`_.\n')
        self.assertEqual([complaint.split(':')[0] for complaint in complaints],
                         ['converted line 1', 'converted line 10'])

    def test_an_unreached_double_backtick_literal_is_located_too(self) -> None:
        # Rule 3's ``[^`]+`` cannot cross a backtick, so a literal holding one is
        # copied through and only the guard catches it.
        entry = padded_entry('an ``a`b`` literal rule 3 cannot reach.')

        complaints = self.complaints(entry)
        number, = self.cited(complaints)

        self.assertIn('`` literal', complaints[0])
        self.assertIn('``a`b``', entry.split('\n')[number - 1])

    def test_two_unreached_literals_are_two_located_complaints(self) -> None:
        # One complaint per literal rather than per output line: rule 6 joins these
        # two source lines into one, and "one of these is wrong" is not a location.
        #
        # Two lines rather than one because rule 3 pairs the nearest backticks it
        # can: given two unconvertible literals side by side on a single line, it
        # bridges the closing pair of the first to the opening pair of the second.
        # It runs before rule 6 joins, so separate source lines are out of its reach.
        entry = padded_entry('an ``a`b`` literal,', 'and a ``c`d`` literal.')

        complaints = self.complaints(entry)
        numbers = self.cited(complaints)

        self.assertEqual(len(complaints), 2, complaints)
        self.assertEqual(len(set(numbers)), 2, numbers)
        self.assertIn('``a`b``', entry.split('\n')[numbers[0] - 1])
        self.assertIn('``c`d``', entry.split('\n')[numbers[1] - 1])

    def test_residual_without_a_source_map_says_which_frame_it_counted(self) -> None:
        # ``residual`` is callable on a bare string, and then there is nothing to map
        # through. It has to admit that rather than pass a body line number off as a
        # line of an entry -- which is precisely what #588 was.
        markdown = changelog_md.convert(ENTRY + '\nSee :ref:`changelog` for more.\n')

        unmapped = changelog_md.residual(markdown)
        mapped = changelog_md.residual(
            *changelog_md.convert_traced(ENTRY + '\nSee :ref:`changelog` for more.\n'))

        self.assertEqual(len(unmapped), 1)
        self.assertTrue(unmapped[0].startswith('converted line '), unmapped[0])
        found = re.match(r'converted line (\d+):', unmapped[0])
        assert found is not None
        self.assertIn(':ref:`changelog`', markdown.split('\n')[int(found.group(1)) - 1])
        self.assertEqual(len(mapped), 1)
        self.assertTrue(mapped[0].startswith('line '), mapped[0])

    def test_the_real_entries_map_every_offset_to_a_line_they_have(self) -> None:
        directory = changelog_md.INDEX.parent / 'changelog'
        if not directory.is_dir():
            self.skipTest(f'{directory} is absent (docs/ is pruned from a source tarball)')

        for entry in sorted(directory.glob('*.rst')):
            text = entry.read_text(encoding='utf-8')
            body, sources = changelog_md.convert_traced(text)
            count = len(text.split('\n'))

            offsets = [offset for offset, _ in sources]
            self.assertEqual(offsets, sorted(offsets), f'{entry.name}: map is unordered')
            self.assertTrue(sources, f'{entry.name}: no map at all')
            for offset, line in sources:
                self.assertTrue(
                    0 <= offset < len(body) and 1 <= line <= count,
                    f'{entry.name}: ({offset}, {line}) is outside a {len(body)}-character '
                    f'body of a {count}-line entry',
                )


class CheckModeTests(ChangelogTreeMixin, unittest.TestCase):
    """``--check`` is what a CI gate calls, so it has to fail when it should."""

    def _run(self, *argv: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = changelog_md.main(list(argv))
        return status, out.getvalue(), err.getvalue()

    def test_check_passes_when_the_file_is_in_step(self) -> None:
        index = self.make_tree()
        output = index.parent / 'CHANGELOG.md'
        output.write_text(changelog_md.render(index), encoding='utf-8')

        status, stdout, _ = self._run('--check', '--index', str(index),
                                     '--output', str(output))

        self.assertEqual(status, 0)
        self.assertIn('in step', stdout)

    def test_check_fails_on_a_one_character_edit(self) -> None:
        index = self.make_tree()
        output = index.parent / 'CHANGELOG.md'
        generated = changelog_md.render(index)
        output.write_text(generated.replace('ESP parsing', 'ESP parsinG', 1), encoding='utf-8')

        status, _, stderr = self._run('--check', '--index', str(index),
                                     '--output', str(output))

        self.assertEqual(status, 1)
        self.assertIn('drifted', stderr)
        self.assertIn('---', stderr)  # a unified diff, so the reviewer sees what moved

    def test_check_fails_when_only_the_final_newline_differs(self) -> None:
        index = self.make_tree()
        output = index.parent / 'CHANGELOG.md'
        want = changelog_md.render(index)
        for why, have in (('lost', want[:-1]), ('doubled', want + '\n')):
            with self.subTest(newline=why):
                output.write_bytes(have.encode('utf-8'))

                status, _, stderr = self._run('--check', '--index', str(index),
                                             '--output', str(output))

                self.assertEqual(status, 1)
                self.assertIn('drifted', stderr)

    def test_check_fails_when_the_file_is_missing(self) -> None:
        index = self.make_tree()

        status, _, stderr = self._run('--check', '--index', str(index),
                                     '--output', str(index.parent / 'CHANGELOG.md'))

        self.assertEqual(status, 1)
        self.assertIn('drifted', stderr)

    def test_writing_then_checking_round_trips(self) -> None:
        index = self.make_tree()
        output = index.parent / 'CHANGELOG.md'

        write_status, _, _ = self._run('--index', str(index), '--output', str(output))
        check_status, _, _ = self._run('--check', '--index', str(index),
                                      '--output', str(output))

        self.assertEqual((write_status, check_status), (0, 0))

    def test_generated_file_carries_the_trailer(self) -> None:
        markdown = changelog_md.render(self.make_tree())

        self.assertIn(changelog_md.DOCS_URL, markdown)
        self.assertTrue(markdown.endswith('\n'))


class RepositoryStateTests(unittest.TestCase):
    """Checks against the repository rather than a fixture."""

    def test_docs_url_matches_the_pyproject_changelog_url(self) -> None:
        # ``MANIFEST.in`` prunes ``docs/``, so the trailer's link is the only route
        # from the shipped changelog to the rest of the history. If the two drift,
        # the sdist points at a page that may not exist.
        if tomllib is None:  # pragma: no cover
            self.skipTest('tomllib needs Python 3.11')
        pyproject = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))
        declared = pyproject.get('project', {}).get('urls', {}).get('changelog')

        self.assertIsNotNone(declared, 'pyproject.toml declares no [project.urls].changelog')
        assert declared is not None
        self.assertEqual(changelog_md.DOCS_URL, declared)

    def test_committed_changelog_is_in_step_with_the_newest_entry(self) -> None:
        if not changelog_md.INDEX.is_file():
            self.skipTest(f'{changelog_md.INDEX} is absent')
        if not changelog_md.OUTPUT.is_file():
            self.skipTest(f'{changelog_md.OUTPUT} is absent')

        self.assertEqual(
            changelog_md.OUTPUT.read_text(encoding='utf-8'),
            changelog_md.render(),
            'CHANGELOG.md is stale; regenerate it with util/changelog_md.py',
        )

    def test_index_summary_bullets_track_each_pages_own_heading(self) -> None:
        # #909's summary list duplicates each page's version and release date
        # by hand -- nothing else would catch 1.5.0's bullet still reading
        # "(unreleased)" once its own page picks up a real date, or a new
        # page landing with no bullet at all.
        if not changelog_md.INDEX.is_file():
            self.skipTest(f'{changelog_md.INDEX} is absent')

        toctree = changelog_md.read_toctree(changelog_md.INDEX)
        versions = [entry.rsplit('/', 1)[-1] for entry in toctree]

        index_text = changelog_md.INDEX.read_text(encoding='utf-8')
        bullets = re.findall(r'(?m)^\* \*\*([^*]+)\*\* \(([^)]+)\)', index_text)

        self.assertEqual(
            versions, [version for version, _ in bullets],
            'the index summary bullets are missing an entry, carry an extra '
            'one, or are not in the toctree order',
        )

        for entry, (version, stated) in zip(toctree, bullets):
            page = changelog_md.INDEX.parent / f'{entry}.rst'
            heading = page.read_text(encoding='utf-8').split('\n', 1)[0]
            _, _, released = heading.partition(' -- ')
            self.assertEqual(
                stated, released,
                f'the index bullet for {version} says {stated!r}, but {page} '
                f'itself says {released!r}',
            )


if __name__ == '__main__':
    unittest.main()
