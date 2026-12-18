# -*- coding: utf-8 -*-
"""#3892, #3901: every version directive names a final or post release.

A ``versionadded``, ``versionchanged``, ``versionremoved`` or ``deprecated`` directive, or its
hyphenated alias, in a :mod:`pcapkit` module or on a page under :file:`docs/source/` names a
release pip installs without being asked for a pre-release: a final release or a post-release,
never an alpha, beta, release candidate or development release.

A directive is read where reST runs one, as JarryShaw/DictDumper@c2cc2cf and
JarryShaw/DictDumper@ce4a8d5 read it: opening its line past any indent, so not in an inline
literal, and not in a literal block's body, after a paragraph ending ``::`` or a ``code-block``,
``code`` or ``sourcecode`` directive. One indented in another directive, a docstring or a ``#:``
doc-comment is read. Its ``::`` follows at most one space and precedes a space or the line's end,
as docutils' directive pattern has it, once tabs expand to every 8 columns: from the source line's
start, or for a ``#:`` doc-comment from its text's, as Sphinx expands each.

"""

from __future__ import annotations

import pathlib
import re
import tempfile
import unittest

from packaging.version import InvalidVersion, Version

#: Test tier (#1958): reads the repository's text.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]
#: Where the directives are written: the package's modules and the documentation's pages.
SOURCES = ((ROOT / 'pcapkit', '*.py'), (ROOT / 'docs' / 'source', '*.rst'))

#: A version directive opening its line, capturing its name and the version it names; reST
#: matches a directive's name in any case, takes spaces after the ``..``, at most one before the
#: ``::`` and a space or the line's end after it, Sphinx runs each under a hyphenated alias too,
#: ``version-deprecated`` for ``deprecated``, and an empty version is captured to be refused.
DIRECTIVE = re.compile(r'^\s*\.\.\s+(?P<name>version(?:added|changed|removed)|deprecated'
                       r'|version-(?:added|changed|deprecated|removed))[ ]?::(?:[ ]+|$)(?P<version>\S*)',
                       re.IGNORECASE)
#: A directive whose body is a literal block, shown as code rather than run as reST, with at most
#: one space before its ``::``; nothing need follow it, as a line docutils reads as a comment runs
#: no body either.
CODE = re.compile(r'^\s*\.\.\s+(?:code-block|code|sourcecode)[ ]?::', re.IGNORECASE)
#: Explicit markup, such as a directive, which may end in ``::`` without opening a literal block.
MARKUP = re.compile(r'^\s*\.\.\s')
#: A doc-comment's ``#:`` and the space after it, which Sphinx drops from its text.
COMMENT = re.compile(r'^(?P<indent>\s*)#: ?')
#: The columns between tab stops, as docutils, Sphinx's ``prepare_docstring`` and
#: ``inspect.cleandoc`` expand a tab.
TAB_WIDTH = 8


def directives(paths: 'list[pathlib.Path]', root: 'pathlib.Path') -> 'list[tuple[str, str]]':
    """Each version directive in ``paths``, as ``path:line: name`` and the version it names.

    A literal block's body runs to the last line indented past the one opening it, a paragraph
    ending ``::`` or a :data:`CODE` directive, and is skipped. A ``.py`` file's ``#:`` doc-comment
    is read without its marker. Tabs expand to every :data:`TAB_WIDTH` columns, from the line's
    start, or for a doc-comment from its text's.

    """
    found: 'list[tuple[str, str]]' = []
    for path in paths:
        literal: 'int | None' = None  # the indent a literal block's body is past, while one is open
        for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), start=1):
            comment = COMMENT.match(line) if path.suffix == '.py' else None
            if comment is None:
                line = line.expandtabs(TAB_WIDTH)
            else:
                line = comment['indent'].expandtabs(TAB_WIDTH) + line[comment.end():].expandtabs(TAB_WIDTH)
            indent = len(line) - len(line.lstrip())
            if literal is not None and (not line.strip() or indent > literal):
                continue
            literal = None
            match = DIRECTIVE.match(line)
            if match is not None:
                found.append((f'{path.relative_to(root).as_posix()}:{number}: {match["name"]}', match['version']))
            if CODE.match(line) or (line.rstrip().endswith('::') and not MARKUP.match(line)):
                literal = indent
    return found


def is_final_or_post(version: 'str') -> 'bool':
    """Whether ``version`` is a final or post release under :pep:`440`."""
    try:
        return not Version(version).is_prerelease
    except InvalidVersion:
        return False


class ReadingTests(unittest.TestCase):
    """A directive is read where reST runs one, and not where a page shows one as an example."""

    def read(self, name: 'str', *lines: 'str') -> 'list[tuple[str, str]]':
        """The directives :func:`directives` reads in a file called ``name`` holding ``lines``."""
        with tempfile.TemporaryDirectory() as scratch:
            path = pathlib.Path(scratch) / name
            path.write_text('\n'.join(lines) + '\n', encoding='utf-8')
            return directives([path], path.parent)

    def test_a_doc_comment_is_read(self) -> 'None':
        """A module's ``#:`` doc-comment is read without its marker, at any indent and past its first
        line; a plain comment is not, nor a ``#:`` on a page."""
        self.assertEqual(self.read(
            'module.py',
            '#: .. versionadded:: 9.9.9', 'X = 1', '',                                 # 1
            'class A:', '    #: Doc.', '    #:', '    #: .. versionchanged:: 9.9.8',   # 4
            '    y = 2', '# .. deprecated:: 9.9.7',                                    # 8
        ), [('module.py:1: versionadded', '9.9.9'), ('module.py:7: versionchanged', '9.9.8')])
        self.assertEqual(self.read('page.rst', '#: .. versionadded:: 9.9.9'), [])

    def test_a_literal_block_is_not_read(self) -> 'None':
        """A literal block's body after a paragraph ending ``::``, with or without a space before or after
        it, or after a lone ``::``, is skipped to its last line indented past the paragraph, by a space or
        more, blank lines included; a directive past it is read."""
        self.assertEqual(self.read(
            'page.rst',
            'For example::', '', '   .. versionadded:: 1.0.0rc1', '', '   .. deprecated:: 9.9.9', '',  # 1
            'For example: ::', '', '   .. versionchanged:: 9.9.9', '',                                # 7
            '::', '', '   .. versionremoved:: 9.9.9', '',                                             # 11
            'For example:: ', '', '   .. versionadded:: 9.9.9', '',                                   # 15
            'For example::', '', ' .. versionchanged:: 9.9.9', '',                                    # 19
            '.. versionadded:: 9.9.8',                                                                # 23
        ), [('page.rst:23: versionadded', '9.9.8')])
        self.assertEqual(self.read('page.rst', 'Ex::', '', '   Body.', '', 'Text.', '', '   .. versionadded:: 9.9.9'),
                         [('page.rst:7: versionadded', '9.9.9')])

    def test_a_code_block_is_not_read(self) -> 'None':
        """A ``code-block``, ``code`` or ``sourcecode`` directive's body is skipped, its options too."""
        self.assertEqual(self.read(
            'page.rst',
            '.. code-block:: rst', '   :caption: Example', '', '   .. versionadded:: 1.0.0rc1', '',  # 1
            '.. code:: rst', '', '   .. versionchanged:: 9.9.9', '',                                # 6
            '.. sourcecode:: rst', '', '   .. versionremoved:: 9.9.9', '',                          # 10
            '.. versionadded:: 9.9.8',                                                              # 14
        ), [('page.rst:14: versionadded', '9.9.8')])

    def test_a_directive_name_is_matched_in_any_case(self) -> 'None':
        """reST matches a directive's name in any case, so a ``Code-Block``'s body is skipped and a
        ``VersionAdded`` is read."""
        self.assertEqual(self.read('page.rst', '.. Code-Block:: rst', '', '   .. versionadded:: 1.0.0rc1', '',
                                   '.. VersionAdded:: 9.9.9'), [('page.rst:5: VersionAdded', '9.9.9')])

    def test_a_hyphenated_alias_is_read(self) -> 'None':
        """Sphinx runs each directive under a hyphenated alias too, so each is read, in any case and as
        written, and a pre-release one is refused."""
        found = self.read('page.rst', '.. version-added:: 9.9.9', '.. version-changed:: 9.9.8',
                          '.. Version-Deprecated:: 9.9.7', '.. version-removed:: 1.0.0rc1')
        self.assertEqual(found, [('page.rst:1: version-added', '9.9.9'), ('page.rst:2: version-changed', '9.9.8'),
                                 ('page.rst:3: Version-Deprecated', '9.9.7'),
                                 ('page.rst:4: version-removed', '1.0.0rc1')])
        self.assertEqual([where for where, version in found if not is_final_or_post(version)],
                         ['page.rst:4: version-removed'])

    def test_an_inline_literal_is_not_read(self) -> 'None':
        """A directive shown as an inline literal is not read, within a line or opening it."""
        self.assertEqual(self.read('page.rst', 'Write ``.. versionadded:: 1.0.0rc1`` in the docstring.',
                                   '``.. versionchanged:: 1.0.0rc1`` names a release candidate.'), [])

    def test_a_nested_directive_is_read(self) -> 'None':
        """One indented in a note, a list item or a docstring is read, and so is one past a literal
        block nested in it."""
        self.assertEqual(self.read(
            'page.rst',
            '.. note::', '', '   .. versionadded:: 9.9.9', '',                                # 1
            '*  Text.', '', '   .. versionchanged:: 9.9.8', '',                               # 5
            '.. note::', '', '   Example::', '', '      .. deprecated:: 1.0.0rc1', '',        # 9
            '   .. deprecated:: 9.9.7',                                                       # 15
        ), [('page.rst:3: versionadded', '9.9.9'), ('page.rst:7: versionchanged', '9.9.8'),
            ('page.rst:15: deprecated', '9.9.7')])
        self.assertEqual(self.read('module.py', 'class A:', '    """Doc.', '', '    .. versionadded:: 9.9.9',
                                   '    """'), [('module.py:4: versionadded', '9.9.9')])

    def test_one_space_before_the_delimiter_is_read(self) -> 'None':
        """docutils runs a directive with one space before its ``::``, so it is read, named as written."""
        self.assertEqual(self.read('page.rst', '.. versionadded :: 9.9.9', '.. Version-Changed :: 9.9.8'),
                         [('page.rst:1: versionadded', '9.9.9'), ('page.rst:2: Version-Changed', '9.9.8')])

    def test_two_spaces_before_the_delimiter_are_not_read(self) -> 'None':
        """Two spaces before its ``::`` make the line a comment, as docutils reads it; one space does not."""
        self.assertEqual(self.read('page.rst', '.. versionadded  :: 1.0.0rc1', '.. versionchanged :: 9.9.9'),
                         [('page.rst:2: versionchanged', '9.9.9')])

    def test_a_code_block_spaced_before_its_delimiter_is_not_read(self) -> 'None':
        """A ``code-block``, ``code`` or ``sourcecode`` directive with one space before its ``::`` runs, so
        its body is skipped."""
        self.assertEqual(self.read(
            'page.rst',
            '.. code-block :: rst', '', '   .. versionadded:: 1.0.0rc1', '',  # 1
            '.. code :: rst', '', '   .. versionchanged:: 1.0.0rc1', '',       # 5
            '.. sourcecode :: rst', '', '   .. deprecated:: 1.0.0rc1', '',     # 9
            '.. versionremoved:: 9.9.8',                                      # 13
        ), [('page.rst:13: versionremoved', '9.9.8')])

    def test_a_page_tab_landing_one_space_is_read(self) -> 'None':
        """docutils expands a page's tab to the next multiple of 8 columns: one space after ``.. versionadded``."""
        self.assertEqual(self.read('page.rst', '.. versionadded\t:: 9.9.9'), [('page.rst:1: versionadded', '9.9.9')])

    def test_a_page_tab_landing_three_spaces_is_not_read(self) -> 'None':
        """After ``.. deprecated`` a tab expands to three spaces, which make the line a comment."""
        self.assertEqual(self.read('page.rst', '.. deprecated\t:: 1.0.0rc1'), [])

    def test_a_doc_comment_tab_expands_by_its_text_columns(self) -> 'None':
        """Sphinx expands a ``#:`` doc-comment's tab from its text after the marker, not from its source line:
        one space after ``.. versionadded``, and eight after an indented ``.. version-added``."""
        self.assertEqual(self.read('module.py', '#: .. versionadded\t:: 9.9.9', 'X = 1', '',
                                   'class A:', '    #: .. version-added\t:: 1.0.0rc1', '    y = 2'),
                         [('module.py:1: versionadded', '9.9.9')])

    def test_a_doc_comment_tab_landing_three_spaces_is_not_read(self) -> 'None':
        """After ``.. deprecated`` a doc-comment's tab expands to three spaces, which make the line a comment."""
        self.assertEqual(self.read('module.py', '#: .. deprecated\t:: 1.0.0rc1', 'X = 1'), [])

    def test_no_space_after_the_delimiter_is_not_read(self) -> 'None':
        """docutils needs a space or the line's end after the ``::``, so the line is a comment."""
        self.assertEqual(self.read('page.rst', '.. versionadded::9.9.9', '.. versionadded ::9.9.8'), [])

    def test_a_spaced_pre_release_is_refused(self) -> 'None':
        """One space before the ``::`` hides no pre-release from :class:`DirectiveTests`' rule."""
        found = self.read('page.rst', '.. versionadded :: 1.0.0rc1')
        self.assertEqual([where for where, version in found if not is_final_or_post(version)],
                         ['page.rst:1: versionadded'])


class DirectiveTests(unittest.TestCase):
    """Every version directive names a final or post release."""

    def test_every_directive_names_a_final_or_post_release(self) -> 'None':
        paths = sorted(path for directory, pattern in SOURCES for path in directory.rglob(pattern))
        found = directives(paths, ROOT)
        self.assertTrue(found, 'no version directive found, so this guards nothing')
        self.assertEqual([f'{where} {version!r}' for where, version in found if not is_final_or_post(version)], [],
                         'pip skips a pre-release unless asked for one, so a directive names a final or post release')

    def test_each_other_version_is_named(self) -> 'None':
        """A pre-release, a development release, a malformed and an empty version are refused; a final and
        a post release pass, after any whitespace reST allows, and another directive is not read."""
        with tempfile.TemporaryDirectory() as scratch:
            root = pathlib.Path(scratch)
            page = root / 'page.rst'
            page.write_text('\n'.join((
                '.. versionadded:: 1.2.0', '   .. versionchanged:: 1.2.0.post3', '..  deprecated:: 1.3.0',
                '.. versionadded:: 1.2.0b1', '.. versionchanged:: 1.3.0rc1', '.. versionremoved:: 1.3.0.dev2',
                '.. versionadded:: next', '.. deprecated::', '.. note:: 1.0.0b1',
            )), encoding='utf-8')
            found = directives([page], root)
            self.assertEqual(len(found), 8)
            self.assertEqual([(where, version) for where, version in found if not is_final_or_post(version)], [
                ('page.rst:4: versionadded', '1.2.0b1'), ('page.rst:5: versionchanged', '1.3.0rc1'),
                ('page.rst:6: versionremoved', '1.3.0.dev2'), ('page.rst:7: versionadded', 'next'),
                ('page.rst:8: deprecated', ''),
            ])


if __name__ == '__main__':
    unittest.main()
