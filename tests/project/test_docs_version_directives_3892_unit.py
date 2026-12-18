# -*- coding: utf-8 -*-
"""#3892, #3901: every version directive names a final or post release.

A ``versionadded``, ``versionchanged``, ``versionremoved`` or ``deprecated`` directive, or its
hyphenated alias, in a :mod:`pcapkit` module or on a page under :file:`docs/source/` names a
release pip installs without being asked for a pre-release: a final release or a post-release,
never an alpha, beta, release candidate or development release.

A directive is read where reST runs one, as JarryShaw/DictDumper@c2cc2cf,
JarryShaw/DictDumper@ce4a8d5 and JarryShaw/DictDumper@379ae0b read it: opening its line past any
indent, bullet, enumerator or field marker, so not in an inline literal, and not in a literal
block's body, after a paragraph ending ``::`` or a ``code-block``, ``code`` or ``sourcecode``
directive. That body is the lines indented past where its opening line's reST starts, or in a field
past the least indent of the field's lines after its marker, as docutils indents a list item's body
and a field's; after the paragraph it may instead be a quoted literal block, at that indent. One
indented in another directive, a docstring or a ``#:`` doc-comment is read, and so is a ``#:``
doc-comment after an assignment, as Sphinx's ``AfterCommentParser`` reads it. Its ``::`` follows at
most one space and precedes a space or the line's end, as docutils' directive pattern has it, once
tabs expand to every 8 columns: from the source line's start, or for a ``#:`` doc-comment before an
assignment from its text's, as Sphinx expands each; one after an assignment keeps its tabs, as
Sphinx does, so a tab opening its text indents nothing.

"""

from __future__ import annotations

import ast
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

#: A version directive where a line's reST starts (:func:`opening`), capturing its name and the
#: version it names; reST matches a directive's name in any case, takes spaces after the ``..``, at
#: most one before the ``::`` and a space or the line's end after it, Sphinx runs each under a
#: hyphenated alias too, ``version-deprecated`` for ``deprecated``, and an empty version is captured
#: to be refused.
DIRECTIVE = re.compile(r'\.\.[ ]+(?P<name>version(?:added|changed|removed)|deprecated'
                       r'|version-(?:added|changed|deprecated|removed))[ ]?::(?:[ ]+|$)(?P<version>\S*)',
                       re.IGNORECASE)
#: A directive whose body is a literal block, shown as code rather than run as reST, with at most
#: one space before its ``::``; nothing need follow it, as a line docutils reads as a comment runs
#: no body either.
CODE = re.compile(r'\.\.[ ]+(?:code-block|code|sourcecode)[ ]?::', re.IGNORECASE)
#: Explicit markup, such as a directive, which may end in ``::`` without opening a literal block;
#: docutils opens it with ``..`` and spaces or the line's end.
MARKUP = re.compile(r'\.\.(?:[ ]+|$)')
#: A bullet or an enumerator opening a list item, before the item's text, as in docutils'
#: ``Body.patterns``; one may follow another, nesting an item in an item.
ITEM = re.compile(r'(?:[-+*\u2022\u2023\u2043]|\(?(?:[0-9]+|[a-z]|[A-Z]|[ivxlcdm]+|[IVXLCDM]+|#)\)'
                  r'|(?:[0-9]+|[a-z]|[A-Z]|[ivxlcdm]+|[IVXLCDM]+|#)\.)(?: +|$)')
#: A field marker, before its body's first line, as in docutils' ``Body.patterns``.
FIELD = re.compile(r':(?![: ])(?:[^:\\]|\\.|:(?![ `]|$))*(?<! ):(?: +|$)')
#: A character opening a quoted literal block, docutils' ``nonalphanum7bit``.
QUOTE = re.compile(r'[!-/:-@\[-`{-~]')
#: A doc-comment's ``#:`` and the space after it, which Sphinx drops from its text.
COMMENT = re.compile(r'^(?P<indent>\s*)#: ?')
#: What follows an assignment on its last line when that is a doc-comment, capturing the comment and
#: its text as ``sphinx.pycode.parser``'s ``comment_re`` takes it.
AFTER = re.compile(r'[ \t\f]*(?P<comment>#: ?(?P<text>.*))')
#: The columns between tab stops, as docutils, Sphinx's ``prepare_docstring`` and
#: ``inspect.cleandoc`` expand a tab.
TAB_WIDTH = 8


def opening(line: 'str', indent: 'str | None' = None) -> 'tuple[int, int | None]':
    """Where ``line``'s reST starts, past its indent of ``indent`` characters or any whitespace, any
    :data:`ITEM` and a :data:`FIELD`, and where that field marker starts, or :data:`None` for a line
    opening no field."""
    start = len(line) - len(line.lstrip(indent))
    while (item := ITEM.match(line, start)) is not None:
        start = item.end()
    field = FIELD.match(line, start)
    return (start, None) if field is None else (field.end(), start)


def body(lines: 'list[str]', index: 'int', field: 'int') -> 'int':
    """The indent of the body of a field marked at column ``field`` of ``lines[index]``: the least of
    its lines after, those indented past ``field`` up to the first that is not, as docutils'
    ``get_first_known_indented`` takes it, or for none one past ``field``, where none opens."""
    indents: 'list[int]' = []
    for line in lines[index + 1:]:
        if line.strip():
            indent = len(line) - len(line.lstrip())
            if indent <= field:
                break
            indents.append(indent)
    return min(indents, default=field + 1)


def quoted(lines: 'list[str]', index: 'int', indent: 'int') -> 'int':
    """The index past the quoted literal block after ``lines[index]``, a paragraph ending ``::`` whose
    block is past ``indent``, or ``index + 1`` for none: as docutils' ``QuotedLiteralBlock`` reads one,
    its next line that is not blank opens at ``indent`` with a :data:`QUOTE`, and it holds each line
    right after that opening there with the same character."""
    first = next((n for n in range(index + 1, len(lines)) if lines[n].strip()), None)
    if first is None or lines[first][:indent].strip() or not QUOTE.match(lines[first], indent):
        return index + 1
    end = first + 1
    while end < len(lines) and lines[end][:indent + 1] == lines[first][:indent + 1]:
        end += 1
    return end


def after(text: 'str') -> 'dict[int, tuple[int, str]]':
    """Each ``#:`` doc-comment after an assignment in the module ``text``, by its line, as its column
    and text.

    Sphinx's ``AfterCommentParser`` reads the comment right after an assignment's value, on its last
    line, so not one in a string, inside the brackets of a value spanning lines or after another
    statement. Every assignment is read, as every ``#:`` line is, though Sphinx records only a
    module's and a class's variables and an ``__init__``'s ``self`` attributes.

    """
    lines = text.split('\n')
    found: 'dict[int, tuple[int, str]]' = {}
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            line = lines[node.end_lineno - 1]
            # NOTE: ast counts columns in UTF-8 bytes.
            match = AFTER.match(line, len(line.encode('utf-8')[:node.end_col_offset].decode('utf-8')))
            if match is not None:
                found[node.end_lineno] = (match.start('comment'), match['text'])
    return found


def directives(paths: 'list[pathlib.Path]', root: 'pathlib.Path') -> 'list[tuple[str, str]]':
    """Each version directive in ``paths``, as ``path:line: name`` and the version it names.

    A literal block's body, after a paragraph ending ``::`` or a :data:`CODE` directive, runs to the
    last line indented past where that line's reST starts (:func:`opening`), or for a field past its
    :func:`body`, and is skipped, as is a paragraph's :func:`quoted` literal block. A ``.py`` file's
    ``#:`` doc-comment is read without its marker, and one after an assignment (:func:`after`) apart
    from the code before it. Tabs expand to every :data:`TAB_WIDTH` columns, from the line's start,
    or for a doc-comment before an assignment from its text's.

    """
    found: 'list[tuple[str, str]]' = []
    for path in paths:
        text = path.read_text(encoding='utf-8')
        inline = after(text) if path.suffix == '.py' else {}
        lines: 'list[str]' = []
        for number, line in enumerate(text.splitlines(), start=1):
            if number in inline:
                line = line[:inline[number][0]]
            comment = COMMENT.match(line) if path.suffix == '.py' else None
            if comment is None:
                line = line.expandtabs(TAB_WIDTH)
            else:
                line = comment['indent'].expandtabs(TAB_WIDTH) + line[comment.end():].expandtabs(TAB_WIDTH)
            lines.append(line)
        where = path.relative_to(root).as_posix()
        literal: 'int | None' = None  # the indent a literal block's body is past, while one is open
        quote = 0  # the index past a quoted literal block, while one is open
        for number, line in enumerate(lines, start=1):
            if number in inline:
                doc = inline[number][1]
                # NOTE: Sphinx keeps its tabs, and docutils indents by spaces only.
                match = DIRECTIVE.match(doc, opening(doc, ' ')[0])
                if match is not None:
                    found.append((f'{where}:{number}: {match["name"]}', match['version']))
            if number <= quote:
                continue
            indent = len(line) - len(line.lstrip())
            if literal is not None and (not line.strip() or indent > literal):
                continue
            literal = None
            start, field = opening(line)
            match = DIRECTIVE.match(line, start)
            if match is not None:
                found.append((f'{where}:{number}: {match["name"]}', match['version']))
            # NOTE: a field marker's own colons, as in ``:F::``, open no literal block.
            paragraph = line[start:].rstrip().endswith('::') and not MARKUP.match(line, start)
            if paragraph or CODE.match(line, start):
                literal = start if field is None else body(lines, number - 1, field)
            if paragraph and (quote := quoted(lines, number - 1, literal)) > number:
                literal = None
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

    def test_a_doc_comment_after_an_assignment_is_read(self) -> 'None':
        """Sphinx reads a ``#:`` doc-comment after an assignment's value, on its last line, keeping its
        tabs, so it is read and a tab before its ``::`` makes a comment; one in a string, inside a value's
        brackets or after another statement is not."""
        self.assertEqual(self.read(
            'module.py',
            'X = 1  #: .. versionadded:: 1.0.0rc1', "Y = '#: .. versionadded:: 9.9.9'",          # 1
            'Z = (', '    1,  #: .. versionadded:: 9.9.8', ')  #: .. versionchanged:: 1.0.0rc2',  # 3
            'print(1)  #: .. deprecated:: 9.9.7', 'W = 1; print(2)  #: .. deprecated:: 9.9.6',   # 6
            'ABCDEFG = 1  #: .. versionadded\t:: 9.9.5', '', '',                                  # 8
            'class A:', '    """Doc."""', '', '    x: int  #: .. versionremoved:: 1.0.0rc3',      # 11
        ), [('module.py:1: versionadded', '1.0.0rc1'), ('module.py:5: versionchanged', '1.0.0rc2'),
            ('module.py:14: versionremoved', '1.0.0rc3')])

    def test_a_tab_opening_a_doc_comment_after_an_assignment_is_not_read(self) -> 'None':
        """Sphinx keeps that doc-comment's tabs and docutils indents by spaces only, so a tab opening its
        text makes a paragraph; a space there indents the directive, which is read."""
        self.assertEqual(self.read('module.py', 'U = 1  #: \t.. versionadded:: 1.0.0rc1',
                                   'V = 2  #:  .. versionadded:: 1.0.0rc2'),
                         [('module.py:2: versionadded', '1.0.0rc2')])

    def test_a_tab_after_the_dots_of_a_doc_comment_after_an_assignment_is_not_read(self) -> 'None':
        """docutils' explicit markup takes only spaces after its ``..``, and Sphinx keeps that doc-comment's
        tabs, so a tab there makes a paragraph; a space there opens the directive, which is read."""
        self.assertEqual(self.read('module.py', 'Y = 4  #: ..\tversionadded:: 3.3',
                                   'Z = 5  #: .. versionadded:: 3.3'),
                         [('module.py:2: versionadded', '3.3')])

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

    def test_a_non_breaking_space_after_the_dots_opens_no_code_block(self) -> 'None':
        """docutils' explicit markup takes only spaces after its ``..``, so a non-breaking space there
        makes ``code-block::`` a paragraph, and a directive indented after it is read."""
        self.assertEqual(self.read('page.rst', '..\u00a0code-block:: rst', '', '   .. versionadded:: 1.0.0rc1'),
                         [('page.rst:3: versionadded', '1.0.0rc1')])

    def test_explicit_markup_opens_as_docutils_opens_it(self) -> 'None':
        """docutils opens explicit markup with ``..`` and spaces or the line's end, so with a non-breaking
        space there a line ending ``::`` is a paragraph opening a literal block, and a bare ``..`` is an
        empty comment, holding no line after a blank one."""
        self.assertEqual(self.read('page.rst', '..\u00a0Note::', '', '   .. versionadded:: 9.9.9'), [])
        self.assertEqual(self.read('page.rst', '..', '', '   .. versionadded:: 1.0.0rc1'),
                         [('page.rst:3: versionadded', '1.0.0rc1')])

    def test_a_code_block_is_not_read(self) -> 'None':
        """A ``code-block``, ``code`` or ``sourcecode`` directive's body is skipped, its options too."""
        self.assertEqual(self.read(
            'page.rst',
            '.. code-block:: rst', '   :caption: Example', '', '   .. versionadded:: 1.0.0rc1', '',  # 1
            '.. code:: rst', '', '   .. versionchanged:: 9.9.9', '',                                # 6
            '.. sourcecode:: rst', '', '   .. versionremoved:: 9.9.9', '',                          # 10
            '.. versionadded:: 9.9.8',                                                              # 14
        ), [('page.rst:14: versionadded', '9.9.8')])

    def test_a_literal_block_in_a_list_item_or_a_field_holds_its_body(self) -> 'None':
        """docutils indents a literal block opened in a list item past the item's text, and in a field past
        the least indent of the field's lines after its marker, so a line indented less is read."""
        self.assertEqual(self.read(
            'page.rst',
            '* Example::', '', '     code', '', '  .. versionadded:: 1.0.0rc1', '',                        # 1
            '* Example::', '', '   .. versionadded:: 9.9.9', '',                                          # 7
            '#. Example::', '', '      code', '', '   .. versionchanged:: 1.0.0rc2', '',                   # 11
            ':Example: Text::', '', '               code', '', '           .. deprecated:: 1.0.0rc3', '',  # 17
            ':Example: Text::', '', '             code', '', '          .. deprecated:: 9.9.9', '',        # 23
            '   More.', '', '.. versionremoved:: 1.0.0rc4',                                               # 29
        ), [('page.rst:5: versionadded', '1.0.0rc1'), ('page.rst:15: versionchanged', '1.0.0rc2'),
            ('page.rst:21: deprecated', '1.0.0rc3'), ('page.rst:31: versionremoved', '1.0.0rc4')])

    def test_a_quoted_literal_block_is_not_read(self) -> 'None':
        """docutils takes the next line after a paragraph ending ``::``, at the paragraph's block indent and
        opening with punctuation, as a quoted literal block holding each line after it opening there with
        the same character: at the top level, in a bullet or an enumerated list item, and in a field."""
        for lines in (('Top::', '', '.. versionadded:: 1.0.0rc1', '.. versionchanged:: 1.0.0rc2'),
                      ('* Item::', '', '  .. versionadded:: 1.0.0rc1'),
                      ('#. Enum::', '', '   .. versionadded:: 1.0.0rc1'),
                      (':Field: Text::', '', '    .. versionadded:: 1.0.0rc1')):
            with self.subTest(opening=lines[0]):
                self.assertEqual(self.read('page.rst', *lines, '', '.. versionadded:: 9.9.9'),
                                 [(f'page.rst:{len(lines) + 2}: versionadded', '9.9.9')])

    def test_a_field_without_a_body_opens_no_quoted_literal_block(self) -> 'None':
        """docutils ends a field before a line no further indented than its marker, so a directive there
        is read, in the page's docinfo and in a field list after a paragraph."""
        for lines in ((':Field: Text::', '', '.. versionadded:: 1.0.0rc1'),
                      ('Para.', '', ':Field: Text::', '', '.. versionadded:: 1.0.0rc1')):
            with self.subTest(lines=lines):
                self.assertEqual(self.read('page.rst', *lines),
                                 [(f'page.rst:{len(lines)}: versionadded', '1.0.0rc1')])

    def test_a_field_marker_ending_in_its_delimiter_opens_no_literal_block(self) -> 'None':
        """A field name may end in ``:``, as in ``:Field::``, whose ``::`` is its marker's, not its body's,
        so a directive in its body is read, in the page's docinfo and in a field list after a paragraph."""
        for lines in ((':Field::', '', '   .. versionadded:: 1.0.0rc1'),
                      ('Para.', '', ':Field::', '', '   .. versionadded:: 1.0.0rc1')):
            with self.subTest(lines=lines):
                self.assertEqual(self.read('page.rst', *lines),
                                 [(f'page.rst:{len(lines)}: versionadded', '1.0.0rc1')])

    def test_an_alphanumeric_line_opens_no_quoted_literal_block(self) -> 'None':
        """A line opening with a letter or a digit opens no quoted literal block, so its own ``::`` opens
        a literal block, and a directive after that is read."""
        self.assertEqual(self.read('page.rst', 'Ex::', '', 'Text::', '', '   .. versionadded:: 1.0.0rc1', '',
                                   '.. versionadded:: 9.9.9'), [('page.rst:7: versionadded', '9.9.9')])

    def test_a_quoted_literal_block_ends_as_docutils_ends_it(self) -> 'None':
        """A quoted literal block ends before a line opening with another character or indented past it,
        and a code block's empty body opens none."""
        self.assertEqual(self.read(
            'page.rst',
            'Mixed::', '', '> quoted', '.. versionadded:: 9.9.8', '',       # 1
            'Deeper::', '', '> quoted', '   .. versionadded:: 9.9.7', '',   # 6
            '.. code-block:: rst', '', '.. versionadded:: 9.9.6',           # 11
        ), [('page.rst:4: versionadded', '9.9.8'), ('page.rst:9: versionadded', '9.9.7'),
            ('page.rst:13: versionadded', '9.9.6')])

    def test_a_directive_opening_a_list_item_or_a_field_is_read(self) -> 'None':
        """docutils runs a directive past a bullet, an enumerator or a field marker on its line; a note there
        holds reST, not a literal block, and a code block there holds the lines indented past it."""
        self.assertEqual(self.read(
            'page.rst',
            '* .. versionadded:: 1.0.0rc1', '',                                                          # 1
            '1. .. versionchanged:: 1.0.0rc2', '',                                                       # 3
            ':Example: .. deprecated:: 1.0.0rc3', '',                                                    # 5
            '* .. note::', '', '     .. versionremoved:: 1.0.0rc4', '',                                  # 7
            '* .. code-block:: rst', '', '     .. versionadded:: 9.9.9', '', '  .. versionadded:: 1.0.0rc5',  # 11
        ), [('page.rst:1: versionadded', '1.0.0rc1'), ('page.rst:3: versionchanged', '1.0.0rc2'),
            ('page.rst:5: deprecated', '1.0.0rc3'), ('page.rst:9: versionremoved', '1.0.0rc4'),
            ('page.rst:15: versionadded', '1.0.0rc5')])

    def test_an_indented_directive_ending_in_its_delimiter_opens_no_literal_block(self) -> 'None':
        """A directive taking no argument, such as a docstring's indented ``.. note::``, ends in ``::`` but
        holds reST, so a directive in it is read; a paragraph opening ``...`` is no markup and opens a
        literal block."""
        self.assertEqual(self.read('module.py', 'class A:', '    """Doc.', '', '    .. note::', '',
                                   '        .. versionadded:: 1.0.0rc1', '    """'),
                         [('module.py:6: versionadded', '1.0.0rc1')])
        self.assertEqual(self.read('page.rst', '... as follows::', '', '   .. versionadded:: 9.9.9', '',
                                   '.. versionadded:: 9.9.8'), [('page.rst:5: versionadded', '9.9.8')])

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
