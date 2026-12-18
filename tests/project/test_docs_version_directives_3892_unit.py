# -*- coding: utf-8 -*-
"""#3892, #3901, #3913, #3914: every version directive names a release.

A ``versionadded``, ``versionchanged``, ``versionremoved`` or ``deprecated`` directive, or its
hyphenated alias, in a :mod:`pcapkit` module or on a page under :file:`docs/source/` names a
release pip installs without being asked for a pre-release, never an alpha, beta, release
candidate or development release, nor a version that never shipped. CI checks out no tags, so the
releases come from the tree (:func:`releases`): each page under :file:`docs/source/changelog/`, a
post-release a page's *Also released* paragraph dates, and the release ``pcapkit.__version__``
leads up to, or the patch, minor or major release after it. The changelog starts at 0.13.0, so a
release before it counts only if :data:`EARLIER` lists it.

A directive is read where reST runs one, as JarryShaw/DictDumper@c2cc2cf,
JarryShaw/DictDumper@ce4a8d5, JarryShaw/DictDumper@379ae0b, JarryShaw/DictDumper@95f3927 and
JarryShaw/DictDumper@d00a5e8 read it: opening its line past any indent, bullet, enumerator, field
marker, option or footnote's or citation's label, so not in an inline literal, not on the next line
of a paragraph or of explicit markup's text, not in a doctest block, a comment, a page's overline
title or a simple table docutils refuses, and not in a literal block's body, after a paragraph
ending ``::`` or a ``code-block``, ``code`` or ``sourcecode`` directive. That body is the lines
indented past where its opening line's reST starts, or in a field or an option past the least indent
of its lines after the marker, as docutils indents a list item's body and a field's; after the
paragraph and a blank line it may instead be a quoted literal block, at that indent. In a module
only a docstring or a ``#:`` doc-comment holds reST, the latter only where Sphinx's
``VariableCommentPicker`` records one: for an assignment defining a name in a module's body or a
class's outside a function, or its first argument's attribute in a class's ``__init__``, and as a run
of ``#:`` lines, at any columns, right above one with no ``#:`` comment after its value. A
docstring's or an attribute's first line is read as Sphinx takes it, and a Google entry's text past
its colon and the list items opening it, and its literal block, as napoleon writes them, each line
at an entry's indent opening an entry. One indented in another directive, a
docstring or a ``#:`` doc-comment is read, and so is a ``#:`` doc-comment after an assignment, as
Sphinx's ``AfterCommentParser`` reads it. Its ``::`` follows at
most one space and precedes a space or the line's end, as docutils' directive pattern has it, once
tabs expand to every 8 columns: from the source line's start, or for a ``#:`` doc-comment before an
assignment from its text's, as Sphinx expands each; one after an assignment keeps its tabs, as
Sphinx does, past the whitespace napoleon strips from its start.

"""

from __future__ import annotations

import ast
import io
import pathlib
import re
import tempfile
import tokenize
import unicodedata
import unittest
from typing import TYPE_CHECKING

from packaging.version import InvalidVersion, Version

if TYPE_CHECKING:
    from typing import Iterator

#: Test tier (#1958): reads the repository's text.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]
#: Where the directives are written: the package's modules and the documentation's pages.
SOURCES = ((ROOT / 'pcapkit', '*.py'), (ROOT / 'docs' / 'source', '*.rst'))
#: ``__version__`` as :file:`pcapkit/__init__.py` assigns it.
DUNDER = re.compile(r"^__version__ = '(?P<version>[^']+)'$", re.MULTILINE)
#: A changelog page's *Also released* paragraph, naming the post-releases of the page's release.
ALSO = re.compile(r'^\*Also released:\*(?P<text>.*(?:\n.+)*)', re.MULTILINE)
#: A post-release in double backquotes, capturing it.
POST = re.compile(r'``(\d+(?:\.\d+)+\.post\d+)``')
#: A run of post-releases sharing the date in parentheses after it, listed or as ``A`` through ``B``.
DATED = re.compile(rf'(?P<run>{POST.pattern}(?:(?:,\s+|\s+through\s+){POST.pattern})*)'
                   r'\s+\((?:through\s+)?\d{4}-\d{2}-\d{2}\)')
#: ``A`` through ``B`` in a run, every post-release of their release from ``A`` to ``B``.
RANGE = re.compile(rf'{POST.pattern}\s+through\s+{POST.pattern}')
# NOTE: 0.8.0 shipped as ``jspcap`` on PyPI before the rename, and the changelog starts at 0.13.0,
# so no page vouches for it (#3914).
#: The releases before the changelog's first page that a directive names.
EARLIER = frozenset({'0.8.0'})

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
#: Explicit markup, such as a directive, a line block or a doctest block, which may end in ``::``
#: without opening a literal block; docutils opens explicit markup with ``..`` and spaces or the
#: line's end.
MARKUP = re.compile(r'\.\.(?:[ ]+|$)|\|(?: |$)|>>>(?: |$)')
#: A bullet or an enumerator opening a list item, before the item's text, as in docutils'
#: ``Body.patterns``; one may follow another, nesting an item in an item.
ITEM = re.compile(r'(?:[-+*\u2022\u2023\u2043]|\(?(?:[0-9]+|[a-z]|[A-Z]|[ivxlcdm]+|[IVXLCDM]+|#)\)'
                  r'|(?:[0-9]+|[a-z]|[A-Z]|[ivxlcdm]+|[IVXLCDM]+|#)\.)(?: +|$)')
#: An option of an option list, as in docutils' ``Body.pats``.
OPTION = (r'(?:[-+][a-zA-Z0-9](?: ?(?:[a-zA-Z][a-zA-Z0-9_-]*|<[^<>]+>))?'
          r'|(?:--|/)[a-zA-Z0-9][a-zA-Z0-9_-]*(?:[ =](?:[a-zA-Z][a-zA-Z0-9_-]*|<[^<>]+>))?)')
#: A simple reference name, docutils' ``Inliner.simplename``.
NAME = r'[^\W_]+(?:[-._+:][^\W_]+)*'
#: A field marker, an option list item's options, or a footnote's or a citation's label, before its
#: body's first line, as in docutils' ``Body.patterns`` and ``Body.explicit.constructs``.
FIELD = re.compile(r':(?![: ])(?:[^:\\]|\\.|:(?![ `]|$))*(?<! ):(?: +|$)|' + OPTION + '(?:, ' + OPTION
                   + r')*(?:  +| ?$)|\.\.[ ]+\[(?:[0-9]+|#(?:' + NAME + r')?|\*|' + NAME + r')\](?: +|$)')
#: Explicit markup, and a directive or a substitution definition, before its text, as in docutils'
#: ``Body.explicit.constructs``.
EXPLICIT = re.compile(r'\.\.(?:[ ]+|$)')
CONSTRUCT = re.compile(r'\.\.[ ]+(?:\|[^|]+\|[ ]+)?' + NAME + r'[ ]?::(?:[ ]+|$)')
#: A doctest block's opening; docutils' ``Body.doctest`` holds the lines after it up to a blank one.
DOCTEST = re.compile(r'>>>(?: |$)')
#: A simple table's top border, and any of its borders, docutils' ``simple_table_top_pat`` and
#: ``simple_table_border_pat``.
TOP = re.compile(r'=+(?: +=+)+ *$')
BORDER = re.compile(r'=+[ =]*$')
#: A character opening a quoted literal block, docutils' ``nonalphanum7bit``.
QUOTE = re.compile(r'[!-/:-@\[-`{-~]')
#: A line ending the paragraph above it, as docutils' ``Text`` state takes a section's underline.
UNDERLINE = re.compile(r'(?P<mark>[!-/:-@\[-`{-~])(?P=mark)* *$')
#: A line no directive line below it continues: explicit markup, an anonymous target, a line block, a
#: doctest block, a section adornment or a table's border, as in docutils' ``Body.patterns``.
BREAK = re.compile(MARKUP.pattern + r'|__(?: |$)|' + UNDERLINE.pattern + r'|\+[-=+]+ *$|' + TOP.pattern)
#: A Google section's header, as napoleon's ``_google_section_regex`` takes it, capturing its name.
HEADER = re.compile(r'(?P<name>[\w ]+?) *: *$')
#: A NumPy section's underline, napoleon's ``_numpy_section_regex``.
NUMPY = re.compile(r'[=\-`:\'"~^_*+#<>]{2,}\s*$')
#: The Google sections napoleon writes as fields whose body holds each entry's text.
FIELDS = ('args', 'arguments', 'attributes', 'keyword args', 'keyword arguments', 'other parameters',
          'parameters', 'raise', 'raises', 'receive', 'receives', 'warn', 'warns')
#: The sections of :data:`FIELDS` whose entry's text napoleon writes after its name and ``--``
#: (:func:`dashed`).
WARNS = ('warn', 'warns')
#: The sections of :data:`FIELDS` whose entry's lines napoleon joins into its field's first line.
RAISES = ('raise', 'raises')
#: A bullet or an enumerator napoleon's ``_is_list`` starts an entry's text on its own line for: its
#: ``_bullet_list_regex`` and ``_enumerated_list_regex``.
LISTED = re.compile(r'(?:[*+-]|(?:\d+|#|[ivxlcdm]+|[IVXLCDM]+|[a-zA-Z])\.|\((?:\d+|#|[ivxlcdm]+|[IVXLCDM]+|[a-zA-Z])\))'
                    r'(?:\s+\S|\s*$)')
#: The Roman numerals' symbols and values, largest first.
ROMAN = (('m', 1000), ('cm', 900), ('d', 500), ('cd', 400), ('c', 100), ('xc', 90), ('l', 50), ('xl', 40),
         ('x', 10), ('ix', 9), ('v', 5), ('iv', 4), ('i', 1))
#: The sections of :data:`FIELDS` napoleon writes without ``_fix_field_desc``, which elsewhere indents
#: an entry's block into its literal block when the block's first line is at its least indent.
UNFIXED = ('attributes', 'raise', 'raises')
#: The Google sections napoleon reads a type from at their first line's colon, the text after it.
RETURNS = ('return', 'returns')
#: The sections napoleon reads as :data:`RETURNS`, writing the text after the type and ``--`` as a
#: :data:`WARNS` entry's.
YIELDS = ('yield', 'yields')
#: What napoleon's ``_partition_field_on_colon`` passes over to find an entry's colon: its
#: ``_xref_or_code_regex``.
XREF = re.compile(r'((?::(?:[a-zA-Z0-9]+[\-_+:.])*[a-zA-Z0-9]+:`.+?`)|(?:``.+?``)|(?::meta .+:.*)'
                  r'|(?:`.+?\s*(?<!\x00)<.*?>`))')
#: The colon ending an entry's name and type, napoleon's ``_single_colon_regex``.
COLON = re.compile(r'(?<!:):(?!:)')
#: A string's prefix and opening quotes.
QUOTED = re.compile(r'(?P<prefix>[a-zA-Z]*)(?:"""|\'\'\'|"|\')')
#: A doc-comment's ``#:`` and the space after it, which Sphinx drops from its text.
COMMENT = re.compile(r'^(?P<indent>\s*)#: ?')
#: What follows an assignment on its last line when that is a doc-comment, capturing the comment and
#: its text as ``sphinx.pycode.parser``'s ``comment_re`` takes it.
AFTER = re.compile(r'[ \t\f]*(?P<comment>#: ?(?P<text>.*))')
#: The statements Sphinx's ``VariableCommentPicker`` reads a doc-comment for: an assignment, an
#: annotated one and a ``type`` statement, which an older Python lacks.
ASSIGNMENTS = (ast.Assign, ast.AnnAssign, getattr(ast, 'TypeAlias', ast.Assign))
#: The columns between tab stops, as docutils, Sphinx's ``prepare_docstring`` and
#: ``inspect.cleandoc`` expand a tab.
TAB_WIDTH = 8


def successor(marker: 'str') -> 'tuple[str, ...]':
    """The enumerators after the enumerated item ``marker`` that docutils' ``is_enumerated_list_item``
    takes on its second line, the next and the auto-enumerator, each with its space, as its
    ``parse_enumerator`` and ``make_enumerator`` write them; none past ``z`` or ``RomanNumeral``'s
    ``MAX``, where ``make_enumerator`` gives none, nor after a numeral :func:`numeral` refuses."""
    text = marker.strip('().')
    if text not in ('i', 'I') and (text.isdigit() or text == '#' or len(text) == 1):
        if text in ('z', 'Z'):
            return ()
        value = text if text == '#' else str(int(text) + 1) if text.isdigit() else chr(ord(text) + 1)
    else:  # a Roman numeral, as docutils takes a lone i or I
        number = numeral(text)
        if number is None or number >= 4999:
            return ()
        value = roman(number + 1)
        value = value.upper() if text.isupper() else value
    shape = '({}) ' if marker.startswith('(') else '{}) ' if marker.endswith(')') else '{}. '
    return shape.format(value), shape.format('#')


def roman(number: 'int') -> 'str':
    """The lowercase Roman numeral of ``number``, as docutils' ``RomanNumeral`` writes it."""
    value = ''
    for symbol, worth in ROMAN:
        count, number = divmod(number, worth)
        value += symbol * count
    return value


def numeral(text: 'str') -> 'int | None':
    """The value of the Roman numeral ``text``, or :data:`None` for one docutils'
    ``RomanNumeral.from_string`` refuses: past its ``MAX``, or not as :func:`roman` writes its value."""
    number, rest = 0, text.lower()
    for symbol, worth in ROMAN:
        while rest.startswith(symbol):
            number, rest = number + worth, rest[len(symbol):]
    return number if number <= 4999 and roman(number) == text.lower() else None


def taken(marker: 'str', below: 'str | None', column: 'int') -> 'bool':
    """Whether docutils takes the :data:`ITEM` ``marker`` at ``column`` as a list item, ``below`` the
    line after it or :data:`None` past its text: a bullet always, an enumerator as its
    ``is_enumerated_list_item`` does, for an ordinal ``parse_enumerator`` gives and a second line that
    is blank, not at ``column`` or opening the next one."""
    text = marker.strip().strip('().')
    if marker[0] in '-+*\u2022\u2023\u2043':
        return True
    if len(text) > 1 and not text.isdigit() and numeral(text) is None:
        return False
    if below is None or not below.strip() or len(below) - len(below.lstrip()) != column:
        return True
    return below.startswith(successor(marker.strip()), column)


def items(line: 'str', start: 'int', below: 'str | None') -> 'int':
    """Where the text of ``line`` from ``start`` goes on past each :data:`ITEM` marker docutils takes
    there (:func:`taken`), ``below`` the line after it, from the column its first marker opens at."""
    marked = start
    while (item := ITEM.match(line, start)) is not None and taken(item[0], below, start - marked):
        start = item.end()
    return start


def opening(line: 'str', below: 'str | None' = None) -> 'tuple[int, int | None]':
    """Where ``line``'s reST starts, past its indent, any :data:`ITEM` docutils takes as an item, ``below``
    the line after it, and a :data:`FIELD`, and where that field marker starts, or :data:`None` for a
    line opening no field."""
    start = len(line) - len(line.lstrip())
    while (item := ITEM.match(line, start)) is not None and taken(item[0], below, start):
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
    its next line that is not blank, after a blank one, opens at ``indent`` with a :data:`QUOTE`, and it
    holds each line right after that opening there with the same character."""
    first = next((n for n in range(index + 1, len(lines)) if lines[n].strip()), None)
    if first in (None, index + 1) or lines[first][:indent].strip() or not QUOTE.match(lines[first], indent):
        return index + 1
    end = first + 1
    while end < len(lines) and lines[end][:indent + 1] == lines[first][:indent + 1]:
        end += 1
    return end


def table(lines: 'list[str]', index: 'int', indent: 'int', limit: 'int') -> 'tuple[int, bool]':
    """The index of the last line of the simple table whose top border opens ``lines[index]`` at column
    ``indent``, up to ``lines[limit]``, and whether docutils refuses it, as its ``isolate_simple_table``
    and ``SimpleTableParser`` read one: for a border unlike the top, no bottom border, or text in a
    margin between columns."""
    found = None
    for end in range(index + 1, limit + 1):
        if lines[end][:indent].strip() or not BORDER.match(lines[end], indent):
            continue
        if len(lines[end].strip()) != len(lines[index].strip()):
            return end, True
        if found is not None or end == limit or not lines[end + 1].strip():
            break
        found = end
    else:
        return limit if found is None else found, True
    columns = [match.span() for match in re.finditer('=+', lines[index])]
    rows = [row for row in lines[index + 1:end] if not BORDER.match(row, indent)]
    return end, any(row[stop:begin].strip() for row in rows
                    for (_, stop), (begin, _) in zip(columns, columns[1:]))


def width(text: 'str') -> 'int':
    """The columns ``text`` takes, as docutils' ``column_width`` counts them: two for a wide or a
    full-width character, none for a combining one."""
    return sum((2 if unicodedata.east_asian_width(char) in 'WF' else 1) - bool(unicodedata.combining(char))
               for char in text)


def settle(edges: 'list[int]', edge: 'int') -> 'list[int]':
    """The edges of the blocks a line at ``edge`` is in, from ``edges``, those of the line before's,
    outermost first: the line ends each block past it."""
    return [at for at in edges if at < edge] + [edge]


def variables(target: 'ast.expr', first: 'str | None') -> 'list[str] | None':
    """The names an assignment to ``target`` defines, as Sphinx's ``get_lvar_names`` takes them where
    ``first`` is the first argument of the function it is in, if any: a name, in such a function only
    that argument, an attribute of that argument, and each in a tuple or a list, starred too; ``None``
    for a target defining none, such as a subscript."""
    if isinstance(target, ast.Starred):
        return variables(target.value, first)
    if isinstance(target, (ast.Tuple, ast.List)):
        return [name for element in target.elts for name in variables(element, first) or ()]
    if isinstance(target, ast.Name):
        return [target.id] if first in (None, target.id) else None
    if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == first:
        return [target.attr]
    return None


def recorded(node: 'ast.AST', scope: 'tuple[str | None, bool] | None' = None,
             nested: 'bool' = False) -> 'Iterator[ast.stmt]':
    """Each of :data:`ASSIGNMENTS` under ``node`` whose doc-comment Sphinx's ``VariableCommentPicker``
    records: in a module's or a class's body, or a class's ``__init__``, defining a name
    (:func:`variables`), but not in a ``try`` statement's ``except`` or ``finally`` clause, another
    function or a function in one. ``scope`` is the first argument of the function ``node`` is in and
    whether that is such an ``__init__``, and ``nested`` whether ``node`` is in a class."""
    for child in (node.body + node.orelse if isinstance(node, ast.Try) else ast.iter_child_nodes(node)):
        if isinstance(child, ast.ClassDef):
            yield from recorded(child, scope and (scope[0], False), True)
        elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if scope is None:  # not a function in one
                arguments = child.args.args or child.args.posonlyargs
                yield from recorded(child, (arguments[0].arg if arguments else None,
                                            nested and child.name == '__init__'), nested)
        elif isinstance(child, (ast.Assign, ast.AnnAssign)):
            names = [variables(target, scope and scope[0])
                     for target in (child.targets if isinstance(child, ast.Assign) else [child.target])]
            if (scope is None or scope[1]) and None not in names and any(names):
                yield child
        elif isinstance(child, ASSIGNMENTS):  # a ``type`` statement, whose name Sphinx takes as it is
            if scope is None or scope[1]:
                yield child
        else:
            yield from recorded(child, scope, nested)


def after(text: 'str') -> 'tuple[dict[int, tuple[int, str]], set[int]]':
    """Each ``#:`` doc-comment after an assignment in the module ``text``, by its line, as its column
    and text, and the lines opening an assignment with none, where a run of ``#:`` lines ending right
    above documents it.

    Sphinx's ``AfterCommentParser`` reads the comment right after an assignment's value, on its last
    line, so not one in a string, inside the brackets of a value spanning lines or after another
    statement, and ``VariableCommentPicker`` reads the run above an assignment opening its line only
    when no such comment follows it, each only for an assignment it records (:func:`recorded`).

    """
    lines = text.split('\n')
    found: 'dict[int, tuple[int, str]]' = {}
    anchors: 'set[int]' = set()
    for node in recorded(ast.parse(text)):
        line = lines[node.end_lineno - 1]
        # NOTE: ast counts columns in UTF-8 bytes.
        match = AFTER.match(line, len(line.encode('utf-8')[:node.end_col_offset].decode('utf-8')))
        if match is not None:
            found[node.end_lineno] = (match.start('comment'), match['text'])
        elif not lines[node.lineno - 1].encode('utf-8')[:node.col_offset].strip():
            anchors.add(node.lineno)
    return found, anchors


def partition(line: 'str') -> 'int | None':
    """Where a Google entry's text starts in ``line``, past the first :data:`COLON` outside an
    :data:`XREF` and the spaces after it, as napoleon's ``_partition_field_on_colon`` splits it, or
    :data:`None` for no colon."""
    offset = 0
    for index, part in enumerate(XREF.split(line)):
        colon = COLON.search(part) if index % 2 == 0 else None
        if colon is not None:
            end = offset + colon.end()
            return end + len(line[end:]) - len(line[end:].lstrip())
        offset += len(part)
    return None


def split(line: 'str', start: 'int') -> 'list[int]':
    """Where each of napoleon's two passes, ``NumpyDocstring`` and then ``GoogleDocstring``, starts the
    text of an attribute's, a data's or a property's doc, whose first line is ``line`` from ``start``:
    past the colon :func:`partition` finds in what the pass before left, the text before it going to a
    ``:type:`` field; none for no colon or no text after it."""
    found: 'list[int]' = []
    for _ in range(2):
        begin = partition(line[start:])
        if begin is None or not line[start + begin:].strip():
            break
        start += begin
        found.append(start)
    return found


def dashed(lines: 'list[str]', index: 'int', column: 'int') -> 'bool':
    """Whether napoleon writes a :data:`WARNS` entry's text, opening on ``lines[index]`` at ``column``,
    after the entry's name and ``--``, where it opens nothing: unless that line ends ``::`` or the next
    line that is not blank is deeper, as ``_fix_field_desc`` and ``_is_list`` start it on its own line."""
    if lines[index].rstrip().endswith('::'):
        return False
    below = next((line for line in lines[index + 1:] if line.strip()), '')
    return len(below) - len(below.lstrip()) <= column


def prose(text: 'str', anchors: 'set[int]') -> 'tuple[dict[int, int], dict[int, int], dict[int, int], dict[int, int]]':
    """Each line of the module ``text`` holding reST, by the first line of the text it is in: a string
    spanning lines, or a run of ``#:`` doc-comments alone on consecutive lines, at any columns, ending
    right above a line of ``anchors`` (:func:`after`); by that first line, the least indent of the lines
    after it that are not blank, which Sphinx's ``prepare_docstring`` and ``inspect.cleandoc`` give
    its first line; by a string's last line, the column its closing quotes open at; and by a run's
    line, the column its first line's ``#:`` opens at, where its text is laid."""
    found: 'dict[int, int]' = {}
    margins: 'dict[int, int]' = {}
    closing: 'dict[int, int]' = {}
    columns: 'dict[int, int]' = {}
    ends: 'dict[int, int]' = {}  # each run's last line, by its first
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        row = token.start[0]
        if token.type == tokenize.STRING and token.end[0] > row:
            found.update(dict.fromkeys(range(row, token.end[0] + 1), row))
            closing[token.end[0]] = token.end[1] - (3 if token.string[-3:] in ('"""', "'''") else 1)
            value = ast.literal_eval(token.string)
            indents = [len(line) - len(line.lstrip()) for line in
                       (value.expandtabs(TAB_WIDTH).splitlines()[1:] if isinstance(value, str) else ())
                       if line.strip()]
            if indents:
                margins[row] = min(indents)
        elif (token.type == tokenize.COMMENT and token.string.startswith('#:')
              and not token.line[:token.start[1]].strip()):
            # NOTE: Sphinx joins a run's lines whatever columns they open at, and dedents their text as one (#3932).
            found[row] = found[row - 1] if row - 1 in columns else row
            columns[row] = columns.get(row - 1, len(token.line[:token.start[1]].expandtabs(TAB_WIDTH)))
            ends[found[row]] = row
            rest = (token.string[3:] if token.string.startswith('#: ') else token.string[2:]).expandtabs(TAB_WIDTH)
            indent = columns[row] + len(rest) - len(rest.lstrip())
            if found[row] != row and rest.strip():
                margins[found[row]] = min(margins.get(found[row], indent), indent)
    for first, end in ends.items():
        if end + 1 not in anchors:  # a run no assignment takes, which Sphinx drops (#3932)
            for row in range(first, end + 1):
                del found[row], columns[row]
            margins.pop(first, None)
    return found, margins, closing, columns


def openers(text: 'str') -> 'tuple[dict[int, str], set[int], set[int]]':
    """The first line of each docstring in the module ``text``, by the line its quotes open on, tabs
    expanded and leading whitespace dropped, as Sphinx's ``prepare_docstring`` takes it; the lines a
    first line goes on to past a backslash; and the lines opening an attribute's or a property's
    docstring, which napoleon reads as an attribute's (:func:`split`). A property is a function
    decorated as a ``property`` or a ``cached_property``, as autodoc's ``PropertyDocumenter`` takes one.

    A docstring opens a module, a class or a function, or follows an assignment, as Sphinx's
    ``VariableCommentPicker`` takes an attribute's, whatever its prefix. One whose first line goes on
    past a backslash with no text before it is left to the line after, which holds it. Every assignment
    is read, as in :func:`after`.

    """
    lines = text.split('\n')
    found: 'dict[int, str]' = {}
    joined: 'set[int]' = set()
    attributes: 'set[int]' = set()
    for node in ast.walk(ast.parse(text)):
        prop = isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
            getattr(decorator, 'id', getattr(decorator, 'attr', None)) in ('property', 'cached_property')
            for decorator in node.decorator_list)
        for name in ('body', 'orelse', 'finalbody'):
            block = getattr(node, name, None)
            if not isinstance(block, list) or not block:
                continue
            strings = [stmt for prev, stmt in zip(block, block[1:]) if isinstance(prev, (ast.Assign, ast.AnnAssign))]
            if name == 'body' and isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                strings.append(block[0])
            for stmt in strings:
                if not (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
                        and isinstance(stmt.value.value, str)):
                    continue
                value, line = stmt.value, lines[stmt.value.lineno - 1]
                # NOTE: ast counts columns in UTF-8 bytes.
                quote = QUOTED.match(line, len(line.encode('utf-8')[:value.col_offset].decode('utf-8')))
                head = '' if quote is None or 'r' in quote['prefix'].lower() else line[quote.end():]
                row = value.lineno
                if stmt is not block[0] or prop:
                    attributes.add(row)
                if value.end_lineno == row or (len(head) - len(head.rstrip('\\'))) % 2 == 0 or head.rstrip('\\').strip():
                    found[row] = (value.value.expandtabs(TAB_WIDTH).splitlines() or [''])[0].lstrip()
                while row < value.end_lineno and (len(head) - len(head.rstrip('\\'))) % 2 and head.rstrip('\\').strip():
                    row += 1
                    joined.add(row)
                    head = lines[row - 1]
    return found, joined, attributes


def directives(paths: 'list[pathlib.Path]', root: 'pathlib.Path') -> 'list[tuple[str, str]]':
    """Each version directive in ``paths``, as ``path:line: name`` and the version it names.

    A literal block's body, after a paragraph ending ``::``, but for one line with a deeper line right
    after it, a definition list's term, or a :data:`CODE` directive, runs to the last line indented
    past where that line's reST starts (:func:`opening`), or for a field or an option past its
    :func:`body`, and is skipped, as is a paragraph's :func:`quoted` literal block; in
    a Google entry outside :data:`UNFIXED`, or a :data:`RETURNS` section's first line, whose block opens
    at its body's edge, the body is the whole block, which napoleon indents. In a ``.py`` file only a
    string or a run of ``#:`` lines (:func:`prose`) opens one. A doctest block, up to a blank line or
    one short of its ``>>>``, a comment's indented block, the title and underline after a page's
    overline, and a simple table docutils refuses (:func:`table`) are skipped. A directive line continuing a paragraph,
    at its edge with no blank line or :data:`BREAK` between, is not read, nor one continuing explicit
    markup's text, as its arguments, content or comment; a marker with no text after it, and a table's
    row, opens none. In a ``.py`` file both lines are in one string or run, whose first line's edge
    Sphinx takes from the lines after. A docstring's first line, with any line it goes on to past a
    backslash, is read as Sphinx takes it (:func:`openers`), and an entry of a Google section in
    :data:`FIELDS`, any line at its indent, or a :data:`RETURNS` or :data:`YIELDS` section's first line,
    past its colon (:func:`partition`) and the items docutils takes there (:func:`items`), but not a
    :data:`WARNS` entry's text that napoleon writes after the entry's name (:func:`dashed`), on its line
    or the next one that is not blank, nor a :data:`YIELDS` section's after its type, unless napoleon's
    ``_is_list`` starts it on its own line, in a NumPy section named over a :data:`NUMPY` line too,
    whose entry's line is its name. A ``.py`` file's ``#:`` doc-comment is read without its
    marker, a run's text at the column its first line's ``#:`` opens at (:func:`prose`), and one after
    an assignment (:func:`after`) apart from the code before it. Tabs expand to
    every :data:`TAB_WIDTH` columns, from the line's start, or for a doc-comment before an assignment
    from its text's.

    """
    found: 'list[tuple[str, str]]' = []
    for path in paths:
        text = path.read_text(encoding='utf-8')
        module = path.suffix == '.py'
        inline, anchors = after(text) if module else ({}, set())
        units, margins, closing, columns = prose(text, anchors) if module else ({}, {}, {}, {})
        heads, joined, attributes = openers(text) if module else ({}, set(), set())
        extra = {number: doc for number, (_, doc) in inline.items()} | heads
        lines: 'list[str]' = []
        remarks: 'set[int]' = set()  # the lines of ``#:`` doc-comments
        for number, line in enumerate(text.splitlines(), start=1):
            if number in inline:
                line = line[:inline[number][0]]
            if line[:closing.get(number, 0)].strip():  # reST before a string's closing quotes, as Sphinx reads it
                line = line[:closing[number]]
            comment = COMMENT.match(line) if number in columns else None  # not a docstring's line
            if comment is None:
                line = line.expandtabs(TAB_WIDTH)
            else:
                remarks.add(number)
                line = ' ' * columns[number] + line[comment.end():].expandtabs(TAB_WIDTH)
            lines.append(line)
        last = {unit: number for number, unit in units.items()}  # each string's or run's last line
        # NOTE: napoleon reads an attribute's, a data's or a property's doc, a doc-comment's too, from its first
        # line that is not blank, past each colon it splits that line at (JarryShaw/DictDumper@d9e3d8d).
        pending = ({number for number in attributes if not heads.get(number)}
                   | {units[number] for number in remarks if units.get(number) in remarks})
        cuts: 'dict[int, list[int]]' = {}  # where napoleon splits an attribute's first line in extra (split())
        where = path.relative_to(root).as_posix()
        literal: 'int | None' = None  # the indent a literal block's body is past, while one is open
        quote = skip = rows = 0  # the index past a quoted literal block, a refused table and a table's rows
        doctest: 'int | None' = None  # the column of an open doctest block
        verse: 'int | None' = None  # the column of a line block's line, whose text goes on past it
        para: 'tuple[int, int] | None' = None  # the edge and the text of a paragraph a line may continue
        lead: 'tuple[int, int] | None' = None  # the line opening that paragraph, and its text's width
        # a FIELDS section's text, entry indent and name, and for a NumPy one its first entry's line
        section: 'tuple[int, int, str, int | None] | None' = None
        returns = 0  # the line of a RETURNS section's first line
        yields = False  # whether that section is a YIELDS one
        opens = 0  # the line a WARNS entry's text opens on, below an entry with none on its own line
        second: 'tuple[int, tuple[str, ...]]' = (0, ())  # an enumerated item's second line, and its successors
        edges: 'list[int]' = []  # the edges of the blocks a string's or run's line is in, outermost first
        owner: 'int | None' = None  # the string or run those edges are in
        for number, line in enumerate(lines, start=1):
            if number in extra:
                doc = extra[number]
                # NOTE: napoleon strips an attribute's first line, so whitespace opening an
                # after-comment's text, a tab too, indents nothing (#3913).
                if number in attributes or number in inline and number not in heads:
                    cuts[number] = split(doc, len(doc) - len(doc.lstrip()))
                for begin in (opening(doc)[0], *cuts.get(number, ())):
                    match = DIRECTIVE.match(doc, begin)
                    if match is not None:
                        found.append((f'{where}:{number}: {match["name"]}', match['version']))
            if number in joined:  # a docstring's first line, going on past a backslash
                continue
            indent = len(line) - len(line.lstrip())
            if doctest is not None and (not line.strip() or indent < doctest):
                doctest = None
            if verse is not None and (not line.strip() or indent <= verse):
                verse = None
            if (number <= quote or number <= skip or doctest is not None or verse is not None or not line.strip()
                    or (literal is not None and indent > literal)):
                para = None
                continue
            literal = None
            unit = units.get(number) if module else 0
            beneath = (lines[number] if number < len(lines) and (units.get(number + 1) if module else 0) == unit
                       and lines[number].strip() not in ('"""', "'''") else None)  # the line after, in its text
            continuing = para == (indent, unit) and not (number == second[0] and line.startswith(second[1], indent))
            start, field = (indent, None) if continuing else opening(line, beneath)
            splits: 'list[int]' = []
            lede = unit == number and number in heads  # a docstring's first line, apart from the lines Sphinx dedents
            attribute = lede and number in attributes  # one napoleon reads as an attribute's doc
            if unit in pending and (unit != number or number in remarks):
                pending.discard(unit)
                splits, lede, attribute = split(line, indent), True, True
            # the line's reST where its text starts, past a docstring's quotes and where napoleon splits it (#3918)
            head = (heads[number][(cuts.get(number) or [0])[-1]:] if unit == number and number in heads
                    else line[splits[-1] if splits else start:])
            # NOTE: napoleon ends a section at a lesser indent, and a NumPy one at two blank lines past its first
            # entry too (#3918).
            gap = section is not None and section[3] is not None and number > section[3] + 2 and not ''.join(
                lines[number - 3:number - 1]).strip()
            if section is not None and (section[0] != unit or indent < section[1] or gap):
                section = None
            # NOTE: napoleon takes each line at a section's entry indent as an entry, a marker opening it too (#3935).
            entry = section is not None and indent == section[1]
            # an entry's text napoleon starts on its own line as a list, by a bullet, and as an item docutils takes
            listed = bullet = first = False
            if entry:  # napoleon writes it as a field, its text past the colon
                begin = partition(line)
                start, field = len(line) if begin is None else begin, indent
                if section[2] in WARNS and not line[start:].strip():  # as napoleon's _strip_empty opens it
                    opens = next((n + 1 for n in range(number, len(lines)) if lines[n].strip()), 0)
                rim = body(lines, number - 1, indent)  # where napoleon dedents the entry's text to
                # NOTE: napoleon starts on its own line, the lines below kept, the text _is_list takes by its markers
                # and any a deeper line hangs from, as _fix_field_desc does one ending ``::`` too (#3918).
                deeper = next((len(row) - len(row.lstrip()) for row in lines[number:] if row.strip()), 0) > rim
                listed = (LISTED.match(line, start) is not None or deeper and bool(line[start:].strip())
                          if section[2] in WARNS else section[2] not in RAISES and ITEM.match(line, start) is not None)
                marked = start  # where the list's markers start
                bullet = listed and line[start] in '*+-'
                if listed and not bullet and (mark := ITEM.match(line, start)) is not None:
                    second = (number + 1, successor(mark[0].strip()))
                inner = beneath[rim:] if beneath is not None and len(beneath) - len(beneath.lstrip()) > indent else None
                # NOTE: docutils takes the items opening a field's body, and napoleon joins a RAISES entry's lines
                # into its field's first line, so no line is below its items (#3935).
                if listed or section[2] in RAISES:
                    start = items(line, start, None if section[2] in RAISES else inner)
                if listed or section[2] not in WARNS + RAISES:  # where reST opens, unless past a name and ``--``
                    head = line[start:]
                first = listed and start > marked
            header = HEADER.match(line, indent) if module and unit is not None else None
            if header is not None and header['name'].lower() in FIELDS + RETURNS + YIELDS:
                below = next((n for n in range(number, len(lines)) if lines[n].strip()), number - 1)
                margin = len(lines[below]) - len(lines[below].lstrip())
                if margin > indent and header['name'].lower() in FIELDS:
                    section = (unit, margin, header['name'].lower(), None)
                elif margin > indent:
                    returns, yields = below + 1, header['name'].lower() in YIELDS
            elif (module and unit is not None and unit != number and indent == margins.get(unit)
                  and line[indent:].lower() in WARNS and NUMPY.match(''.join(lines[number:number + 1]), indent)):
                # NOTE: napoleon's NumpyDocstring writes a Warns section, named over an underline at the margin, as
                # a Google one whose entries are at its indent, past the underline (#3918).
                below = next((n for n in range(number + 1, len(lines)) if lines[n].strip()), number)
                section, skip = (unit, len(lines[below]) - len(lines[below].lstrip()), 'warns', below + 1), number + 1
            # NOTE: docutils' Text state takes an underline on a paragraph's second line only, and as text when
            # under four characters and narrower than the line above (JarryShaw/DictDumper@d9e3d8d).
            underlined = (continuing and lead is not None and lead[0] == number - 1 and UNDERLINE.match(line, indent)
                          is not None and (len(line[indent:].rstrip()) > 3 or lead[1] <= len(line[indent:].rstrip())))
            if continuing:
                para = None if underlined else para
                edges, owner = settle(edges if owner == unit else [], indent), unit
            else:
                # NOTE: napoleon's _is_list takes a marker opening an entry's text on its own line only at the
                # body's edge, where it dedents that text, so not a deeper one's (#3918).
                glued = (entry and section[2] in WARNS and not listed
                         and dashed(lines, number - 1, body(lines, number - 1, field))
                         or number == opens and section is not None and dashed(lines, number - 1, indent)
                         and not (indent == rim and LISTED.match(line, indent)))
                # NOTE: docutils indents by spaces only, so another space, such as a no-break space, opens a
                # paragraph at the edge of a block the line is in, a page's or the margin Sphinx cuts (#3913, #3918).
                cut = (margins.get(unit) if module else 0) if unit != number else None
                held = [] if cut is None else edges if owner == unit else [cut]
                bare = next((at for at in held if section is None and not line[:at].strip()
                             and line[at:at + 1].isspace() and not line[at:at + 1].isascii()), None)
                begun = told = partition(line) if number == returns else None  # a RETURNS section's text
                if begun is not None:
                    # NOTE: a RETURNS section's text opens its field's body, so docutils takes the items there, and a
                    # YIELDS one's is past its type and ``--`` unless napoleon's _is_list starts it on its own line.
                    hung = next((len(row) - len(row.lstrip()) for row in lines[number:] if row.strip()), 0) > indent
                    within = beneath[indent:] if beneath is not None and not beneath[:indent].strip() else None
                    listing = LISTED.match(line, begun) is not None or hung and bool(line[begun:].strip())
                    told = items(line, begun, within) if listing or not yields else None
                    head = head if told is None else line[told:]
                for begin in (None if glued or bare is not None else start, told, *splits):
                    match = None if begin is None else DIRECTIVE.match(line, begin)
                    if match is not None:
                        found.append((f'{where}:{number}: {match["name"]}', match['version']))
                edge = start if field is None else body(lines, number - 1, field)
                edges, owner = settle(held, indent if bare is None else bare), None if cut is None else unit
                if bare is None and edge > indent:  # a list item's, a field's or an option's body
                    edges.append(edge)
                rest = splits[-1] if splits else start  # where the doc's first line goes on once napoleon splits it
                # NOTE: a listed entry's marker docutils takes as an item goes on at its text, any other at the
                # body's edge, where napoleon dedents its list (#3918).
                para = (None if unit is None or unit == number or not (line[rest:].strip() or listed and not first)
                        or BREAK.match(line, rest) else (edge + start - marked if first else edge, unit))
                if begun is not None and told is not None and told > begun:  # an item's, at the section's edge
                    para = (indent + told - begun, unit)
                lead = (number, width(line[rest:].rstrip()))
                if unit is not None and unit != number and (markup := EXPLICIT.match(line, start)) is not None:
                    # NOTE: explicit markup's text goes on on the lines indented past it, as its arguments,
                    # its content or a comment.
                    end = (CONSTRUCT.match(line, start) or markup).end()
                    para = (body(lines, number - 1, start), unit) if line[end:].strip() else None
                    lead = (number, width(line[end:].strip()))
                    if end == markup.end() and not line.startswith('_', end) and (
                            line[end:].strip() or ''.join(lines[number:number + 1]).strip()):
                        # NOTE: a comment, not a target, holds the lines indented past it, blank ones between
                        # too, as docutils' ``Body.comment`` reads one; an empty one before a blank line, none.
                        literal = start if field is None else body(lines, number - 1, field)
                elif unit is not None and unit == number and unit in margins:
                    doc = ((line[splits[-1]:] if splits else line.lstrip()) if number in remarks
                           else heads.get(number, '')[(cuts.get(number) or [0])[-1]:])
                    if doc and opening(doc) == (0, None) and not BREAK.match(doc):
                        para, lead = (margins[unit], unit), (number, width(doc.rstrip()))
                if unit is not None and DOCTEST.match(line, start):
                    doctest = start
                if unit is not None and field is None and line[start:start + 2] in ('|', '| '):
                    verse = start  # as docutils' line_block_line reads it, up to a blank line
                if unit is not None and number > rows and TOP.match(line, start):  # not a table's own border
                    limit = last[unit] - 1 if module else len(lines) - 1
                    if module and lines[limit].strip() in ('"""', "'''"):
                        limit -= 1  # Sphinx drops a docstring's closing quotes, leaving a blank line
                    end, refused = table(lines, number - 1, start, limit)
                    skip, rows = (end + 1, 0) if refused else (0, end + 1)
                if number <= rows:  # a table's row, not a paragraph
                    para = None
                elif (cut is not None and field is None and UNDERLINE.match(line, start)
                      and not MARKUP.match(line, start) and line[start:].rstrip() != '__'):
                    mark = line[start:].rstrip()
                    # NOTE: docutils takes one under four characters as an overline only over a title no wider and
                    # the same line, and reads it as text otherwise, past the margin too (#3913, #3918).
                    if start == cut and ''.join(lines[number:number + 1]).strip() and (
                            len(mark) > 3 or width(lines[number][cut:].rstrip()) <= len(mark)
                            and [row.rstrip() for row in lines[number + 1:number + 2]] == [line.rstrip()]):
                        skip = number + 2  # an overline at a page's or a docstring's margin, its title and underline
                    elif len(mark) < 4:
                        para = (start, unit)  # text: a line at its edge goes on it, a deeper one opens a term or quote
            # NOTE: a field marker's own colons, as in ``:F::``, open no literal block, nor an underline or four or
            # more colons opening a block, which docutils reads as a transition or a title's adornment (#3918).
            paragraph = line[start:].rstrip().endswith('::') and number > skip and (
                continuing and not underlined or not continuing and not MARKUP.match(head)
                and not (UNDERLINE.match(head) and len(head.rstrip()) > 3))
            if unit is not None and (paragraph or (not continuing and CODE.match(head))):
                literal = start if field is None else body(lines, number - 1, field)
                inset = next((len(row) - len(row.lstrip()) for row in lines[number:] if row.strip()), indent)
                if listed:  # napoleon keeps a list's lines as they are, so its block is past its text, an item's too
                    literal += start - marked
                elif entry and section is not None and section[2] not in UNFIXED:
                    literal = indent if inset == literal else literal
                elif number == returns and start == indent == inset and line.rstrip().endswith('::'):
                    # NOTE: unlike JarryShaw/DictDumper@95f3927: napoleon's _format_field fixes Returns too.
                    literal = indent - 1  # the rest of the section, at the text's edge or past it
                elif lede and field is None:
                    # NOTE: Sphinx, and napoleon past an attribute's first line, dedent the rest to its least indent,
                    # the edge of the first line's text; _fix_field_desc indents all of it under a ``::`` (#3918).
                    desc = head if number in heads else line[splits[-1] if splits else indent:]
                    least = min((len(row) - len(row.lstrip()) for row in lines[number:last[unit]]
                                 if row.strip() not in ('', '"""', "'''")), default=indent)
                    literal = least + opening(desc)[0]  # past the text's list markers
                    if attribute and desc.rstrip().endswith('::') and LISTED.match(desc) is None and inset == least:
                        skip = max(skip, last[unit])  # not under a list, which napoleon's _is_list leaves
                if paragraph and (quote := quoted(lines, number - 1, literal)) > number:
                    literal = None
                elif (paragraph and not continuing and unit != number
                      and (field is None or entry and section[2] not in UNFIXED) and number < len(lines)
                      and lines[number].strip() and (units.get(number + 1) if module else 0) == unit
                      and len(lines[number]) - len(lines[number].lstrip(' '))
                      > (start if field is None else literal if listed else field)):
                    # NOTE: docutils reads a paragraph's one line ending ``::``, with a line right after it deeper than
                    # its text or its item's, as a definition list's term, as napoleon writes fields (#3913, #3918).
                    literal = para = None
    return found


def releases(root: 'pathlib.Path') -> 'set[str]':
    """The releases a directive may name in the tree under ``root``: each changelog page's, the
    post-releases its *Also released* paragraph dates, the base version of ``__version__`` with the
    patch, minor and major release after it, since a directive may name the release in progress
    before its page exists, and :data:`EARLIER`. A page whose name is no version, such as an index,
    or is a pre-release or a development release names no release."""
    found = set(EARLIER)
    for page in (root / 'docs' / 'source' / 'changelog').glob('*.rst'):
        try:
            named = Version(page.stem)
        except InvalidVersion:
            continue
        if named.is_prerelease:  # true of a development release too
            continue
        found.add(str(named))
        for also in ALSO.finditer(page.read_text(encoding='utf-8')):
            for run in DATED.finditer(also['text']):
                found.update(POST.findall(run['run']))
                for first, last in RANGE.findall(run['run']):
                    found.update(f'{Version(first).base_version}.post{post}'
                                 for post in range(Version(first).post, Version(last).post + 1))
    match = DUNDER.search((root / 'pcapkit' / '__init__.py').read_text(encoding='utf-8'))
    if match is not None:
        version = Version(Version(match['version']).base_version)
        major, minor, micro = (*version.release, 0, 0)[:3]
        found.update((str(version), f'{major}.{minor}.{micro + 1}', f'{major}.{minor + 1}.0', f'{major + 1}.0.0'))
    return found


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

    def test_whitespace_opening_a_doc_comment_after_an_assignment_is_read(self) -> 'None':
        """napoleon strips an attribute's first line, so a tab, a space or a non-breaking space opening
        that doc-comment's text indents nothing, and the directive is read."""
        self.assertEqual(self.read('module.py', 'U = 1  #: \t.. versionadded:: 1.0.0rc1',
                                   'V = 2  #:  .. versionadded:: 1.0.0rc2',
                                   'W = 3  #: \u00a0.. versionadded:: 1.0.0rc3'),
                         [('module.py:1: versionadded', '1.0.0rc1'), ('module.py:2: versionadded', '1.0.0rc2'),
                          ('module.py:3: versionadded', '1.0.0rc3')])

    def test_a_tab_after_the_dots_of_a_doc_comment_after_an_assignment_is_not_read(self) -> 'None':
        """docutils' explicit markup takes only spaces after its ``..``, and Sphinx keeps that doc-comment's
        tabs, so a tab there makes a paragraph; a space there opens the directive, which is read."""
        self.assertEqual(self.read('module.py', 'Y = 4  #: ..\tversionadded:: 3.3',
                                   'Z = 5  #: .. versionadded:: 3.3'),
                         [('module.py:2: versionadded', '3.3')])

    def test_a_run_of_doc_comments_is_read_only_above_an_assignment_it_documents(self) -> 'None':
        """Sphinx's ``VariableCommentPicker`` takes a run of ``#:`` lines as the doc of an assignment, or a
        ``type`` statement, opening the line right after it, unless a ``#:`` comment follows its value, so a
        run below an inline doc-comment with nothing after it is not read, nor one past a blank line, above
        other code, above an augmented assignment or inside brackets; a ``type`` statement's after-comment
        is."""
        self.assertEqual(self.read(
            'module.py',
            'X = 1  #: int: .. note::', '#:', '#:    .. versionadded:: 1.0.0rc1', '',                       # 1
            'Y = 1  #: int: .. note::', '#:', '#:    .. versionadded:: 9.9.1', 'Z = 1', '',                 # 5
            '#: .. versionadded:: 1.0.0rc2', '', 'W = 1', '#: .. versionadded:: 1.0.0rc3', 'def f():',      # 10
            '    pass', '', '#: .. versionadded:: 1.0.0rc4', 'V = 1  #: Doc.',                               # 15
            '#: .. versionadded:: 1.0.0rc5', 'V += 1', '#: .. versionadded:: 1.0.0rc6', 'print(); U = 1',  # 19
            'T = [', '    #: .. versionadded:: 1.0.0rc7', '    1,', ']', '#: .. versionadded:: 9.9.2',      # 23
            'type S = int', 'type R = int  #: .. versionadded:: 9.9.3', '#: .. versionadded:: 1.0.0rc8',    # 28
        ), [('module.py:7: versionadded', '9.9.1'), ('module.py:27: versionadded', '9.9.2'),
            ('module.py:29: versionadded', '9.9.3')])

    def test_a_run_of_doc_comments_is_read_as_one_whatever_columns_its_lines_open_at(self) -> 'None':
        """Sphinx joins the ``#:`` lines right above an assignment whatever columns they open at, and
        dedents their text as one, so a line at another column goes on the paragraph above it, a literal
        block's body is the text indented past its paragraph's whatever columns hold it, and a directive
        in any of them is read, but not in a run past a blank line."""
        self.assertEqual(self.read(
            'module.py',
            'class C:', '    #: .. versionadded:: 9.9.1', '#: more', '    x = 1', '',                         # 1
            '#: Text.', '    #: .. versionadded:: 1.0.0rc1', 'X = 1', '',                                     # 6
            'class D:', '    #: Text.', '#: .. versionadded:: 1.0.0rc2', '    y = 1', '',                      # 10
            '#: .. versionadded:: 9.9.2', '    #: Text.', 'Y = 1', '',                                         # 15
            '#: Text.', '#:', '  #: .. versionadded:: 9.9.3', '#: More.', 'Z = 1', '',                         # 19
            '#: .. versionadded:: 1.0.0rc3', '    #: Text.', '', 'W = 1', '',                                  # 25
            '#: Text.', '#: Example::', '#:', '    #:   code', '    #:', '    #: .. versionadded:: 9.9.4',     # 30
            'Q = 1', '', '#: Text.', '    #: Example::', '    #:', '#:       code', '#:',                      # 36
            '#:     .. versionadded:: 1.0.0rc4', 'P = 1',                                                      # 43
        ), [('module.py:2: versionadded', '9.9.1'), ('module.py:15: versionadded', '9.9.2'),
            ('module.py:21: versionadded', '9.9.3'), ('module.py:35: versionadded', '9.9.4')])

    def test_a_docstring_s_line_opening_with_the_marker_of_a_doc_comment_is_text(self) -> 'None':
        """A docstring's line opening with ``#:`` is text, which Sphinx keeps as it is."""
        self.assertEqual(self.read(
            'module.py', 'def f():', '    """Summary.', '', '    #: .. versionadded:: 1.0.0rc1', '    """',
        ), [])

    def test_a_doc_comment_in_a_function_is_read_only_in_a_class_s_init(self) -> 'None':
        """Sphinx's ``VariableCommentPicker`` records a doc-comment in a function only in a class's
        ``__init__``, for an attribute of its first argument, a positional-only one too, or a ``type``
        statement, so not for a local name, in another function or a class in one, a method, or a
        function or a class in an ``__init__``; nor in a ``try`` statement's ``except`` or ``finally``
        clause."""
        self.assertEqual(self.read(
            'module.py',
            'def f():', '    #: .. versionadded:: 1.0.0rc1', '    x = 1',                                   # 1
            '    y = 1  #: .. versionadded:: 1.0.0rc2', '    type T = int  #: .. versionadded:: 1.0.0rc3', '',  # 4
            'class C:', '    def __init__(self, /):', '        #: .. versionadded:: 9.9.1', '        self.x = 1',  # 7
            '        self.y = 1  #: .. versionadded:: 9.9.2', '        #: .. versionadded:: 1.0.0rc4',      # 11
            '        z = 1', '        type U = int  #: .. versionadded:: 9.9.3', '',                        # 13
            '        def __init__(self):', '            self.w = 1  #: .. versionadded:: 1.0.0rc5', '',    # 16
            '        class D:', '            self.v = 1  #: .. versionadded:: 1.0.0rc6',                   # 19
            '        self.u = 1  #: .. versionadded:: 9.9.4', '',                                          # 21
            '    def h(self):', '        self.t = 1  #: .. versionadded:: 1.0.0rc7', '',                   # 23
            'def __init__(self):', '    self.s = 1  #: .. versionadded:: 1.0.0rc8', '',                    # 26
            'try:', '    A = 1  #: .. versionadded:: 9.9.5', 'except ImportError:',                        # 29
            '    A = 2  #: .. versionadded:: 1.0.0rc9', 'else:', '    B = 1  #: .. versionadded:: 9.9.6',  # 32
            'finally:', '    E = 1  #: .. versionadded:: 1.0.0rc10', '',                                   # 35
            'def g():', '    class B:', '        #: .. versionadded:: 1.0.0rc11', '        x = 1', '',     # 38
            'class G:', '    def __init__(self):', '        class H:',                                     # 43
            '            y = 1  #: .. versionadded:: 1.0.0rc12',                                           # 46
        ), [('module.py:9: versionadded', '9.9.1'), ('module.py:11: versionadded', '9.9.2'),
            ('module.py:14: versionadded', '9.9.3'), ('module.py:21: versionadded', '9.9.4'),
            ('module.py:30: versionadded', '9.9.5'), ('module.py:34: versionadded', '9.9.6')])

    def test_a_doc_comment_is_read_only_for_an_assignment_defining_a_name(self) -> 'None':
        """Sphinx's ``get_lvar_names`` takes an assignment outside a function to define each name it
        assigns, in a tuple or a list and starred too, but none when a target is an attribute or a
        subscript, or a tuple of only those, so no doc-comment of such an assignment is read."""
        self.assertEqual(self.read(
            'module.py',
            'class C:', '    pass', '', 'S = {}', 'C.attr = 1  #: .. versionadded:: 1.0.0rc1',              # 1
            '#: .. versionadded:: 1.0.0rc2', "S['k'] = 1", "a = S['j'] = 1  #: .. versionadded:: 1.0.0rc3",  # 6
            "S['m'], = 1,  #: .. versionadded:: 1.0.0rc4", "b, S['i'] = 1, 2  #: .. versionadded:: 9.9.1",  # 9
            '*c, = 1,  #: .. versionadded:: 9.9.2', '[d, (e, f)] = 1, (2, 3)  #: .. versionadded:: 9.9.3',  # 11
        ), [('module.py:10: versionadded', '9.9.1'), ('module.py:11: versionadded', '9.9.2'),
            ('module.py:12: versionadded', '9.9.3')])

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

    def test_a_non_breaking_space_opening_a_line_makes_a_paragraph(self) -> 'None':
        """docutils indents by spaces only, so a non-breaking space opening a page's line, or a docstring's
        past the margin Sphinx cuts, makes a paragraph; within that margin, or after a space, whose block
        docutils indents past it, the directive is read."""
        self.assertEqual(self.read('page.rst', '\u00a0.. versionadded:: 1.0.0rc1', 'Text.',
                                   '\u00a0.. versionadded:: 1.0.0rc2', '', '   \u00a0.. versionadded:: 9.9.9'),
                         [('page.rst:5: versionadded', '9.9.9')])
        self.assertEqual(self.read('module.py', 'def f():', '    """Summary.', '',
                                   '       \u00a0.. versionadded:: 9.9.8', '',
                                   '        \u00a0.. versionadded:: 1.0.0rc3', '', '        Text.', '    """'),
                         [('module.py:4: versionadded', '9.9.8')])

    def test_a_non_breaking_space_at_the_edge_the_line_before_sets_makes_a_paragraph(self) -> 'None':
        """A non-breaking space at the edge the line before sets, a field's, an item's, a quote's or a
        directive's, makes a paragraph, after another too; past that edge, or where it sets the edge, the
        directive is read, as it is past a docstring's first line, which sets none."""
        self.assertEqual(self.read(
            'page.rst',
            'Para.', '', ':Field: Text.', '   More.', '', '   \u00a0.. versionadded:: 9.9.1', '',         # 1
            'Para.', '', '* Item', '', '  \u00a0.. versionadded:: 9.9.2', '', 'Para.', '', '* Item',      # 8
            '  \u00a0.. versionadded:: 9.9.3', '', 'Para.', '', '   Quote.', '',                          # 17
            '   \u00a0.. versionadded:: 9.9.4', '', 'Para.', '', '1. Item', '',                           # 23
            '   \u00a0.. versionadded:: 9.9.5', '', 'Para.', '', '.. note:: Text.', '   More.', '',       # 29
            '   \u00a0.. versionadded:: 9.9.6', '', 'Para.', '', ':Field: Text.', '',                     # 36
            '   \u00a0.. versionadded:: 1.0.0rc1', '', 'Para.', '', '* Item', '',                         # 42
            '    \u00a0.. versionadded:: 1.0.0rc2', '', 'Para.', '', '* Item', '',                        # 48
            '  \u00a0.. versionadded:: 9.9.10', '', '  \u00a0.. versionadded:: 9.9.11',                   # 54
        ), [('page.rst:42: versionadded', '1.0.0rc1'), ('page.rst:48: versionadded', '1.0.0rc2')])
        self.assertEqual(self.read('module.py', 'def g():', '    """Summary.', '',
                                   '    \u00a0.. deprecated:: 1.0.0rc6', '    """'),
                         [('module.py:4: deprecated', '1.0.0rc6')])

    def test_a_non_breaking_space_at_the_edge_of_a_block_a_line_is_in_makes_a_paragraph(self) -> 'None':
        """A non-breaking space at an item's edge makes a paragraph after a deeper line too, a directive's
        body's, a nested item's or a quote's; once a line at a lesser edge has ended that block, it opens a
        quote, where the directive is read."""
        rows = ((('* Item', '', '  .. note::', '', '     Body.', ''), '  ', []),
                (('* A', '', '  * B', '', '    Deep.', ''), '  ', []),
                (('* Item', '', '  Text.', '', '     Deeper.', ''), '  ', []),
                (('Para.', '', '   Quote.', '', 'Para.', ''), '   ', ['9.9.9']),
                (('* A', '', '  * B', '', '    Deep.', '', 'Para.', ''), '  ', ['9.9.9']))
        for row, edge, read in rows:
            with self.subTest(row=row):
                self.assertEqual([version for _, version in self.read(
                    'page.rst', *row, f'{edge}\u00a0.. versionadded:: 9.9.9')], read)
                self.assertEqual([version for _, version in self.read(
                    'module.py', 'def f():', '    """Summary.', '', *(f'    {line}' if line else '' for line in row),
                    f'    {edge}\u00a0.. versionadded:: 9.9.9', '    """')], read)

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

    def test_a_quoted_literal_block_follows_a_blank_line(self) -> 'None':
        """With no blank line after a paragraph ending ``::``, docutils' paragraph goes on through a quoted
        line and a directive line after it, at the top level and in a field."""
        self.assertEqual(self.read(
            'page.rst',
            'Text::', '> quoted', '.. versionadded:: 1.0.0rc1', '',                                 # 1
            ':Field: Text::', '        > quoted', '        .. versionadded:: 1.0.0rc2', '',          # 5
            '.. versionadded:: 9.9.9',                                                              # 9
        ), [('page.rst:9: versionadded', '9.9.9')])

    def test_one_line_ending_with_a_deeper_line_right_after_it_is_a_term(self) -> 'None':
        """docutils reads a paragraph's one line ending ``::``, with a deeper line right after it, as a
        definition list's term, as napoleon writes a field's text outside :data:`UNFIXED`; a longer
        paragraph's, a field's or an unfixed entry's opens a literal block or goes on."""
        self.assertEqual(self.read(
            'page.rst',
            'Text::', '   .. versionadded:: 1.0.0rc3', '', '* Item::',                                    # 1
            '    .. versionadded:: 1.0.0rc4', '', 'Some', 'text::', '   .. versionadded:: 9.9.7',         # 5
            '', ':Field: Ex::', '   .. versionadded:: 9.9.8',                                             # 10
        ), [('page.rst:2: versionadded', '1.0.0rc3'), ('page.rst:5: versionadded', '1.0.0rc4')])
        self.assertEqual(self.read(
            'module.py',
            'def f():', '    """Summary.', '', '    Args:', '        x: Ex::',                            # 1
            '            .. deprecated:: 1.0.0rc5', '', '    Warns:', '        UserWarning: Ex::',        # 6
            '            .. deprecated:: 1.0.0rc6', '', '    Raises:', '        ValueError: Ex::',        # 10
            '            .. deprecated:: 9.9.9', '', '    Returns:', '        Ex::',                      # 14
            '            .. deprecated:: 1.0.0rc7', '    """',                                            # 18
        ), [('module.py:6: deprecated', '1.0.0rc5'), ('module.py:10: deprecated', '1.0.0rc6'),
            ('module.py:18: deprecated', '1.0.0rc7')])

    def test_a_bare_marker_or_a_short_overline_with_an_indented_line_after_it_is_a_term(self) -> 'None':
        """A paragraph's one line ending ``::`` with a line at its edge right after it goes on, but a bare
        ``::``, or an overline under four characters, is text: a definition list's term, with an indented
        line right after it, or a paragraph's first line, which a deeper line below it ends as a block
        quote; a longer overline's title is not read, at a docstring's margin too, though in a list item
        the line after one is."""
        self.assertEqual(self.read(
            'page.rst',
            'Para.', '', 'Text::', '.. versionadded:: 9.9.1', '', 'Para.', '', '* Item', '', '  ::',      # 1
            '    .. versionadded:: 1.0.0rc1', '', 'Para.', '', '::',                                      # 11
            '   .. versionadded:: 1.0.0rc2', '', 'Para.', '', '::', '.. versionadded:: 9.9.2', '',        # 16
            'Para.', '', '::::', '   .. versionadded:: 9.9.3', '', 'Para.', '', ':::',                    # 23
            '   .. versionadded:: 1.0.0rc3',                                                              # 31
        ), [('page.rst:11: versionadded', '1.0.0rc1'), ('page.rst:16: versionadded', '1.0.0rc2'),
            ('page.rst:31: versionadded', '1.0.0rc3')])
        self.assertEqual(self.read('module.py', 'def f():', '    """Summary.', '',
                                   '    ::', '        .. deprecated:: 1.0.0rc5', '    """'),
                         [('module.py:5: deprecated', '1.0.0rc5')])
        self.assertEqual(self.read(
            'module.py',
            '"""Summary.', '', 'Para.', '', '::::', '    .. versionadded:: 9.9.1', '"""', '', '',         # 1
            'class C:', '    """Summary.', '', '    Para.', '', '    ::::',                               # 10
            '        .. versionadded:: 9.9.2', '    """', '', '', 'def f():', '    """Summary.', '',      # 16
            '    Para.', '', '    ::::', '        .. versionadded:: 9.9.3', '    """', '', '',            # 23
            'def g():', '    """Summary.', '', '    Para.', '', '    :::',                                # 30
            '        .. versionadded:: 1.0.0rc1', '    """', '', '', 'def h():', '    """Summary.',       # 36
            '', '    Para.', '', '    ::', '        .. versionadded:: 1.0.0rc2', '    """', '', '',       # 42
            'def i():', '    """Summary.', '', '    * Item', '', '      ::::',                            # 50
            '          .. versionadded:: 1.0.0rc3', '    """',                                            # 56
        ), [('module.py:36: versionadded', '1.0.0rc1'), ('module.py:46: versionadded', '1.0.0rc2'),
            ('module.py:56: versionadded', '1.0.0rc3')])
        self.assertEqual(self.read(
            'page.rst',
            'Para.', '', '::', 'Title', '   .. versionadded:: 1.0.0rc1', '', 'Para.', '', ':::',          # 1
            'Title', '   .. versionadded:: 1.0.0rc2', '', 'Para.', '', '::::', 'Title',                   # 10
            '   .. versionadded:: 9.9.1',                                                                 # 17
        ), [('page.rst:5: versionadded', '1.0.0rc1'), ('page.rst:11: versionadded', '1.0.0rc2')])
        self.assertEqual(self.read(
            'module.py',
            'def f():', '    """Summary.', '', '    Para.', '', '    ::', '    Title',                    # 1
            '        .. versionadded:: 1.0.0rc3', '    """', '', '', 'def g():', '    """Summary.',       # 8
            '', '    Para.', '', '    ::::', '    Title', '        .. versionadded:: 9.9.2',              # 14
            '    """',                                                                                    # 20
        ), [('module.py:8: versionadded', '1.0.0rc3')])

    def test_four_or_more_colons_open_no_literal_block(self) -> 'None':
        """docutils reads four or more colons opening a block as a transition or a title's adornment, not a
        literal block's opening, so the indented directive after one runs, past its title too."""
        rows = (('Para.', '', '::::', 'Title', '::::', '   .. versionadded:: 9.9.1'),
                ('Para.', '', '::::', '', '   .. versionadded:: 9.9.2'),
                ('Para.', '', '::::', 'Title', '', '   .. versionadded:: 9.9.3'),
                ('Para.', '', ':::::', '', '   .. versionadded:: 9.9.4'),
                ('Para.', '', '::::', 'Title', '::::', '', '   .. versionadded:: 9.9.5'))
        for row in rows:
            with self.subTest(row=row):
                self.assertEqual(self.read('page.rst', *row), [(f'page.rst:{len(row)}: versionadded', row[-1][-5:])])
                self.assertEqual(self.read('module.py', 'def f():', '    """Summary.', '',
                                           *(f'    {line}' if line else '' for line in row), '    """'),
                                 [(f'module.py:{len(row) + 3}: versionadded', row[-1][-5:])])

    def test_an_underline_ends_a_paragraph_on_its_second_line_only(self) -> 'None':
        """docutils takes a paragraph's second line as an underline, opening no literal block, unless it is
        under four characters and narrower than the first; a later one goes on the paragraph. An overline
        under four characters holds a title no wider, by columns, under the same line, and is text otherwise."""
        rows = ((('Para.', 'more', '----'), False), (('Para.', '--'), False), (('Pa', '--'), True),
                (('Para.', '::::', ''), True), (('* Item', '', '  Para.', '  ::::', ''), True),
                (('Para.', 'more', '::::', ''), False), (('Para.', '', '==', 'Ti', '=='), True),
                (('Para.', '', '==', 'Title', '=='), False), (('Para.', '', '==', 'Abc', '=='), False),
                (('Para.', '', '===', 'Abc', '==='), True), (('Para.', '', '==', 'Ti', '--'), False),
                (('Para.', '', '==', ' T', '=='), True), (('Para.', '', '==', '中', '=='), True),
                (('Para.', '', '==', ' Ti', '=='), False), (('Para.', '', '==', '中中', '=='), False),
                (('Para.', '', '::', 'Ti', '::', ''), True), (('Para.', '', '中中', '---'), False),
                (('Para.', '', '中中', '----'), True))
        for row, read in rows:
            edge = '    ' if row[-1] == '' and row[0] == '* Item' else '   ' if row[-1] == '' else ''
            expected = [(f'page.rst:{len(row) + 1}: versionadded', '9.9.9')] if read else []
            with self.subTest(row=row):
                self.assertEqual(self.read('page.rst', *row, f'{edge}.. versionadded:: 9.9.9'), expected)
                self.assertEqual([version for _, version in self.read(
                    'module.py', 'def f():', '    """Summary.', '', *(f'    {line}' if line else '' for line in row),
                    f'    {edge}.. versionadded:: 9.9.9', '    """')], ['9.9.9'] if read else [])

    def test_an_underline_below_explicit_markup_is_measured_from_its_text(self) -> 'None':
        """docutils reads explicit markup's text as its block's first line, so a short line below it is an
        underline only when no narrower than that text."""
        rows = ('.. note:: Ab', '   ---', '   .. versionadded:: 9.9.9', '',
                '.. note:: Abcd', '   ---', '   .. versionadded:: 1.0.0rc1')
        self.assertEqual(self.read('page.rst', *rows), [('page.rst:3: versionadded', '9.9.9')])
        self.assertEqual(self.read('module.py', 'def f():', '    """Summary.', '',
                                   *(f'    {line}' if line else '' for line in rows), '    """'),
                         [('module.py:6: versionadded', '9.9.9')])

    def test_a_short_adornment_line_past_the_margin_is_text(self) -> 'None':
        """Where docutils allows no title, in a list item, a quote or a field, it reads a line under four
        characters that could be an adornment as text, so a directive line at its edge right after it goes
        on its paragraph."""
        rows = (('* Item', '', '  ::'), ('* Item', '', '  :::'), ('* Item', '', '  --'), ('* ::',),
                ('Para.', '', '   :::'), (':F: Text.', '', '   :::'))
        for row in rows:
            edge = ' ' * (len(row[-1]) - len(row[-1].lstrip(' *')))
            with self.subTest(row=row):
                self.assertEqual(self.read('page.rst', *row, f'{edge}.. versionadded:: 1.0.0rc1'), [])
                self.assertEqual(self.read('module.py', 'def f():', '    """Summary.', '',
                                           *(f'    {line}' if line else '' for line in row),
                                           f'    {edge}.. versionadded:: 1.0.0rc1', '    """'), [])

    def test_a_line_block_s_line_holds_the_lines_indented_past_it(self) -> 'None':
        """A line block's line goes on on the lines indented past its ``|``, up to a blank line or one at
        or left of the ``|``, as docutils' ``line_block_line`` reads it."""
        self.assertEqual(self.read('page.rst', '| x::', '   .. versionadded:: 9.9.4', '', 'Para.', '',
                                   '| x::', '', '   .. versionadded:: 1.0.0rc4'),
                         [('page.rst:8: versionadded', '1.0.0rc4')])
        self.assertEqual(self.read('page.rst', '| x', '.. versionadded:: 1.0.0rc4', '', 'Para.', '',
                                   '| x', '| y', '  .. versionadded:: 9.9.4', '', 'Para.', '',
                                   '* | x', '  .. versionadded:: 1.0.0rc5'),
                         [('page.rst:2: versionadded', '1.0.0rc4'), ('page.rst:13: versionadded', '1.0.0rc5')])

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
        found = self.read('page.rst', '.. version-added:: 1.0.0', '.. version-changed:: 1.1.0',
                          '.. Version-Deprecated:: 1.2.0', '.. version-removed:: 1.0.0rc1')
        self.assertEqual(found, [('page.rst:1: version-added', '1.0.0'), ('page.rst:2: version-changed', '1.1.0'),
                                 ('page.rst:3: Version-Deprecated', '1.2.0'),
                                 ('page.rst:4: version-removed', '1.0.0rc1')])
        self.assertEqual([where for where, version in found if version not in releases(ROOT)],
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
        self.assertEqual([where for where, version in found if version not in releases(ROOT)],
                         ['page.rst:1: versionadded'])

    def test_a_directive_continuing_a_paragraph_is_not_read(self) -> 'None':
        """With no blank line before it, docutils reads a directive line at a paragraph's edge as its text,
        after a list item's or a field's too, but not after a title, a list, a field, markup, an option, a
        line block or a definition. In a module both lines are in one string or run of ``#:`` lines, so one
        after code is read, and so is one indented past a docstring's first line, whose edge Sphinx takes
        from the lines after."""
        self.assertEqual(self.read(
            'page.rst',
            'Some text.', '.. versionadded:: 1.0.0rc1', '',                    # 1
            '* Item.', '  .. versionchanged:: 1.0.0rc2', '',                   # 4
            ':Field: Text.', '   More.', '   .. deprecated:: 1.0.0rc3', '',    # 7
            'Title', '=====', '.. versionadded:: 9.9.9', '',                   # 11
            '* Item.', '.. versionchanged:: 9.9.8', '',                        # 15
            ':Field: Text.', '.. deprecated:: 9.9.7', '',                      # 18
            '.. note:: Text.', '.. versionremoved:: 9.9.6', '',                # 21
            '-v  Verbose.', '.. versionadded:: 9.9.5', '',                     # 24
            '| Line.', '.. versionadded:: 9.9.4', '',                          # 27
            'Term', '   Definition.', '.. versionadded:: 9.9.3',               # 30
        ), [('page.rst:13: versionadded', '9.9.9'), ('page.rst:16: versionchanged', '9.9.8'),
            ('page.rst:19: deprecated', '9.9.7'), ('page.rst:22: versionremoved', '9.9.6'),
            ('page.rst:25: versionadded', '9.9.5'), ('page.rst:28: versionadded', '9.9.4'),
            ('page.rst:32: versionadded', '9.9.3')])
        self.assertEqual(self.read(
            'module.py',
            'class A:', '    """Doc.', '', '    Some text.', '    .. versionadded:: 1.0.0rc4', '    """', '',  # 1
            '    #: Some text.', '    #: More.', '    #: .. versionchanged:: 1.0.0rc5', '    x = 1',          # 8
            '    #: .. versionchanged:: 9.9.2', '    y = 2', '',                                             # 12
            '    def f(self):', '        """Summary.', '        .. versionadded:: 9.9.1', '',                # 15
            '      Odd.', '        """',                                                                     # 19
        ), [('module.py:12: versionchanged', '9.9.2'), ('module.py:17: versionadded', '9.9.1')])

    def test_a_directive_opening_a_docstring_is_read(self) -> 'None':
        """Sphinx's ``prepare_docstring`` drops the whitespace opening a docstring, after its tabs expand, so
        a directive right after the quotes runs, whatever the string's prefix; another string's is not a
        docstring's."""
        self.assertEqual(self.read(
            'module.py',
            '""".. versionadded:: 1.0.0rc1', '', 'Text.', '"""', '',               # 1
            'class A:', "    r'''.. versionchanged:: 1.0.0rc2'''", '',               # 6
            '    async def f(self):', '        U"\\t.. deprecated:: 1.0.0rc3"', '',  # 9
            'def g():', "    u'.. versionremoved:: 1.0.0rc4'", '',                   # 12
            'def h():', '    print()', '    """.. versionadded:: 9.9.9"""', '',      # 15
            'h(""".. versionadded:: 9.9.8""")',                                      # 19
        ), [('module.py:1: versionadded', '1.0.0rc1'), ('module.py:7: versionchanged', '1.0.0rc2'),
            ('module.py:10: deprecated', '1.0.0rc3'), ('module.py:13: versionremoved', '1.0.0rc4')])

    def test_a_directive_opening_an_attribute_docstring_is_read(self) -> 'None':
        """Sphinx takes a string after an assignment as the attribute's docstring, its first line stripped,
        so a directive right after its quotes runs; not after another statement."""
        self.assertEqual(self.read(
            'module.py',
            'X = 1', '""".. versionadded:: 1.0.0rc1"""', '',                                           # 1
            'class A:', '    x: int = 1', "    '''\t.. versionchanged:: 1.0.0rc2", '', '    Text.',     # 4
            "    '''", '',                                                                             # 9
            '    def __init__(self):', '        self.y = 2', '        r""".. deprecated:: 1.0.0rc3"""',  # 11
            '', 'X += 1', '""".. versionadded:: 9.9.9"""',                                             # 14
        ), [('module.py:2: versionadded', '1.0.0rc1'), ('module.py:6: versionchanged', '1.0.0rc2'),
            ('module.py:13: deprecated', '1.0.0rc3')])

    def test_a_docstring_going_on_past_a_backslash_is_read_once(self) -> 'None':
        """A docstring's first line going on past a backslash is its source's next line, read there once."""
        self.assertEqual(self.read(
            'module.py',
            '"""\\', '.. versionadded:: 1.0.0rc1', '', 'Text.', '"""', '',  # 1
            'X = 1', "'''\\", '.. versionchanged:: 1.0.0rc2', "'''",        # 7
        ), [('module.py:2: versionadded', '1.0.0rc1'), ('module.py:9: versionchanged', '1.0.0rc2')])

    def test_a_google_entry_is_read_as_napoleon_writes_its_field(self) -> 'None':
        """napoleon writes an entry's text past its colon, a role passed over, as its field's first line,
        and a ``Returns`` section's first line's past its type, so a directive there runs; an entry's text
        goes on on its next lines, one with no colon is a name, and a ``Warns`` entry's text follows its
        name."""
        self.assertEqual(self.read(
            'module.py',
            'def f(x, y):', '    """Summary.', '', '    Args:',                                     # 1
            '        x (:class:`int`): .. versionadded:: 1.0.0rc1',                                  # 5
            '        y: Text.', '            .. versionadded:: 9.9.9', '        .. versionadded:: 9.9.8', '',  # 6
            '    Raises:', '        ValueError: .. deprecated:: 1.0.0rc2', '',                       # 10
            '    Warns:', '        UserWarning: .. deprecated:: 9.9.7', '',                          # 13
            '    Returns:', '        int: .. versionchanged:: 1.0.0rc3', '    """',                  # 16
        ), [('module.py:5: versionadded', '1.0.0rc1'), ('module.py:11: deprecated', '1.0.0rc2'),
            ('module.py:17: versionchanged', '1.0.0rc3')])

    def test_an_option_list_item_holds_its_text(self) -> 'None':
        """docutils runs a directive past an option list item's options, and holds its literal block past
        the least indent of its lines after, as a field's."""
        self.assertEqual(self.read(
            'page.rst',
            '-v  .. versionremoved:: 1.0.0rc1', '',                                                  # 1
            '-v  Verbose::', '', '        code', '', '    .. deprecated:: 1.0.0rc2', '',             # 3
            '--all, -a  Every::', '', '            code', '', '           .. versionchanged:: 1.0.0rc3',  # 9
        ), [('page.rst:1: versionremoved', '1.0.0rc1'), ('page.rst:7: deprecated', '1.0.0rc2'),
            ('page.rst:13: versionchanged', '1.0.0rc3')])

    def test_a_line_block_or_a_doctest_opens_no_literal_block(self) -> 'None':
        """A line block's or a doctest block's ``::`` opens no literal block, so a directive indented after
        it is read."""
        self.assertEqual(self.read('page.rst', '| Example::', '', '   .. versionadded:: 1.0.0rc1', '',
                                   '>>> print(1)  # e.g.::', '', '   .. versionchanged:: 1.0.0rc2'),
                         [('page.rst:3: versionadded', '1.0.0rc1'), ('page.rst:7: versionchanged', '1.0.0rc2')])

    def test_a_google_entry_holds_its_literal_block_as_napoleon_writes_it(self) -> 'None':
        """An entry's literal block holds the lines past its body's edge, or when the block's first line is
        at that edge the whole block, which napoleon's ``_fix_field_desc`` indents; ``Attributes`` and
        ``Raises`` entries go without it."""
        self.assertEqual(self.read(
            'module.py',
            'def f(x, y):', '    """Summary.', '', '    Args:',                                              # 1
            '        x: Example::', '', '                code', '', '            .. versionadded:: 1.0.0rc1',  # 5
            '        y: Example::', '', '            code', '', '            .. versionadded:: 9.9.9', '',    # 10
            '    Raises:', '        ValueError: Example::', '', '            code', '',                         # 16
            '            .. versionchanged:: 1.0.0rc2', '',                                                     # 21
            '    Attributes:', '        z: Example::', '', '            code', '',                              # 23
            '            .. deprecated:: 1.0.0rc3', '    """',                                                  # 28
        ), [('module.py:9: versionadded', '1.0.0rc1'), ('module.py:21: versionchanged', '1.0.0rc2'),
            ('module.py:28: deprecated', '1.0.0rc3')])

    def test_a_warns_entry_is_read_as_napoleon_writes_its_field(self) -> 'None':
        """napoleon writes a ``Warns`` entry's text after its name and ``--``, so a directive opening it
        runs nowhere, but holds the text's block as an ``Args`` entry's: its literal block ends at the
        body's edge, and a directive line there right after the text goes on its paragraph."""
        self.assertEqual(self.read(
            'module.py',
            'def f():', '    """Summary.', '', '    Warns:', '        UserWarning: Example::', '',      # 1
            '                code', '', '            .. deprecated:: 1.0.0rc1', '    """', '',             # 7
            'def g():', '    """Summary.', '', '    Warns:', '        UserWarning: Text.',                 # 12
            '            .. deprecated:: 9.9.9', '', '        RuntimeWarning: .. deprecated:: 9.9.8',      # 17
            '    """',                                                                                    # 20
        ), [('module.py:9: deprecated', '1.0.0rc1')])

    def test_a_warns_entry_s_text_below_its_name_follows_the_name(self) -> 'None':
        """napoleon's ``_strip_empty`` opens an empty ``Warns`` entry's text on its next line that is not
        blank, after the name and ``--``, so a directive there runs nowhere, unless ``_is_list`` or a
        ``::`` starts it on its own line, as a deeper next line does on the entry's line too."""
        self.assertEqual(self.read(
            'module.py',
            'def f():', '    """Summary.', '', '    Warns:', '        UserWarning:',                      # 1
            '            .. deprecated:: 1.0.0rc1', '        RuntimeWarning:', '',                           # 6
            '            .. deprecated:: 1.0.0rc2', '    """', '',                                           # 9
            'def g():', '    """Summary.', '', '    Warns:', '        UserWarning:',                      # 12
            '            .. deprecated:: 9.9.9', '                Content.', '    """', '',                # 17
            'def h():', '    """Summary.', '', '    Warns:', '        UserWarning: .. deprecated:: 9.9.8',  # 21
            '                Content.', '            Edge.', '        RuntimeWarning:',                     # 26
            '            .. deprecated::', '    """',                                                       # 29
        ), [('module.py:17: deprecated', '9.9.9'), ('module.py:25: deprecated', '9.9.8'),
            ('module.py:29: deprecated', '')])

    def test_a_numpy_warns_entry_is_read_as_napoleon_writes_its_field(self) -> 'None':
        """napoleon's NumpyDocstring writes a ``Warns`` or ``Warn`` section, in any case, as a Google one: an
        entry's line is its name, and its text's first line goes after the name and ``--``, so a directive in
        either runs nowhere, past blank lines too; a later block of the text runs, as does one starting it on
        its own line or past two blank lines, which end the section, and an admonition's."""
        directive = '.. versionadded:: 9.9.9'
        rows = ((('Warns', '-----', 'UserWarning', f'    {directive}'), False),
                (('Warns', '-----', 'UserWarning : Text', f'    {directive}'), False),
                (('Warns', '-----', ': Text', f'    {directive}'), False), (('Warns', '-----', directive), False),
                (('Warns', '-----', '', '', 'UserWarning', f'    {directive}'), False),
                (('Warn', '----', 'UserWarning', f'    {directive}'), False),
                (('warns', '-----', 'UserWarning', f'    {directive}'), False),
                (('Warns', '-----', 'UserWarning', '    Text.', 'RuntimeWarning', f'    {directive}'), False),
                (('Warns', '-----', 'UserWarning', '    Text.', '', f'    {directive}'), True),
                (('Warns', '-----', 'UserWarning', '    Text.', '', '', directive), True),
                (('Warns', '-----', 'UserWarning', '    Text.', '', '', f'    {directive}'), True),
                (('Warns', '-----', 'UserWarning', f'    {directive}', '      Deeper.'), True),
                (('Warnings', '--------', f'    {directive}'), True),
                (('Warns', '-:-', 'UserWarning', f'    {directive}'), False),
                (('Para.', '', '  Warns', '  -----', '  UserWarning', f'      {directive}'), True),
                (('* Item', '', '  Warns', '  -----', '  UserWarning', f'      {directive}'), True))
        for row, read in rows:
            with self.subTest(row=row):
                self.assertEqual([version for _, version in self.read(
                    'module.py', 'def f():', '    """Summary.', '', *(f'    {line}' if line else '' for line in row),
                    '    """')], ['9.9.9'] if read else [])

    def test_an_attribute_s_first_line_is_read_past_each_colon_napoleon_splits_it_at(self) -> 'None':
        """napoleon's two passes each split the first line that is not blank of an attribute's, a data's or
        a property's doc, a cached property's or a doc-comment's too, at a colon with text past it, so a
        directive past one or two colons runs, and the paragraph it opens goes on from there; not past a
        third, on a later line, nor in a function's docstring, a setter's too."""
        self.assertEqual(self.read(
            'module.py',
            'X = 1', '"""int: .. versionadded:: 9.9.1"""', 'Y = 1', '"""int: str: .. versionadded:: 9.9.2"""',  # 1
            'Z = 1', '"""a: b: c: .. versionadded:: 1.0.0rc1"""', '#: int: .. versionadded:: 9.9.3', 'W = 1',  # 5
            'V = 1  #: int: .. versionadded:: 9.9.4', 'U = 1', '"""', 'int: .. versionadded:: 9.9.5', '',      # 9
            'a: .. versionadded:: 1.0.0rc2', '"""', 'T = 1', '"""int: .. note:: A', '.. versionadded:: 9.9.6',  # 14
            '"""', '#: int: .. note:: A', '#: .. versionadded:: 9.9.7', 'S = 1',                               # 19
            'R = 1', '"""int: Text.', '.. versionadded:: 1.0.0rc3', '"""',                                     # 23
            '#: int: Text.', '#: .. versionadded:: 1.0.0rc4', 'Q = 1', 'P = 1', '"""int:',                     # 27
            '.. versionadded:: 1.0.0rc5', '"""', 'O = 1', '"""', 'int: str: .. note:: A',                      # 32
            '.. versionchanged:: 9.9.10', '"""',                                                               # 37
            'class C:', '    y = 1', '    """int: .. versionadded:: 9.9.8"""', '', '    @property',             # 39
            '    def p(self):', '        """int: .. versionadded:: 9.9.9"""', '', '    @p.setter',              # 44
            '    def p(self, value):', '        """int: .. versionadded:: 1.0.0rc7"""', '',                     # 48
            '    @functools.cached_property', '    def q(self):', '        """int: .. deprecated:: 9.9.11"""',  # 51
            '', '', 'def f():', '    """int: .. versionadded:: 1.0.0rc6"""',                                # 54
        ), [('module.py:2: versionadded', '9.9.1'), ('module.py:4: versionadded', '9.9.2'),
            ('module.py:7: versionadded', '9.9.3'), ('module.py:9: versionadded', '9.9.4'),
            ('module.py:12: versionadded', '9.9.5'), ('module.py:18: versionadded', '9.9.6'),
            ('module.py:21: versionadded', '9.9.7'), ('module.py:37: versionchanged', '9.9.10'),
            ('module.py:41: versionadded', '9.9.8'), ('module.py:45: versionadded', '9.9.9'),
            ('module.py:53: deprecated', '9.9.11')])

    def test_markup_where_a_doc_s_first_line_starts_opens_no_literal_block(self) -> 'None':
        """A docstring's first line is read past its quotes, and an attribute's or a doc-comment's past
        each colon napoleon splits it at, so explicit markup or four or more colons there, ending ``::``,
        opens no literal block and the content below it runs; text ending ``::`` there still opens one."""
        self.assertEqual(self.read(
            'module.py',
            'X = 1', '"""int: .. note::', '', '   .. versionadded:: 9.9.1', '', 'Text.', '"""',              # 1
            '#: int: .. note::', '#:', '#:    .. versionadded:: 9.9.2', '#:', '#: Text.', 'Y = 1',        # 8
            'Z = 1', '"""', 'int: .. note::', '', '   .. versionadded:: 9.9.3', '', 'Text.', '"""',       # 14
            'W = 1', '"""', 'int: ::::', '', '   .. versionadded:: 9.9.4', '"""',                          # 22
            'V = 1', '"""int: ::::', '', '   .. versionadded:: 9.9.5', '"""',                              # 28
            'U = 1', '"""int: Text::', '', '   .. versionadded:: 1.0.0rc1', '', 'Text.', '"""',             # 33
            'def f():', '    """.. note::', '', '       .. versionadded:: 9.9.6', '', '    Text.', '    """',  # 40
            '', 'def g():', '    """Text::', '', '        .. versionadded:: 1.0.0rc2', '', '    Text.',     # 47
            '    """',                                                                                    # 54
        ), [('module.py:4: versionadded', '9.9.1'), ('module.py:10: versionadded', '9.9.2'),
            ('module.py:18: versionadded', '9.9.3'), ('module.py:26: versionadded', '9.9.4'),
            ('module.py:31: versionadded', '9.9.5'), ('module.py:43: versionadded', '9.9.6')])

    def test_a_warns_entry_s_text_opening_with_a_list_is_read_on_its_own_line(self) -> 'None':
        """napoleon's ``_is_list`` starts a ``Warns`` entry's text that opens with its bullet or
        enumerator on a line of its own, where docutils reads the list, so a directive in its item runs,
        and in a line at the entry's body's edge, which after a bullet opens the next item or ends the list
        and after an enumerator, with text or none, goes on its paragraph, docutils taking no item unless
        the second line is indented or opens the next one; after any other marker the text stays after the
        entry's name and ``--``."""
        self.assertEqual(self.read(
            'module.py',
            'def f():', '    """Summary.', '', '    Warns:',                                               # 1
            '        A: * .. versionadded:: 9.9.1', '        B: - .. versionadded:: 9.9.2',                 # 5
            '        C: + .. versionadded:: 9.9.3', '        D: 1. .. versionadded:: 9.9.4',                # 7
            '        E: (a) .. versionadded:: 9.9.5', '        F: #. .. versionadded:: 9.9.6',              # 9
            '        G: i. .. versionadded:: 9.9.7', '        H: A. .. versionadded:: 9.9.8',               # 11
            '        I: (iv) .. versionadded:: 9.9.9', '        J: 12. .. versionadded:: 9.9.10',           # 13
            '        K: * 1) .. versionadded:: 9.9.11', '        L: 1) .. versionadded:: 1.0.0rc1',         # 15
            '        M: • .. versionadded:: 1.0.0rc2', '        N: *.. versionadded:: 1.0.0rc3',        # 17
            '        O: (1 .. versionadded:: 1.0.0rc4', '    """', '',                                     # 19
            'def g():', '    """Summary.', '', '    Warn:', '        A: * .. versionadded:: 9.9.12',  # 22
            '        B: iv. .. versionadded:: 9.9.13', '        C: IV. .. versionadded:: 9.9.14',     # 27
            '        D: * Text', '            * .. versionadded:: 9.9.15',                            # 29
            '        E: * Text', '            .. versionadded:: 9.9.16',                              # 31
            '        F: 1. Text', '           more.', '           .. versionadded:: 1.0.0rc5',        # 33
            '        G: 1. Text', '           .. versionadded:: 1.0.0rc6',                            # 36
            '        H: 1. Text', '              .. versionadded:: 1.0.0rc7',                         # 38
            '        I: (a) Text', '            .. versionadded:: 1.0.0rc8',                          # 40
            '        J: iv. Text', '            .. versionadded:: 1.0.0rc9',                          # 42
            '        K: 10. Text', '            .. versionadded:: 1.0.0rc10',                         # 44
            '        L: 1. Text', '              more.', '           .. versionadded:: 9.9.17',       # 46
            '        M: #. Text', '            .. versionadded:: 1.0.0rc11',                          # 49
            '        N: 1. Text', '           2. .. versionadded:: 9.9.18',                           # 51
            '        O: (a) Text', '            (b) .. versionadded:: 9.9.19',                        # 53
            '        P: 1. Text', '           3. .. versionadded:: 1.0.0rc12',                        # 55
            '        Q: 1. Text', '           #. .. versionadded:: 9.9.20',                           # 57
            '        R: iv. Text', '            v. .. versionadded:: 9.9.21',                         # 59
            '        S: i. Text', '           ii. .. versionadded:: 9.9.22',                          # 61
            '        T: iv. Text', '            w. .. versionadded:: 1.0.0rc13',                      # 63
            '        U: - Text', '            - .. versionadded:: 9.9.23',                            # 65
            '        V: + Text', '            .. versionadded:: 9.9.24',                              # 67
            '        W: 1. Text', '           more.', '           2. .. versionadded:: 1.0.0rc14',    # 69
            '        X: IV. Text', '            V. .. versionadded:: 9.9.25', '    """', '',          # 72
            'def h():', '    """Summary.', '', '    Warns:',                                          # 76
            '        A: z. Text', '           #. .. versionadded:: 1.0.0rc15',                        # 80
            '        B: (Z) Text', '           (#) .. versionadded:: 1.0.0rc16',                      # 82
            '        C: mmmmcmxcix. Text', '           #. .. versionadded:: 1.0.0rc17',               # 84
            '        D: mmmmcmxcviii. Text', '           mmmmcmxcix. .. versionadded:: 9.9.26',       # 86
            '        E: (1)', '           .. versionadded:: 1.0.0rc18',                               # 88
            '        F: iv.', '           .. versionadded:: 1.0.0rc19',                               # 90
            '        G: v.', '           vi. .. versionadded:: 1.0.0rc20',                            # 92
            '        H: 1.', '             .. versionadded:: 9.9.27', '           more.',             # 94
            '        I: 1. Text', '              .. versionadded:: 1.0.0rc21', '           more.',    # 97
            '        J: 1) Text', '              .. versionadded:: 1.0.0rc22', '           more.',    # 100
            '        K: A) Text', '              .. versionadded:: 1.0.0rc23', '           more.',    # 103
            '        L: IV) Text', '               .. versionadded:: 1.0.0rc24', '           more.',  # 106
            '        M: MMMMCMXCIX) Text', '                       .. versionadded:: 1.0.0rc25',      # 109
            '           more.',                                                                       # 111
            '        N: 1) Text', '              more.', '           .. versionadded:: 9.9.28',       # 112
            '        O:', '              .. versionadded:: 1.0.0rc26', '           more.', '    """', # 115
        ), [(f'module.py:{number}: versionadded', f'9.9.{number - 4}') for number in range(5, 16)]
           + [(f'module.py:{number}: versionadded', f'9.9.{version}')
              for number, version in ((26, 12), (27, 13), (28, 14), (30, 15), (32, 16), (48, 17), (52, 18),
                                      (54, 19), (58, 20), (60, 21), (62, 22), (66, 23), (68, 24), (73, 25),
                                      (87, 26), (95, 27), (114, 28))])

    def test_an_enumerator_docutils_takes_no_item_for_is_text(self) -> 'None':
        """docutils takes no item for an enumerator whose Roman numeral its ``RomanNumeral.from_string``
        refuses, or whose second line sits at its column and is not the next one, so a directive past it
        is a paragraph's text, in a docstring and on a ``Warns`` entry's first line."""
        self.assertEqual(self.read(
            'module.py',
            'def f():', '    """Summary.', '',                                                        # 1
            '    iiii. .. versionadded:: 1.0.0rc1', '', '    vv. .. versionadded:: 1.0.0rc2', '',     # 4
            '    1. Text', '    .. versionadded:: 1.0.0rc3', '',                                      # 8
            '    1. .. versionadded:: 1.0.0rc4', '    more.', '',                                     # 11
            '    xiv. .. versionadded:: 9.9.1', '', '    Warns:',                                     # 14
            '        A: iiii. .. versionadded:: 1.0.0rc5',                                            # 17
            '        B: vv. .. versionadded:: 1.0.0rc6',                                              # 18
            '        C: IIII. .. versionadded:: 1.0.0rc7',                                            # 19
            '        D: XIV. .. versionadded:: 9.9.2',                                                # 20
            '        E: 1. .. versionadded:: 1.0.0rc8', '           more.', '    """', '',            # 21
            'def g():', '    """Summary.', '', '    mmmmm. .. versionadded:: 1.0.0rc9', '',           # 25
            '    1. .. versionadded:: 9.9.3', '    """', '',                                          # 30
            'def h():', '    """Summary.', '', '    1) Text',                                         # 33
            '    2) .. versionadded:: 9.9.4', '    """',                                              # 37
        ), [('module.py:14: versionadded', '9.9.1'), ('module.py:20: versionadded', '9.9.2'),
            ('module.py:30: versionadded', '9.9.3'), ('module.py:37: versionadded', '9.9.4')])

    def test_a_warns_entry_s_text_on_the_line_after_its_name_is_listed_by_a_marker_at_its_edge_only(self) -> 'None':
        """napoleon starts a ``Warns`` entry's text opening on the line after its name on its own line by a
        bullet or an enumerator only at its body's edge, where it dedents that text, and writes it after the
        name and ``--`` past a deeper marker or any other, such as an enumerator ending in a parenthesis."""
        self.assertEqual(self.read(
            'module.py',
            'def u():', '    """Summary.', '', '    Warns:',                                          # 1
            '        E:', '              1) .. versionadded:: 1.0.0rc1', '           more.',          # 5
            '        F:', '              1. .. versionadded:: 1.0.0rc2', '           more.',          # 8
            '        G:', '              * .. versionadded:: 1.0.0rc3', '           more.',           # 11
            '        H:', '           * .. versionadded:: 9.9.1', '           more.',                 # 14
            '        I:', '           1) .. versionadded:: 1.0.0rc4',                                 # 17
            '        J:', '           :F: .. versionadded:: 1.0.0rc5', '           more.', '    """', # 19
        ), [('module.py:15: versionadded', '9.9.1')])

    def test_a_warns_entry_s_text_ending_with_two_colons_over_a_deeper_line_is_on_its_own_line(self) -> 'None':
        """napoleon starts a ``Warns`` entry's text ending ``::`` on its own line, as ``_fix_field_desc``
        does, so docutils takes a marker opening it as an item, whose paragraph a line at its text goes on;
        a line right after it past that text, or at the body's edge napoleon indents, makes it a term."""
        self.assertEqual(self.read(
            'module.py',
            'def v():', '    """Summary.', '', '    Warns:',                                          # 1
            '        A: 1) Text::', '              .. versionadded:: 1.0.0rc1', '           more.',   # 5
            '        B: 1. Text::', '              .. versionadded:: 1.0.0rc2', '           more.',   # 8
            '        C: (1) Text::', '               .. versionadded:: 1.0.0rc3', '           more.', # 11
            '        D: i) Text::', '              .. versionadded:: 1.0.0rc4', '           more.',   # 14
            '        E: * Text::', '             .. versionadded:: 1.0.0rc5', '           more.',     # 17
            '        F: 1) Text::', '               .. versionadded:: 9.9.1', '           more.',     # 20
            '        G: 1. Text::', '               .. versionadded:: 9.9.2', '           more.',     # 23
            '        H: Text::', '              .. versionadded:: 9.9.3', '           more.',         # 26
            '        I: Text::', '           .. versionadded:: 9.9.4', '    """',                     # 29
        ), [('module.py:21: versionadded', '9.9.1'), ('module.py:24: versionadded', '9.9.2'),
            ('module.py:27: versionadded', '9.9.3'), ('module.py:30: versionadded', '9.9.4')])

    def test_a_line_short_of_the_text_of_a_warns_entry_s_item_ending_with_two_colons_is_read(self) -> 'None':
        """A line right after a ``Warns`` entry's item ending ``::``, short of the item's text, ends the
        item, so a directive there runs; with no item, as docutils takes none for an enumerator over a line
        at its column, the line goes on its paragraph, as an enumerator's next one at the body's edge does."""
        self.assertEqual(self.read(
            'module.py',
            'def p():', '    """Summary.', '', '    Warns:', '        D: * Text::',                   # 1
            '          .. versionadded:: 9.9.1', '    """', '', '',                                   # 6
            'def q():', '    """Summary.', '', '    Warns:', '        E: 1) Text::',                  # 10
            '             .. versionadded:: 9.9.2', '           more.',                               # 15
            '        F: - Text::', '            .. versionadded:: 9.9.3', '           more.',         # 17
            '        G: (1) Text::', '             .. versionadded:: 9.9.4', '           more.',      # 20
            '    """', '', '',                                                                        # 23
            'def r():', '    """Summary.', '', '    Warns:', '        H: (1) Text::',                 # 26
            '          .. versionadded:: 1.0.0rc1', '    """', '', '',                                # 31
            'def s():', '    """Summary.', '', '    Warns:', '        I: 1) Text',                    # 35
            '           2) .. versionadded:: 1.0.0rc2', '    """',                                    # 40
        ), [('module.py:6: versionadded', '9.9.1'), ('module.py:15: versionadded', '9.9.2'),
            ('module.py:18: versionadded', '9.9.3'), ('module.py:21: versionadded', '9.9.4')])

    def test_a_warns_entry_s_item_ending_with_two_colons_opens_a_quoted_literal_block_at_its_text(self) -> 'None':
        """A ``Warns`` entry's item ending ``::``, over a blank line, opens a quoted literal block at the
        item's text, as docutils' ``QuotedLiteralBlock`` reads one, after a bullet and an enumerator alike."""
        self.assertEqual(self.read(
            'module.py',
            'def a():', '    """Summary.', '', '    Warns:', '        D: * Text::', '',               # 1
            '            .. versionadded:: 1.0.0rc1', '          more.', '    """', '', '',           # 7
            'def b():', '    """Summary.', '', '    Warns:', '        D: - Text::', '',               # 12
            '            .. versionadded:: 1.0.0rc2', '          more.', '    """', '', '',           # 18
            'def c():', '    """Summary.', '', '    Warns:', '        D: 1) Text::', '',              # 23
            '             .. versionadded:: 1.0.0rc3', '          more.', '    """', '', '',          # 29
            'def d():', '    """Summary.', '', '    Warns:', '        D: (1) Text::', '',             # 34
            '              .. versionadded:: 1.0.0rc4', '          more.', '    """',                 # 40
        ), [])

    def test_an_entry_s_text_opening_with_an_item_is_read_in_every_section_of_fields(self) -> 'None':
        """An entry's text opens its field's body, napoleon's ``_is_list`` starting it on its own line or
        not, so docutils takes each item opening it, nested too, and a directive is read past them, at the
        body's edge past the item, in the next item and in a note in the item, as in a Warns entry, but
        not past an enumerator docutils takes no item for."""
        for name in ('Args', 'Arguments', 'Attributes', 'Keyword Args', 'Keyword Arguments', 'Other Parameters',
                     'Parameters', 'Receive', 'Receives'):
            with self.subTest(name):
                self.assertEqual(self.read(
                    'module.py',
                    'def f(x):', '    """Summary.', '', f'    {name}:', '        x: * .. versionadded:: 9.9.1',  # 1
                    '        y (int): 1. .. versionadded:: 9.9.2', '        z: • - .. versionadded:: 9.9.3',  # 6
                    '        a: * Text', '          .. versionadded:: 9.9.4', '        b: * Text',            # 8
                    '          * .. versionadded:: 9.9.5', '        c: 1. .. versionadded:: 1.0.0rc1',         # 11
                    '          more', '        d: * .. note::', '', '               .. versionadded:: 9.9.6',  # 13
                    '', '          End.', '    """',                                                          # 17
                ), [('module.py:5: versionadded', '9.9.1'), ('module.py:6: versionadded', '9.9.2'),
                    ('module.py:7: versionadded', '9.9.3'), ('module.py:9: versionadded', '9.9.4'),
                    ('module.py:11: versionadded', '9.9.5'), ('module.py:16: versionadded', '9.9.6')])

    def test_a_raises_entry_s_items_on_its_first_line_are_read(self) -> 'None':
        """napoleon joins a Raises entry's lines into its field's first line, so docutils takes each item
        opening it, an enumerator too, and a directive past them is read, but not one below it, nor in a
        note in its item."""
        for name in ('Raise', 'Raises'):
            with self.subTest(name):
                self.assertEqual(self.read(
                    'module.py',
                    'def f(x):', '    """Summary.', '', f'    {name}:',                                     # 1
                    '        ValueError: * .. versionadded:: 9.9.1',                                         # 5
                    '        TypeError: 1. .. versionadded:: 9.9.2', '          more',                         # 6
                    '        KeyError: • .. versionadded:: 9.9.3', '        OSError: * Text',                  # 8
                    '          .. versionadded:: 1.0.0rc1', '        IndexError: * .. note::', '',             # 10
                    '               .. versionadded:: 1.0.0rc2', '', '          End.', '    """',             # 13
                ), [('module.py:5: versionadded', '9.9.1'), ('module.py:6: versionadded', '9.9.2'),
                    ('module.py:8: versionadded', '9.9.3')])

    def test_a_returns_or_yields_section_s_text_opening_with_an_item_is_read(self) -> 'None':
        """A Returns section's text past its type opens its field's body, so docutils takes each item
        opening it, and a Yields one's when napoleon's ``_is_list`` starts it on its own line, past the
        type and ``--`` otherwise: a directive past them is read, and past the item at the section's
        edge, where napoleon dedents it, but not on the item's text, past an enumerator docutils takes no
        item for, nor past a bullet in a Yields section that ``_is_list`` lists none for."""
        for name in ('Returns', 'Yields'):
            with self.subTest(name):
                self.assertEqual(self.read(
                    'module.py',
                    'def f():', '    """Summary.', '', f'    {name}:', '        int: * .. versionadded:: 9.9.1',  # 1
                    '    """', '', 'def g():', '    """Summary.', '', f'    {name}:', '        int: * Text',  # 6
                    '          .. versionadded:: 1.0.0rc1', '    """', '', 'def h():', '    """Summary.', '',  # 13
                    f'    {name}:', '        int: * Text', '        .. versionadded:: 9.9.2', '    """', '',   # 19
                    'def i():', '    """Summary.', '', f'    {name}:', '        int: • .. versionadded:: 9.9.3',  # 24
                    '    """', '', 'def j():', '    """Summary.', '', f'    {name}:',                         # 29
                    '        int: 1. .. versionadded:: 1.0.0rc2', '        more', '    """', '', 'def k():',   # 35
                    '    """Summary.', '', f'    {name}:', '        int: .. versionadded:: 9.9.4',          # 40
                    '          more', '    """', '', 'def m():', '    """Summary.', '', f'    {name}:',        # 44
                    '        int: * .. note::', '', '               .. versionadded:: 9.9.5', '',          # 51
                    '          End.', '    """',                                                            # 55
                ), [('module.py:5: versionadded', '9.9.1'), ('module.py:21: versionadded', '9.9.2')]
                   + ([('module.py:28: versionadded', '9.9.3')] if name == 'Returns' else [])
                   + [('module.py:43: versionadded', '9.9.4'), ('module.py:53: versionadded', '9.9.5')])

    def test_a_line_at_an_entry_s_indent_opens_an_entry(self) -> 'None':
        """napoleon takes each line at a section's entry indent as an entry, so a marker or a field marker
        opening one, past a blank line or not, holds no directive, nor in a NumPy Warns section, whose
        entry's line is its name."""
        self.assertEqual(self.read(
            'module.py',
            'def f():', '    """Summary.', '', '    Warns:', '        E: * Text', '',                        # 1
            '        * .. versionadded:: 1.0.0rc1', '        :x: .. versionadded:: 1.0.0rc2', '', '    Args:',  # 7
            '        * .. versionadded:: 1.0.0rc3', '        y: .. versionadded:: 9.9.1', '    """', '',       # 11
            'def g():', '    """Summary.', '', '    Warns', '    -----', '    * .. versionadded:: 1.0.0rc4',   # 15
            '    """',                                                                                      # 21
        ), [('module.py:12: versionadded', '9.9.1')])

    def test_a_docstring_s_last_line_is_read_up_to_its_closing_quotes(self) -> 'None':
        """A docstring's last line holds reST up to its closing quotes, as Sphinx reads it, and the code
        after a docstring or a doc-comment is no second line for an enumerator there."""
        self.assertEqual(self.read(
            'module.py',
            'def f():', '    """Summary.', '', '    .. versionadded:: 9.9.1"""', '',                  # 1
            'def g():', '    """Summary.', '', '    1. .. versionadded:: 9.9.2"""',                   # 6
            '    return None', '', 'class K:', '    #: 1. .. versionadded:: 9.9.3', '    X = 1',      # 10
        ), [('module.py:4: versionadded', '9.9.1'), ('module.py:9: versionadded', '9.9.2'),
            ('module.py:13: versionadded', '9.9.3')])

    def test_a_doc_s_first_line_opens_its_block_past_the_indent_the_lines_below_are_dedented_to(self) -> 'None':
        """A docstring's first line, an attribute's or a doc-comment's past napoleon's split, opens a literal
        block or a code directive's content past its list markers and the least indent of the lines below,
        which Sphinx and napoleon dedent them to; an attribute's ``::`` at that indent, not a list's, holds
        them all, as napoleon's ``_fix_field_desc`` indents them."""
        self.assertEqual(self.read(
            'module.py',
            'A = 1', '"""int: .. code-block::', '', '   .. versionadded:: 1.0.0rc1', '"""',                      # 1
            'B = 1', '"""int: .. code-block::', '', '   .. versionadded:: 1.0.0rc2', '', 'Text.', '"""',         # 6
            'C = 1', '"""int: .. code-block:: python', '', '   .. versionadded:: 9.9.1', '"""',                  # 13
            'D = 1', '"""int: .. code-block:: python', '', '   .. versionadded:: 1.0.0rc3', '', 'Text.', '"""',  # 18
            'E = 1', '"""int: .. note::', '', '   .. versionadded:: 9.9.2', '"""',                               # 25
            'F = 1', '"""int: .. code::', '', '   .. versionadded:: 1.0.0rc4', '"""',                            # 30
            'G = 1', '"""int: .. code::', '', '   .. versionadded:: 1.0.0rc5', '', 'Text.', '"""',               # 35
            'H = 1', '"""int: .. sourcecode::', '', '   .. versionadded:: 1.0.0rc6', '"""',                      # 42
            'I = 1', '"""int: .. sourcecode:: python', '', '   .. versionadded:: 1.0.0rc7', '', 'Text.', '"""',  # 47
            'J = 1', '"""', 'int: .. code-block:: python', '   .. versionadded:: 9.9.3', '"""',                  # 54
            'K = 1', '"""', 'int: .. code::', '   .. versionadded:: 1.0.0rc8', '"""',                            # 59
            '#: int: .. code-block:: python', '#:', '#:    .. versionadded:: 9.9.4', 'L = 1',                    # 64
            '#: int: .. code::', '#:', '#:    .. versionadded:: 1.0.0rc9', 'M = 1',                              # 68
            'N = 1', '"""int: .. code::', '', '   Code.', '', '.. versionadded:: 9.9.5', '"""',                  # 72
            'O = 1', "'''int: .. code-block:: python", '', '   .. versionadded:: 9.9.6', "'''",                  # 79
            'def f():', '    """.. code-block:: python', '', '        .. versionadded:: 9.9.7', '    """', '',   # 84
            'def g():', '    """.. code-block:: python', '', '        .. versionadded:: 1.0.0rc10', '',          # 90
            '    Text.', '    """', '',                                                                          # 95
            'def h():', '    """.. code::', '', '        .. versionadded:: 9.9.8', '    """', '',                # 98
            'def k():', '    """Text::', '', '       Plain.', '', '       .. versionadded:: 9.9.9', '    """',   # 104
            '', '#: * Text::', '#:', '#:      .. versionadded:: 9.9.10', 'P = 1',                                # 111
            'Q = 1', '"""', '* Text::', '', '    .. versionadded:: 9.9.11', '"""',                               # 116
        ), [(f'module.py:{number}: versionadded', f'9.9.{version}')
            for version, number in enumerate((16, 28, 57, 66, 77, 82, 87, 101, 109, 114, 120), start=1)])

    def test_code_or_a_plain_comment_opens_no_literal_block(self) -> 'None':
        """In a module only a docstring or a ``#:`` doc-comment holds reST, so code or a plain comment ending
        ``::`` opens no literal block."""
        self.assertEqual(self.read(
            'module.py',
            'class A:  # Example::', '    """Doc.', '', '    .. versionadded:: 1.0.0rc1', '    """', '',  # 1
            'class B:', '# Example::', '    """Doc.', '', '    .. versionchanged:: 1.0.0rc2', '    """',      # 7
        ), [('module.py:4: versionadded', '1.0.0rc1'), ('module.py:11: versionchanged', '1.0.0rc2')])

    def test_a_doctest_block_holds_its_lines(self) -> 'None':
        """docutils' doctest block holds the lines after its ``>>>`` up to a blank one, so a directive there
        is not read, but one short of a list item's ``>>>`` ends the item."""
        self.assertEqual(self.read(
            'page.rst',
            '>>> x::', '.. versionadded:: 1.0.0rc1', '',  # 1
            '>>> y', '.. versionchanged:: 1.0.0rc2', '',  # 4
            '* >>> z', '.. deprecated:: 9.9.9',           # 7
        ), [('page.rst:8: deprecated', '9.9.9')])

    def test_a_simple_table_holds_its_rows(self) -> 'None':
        """docutils refuses a simple table with text in a margin between its columns, so a directive there
        runs nowhere; one in a column's cell runs, and so does one after the bottom border."""
        self.assertEqual(self.read(
            'page.rst',
            '=====  =====', '.. versionadded:: 1.0.0rc1', '=====  =====', '',                     # 1
            '=========================  =====', '.. versionadded:: 9.9.9    x',                   # 5
            '=========================  =====', '',                                                # 7
            '=====  =====', 'A      B', '=====  =====', '.. versionchanged:: 9.9.8',               # 9
        ), [('page.rst:6: versionadded', '9.9.9'), ('page.rst:12: versionchanged', '9.9.8')])

    def test_a_footnote_holds_its_text(self) -> 'None':
        """docutils runs a directive past a footnote's or a citation's label, and takes the lines under
        its text, with no blank line between, as that text's paragraph."""
        self.assertEqual(self.read(
            'page.rst',
            '.. [1] Text.', '   .. versionadded:: 1.0.0rc1', '',  # 1
            '.. [#] .. versionchanged:: 9.9.9', '',                # 4
            '.. [CIT] Text.', '', '   .. deprecated:: 9.9.8',      # 6
        ), [('page.rst:4: versionchanged', '9.9.9'), ('page.rst:8: deprecated', '9.9.8')])

    def test_explicit_markup_holds_the_lines_under_its_text(self) -> 'None':
        """docutils takes the lines under explicit markup's text, with no blank line between, as a note's
        content paragraph, a directive's argument or a comment; under a directive with nothing after its
        ``::`` they are its content, and run."""
        self.assertEqual(self.read(
            'page.rst',
            '.. note:: Text.', '   .. versionadded:: 1.0.0rc1', '',          # 1
            '.. versionadded:: 1.0', '   .. versionchanged:: 1.0.0rc2', '',   # 4
            '.. A comment.', '   .. deprecated:: 1.0.0rc3', '',              # 7
            '.. note::', '   .. versionremoved:: 9.9.9',                     # 10
        ), [('page.rst:4: versionadded', '1.0'), ('page.rst:11: versionremoved', '9.9.9')])

    def test_a_directive_at_a_summary_s_edge_continues_it(self) -> 'None':
        """Sphinx takes a docstring's or a ``#:`` doc-comment's first line's edge from the lines after, so a
        directive line there, with no blank line between, continues its paragraph, but not a list item."""
        self.assertEqual(self.read(
            'module.py',
            'def f():', '    """Summary.', '    .. versionadded:: 1.0.0rc1', '    """', '',  # 1
            '#: Summary.', '#: .. versionchanged:: 1.0.0rc2', 'X = 1', '',                 # 6
            '#: * Item.', '#: .. deprecated:: 9.9.9', 'Y = 2',                             # 10
        ), [('module.py:11: deprecated', '9.9.9')])

    def test_a_backslash_after_a_docstring_s_text_joins_the_next_line(self) -> 'None':
        """A backslash ending a docstring's first line after its text joins the source's next line to it, so
        a directive there is not read; an escaped one joins nothing."""
        self.assertEqual(self.read(
            'module.py',
            '"""Sum \\', '.. versionadded:: 1.0.0rc1', '"""', '',                          # 1
            'def f():', '    """Sum \\\\', '', '    .. versionchanged:: 9.9.9', '    """',  # 5
        ), [('module.py:8: versionchanged', '9.9.9')])

    def test_a_returns_block_at_its_text_s_edge_is_literal(self) -> 'None':
        """napoleon's ``_format_field`` runs ``_fix_field_desc`` on a ``Returns`` section's text too, so when
        the block after its ``::`` opens at the text's edge the whole block is literal, with or without a
        type; when it opens deeper, the literal block ends at that edge."""
        self.assertEqual(self.read(
            'module.py',
            'def f():', '    """Summary.', '', '    Returns:', '        Example::', '', '        code', '',     # 1
            '        .. versionadded:: 9.9.9', '    """', '',                                                 # 9
            'def g():', '    """Summary.', '', '    Returns:', '        int: Example::', '', '        code',      # 12
            '', '        .. versionadded:: 9.9.8', '    """', '',                                             # 19
            'def h():', '    """Summary.', '', '    Returns:', '        int: Example::', '', '            code',  # 23
            '', '        .. versionadded:: 1.0.0rc1', '    """',                                               # 30
        ), [('module.py:31: versionadded', '1.0.0rc1')])

    def test_an_overline_holds_its_title(self) -> 'None':
        """On a page, docutils reads the line right after an overline as a section's title, indented too, so
        a directive there does not run; after a transition's blank line it does."""
        self.assertEqual(self.read(
            'page.rst',
            '=====', '.. versionadded:: 1.0.0rc1', '=====', '',          # 1
            '-----', '   .. versionchanged:: 1.0.0rc2', '-----', '',     # 5
            '=====', '', '.. versionadded:: 9.9.9',                      # 9
        ), [('page.rst:11: versionadded', '9.9.9')])

    def test_a_comment_holds_its_indented_block(self) -> 'None':
        """docutils' comment holds the lines indented past it, blank ones between too, unless it is empty
        and a blank line follows, when the block is a quote; a target's block ends at a blank line."""
        self.assertEqual(self.read(
            'page.rst',
            '..', '   .. versionadded:: 1.0.0rc1', '',                    # 1
            '.. A comment.', '', '   .. versionchanged:: 1.0.0rc2', '',  # 4
            '.. _target:', '', '   .. deprecated:: 9.9.8', '',            # 8
            '..', '', '   .. versionadded:: 9.9.9',                       # 12
        ), [('page.rst:10: deprecated', '9.9.8'), ('page.rst:14: versionadded', '9.9.9')])

    def test_a_simple_table_border_unlike_its_top_ends_it(self) -> 'None':
        """docutils refuses a simple table at a border longer or shorter than its top and reads on from the
        line after it, so a directive there runs, though a border like the top follows."""
        self.assertEqual(self.read(
            'page.rst',
            '=====  =====', 'A      B', '=======  =====', '.. versionadded:: 9.9.9', '',  # 1
            '=====  =====', 'A      B', '===  =====', '.. versionchanged:: 9.9.8', '',     # 6
            '=====  =====', 'C      D', '=====  =====',                                   # 11
        ), [('page.rst:4: versionadded', '9.9.9'), ('page.rst:9: versionchanged', '9.9.8')])


class ReleaseTests(unittest.TestCase):
    """The releases a tree's changelog and ``__version__`` give."""

    def releases(self, pages: 'dict[str, str]', init: 'str') -> 'set[str]':
        """:func:`releases` over a tree whose changelog holds ``pages`` and whose package's
        :file:`__init__.py` holds ``init``."""
        with tempfile.TemporaryDirectory() as scratch:
            root = pathlib.Path(scratch)
            changelog = root / 'docs' / 'source' / 'changelog'
            changelog.mkdir(parents=True)
            for release, text in pages.items():
                (changelog / f'{release}.rst').write_text(text, encoding='utf-8')
            (root / 'pcapkit').mkdir()
            (root / 'pcapkit' / '__init__.py').write_text(init, encoding='utf-8')
            return releases(root)

    def test_a_page_and_each_post_release_it_dates_count(self) -> 'None':
        """A page's release counts, and each post-release its *Also released* paragraph dates, listed, as a
        range or wrapped, after the bullets too; not one it names with no date, one a bullet dates, a
        pre-release, nor a page whose name is no version, a pre-release or a development release."""
        self.assertEqual(self.releases({'1.2.3': '\n'.join((
            '1.2.3 -- 2020-01-01', '===================', '', 'Preceded by ``1.2.3rc1`` (2019-12-31).', '',
            '* **Fixed** -- a bug, also shipped in ``1.2.3.post9`` (2020-01-05).', '',
            '*Also released:* ``1.2.3.post1``, ``1.2.3.post2`` (through 2020-01-02), ``1.2.3.post4``',
            'through ``1.2.3.post6`` (through 2020-01-03), and ``1.2.3.post8`` (2020-01-04);',
            '``1.2.3.post7`` was never published.', '',
        )), 'index': 'Changelog\n=========\n\n.. toctree::\n\n   1.2.3\n',
            '1.2.3rc1': '1.2.3rc1 -- 2019-12-31\n======================\n',
            '1.2.3.dev1': '1.2.3.dev1 -- 2019-12-30\n========================\n'}, ''),
            EARLIER | {'1.2.3', '1.2.3.post1', '1.2.3.post2', '1.2.3.post4', '1.2.3.post5', '1.2.3.post6',
                       '1.2.3.post8'})

    def test_the_release_in_progress_and_the_next_ones_count(self) -> 'None':
        """``__version__``'s base version counts before its page, and so do the patch, minor and major
        releases after it, but not the pre-release itself; with no assignment, none of them do."""
        page = {'0.1.0': '0.1.0 -- 2020-01-01\n===================\n\n* **Added** -- A dissector.\n'}
        self.assertEqual(self.releases(page, "__version__ = '0.2.0a1'\n"),
                         EARLIER | {'0.1.0', '0.2.0', '0.2.1', '0.3.0', '1.0.0'})
        self.assertEqual(self.releases(page, "__all__ = []\n"), EARLIER | {'0.1.0'})

    def test_the_tree_gives_every_kind_of_release(self) -> 'None':
        """The tree's pages count, each form of its *Also released* paragraphs, and ``__version__``'s
        base version."""
        known = releases(ROOT)
        self.assertLessEqual({page.stem for page in (ROOT / 'docs' / 'source' / 'changelog').glob('*.rst')}, known)
        self.assertLessEqual({'0.13.0.post2', '0.15.1.post1', '1.3.5.post42'}, known)
        match = DUNDER.search((ROOT / 'pcapkit' / '__init__.py').read_text(encoding='utf-8'))
        assert match is not None
        self.assertIn(Version(match['version']).base_version, known)


class DirectiveTests(unittest.TestCase):
    """Every version directive names a release."""

    def test_every_directive_names_a_release(self) -> 'None':
        paths = sorted(path for directory, pattern in SOURCES for path in directory.rglob(pattern))
        found = directives(paths, ROOT)
        self.assertTrue(found, 'no version directive found, so this guards nothing')
        known = releases(ROOT)
        self.assertEqual([f'{where} {version!r}' for where, version in found if version not in known], [],
                         'a directive names a release a reader can install, which the changelog records or '
                         '__version__ leads up to')

    def test_each_other_version_is_named(self) -> 'None':
        """A pre-release, a development release, a version that never shipped, a malformed and an empty
        version are refused; a released final and post release pass, after any whitespace reST allows,
        and so does one before the changelog's first page that :data:`EARLIER` lists, but not one it does
        not; another directive is not read."""
        with tempfile.TemporaryDirectory() as scratch:
            root = pathlib.Path(scratch)
            page = root / 'page.rst'
            page.write_text('\n'.join((
                '.. versionadded:: 1.2.0', '', '   .. versionchanged:: 1.2.1.post2', '..  deprecated:: 1.3.0',
                '.. versionadded:: 1.2.0b1', '.. versionchanged:: 1.3.0rc1', '.. versionremoved:: 1.3.0.dev2',
                '.. versionadded:: next', '.. deprecated::', '.. note:: 1.0.0b1', '.. versionadded:: 9.9.9',
                '.. versionchanged:: 1.1.20', '.. versionchanged:: 1.2.0.post3', '.. deprecated:: 0.8.0',
                '.. deprecated:: 0.8.1',
            )), encoding='utf-8')
            found = directives([page], root)
            self.assertEqual(len(found), 13)
            known = releases(ROOT)
            self.assertEqual([(where, version) for where, version in found if version not in known], [
                ('page.rst:5: versionadded', '1.2.0b1'), ('page.rst:6: versionchanged', '1.3.0rc1'),
                ('page.rst:7: versionremoved', '1.3.0.dev2'), ('page.rst:8: versionadded', 'next'),
                ('page.rst:9: deprecated', ''), ('page.rst:11: versionadded', '9.9.9'),
                ('page.rst:12: versionchanged', '1.1.20'), ('page.rst:13: versionchanged', '1.2.0.post3'),
                ('page.rst:15: deprecated', '0.8.1'),
            ])


if __name__ == '__main__':
    unittest.main()
