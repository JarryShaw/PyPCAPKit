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
only a docstring or a ``#:`` doc-comment holds reST. A
docstring's or an attribute's first line is read as Sphinx takes it, and a Google entry's text past
its colon and its literal block, as napoleon writes them. One indented in another directive, a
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
import unittest

from packaging.version import InvalidVersion, Version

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
#: The Google sections napoleon writes as fields whose body holds each entry's text.
FIELDS = ('args', 'arguments', 'attributes', 'keyword args', 'keyword arguments', 'other parameters',
          'parameters', 'raise', 'raises', 'receive', 'receives', 'warn', 'warns')
#: The sections of :data:`FIELDS` whose entry's text napoleon writes after its name and ``--``
#: (:func:`dashed`).
WARNS = ('warn', 'warns')
#: The sections of :data:`FIELDS` napoleon writes without ``_fix_field_desc``, which elsewhere indents
#: an entry's block into its literal block when the block's first line is at its least indent.
UNFIXED = ('attributes', 'raise', 'raises')
#: The Google sections napoleon reads a type from at their first line's colon, the text after it.
RETURNS = ('return', 'returns')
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
#: The columns between tab stops, as docutils, Sphinx's ``prepare_docstring`` and
#: ``inspect.cleandoc`` expand a tab.
TAB_WIDTH = 8


def opening(line: 'str') -> 'tuple[int, int | None]':
    """Where ``line``'s reST starts, past its indent, any :data:`ITEM` and a :data:`FIELD`, and where
    that field marker starts, or :data:`None` for a line opening no field."""
    start = len(line) - len(line.lstrip())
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


def dashed(lines: 'list[str]', index: 'int', column: 'int') -> 'bool':
    """Whether napoleon writes a :data:`WARNS` entry's text, opening on ``lines[index]`` at ``column``,
    after the entry's name and ``--``, where it opens nothing: unless that line ends ``::`` or the next
    line that is not blank is deeper, as ``_fix_field_desc`` and ``_is_list`` start it on its own line."""
    if lines[index].rstrip().endswith('::'):
        return False
    below = next((line for line in lines[index + 1:] if line.strip()), '')
    return len(below) - len(below.lstrip()) <= column


def prose(text: 'str') -> 'tuple[dict[int, int], dict[int, int]]':
    """Each line of the module ``text`` holding reST, by the first line of the text it is in: a string
    spanning lines, or a run of ``#:`` doc-comments alone on their lines at one column; and by that
    first line, the least indent of the lines after it that are not blank, which Sphinx's
    ``prepare_docstring`` and ``inspect.cleandoc`` give its first line."""
    found: 'dict[int, int]' = {}
    margins: 'dict[int, int]' = {}
    columns: 'dict[int, int]' = {}
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        row = token.start[0]
        if token.type == tokenize.STRING and token.end[0] > row:
            found.update(dict.fromkeys(range(row, token.end[0] + 1), row))
            value = ast.literal_eval(token.string)
            indents = [len(line) - len(line.lstrip()) for line in
                       (value.expandtabs(TAB_WIDTH).splitlines()[1:] if isinstance(value, str) else ())
                       if line.strip()]
            if indents:
                margins[row] = min(indents)
        elif (token.type == tokenize.COMMENT and token.string.startswith('#:')
              and not token.line[:token.start[1]].strip()):
            found[row] = found[row - 1] if columns.get(row - 1) == token.start[1] else row
            columns[row] = token.start[1]
            rest = (token.string[3:] if token.string.startswith('#: ') else token.string[2:]).expandtabs(TAB_WIDTH)
            indent = len(token.line[:token.start[1]].expandtabs(TAB_WIDTH)) + len(rest) - len(rest.lstrip())
            if found[row] != row and rest.strip():
                margins[found[row]] = min(margins.get(found[row], indent), indent)
    return found, margins


def openers(text: 'str') -> 'tuple[dict[int, str], set[int]]':
    """The first line of each docstring in the module ``text``, by the line its quotes open on, tabs
    expanded and leading whitespace dropped, as Sphinx's ``prepare_docstring`` takes it, and the lines
    a first line goes on to past a backslash.

    A docstring opens a module, a class or a function, or follows an assignment, as Sphinx's
    ``VariableCommentPicker`` takes an attribute's, whatever its prefix. One whose first line goes on
    past a backslash with no text before it is left to the line after, which holds it. Every assignment
    is read, as in :func:`after`.

    """
    lines = text.split('\n')
    found: 'dict[int, str]' = {}
    joined: 'set[int]' = set()
    for node in ast.walk(ast.parse(text)):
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
                if value.end_lineno == row or (len(head) - len(head.rstrip('\\'))) % 2 == 0 or head.rstrip('\\').strip():
                    found[row] = (value.value.expandtabs(TAB_WIDTH).splitlines() or [''])[0].lstrip()
                while row < value.end_lineno and (len(head) - len(head.rstrip('\\'))) % 2 and head.rstrip('\\').strip():
                    row += 1
                    joined.add(row)
                    head = lines[row - 1]
    return found, joined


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
    :data:`FIELDS`, or a :data:`RETURNS` section's first line, past its colon (:func:`partition`), but
    not a :data:`WARNS` entry's text that napoleon writes after the entry's name (:func:`dashed`), on
    its line or the next one that is not blank. A ``.py`` file's ``#:`` doc-comment is read without its
    marker, and one after an assignment (:func:`after`) apart from the code before it. Tabs expand to
    every :data:`TAB_WIDTH` columns, from the line's start, or for a doc-comment before an assignment
    from its text's.

    """
    found: 'list[tuple[str, str]]' = []
    for path in paths:
        text = path.read_text(encoding='utf-8')
        module = path.suffix == '.py'
        inline = after(text) if module else {}
        units, margins = prose(text) if module else ({}, {})
        heads, joined = openers(text) if module else ({}, set())
        extra = {number: doc for number, (_, doc) in inline.items()} | heads
        lines: 'list[str]' = []
        remarks: 'set[int]' = set()  # the lines of ``#:`` doc-comments
        for number, line in enumerate(text.splitlines(), start=1):
            if number in inline:
                line = line[:inline[number][0]]
            comment = COMMENT.match(line) if module else None
            if comment is None:
                line = line.expandtabs(TAB_WIDTH)
            else:
                remarks.add(number)
                line = comment['indent'].expandtabs(TAB_WIDTH) + line[comment.end():].expandtabs(TAB_WIDTH)
            lines.append(line)
        last = {unit: number for number, unit in units.items()}  # each string's or run's last line
        where = path.relative_to(root).as_posix()
        literal: 'int | None' = None  # the indent a literal block's body is past, while one is open
        quote = skip = rows = 0  # the index past a quoted literal block, a refused table and a table's rows
        doctest: 'int | None' = None  # the column of an open doctest block
        verse: 'int | None' = None  # the column of a line block's line, whose text goes on past it
        para: 'tuple[int, int] | None' = None  # the edge and the text of a paragraph a line may continue
        section: 'tuple[int, int, str] | None' = None  # the text, entry indent and name of a FIELDS section
        returns = 0  # the line of a RETURNS section's first line
        opens = 0  # the line a WARNS entry's text opens on, below an entry with none on its own line
        prior: 'tuple[int, int | None] | None' = None  # the edge a string's or run's line sets for the next
        for number, line in enumerate(lines, start=1):
            if number in extra:
                doc = extra[number]
                # NOTE: napoleon strips an attribute's first line, so whitespace opening an
                # after-comment's text, a tab too, indents nothing (#3913).
                match = DIRECTIVE.match(doc, opening(doc)[0])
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
            continuing = para == (indent, unit)
            start, field = (indent, None) if continuing else opening(line)
            if section is not None and (section[0] != unit or indent < section[1]):
                section = None
            entry = section is not None and indent == section[1] and start == indent and field is None
            if entry:  # napoleon writes it as a field, its text past the colon
                begin = partition(line)
                start, field = len(line) if begin is None else begin, indent
                if section[2] in WARNS and not line[start:].strip():  # as napoleon's _strip_empty opens it
                    opens = next((n + 1 for n in range(number, len(lines)) if lines[n].strip()), 0)
            header = HEADER.match(line, indent) if module and unit is not None else None
            if header is not None and header['name'].lower() in FIELDS + RETURNS:
                below = next((n for n in range(number, len(lines)) if lines[n].strip()), number - 1)
                margin = len(lines[below]) - len(lines[below].lstrip())
                if margin > indent and header['name'].lower() in FIELDS:
                    section = (unit, margin, header['name'].lower())
                elif margin > indent:
                    returns = below + 1
            if continuing:
                para = None if UNDERLINE.match(line, indent) else para
                prior = (indent, unit)
            else:
                glued = (entry and section[2] in WARNS and dashed(lines, number - 1, body(lines, number - 1, field))
                         or number == opens and section is not None and start == indent
                         and dashed(lines, number - 1, indent))
                # NOTE: docutils indents by spaces only, so another space, such as a no-break space, opens a
                # paragraph at a block's edge: the margin Sphinx cuts, a page's start or the line before's (#3913).
                cut = (margins.get(unit) if module else 0) if unit != number else None
                edges = (cut, prior[0] if cut is not None and prior is not None and prior[1] == unit else None)
                bare = next((at for at in edges if at is not None and section is None and not line[:at].strip()
                             and line[at:at + 1].isspace() and not line[at:at + 1].isascii()), None)
                for begin in (None if glued or bare is not None else start,
                              partition(line) if number == returns else None):
                    match = None if begin is None else DIRECTIVE.match(line, begin)
                    if match is not None:
                        found.append((f'{where}:{number}: {match["name"]}', match['version']))
                edge = start if field is None else body(lines, number - 1, field)
                prior = None if unit == number else (edge if bare is None else bare, unit)
                para = (None if unit is None or unit == number or not line[start:].strip()
                        or BREAK.match(line, start) else (edge, unit))
                if unit is not None and unit != number and (markup := EXPLICIT.match(line, start)) is not None:
                    # NOTE: explicit markup's text goes on on the lines indented past it, as its arguments,
                    # its content or a comment.
                    end = (CONSTRUCT.match(line, start) or markup).end()
                    para = (body(lines, number - 1, start), unit) if line[end:].strip() else None
                    if end == markup.end() and not line.startswith('_', end) and (
                            line[end:].strip() or ''.join(lines[number:number + 1]).strip()):
                        # NOTE: a comment, not a target, holds the lines indented past it, blank ones between
                        # too, as docutils' ``Body.comment`` reads one; an empty one before a blank line, none.
                        literal = start if field is None else body(lines, number - 1, field)
                elif unit is not None and unit == number and unit in margins:
                    doc = line.lstrip() if number in remarks else heads.get(number, '')
                    if doc and opening(doc) == (0, None) and not BREAK.match(doc):
                        para = (margins[unit], unit)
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
                elif (start == cut and field is None and UNDERLINE.match(line, start) and not MARKUP.match(line, start)
                      and line[start:].rstrip() != '__' and ''.join(lines[number:number + 1]).strip()):
                    if len(line[start:].rstrip()) > 3:
                        skip = number + 2  # an overline at a page's or a docstring's margin, its title and underline
                    else:
                        # NOTE: docutils reads an overline under four characters as text: the lines at its edge go
                        # on its paragraph, and a deeper one is a definition list's or a block quote's (#3913).
                        para = (start, unit)
            # NOTE: a field marker's own colons, as in ``:F::``, open no literal block.
            paragraph = line[start:].rstrip().endswith('::') and (continuing or not MARKUP.match(line, start))
            if unit is not None and (paragraph or (not continuing and CODE.match(line, start))):
                literal = start if field is None else body(lines, number - 1, field)
                first = next((len(row) - len(row.lstrip()) for row in lines[number:] if row.strip()), indent)
                if entry and section is not None and section[2] not in UNFIXED:
                    literal = indent if first == literal else literal
                elif number == returns and start == indent == first and line.rstrip().endswith('::'):
                    # NOTE: unlike JarryShaw/DictDumper@95f3927: napoleon's _format_field fixes Returns too.
                    literal = indent - 1  # the rest of the section, at the text's edge or past it
                if paragraph and (quote := quoted(lines, number - 1, literal)) > number:
                    literal = None
                elif (paragraph and not continuing and unit != number
                      and (field is None or entry and section[2] not in UNFIXED) and number < len(lines)
                      and lines[number].strip() and (units.get(number + 1) if module else 0) == unit
                      and len(lines[number]) - len(lines[number].lstrip(' ')) > (start if field is None else field)):
                    # NOTE: docutils reads a paragraph's one line ending ``::``, with a deeper line right after
                    # it, as a definition list's term, as napoleon writes a field's text outside UNFIXED (#3913).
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
        range or wrapped, after the bullets too; not one it names with no date or before a parenthetical that
        is none, one a bullet dates, a pre-release, nor a page whose name is no version, a pre-release or a
        development release."""
        self.assertEqual(self.releases({'1.2.3': '\n'.join((
            '1.2.3 -- 2020-01-01', '===================', '', 'Preceded by ``1.2.3rc1`` (2019-12-31).', '',
            '* **Fixed** -- a bug, also shipped in ``1.2.3.post9`` (2020-01-05).', '',
            '*Also released:* ``1.2.3.post1``, ``1.2.3.post2`` (through 2020-01-02), ``1.2.3.post4``',
            'through ``1.2.3.post6`` (through 2020-01-03), and ``1.2.3.post8`` (2020-01-04);',
            '``1.2.3.post7`` was never published, nor ``1.2.3.post10`` (yanked).', '',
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

    def test_a_directive_is_named_by_its_path_from_the_root(self) -> 'None':
        """Pages and modules share names, as each ``index.rst`` does, so a directive is named by its file's path
        from the root."""
        with tempfile.TemporaryDirectory() as scratch:
            root = pathlib.Path(scratch)
            paths = [root / 'a' / 'index.rst', root / 'b' / 'index.rst']
            for path in paths:
                path.parent.mkdir()
                path.write_text('.. versionadded:: 9.9.9\n', encoding='utf-8')
            self.assertEqual(directives(paths, root), [('a/index.rst:1: versionadded', '9.9.9'),
                                                       ('b/index.rst:1: versionadded', '9.9.9')])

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
