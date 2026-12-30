# -*- coding: utf-8 -*-
"""Generate the root ``CHANGELOG.md`` from the newest per-version changelog entry.

``docs/source/changelog/<version>.rst`` is the single source of every changelog
entry, and Sphinx renders the lot as the project's history. ``CHANGELOG.md`` is a
*derivative* of exactly one of them -- the version being released -- because its
consumers, the ``Create Release`` workflow's release body and the source
distribution, read Markdown rather than reStructuredText.

Nothing edits ``CHANGELOG.md`` by hand. That is the point: there is no "promote
the latest entry into the history" step to forget, because the entry was written
in the history in the first place, and the two surfaces cannot drift while one is
generated from the other. It is the same arrangement as ``pcapkit/const/**``,
which is generated from ``pcapkit/vendor/**``.

Markdown at the repository root is a deliberate exception to the "documentation is
reStructuredText" rule, justified by those consumers.

Which entry is "newest"
-----------------------

**The first entry of the toctree in** ``docs/source/changelog.rst``.

Not a sort of the version strings. ``1.5.0b3``, ``1.5.0`` and ``1.10.0`` order
correctly under :pep:`440` and incorrectly under every lexical comparison, and
reimplementing :pep:`440` here to answer a question the toctree already answers
would be a second source of truth rather than a convenience. Not the file
modification time either, which says when a file was touched rather than which
release is current.

The toctree has to exist for Sphinx, and it has to be newest-first for the
rendered history to read correctly, so it is *already* the ordering of record.
Reading it means a release is added in exactly one place -- a new entry file, and
its name at the top of the toctree -- and this script follows.

The conversion
--------------

The entries are written in a deliberately small reStructuredText subset, so the
conversion is the mechanical rules below rather than a document converter:

  1. a setext heading that starts a block becomes an ATX heading, one level
     per underline character: ``=`` (the version heading) is ``##``, ``-`` (a
     module section) is ``###``, and ``~`` (an ``Added``/``Changed``/``Fixed``
     subsection) is ``####`` -- the hierarchy the ``1.5.0`` entry's nesting
     already implies, with no level skipped;
  2. ``:rfc:`NNNN``` -- and ``:rfc:`NNNN#section-3```, the anchored spelling
     Sphinx accepts too -- become Markdown links to the RFC on the IETF
     datatracker, and every role in the ``extlinks`` table of
     ``docs/source/conf.py`` (``:issue:``, ``:pr:``, ``:wikipedia:`` ...),
     mirrored in ``EXTLINKS``, becomes a link to that role's URL, and the
     Python-domain roles in ``PY_ROLES`` (``:class:``, ``:meth:`` ...) become
     code spans of the name Sphinx displays -- ``:class:`~a.b.C``` is ```C```;
  3. ``double backtick`` literals become single-backtick code spans;
  4. ``*`` bullets become ``-`` bullets, where docutils opens one: at a block's
     first line, under a bullet's or a footnote's line at no deeper indent, or
     under any line at a shallower indent than its block's first; a ``*`` or ``-``
     line under a paragraph's line, or deeper under a bullet's, continues it;
  5. ``[n]_`` / ``.. [n]`` footnotes become GitHub's ``[^n]`` / ``[^n]:``;
  6. each paragraph and each bullet is unwrapped onto one line, a nested
     bullet or a bullet's later paragraph keeps its indent to its bullet's text,
     so Markdown nests it, and a footnote's later paragraph is indented four
     columns, where GitHub continues a footnote;
  7. a ``#``, ``>`` or ``<`` opening a paragraph or a bullet, which docutils reads
     as prose and Markdown as a heading, a block quote or HTML, is escaped with a
     backslash, but for a ``<`` opening an autolink, ``<scheme:...>``, which both
     read as a link and GitHub breaks once escaped.

Everything else -- ``**strong**``, ``*emphasis*``, and the ``#nnn`` issue
references that GitHub autolinks in a release body, even once rule 7 escapes one
-- is already valid Markdown and is copied verbatim.

Rule 6 is the only one about the *consumer* rather than the syntax. A GitHub
release body is rendered like a comment, where a single newline is a hard line
break rather than a space, so a paragraph wrapped at 79 columns renders as a
column of short ragged lines. A paragraph with no newline inside it renders the
same either way, which is why unwrapping is the safe direction.

Rules this simple cannot recognise everything reStructuredText can express, and a rule
that does not fire copies its construct straight through as literal text. That is
how a release body ends up with ``.. note::`` printed in it -- published to GitHub
and PyPI, where it is expensive and irreversible. So :func:`residual` re-reads the
converted entry and :func:`render` refuses to emit while anything is left.

What it guards, exactly -- the claim is kept level with the code, because a guard
believed to be broader than it is, is worse than no guard:

  * a ``double backtick`` literal rule 3 did not reach;
  * an interpreted-text role, ``:ref:`x```, rule 2 does not know;
  * a directive or comment, any line opening ``..`` -- which also catches the
    ``.. _name: url`` target that a bare ``name_`` reference needs, so that form is
    covered through its definition rather than through the reference;
  * a ``*`` bullet rule 4 missed;
  * a ``[n]_`` footnote reference rule 5 missed;
  * an inline or phrase hyperlink reference, ```text <url>`_``, which GFM renders
    as broken inline code plus a stray underscore, losing the link outright;
  * a substitution reference, ``|version|``, which has no Markdown equivalent;
  * a field list, ``:Author: ...``, which rule 6 would join onto one line;
  * a line block, ``| line``, which rule 6 joins into something GFM may read as a
    table row;
  * a grid or simple table, which rule 6 mangles onto one line;
  * a block quote or a definition list, a line indented but not to a bullet's text
    or a footnote's;
  * a setext underline, whether left on its own line or joined into the prose
    above it by rule 6 -- the second is how a sub-heading would silently
    disappear into a paragraph.

What it deliberately does **not** catch: a bare ``name_`` reference on its
own, because a pattern loose enough to spot a trailing underscore in prose fires on
ordinary identifiers; its target line is caught instead, as above. Nor an
enumerated list, a ``+`` bullet, a doctest block or an option list, since the
patterns that would spot them fire on prose docutils reads as a paragraph
(``Mix. It works.``). And a construct
that rule 6 joins into the *middle* of a line rather than the start of one, since
every line-anchored pattern here then has nothing to anchor to -- a field list
buried inside a bullet, say. Catching either would need the guard to run before
unwrapping, which is a larger change than the insurance is worth.

Every pattern was measured against every committed entry and matches none of
them, so the guard costs nothing until an entry actually leaves the subset.

Where a complaint points
------------------------

A complaint cites a line of the **entry file**, because that is the only frame a
reader can act on, and the guard is the message on a gate that blocks merges.

It is not the frame the guard finds the construct in. Rule 6 joins a wrapped
bullet onto one line, so the converted body is a fraction of the file's length
and a number counted in it is not a location at all: measured on the 1.5.0
entry, the body was 55 lines against the file's 580, and the roles written on
source lines 467 and 468 all reported as ``line 46``. The bound alone settles it
-- a number that cannot exceed 55 cannot name a line in a 580-line file.

So :func:`convert_traced` returns a *source map* alongside the Markdown, saying
which line of the entry each stretch of output came from, and :func:`residual`
resolves every hit through it. That is also what separates the hits: several
constructs joined onto one output line become several complaints at their own
source lines, in file order, rather than several copies of one wrong number.
Masking a code span preserves its length for the same reason -- so that an offset
in the masked text is still an offset in the Markdown.

Usage
-----

.. code-block:: shell

   python util/changelog_md.py            # regenerate CHANGELOG.md
   python util/changelog_md.py --check    # exit non-zero if it has drifted

``--check`` regenerates into memory, compares, and prints a unified diff of what
moved. It is what a CI gate calls, and it is the same shape as the byte-
reproduction gate over the generated ``pcapkit.const`` modules.

"""

from __future__ import annotations

import argparse
import ast
import difflib
import pathlib
import re
import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Collection, Optional, Sequence

#: Repository root, taken from this file's location rather than the working
#: directory, so the script gives the same answer run from anywhere.
ROOT = pathlib.Path(__file__).resolve().parent.parent

#: The page carrying the changelog title, preamble and toctree. The toctree in it
#: is the ordering of record; see the module docstring.
INDEX = ROOT / 'docs' / 'source' / 'changelog.rst'

#: The generated artefact.
OUTPUT = ROOT / 'CHANGELOG.md'

#: Base of the RFC links rule 2 emits. This is the form Sphinx's own ``:rfc:``
#: role resolves to, so the Markdown and the rendered documentation point at the
#: same page; docutils on its own would resolve the role to a ``tools.ietf.org``
#: URL instead.
RFC_URL = 'https://datatracker.ietf.org/doc/html/rfc'

#: Sphinx's ``:rfc:`` role, in both spellings it accepts: a bare number, and a
#: number with a section anchor -- ``:rfc:`6554#section-3```, which is what
#: anyone writing about a specific section reaches for. Only the anchor shapes
#: :func:`rfc_link` can name are matched; a stranger one falls through to
#: :func:`residual` and is reported, rather than being carried into a link whose
#: text nobody checked.
_RFC_ROLE = re.compile(r':rfc:`(\d+)(?:#([\w.-]+))?`')

#: Anchor prefixes Sphinx renders as words rather than as part of the target,
#: from ``sphinx.roles._format_rfc_target`` (read from Sphinx 9.1.0): ``#section-3``
#: is titled ``Section 3``, and an anchor of any other shape is left exactly as
#: written. Kept level with the Sphinx that ``docs/requirements.txt`` pins, so the
#: Markdown link and the rendered documentation say the same thing about the same
#: page, which is the whole point of rule 2.
_RFC_ANCHORS = frozenset({'appendix', 'page', 'section'})

#: The Sphinx configuration whose ``extlinks`` table :data:`EXTLINKS` mirrors.
CONF = ROOT / 'docs' / 'source' / 'conf.py'

#: The ``sphinx.ext.extlinks`` roles -- role name to ``(URL template, caption
#: template)`` -- copied from ``extlinks`` in ``docs/source/conf.py``. A constant
#: rather than a read of that file because a source distribution carries the
#: changelog entries and this script but prunes ``docs/source/conf.py``, and
#: a generator that needed the file would reject every role there.
#: ``tests/project/test_changelog_md.py`` fails if the two tables drift apart.
EXTLINKS = {
    'issue': ('https://github.com/JarryShaw/PyPCAPKit/issues/%s', '#%s'),
    'pr': ('https://github.com/JarryShaw/PyPCAPKit/pull/%s', '#%s'),
    'discussion': ('https://github.com/JarryShaw/PyPCAPKit/discussions/%s', '#%s'),
    'wikipedia': ('https://en.wikipedia.org/wiki/%s', '%s'),
    'iana': ('https://www.iana.org/assignments/%s', '%s'),
}  # type: dict[str, tuple[str, Optional[str]]]

#: Every :data:`EXTLINKS` role, with its content. Longest name first so a role
#: that is a prefix of another cannot shadow it.
_EXTLINK_ROLE = re.compile(
    ':(' + '|'.join(map(re.escape, sorted(EXTLINKS, key=len, reverse=True))) + r'):`([^`\n]+)`')

#: Sphinx's split of role content into an explicit title and a target, verbatim
#: from ``sphinx.util.nodes.explicit_title_re`` (Sphinx 9.1.0):
#: ``:issue:`the parsing bug <591>``` is the text *the parsing bug* linking to 591.
_EXPLICIT_TITLE = re.compile(r'^(.+?)\s*(?<!\x00)<([^<]*?)>$', re.DOTALL)

#: The Python-domain cross-reference roles rule 2 renders, each mapped to whether
#: Sphinx's role is built with ``fix_parens`` -- ``sphinx.domains.python``
#: (Sphinx 9.1.0) sets it on ``:func:`` and ``:meth:`` only, which is what puts
#: ``()`` after the displayed name of a callable.
PY_ROLES = {
    'attr': False,
    'class': False,
    'data': False,
    'exc': False,
    'func': True,
    'meth': True,
    'mod': False,
}  # type: dict[str, bool]

#: Every :data:`PY_ROLES` role, bare or with its ``py:`` domain prefix.
_PY_ROLE = re.compile(
    r':(?:py:)?(' + '|'.join(sorted(PY_ROLES, key=len, reverse=True)) + r'):`([^`\n]+)`')

#: Where the full rendered history lives. Must match ``[project.urls].changelog``
#: in ``pyproject.toml`` -- ``MANIFEST.in`` prunes ``docs/`` but for the
#: per-version entries, so a source distribution carries the history only as
#: reStructuredText files, and this is its one route to the rendered history.
#: ``tests/project/test_changelog_md.py`` asserts the two agree.
DOCS_URL = 'https://jarryshaw.github.io/PyPCAPKit/changelog.html'

#: Closing note on the generated file, pointing at the rest of the history.
#:
#: Deliberately short. This file is read on a GitHub release page and on PyPI,
#: where a reader has no repository in front of them -- so an explanation of
#: which ``docs/source/changelog/<version>.rst`` the entry came from is noise to
#: them, while the link is the one thing that is useful everywhere.
TRAILER = (
    '---\n'
    '\n'
    f'Full changelog: <{DOCS_URL}>\n'
)

#: A single-backtick code span. Replaced by :data:`_SPAN` before :func:`residual`
#: looks for unconverted markup, because an entry may legitimately *discuss*
#: markup: the 1.5.0 entry says ``a Sphinx-only ``:mod:`` role``, which converts
#: to the code span ```:mod:``` and must not be read as a role that escaped rule
#: 2. Deliberately cannot match across a newline, so masking leaves every line
#: break where it was.
_CODE_SPAN = re.compile(r'`[^`\n]*`')

#: Stands in for one character of a masked code span. A *marker* rather than
#: nothing, because the difference between a leftover role and prose about a role
#: is precisely whether a code span follows the ``:name:`` or encloses it:
#: ``:ref:`changelog``` is a role that escaped rule 2, and ```:mod:``` is a
#: sentence mentioning one.
#:
#: A span is masked character for character rather than collapsed to one marker,
#: so that a match offset in the masked text is also an offset in the Markdown --
#: which is what lets :func:`residual` resolve a hit through the source map. No
#: pattern below counts markers, so the runs change nothing about what matches.
_SPAN = '\x00'

#: A run of markers, rendered back as one code span when a complaint quotes what
#: it matched.
_SPAN_RUN = re.compile(_SPAN + '+')

#: A ``double backtick`` literal rule 3 did not reach -- because it holds a
#: backtick, or is empty, or its closing pair was on the next source line. Whole
#: literal where one line holds both pairs, lone pair otherwise, so one leftover
#: literal is one complaint rather than two. Checked before masking: masking
#: would eat ``````` as an empty code span and hide exactly this case.
_LITERAL = re.compile(r'``[^\n]*?``|``')

#: reStructuredText that should be gone by the time conversion finishes. Checked
#: against the masked text, and each one means a rule did not fire. Every pattern
#: matches none of the committed entries; see the module docstring for what is
#: covered and what is deliberately not.
_RESIDUAL = (
    (re.compile(r':[a-zA-Z][a-zA-Z0-9_+:.-]*:' + _SPAN),
     'an unconverted interpreted-text role'),
    (re.compile(r'(?m)^[ \t]*\.\.[ \t]'), 'an unconverted directive or comment'),
    (re.compile(r'(?m)^[ \t]*\*[ \t]'), 'an unconverted bullet'),
    (re.compile(r'\[\d+\]_'), 'an unconverted footnote reference'),
    # ``\x00_`` is a masked code span followed by an underscore, which is what
    # ```text <url>`_`` and its anonymous ```text <url>`__ form both reduce to.
    (re.compile(_SPAN + '_'),
     'an unconverted hyperlink reference (the link target would be lost)'),
    (re.compile(r'\|\S[^|\n]*\|'), 'an unconverted substitution reference'),
    (re.compile(r'(?m)^[ \t]*:[^:\n]+:[ \t]'), 'an unconverted field list'),
    (re.compile(r'(?m)^[ \t]*\|[ \t]'), 'an unconverted line block'),
    (re.compile(r'(?m)^[ \t]*\+[-=]+\+'), 'an unconverted grid table'),
    (re.compile(r'(?m)^[ \t]*=+[ \t]+=+'), 'an unconverted simple table'),
    (re.compile(r'(?m)^=+$'), 'a leftover setext underline'),
    (re.compile(r'(?m)^~+$'), 'a leftover setext underline'),
    # A sub-heading's underline does not survive as its own line: rule 6 joins it
    # onto the end of the heading text, so it has to be caught mid-line too. The
    # leading ``\S[ \t]+`` is what makes this specific to the joined case, so it
    # cannot fire on a ``---`` that is alone on its line -- which is what the
    # generated file's own trailer is made of.
    # ``(?m)`` matters: the run is followed by a newline rather than end of input,
    # and a bare ``$`` only matches at the very end of the string.
    #
    # ``=``, ``-`` and ``~`` all belong in the alternation even though rule 1
    # handles all three, because rule 1 requires the underline to be exactly
    # as long as the title while reStructuredText merely requires it to be no
    # shorter. An over-long underline therefore falls straight past rule 1 and
    # gets joined like any other.
    (re.compile(r'(?m)\S[ \t]+(?:={3,}|-{3,}|~{3,}|\^{3,}|"{3,})(?:[ \t]|$)'),
     'a setext underline joined into the prose above it'),
)


#: What rule 7 escapes at a block's start, after a bullet's ``- ``: a ``#``, ``>``
#: or ``<``, but not a ``<`` opening a CommonMark autolink, which docutils reads as
#: a link too and GitHub renders ``\<https://example.com>`` as a link to
#: ``https://example.com%3E``.
_LEAD = re.compile(r'^((?:- )?)(#|>|<(?![A-Za-z][A-Za-z0-9+.-]{1,31}:[^\s<>]*>))')


class ResidualMarkupError(RuntimeError):
    """Conversion finished with reStructuredText still in the output.

    Deliberately fatal. The conversion rules cover the subset the entries are written
    in; anything outside it would otherwise be copied through as literal text and
    render as itself in a release body, which is a silent defect in a published
    artefact. Failing here instead names the construct, and the line of the entry
    file it was written on -- see "Where a complaint points" in the module
    docstring for why that is not the line the guard found it on.

    """


def read_toctree(index: pathlib.Path) -> list[str]:
    """Return the document names in *index*'s first ``toctree``, in order.

    Args:
        index: The page carrying the toctree.

    Returns:
        The toctree entries, newest first, each as written -- so relative to
        *index*'s own directory -- with any ``Title <docname>`` wrapper reduced
        to the document name.

    Raises:
        ValueError: If *index* carries no ``toctree``, or it lists no entries.

    """
    lines = index.read_text(encoding='utf-8').split('\n')

    for start, line in enumerate(lines):
        if line.strip() == '.. toctree::':
            indent = len(line) - len(line.lstrip())
            break
    else:
        raise ValueError(f'no toctree directive in {index}')

    entries = []  # type: list[str]
    for line in lines[start + 1:]:
        if not line.strip():
            continue  # blank lines are allowed inside a directive body
        if len(line) - len(line.lstrip()) <= indent:
            break  # a dedent ends the directive
        body = line.strip()
        if body.startswith(':'):
            continue  # a directive option, such as :maxdepth:
        explicit = re.search(r'<([^<>]+)>\Z', body)
        entries.append(explicit.group(1) if explicit else body)

    if not entries:
        raise ValueError(f'the toctree in {index} lists no entries')
    return entries


def newest(index: pathlib.Path = INDEX) -> tuple[str, pathlib.Path]:
    """Resolve the newest changelog entry from *index*'s toctree.

    Args:
        index: The page carrying the toctree.

    Returns:
        The newest entry's version string and the path to its file.

    Raises:
        FileNotFoundError: If the toctree's first entry names a document that
            does not exist, which is what half of a release addition looks like.

    """
    first = read_toctree(index)[0]
    # ``+ '.rst'`` rather than :meth:`~pathlib.Path.with_suffix`: a version string
    # ends in what looks like a file extension, so ``with_suffix`` on
    # ``changelog/1.5.0`` yields ``changelog/1.5.rst``.
    entry = index.parent / (first + '.rst')
    if not entry.is_file():
        raise FileNotFoundError(
            f'{index} lists {first!r} as the newest entry, but {entry} does not exist'
        )
    return entry.stem, entry


def rfc_link(number: str, anchor: str = '') -> str:
    """Render one ``:rfc:`` role as a Markdown link.

    The link text follows Sphinx's own ``:rfc:`` role rather than being invented
    here, so an entry reads the same in the generated Markdown as it does in the
    rendered documentation: ``:rfc:`6554#section-3``` is *RFC 6554 Section 3* in
    both, pointing at the same anchor on the same page.

    Args:
        number: The RFC number, as written in the role.
        anchor: The fragment after ``#``, if the role carried one.

    Returns:
        A Markdown inline link.

    """
    if not anchor:
        return f'[RFC {number}]({RFC_URL}{number})'

    # ``section-3`` -> ``Section 3``, as ``sphinx.roles._format_rfc_target`` does.
    # An anchor whose prefix Sphinx does not know is shown as written, there as
    # here, and a prefix with nothing after it -- ``#section`` -- keeps the word
    # alone rather than gaining a trailing space.
    kind, _, remaining = anchor.partition('-')
    if kind in _RFC_ANCHORS:
        title = f'RFC {number} {kind.title()}' + (f' {remaining}' if remaining else '')
    else:
        title = f'RFC {number}#{anchor}'
    return f'[{title}]({RFC_URL}{number}#{anchor})'


def read_extlinks(conf: pathlib.Path = CONF) -> dict[str, tuple[str, Optional[str]]]:
    """Read the ``extlinks`` table out of the Sphinx configuration.

    Not on the conversion path: :data:`EXTLINKS` is what converts, so the generator
    works where ``docs/source/conf.py`` is absent. This is the drift check's reader
    -- ``tests/project/test_changelog_md.py`` asserts the two tables agree.

    Parsed with :mod:`ast` rather than imported: ``conf.py`` sets environment
    variables and imports ``pcapkit``. A non-literal table raises
    :exc:`ValueError`.

    Args:
        conf: The configuration file.

    Returns:
        Role name to ``(URL template, caption template)``, or an empty dict if
        *conf* defines no table.

    """
    for node in ast.parse(conf.read_text(encoding='utf-8')).body:
        if isinstance(node, ast.Assign) and any(
                isinstance(target, ast.Name) and target.id == 'extlinks'
                for target in node.targets):
            return dict(ast.literal_eval(node.value))
    return {}


def extlink(name: str, text: str,
            table: Optional[dict[str, tuple[str, Optional[str]]]] = None) -> str:
    """Render one ``extlinks`` role as a Markdown link, as Sphinx's extlinks does.

    An explicit ``title <target>`` supplies the text and the target; otherwise the
    target is the whole content and the text is the caption template applied to it
    (or the URL itself, if the table gives no caption).

    Args:
        name: The role name, a key of *table*.
        text: The role content, between the backticks.
        table: The role table; :data:`EXTLINKS` if omitted.

    Returns:
        A Markdown inline link.

    """
    base_url, caption = (EXTLINKS if table is None else table)[name]
    match = _EXPLICIT_TITLE.match(text)
    title, part = match.groups() if match else (text, text)
    url = base_url % part
    if not match:
        title = url if caption is None else caption % part
    # Markdown's own metacharacters, which a reST title and target never needed
    # escaping for: a bracket would end the text early, a space or parenthesis
    # would end the destination early.
    title = title.replace('[', '\\[').replace(']', '\\]')
    url = url.replace(' ', '%20').replace('(', '%28').replace(')', '%29')
    return f'[{title}]({url})'


def py_role(name: str, text: str) -> str:
    """Render one Python-domain role as a code span of the name Sphinx displays.

    A code span rather than a link: the page that documents an object is known only
    to a built ``objects.inv``, and this script runs where there is no
    documentation build -- a source distribution keeps nothing of ``docs/`` but
    the per-version entries.

    The displayed name follows Sphinx's ``XRefRole`` and ``PyXRefRole``
    (Sphinx 9.1.0), so an entry names the same thing in the Markdown as in the
    rendered documentation:

    * an explicit ``title <target>`` displays *title*, as written;
    * a leading ``!`` suppresses the link, and the rest displays as written;
    * otherwise a leading ``.`` is dropped, and a leading ``~`` keeps only the
      last dotted component -- ``~pcapkit.foundation.extraction.Extractor`` is
      ``Extractor``;
    * ``:func:`` and ``:meth:`` gain ``()`` unless the name already ends in it,
      since ``add_function_parentheses`` is left at its default in
      ``docs/source/conf.py``.

    Args:
        name: The role name, a key of :data:`PY_ROLES`.
        text: The role content, between the backticks.

    Returns:
        A Markdown code span.

    """
    match = _EXPLICIT_TITLE.match(text)
    if match:
        title = match.group(1)
    else:
        title = text[1:] if text.startswith('!') else text
        if PY_ROLES[name] and not title.endswith('()'):
            title += '()'
        if not text.startswith('!'):
            title = title.lstrip('.')
            if title.startswith('~'):
                title = title[1:].rpartition('.')[2]
    return f'`{title}`'


def convert(rst: str) -> str:
    """Apply the conversion rules to one per-version entry.

    Args:
        rst: The entry's reStructuredText.

    Returns:
        The entry as Markdown, ending in a single newline.

    """
    return convert_traced(rst)[0]


def convert_traced(rst: str) -> tuple[str, list[tuple[int, int]]]:
    """Apply the conversion rules, and record where each piece of the output came from.

    What :func:`convert` returns, plus the bookkeeping :func:`residual` needs to
    report a location in *rst* rather than in its own much shorter output. Rules 1
    to 5 rewrite a line in place, so every character of an output line came from
    one source line and the map has one entry per line; rule 6 then joins lines,
    which is what makes the map necessary at all.

    Args:
        rst: The entry's reStructuredText.

    Returns:
        The entry as Markdown, ending in a single newline, and its *source map*:
        ``(offset, line)`` pairs in ascending *offset* order, each saying that the
        Markdown from *offset* onwards was written on 1-based *line* of *rst*.

    """
    lines = rst.rstrip('\n').split('\n')
    out = []  # type: list[str]
    origin = []  # type: list[int]
    headings = set()  # type: set[int]
    # Whether a line opens a block, whether the open block is a paragraph, as rule 6
    # splits them, and the indent of its first line.
    lead, prose, margin = True, False, 0

    index = 0
    while index < len(lines):
        line = lines[index]

        # 1. setext heading -> ATX, one level per underline character: ``=``
        #    for the version heading, ``-`` for a module section, ``~`` for a
        #    kind subsection underneath it. The underline is consumed outright
        #    on an *exact* length match against the title above it, whichever
        #    of the three characters it uses. reStructuredText itself only
        #    requires the underline to be no shorter than the title, so an
        #    over-long one falls straight through this check and is joined into
        #    the prose by rule 6 like any other unconverted construct, where the
        #    residual guard's mid-line pattern catches it. So is a title under a
        #    line of prose rather than at the entry's start or under a blank line,
        #    as docutils reads it as part of that paragraph. The heading is
        #    attributed to the title, not to the underline that followed it,
        #    because the title is what a reader would look for.
        if (index + 1 < len(lines) and line and len(lines[index + 1]) == len(line)
                and (index == 0 or not lines[index - 1].strip())):
            underline = lines[index + 1]
            level = {'=': '##', '-': '###', '~': '####'}.get(
                underline[0] if underline else '')
            if level and set(underline) == {underline[0]}:
                # A title may carry a role (``:mod:`pcapkit.const```, #3094), which
                # renders as it does in the prose: a code span.
                title = _PY_ROLE.sub(lambda match: py_role(match[1], match[2]), line)
                headings.add(len(out))
                out.append(f'{level} {title}')
                origin.append(index + 1)
                index += 2
                lead = True
                continue

        # 2. the roles these entries use: ``:rfc:`` in both spellings Sphinx
        #    accepts, every role in :data:`EXTLINKS`, and the Python-domain
        #    roles in :data:`PY_ROLES`.
        line = _RFC_ROLE.sub(lambda match: rfc_link(match[1], match[2] or ''), line)
        line = _EXTLINK_ROLE.sub(lambda match: extlink(match[1], match[2]), line)
        line = _PY_ROLE.sub(lambda match: py_role(match[1], match[2]), line)
        # 3. literals.
        line = re.sub(r'``([^`]+)``', r'`\1`', line)
        # 4. bullets, at any indent, where docutils opens one: not under a
        #    paragraph's line, nor deeper under a bullet's or a footnote's, which
        #    docutils joins one to. One shallower than its block's first line
        #    ends that block, as docutils ends a list item at an unindent.
        depth = len(line) - len(line.lstrip())
        bullet = re.match(r'^\s*[*-] ', line) is not None and (
            lead or depth < margin or not prose and depth <= margin)
        if bullet:
            line = re.sub(r'^(\s*)\* ', r'\1- ', line)
        # 5. footnotes.
        footnote = re.match(r'^\.\. \[\d+\] ', line) is not None
        if lead or bullet or footnote:
            prose, margin = not (bullet or footnote), depth
        line = re.sub(r'^\.\. \[(\d+)\] ', r'[^\1]: ', line)
        line = re.sub(r'\[(\d+)\]_', r'[^\1]', line)

        out.append(line)
        origin.append(index + 1)
        index += 1
        lead = not line.strip()

    markdown, sources = unwrap(out, origin, headings=headings)
    # ``rstrip`` only ever drops trailing newlines, which no map entry points
    # past: the last entry is the last non-blank line's own offset.
    return markdown.rstrip('\n') + '\n', sources


def unwrap(lines: Sequence[str], origin: Sequence[int], *,
           headings: Collection[int]) -> tuple[str, list[tuple[int, int]]]:
    """Rules 6 and 7: collapse each paragraph and each bullet onto one line, then escape its lead.

    A block ends at a blank line, a bullet, a footnote definition, or a line
    indented under a paragraph's line, and before and after a heading rule 1
    wrote. A block keeps its first line's indent, so Markdown nests one at a
    bullet's text and :func:`residual` reports any other, a block quote or a
    definition list no rule converts; in a footnote, the column of its first
    indented line in the entry moves to four, where GitHub continues a footnote, and
    a later block shallower than that column keeps an indent :func:`residual`
    reports. The subset is indentation-sensitive only at a block's first line, so
    joining a block's lines with a single space is lossless.

    Joining is also what costs the output its line numbers, so each line's source
    is carried alongside it and comes back as the source map described in
    :func:`convert_traced`.

    Args:
        lines: The entry's lines, with rules 1 to 5 already applied.
        origin: The 1-based source line each of *lines* came from, in step with it.
        headings: The indices in *lines* of the headings rule 1 wrote. No other
            line is a heading, since docutils reads a ``#`` line as prose.

    Returns:
        The lines with each block joined onto one line, and the source map.

    """
    rows = []  # type: list[list[tuple[str, int]]]
    current = []  # type: list[tuple[str, int]]
    titles = set()  # type: set[int]
    # The indent each row keeps, by index; whether a footnote is open; and the
    # column its body sits at in the entry, zero until a line shows it.
    pads = {}  # type: dict[int, int]
    note, body = False, 0

    def flush() -> None:
        if current:
            rows.append(current.copy())
            current.clear()

    def indent(text: str) -> int:
        return len(text) - len(text.lstrip())

    for position, (line, source) in enumerate(zip(lines, origin)):
        if not line.strip():
            flush()
            # One blank row per run: the flush cycle can leave several behind, and
            # a run of blank lines is one paragraph break however long it is -- and
            # a run before the first block is no break at all, so the output never
            # opens on an empty line.
            if rows and rows[-1]:
                rows.append([])
            continue
        # A heading is a block of its own, as docutils reads a title the next line follows.
        heading = position in headings
        paragraph = bool(current) and re.match(r'\s*- |\[\^\d+\]: ', current[0][0]) is None
        # A bullet rule 4 opened: one under a paragraph's line, or deeper under a
        # bullet's or a footnote's, continues it, and one shallower than the open
        # block's first line opens a bullet, as docutils ends a list item there.
        bullet = re.match(r'^\s*- ', line) is not None and (
            not current or indent(line) < indent(current[0][0])
            or not paragraph and indent(line) <= indent(current[0][0]))
        # A line indented under a paragraph's line is a definition list, which no
        # rule converts: its row keeps the indent, which the residual guard reports.
        nested = paragraph and indent(line) > indent(current[0][0])
        footnote = re.match(r'^\[\^\d+\]: ', line) is not None
        if heading or bullet or nested or footnote:
            flush()
        if not current:
            depth = indent(line)
            if not depth:
                note, body = footnote, 0
            elif note:
                # GitHub continues a footnote only through lines indented four
                # columns, so its body moves there; a block shallower than the body
                # keeps an indent, which residual() reports.
                body = body or depth
                pads[len(rows)] = max(depth - body + 4, 1)
            else:
                pads[len(rows)] = depth
        current.append((line, source))
        if note and not body:
            body = indent(line)
        if heading:
            titles.add(len(rows))
            flush()
    flush()

    out = []  # type: list[str]
    sources = []  # type: list[tuple[int, int]]
    offset = 0

    for index, row in enumerate(rows):
        if index:
            out.append('\n')
            offset += 1
        for position, (line, source) in enumerate(row):
            text = line.strip()
            # 7. a block's first line only: a ``#``, ``>`` or ``<`` on a line joined
            #    onto another sits mid-line, where Markdown reads it as text.
            if not position and index not in titles:
                text = _LEAD.sub(r'\1\\\2', text)
            text = (' ' if position else ' ' * pads.get(index, 0)) + text
            # The joining space belongs to neither line, and is attributed to the
            # one after it. Nothing can match starting there in any case -- the
            # line-anchored patterns only ever match at the start of a row, where
            # there is no joining space -- but it is the kind of off-by-one that is
            # invisible until it is written down.
            sources.append((offset, source))
            out.append(text)
            offset += len(text)

    return ''.join(out), sources


def residual(markdown: str,
             sources: Optional[Sequence[tuple[int, int]]] = None) -> list[str]:
    """Report reStructuredText left in *markdown* that the conversion rules did not convert.

    See the module docstring for the guarded set, for the constructs left
    deliberately unguarded, and for why a complaint's line number belongs to the
    entry file rather than to *markdown*.

    Args:
        markdown: One converted entry, as :func:`convert` returned it. The
            generated file's trailer is not part of this and does not need to be:
            :func:`render` checks the body before appending it.
        sources: The source map :func:`convert_traced` returned beside *markdown*.
            With one, each complaint cites the line of the entry the construct was
            written on -- the line a reader can open. Without one there is nothing
            to map through, so the complaints count lines of *markdown* and say
            so, rather than passing an unusable number off as a location.

    Returns:
        One human-readable complaint per leftover construct, in source order,
        empty when clean.

    """
    offsets = [offset for offset, _ in sources] if sources is not None else []

    def locate(offset: int) -> int:
        """The 1-based line *offset* should be reported against."""
        if sources is None:
            return markdown.count('\n', 0, offset) + 1
        # A linear scan: the map holds one entry per line of one changelog entry,
        # and a clean entry has nothing to locate, so a search is not worth an
        # import. ``offsets`` ascends, so the last entry at or before *offset*
        # owns it. The first row is never blank, so entry zero sits at offset zero
        # and the loop always fires; the default is for a map that is empty.
        line = 1
        for index, start in enumerate(offsets):
            if start > offset:
                break
            line = sources[index][1]
        return line

    frame = 'line' if sources is not None else 'converted line'
    problems = []  # type: list[tuple[int, str]]

    def report(offset: int, label: str, found: str) -> None:
        line = locate(offset)
        problems.append((line, f'{frame} {line}: {label}: {found!r}'))

    # Checked before code spans are masked; see :data:`_LITERAL`.
    for match in _LITERAL.finditer(markdown):
        report(match.start(), 'an unconverted `` literal', match.group(0)[:70])

    masked = _CODE_SPAN.sub(lambda match: _SPAN * len(match.group(0)), markdown)
    for pattern, label in _RESIDUAL:
        for match in pattern.finditer(masked):
            report(match.start(), label, _SPAN_RUN.sub('`...`', match.group(0)))

    # Rule 6 indents a row only to the text of a bullet above it or to a footnote's
    # four columns, so any other indent is a block quote or a definition list, which
    # no rule converts.
    columns = []  # type: list[int]
    start = 0
    for line in masked.split('\n'):
        depth = len(line) - len(line.lstrip(' \t'))
        if line.strip():
            while columns and columns[-1] > depth:
                columns.pop()
            if depth and not (columns and columns[-1] == depth):
                report(start, 'an unconverted block quote or definition list '
                       "(a line indented, but not to a bullet's text or a footnote's)",
                       _SPAN_RUN.sub('`...`', line[:depth + 1]))
            elif line.startswith('- ', depth):
                columns.append(depth + 2)
            elif not depth and re.match(r'\[\^\d+\]: ', line):
                columns.append(4)
        start += len(line) + 1

    # In source order, so a reader walks the entry once rather than once per
    # pattern; :func:`sorted` is stable, so hits sharing a line keep the order the
    # patterns found them in.
    return [complaint for _, complaint in sorted(problems, key=lambda item: item[0])]


def render(index: pathlib.Path = INDEX) -> str:
    """Render the complete ``CHANGELOG.md``.

    Args:
        index: The page carrying the toctree that decides which entry is newest.

    Returns:
        The file's content, ready to be written.

    Raises:
        ResidualMarkupError: If the entry uses reStructuredText the rules do not
            cover, so the output would carry markup through as literal text.

    """
    _, entry = newest(index)
    body, sources = convert_traced(entry.read_text(encoding='utf-8'))

    # With the map, every complaint cites a line of *entry* -- the file named in
    # the message -- so the reader can open one at the number they were given.
    problems = residual(body, sources)
    if problems:
        raise ResidualMarkupError(
            f'{entry} uses reStructuredText the conversion rules do not cover, '
            f'so CHANGELOG.md would carry it through as literal text:\n  '
            + '\n  '.join(problems)
            + '\nEither rewrite the entry in the supported subset, or teach '
              'util/changelog_md.py the construct.'
        )

    return body + '\n' + TRAILER


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Command line entry point.

    Args:
        argv: Argument list, defaulting to :data:`sys.argv`.

    Returns:
        ``0`` on success; ``1`` if ``--check`` found the output stale or missing.

    """
    parser = argparse.ArgumentParser(
        prog='changelog_md.py',
        description='Generate CHANGELOG.md from the newest per-version changelog entry.',
    )
    parser.add_argument(
        '--check', action='store_true',
        help='write nothing; exit non-zero if the committed file has drifted',
    )
    parser.add_argument(
        '--index', type=pathlib.Path, default=INDEX,
        help='page carrying the toctree that orders the entries (default: %(default)s)',
    )
    parser.add_argument(
        '--output', type=pathlib.Path, default=OUTPUT,
        help='file to generate (default: %(default)s)',
    )
    args = parser.parse_args(argv)

    version, entry = newest(args.index)
    want = render(args.index)

    if not args.check:
        args.output.write_text(want, encoding='utf-8')
        print(f'wrote {args.output} from {entry} ({len(want.splitlines())} lines)')
        return 0

    have = args.output.read_text(encoding='utf-8') if args.output.is_file() else ''
    if have == want:
        print(f'{args.output} is in step with {entry}')
        return 0

    print(f'{args.output} has drifted from {entry}', file=sys.stderr)
    sys.stderr.writelines(difflib.unified_diff(
        have.splitlines(keepends=True),
        want.splitlines(keepends=True),
        fromfile=f'{args.output.name} (committed)',
        tofile=f'{args.output.name} (regenerated from {version})',
    ))
    return 1


if __name__ == '__main__':
    sys.exit(main())
