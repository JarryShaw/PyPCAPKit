# -*- coding: utf-8 -*-
"""#3892, #3899: each diagram has a text alternative, and README.md's links resolve on PyPI.

* :class:`MermaidTextTests` -- each Mermaid diagram under :file:`docs/source/` has an
  ``accTitle`` and an ``accDescr``, which Mermaid writes into the SVG as its title and
  description, since the ``raw`` HTML output drops a directive's ``:alt:``.
* :class:`ReadmeLinkTests` -- each link and image in :file:`README.md` is an absolute URL,
  since PyPI renders the file and resolves no relative path, and one to a file of this
  repository names a file in the tree on ``main``, the released line. A fragment,
  ``#name``, is a place on the page, not a path.

"""

from __future__ import annotations

import pathlib
import re
import subprocess  # nosec: B404
import sys
import tempfile
import unittest
import urllib.parse
from typing import TYPE_CHECKING

from tests._support import scale_timeout
from tests.project.test_docs_mermaid_version_2950_unit import mermaid_blocks

if TYPE_CHECKING:
    from typing import Iterator

#: Test tier (#1958): reads the repository's text.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]
README = ROOT / 'README.md'

#: An ``accTitle`` or ``accDescr`` statement: a one-line text, or for ``accDescr`` alone, as Mermaid's grammar
#: has it, a ``{`` block and what it holds.
ACC = re.compile(r'^\s*(?P<name>accTitle(?=\s*:)|accDescr)\s*(?::(?P<text>.*)|\{(?P<rest>[^}]*)(?P<end>\})?\s*)$')
#: A Markdown image, capturing its alt text and its URL ahead of any title, or the label of a reference to a
#: definition (:data:`DEFINITION`): full, ``![alt][label]``, collapsed, ``![alt][]``, or shortcut, ``![alt]``.
IMAGE = re.compile(r'!\[(?P<alt>[^\]]*)\](?:\((?P<url>[^)\s]+)(?:\s[^)]*)?\)|\[(?P<label>[^\]]*)\]|(?![(\[]))')
#: A Markdown link, capturing its URL ahead of any title, or the label of a reference to a definition: full,
#: ``[text][label]``, collapsed, ``[text][]``, or shortcut, ``[text]``.
LINK = re.compile(r'\[(?P<text>[^\]]*)\](?:\((?P<url>[^)\s]+)(?:\s[^)]*)?\)|\[(?P<label>[^\]]*)\]|(?![(\[]))')
#: A Markdown link reference definition, capturing its label and its URL, which may be in angle brackets; a
#: footnote's, ``[^label]:``, is none.
DEFINITION = re.compile(r'^ {0,3}\[(?!\^)(?P<label>[^\]]+)\]:[ \t]*\n?[ \t]*(?P<url><[^>\n]*>|\S+)[^\n]*', re.M)
#: A tag's attributes, up to the ``>`` ending it, which a quoted value may hold. Each character has one way to
#: match: a quoted value after its ``=``, an ``=`` opening none, or any other character but ``>``. So a tag has
#: one parse, and a search for one with no ``>`` fails in linear time rather than trying every split.
HELD = r'''(?:=\s*"[^"]*"|=\s*'[^']*'|=(?!\s*"[^"]*"|\s*'[^']*')|[^>=])*'''
#: An HTML tag that can carry a URL, in any case as HTML reads one, and a tag's attribute, its value in double
#: quotes, single quotes or none.
TAG = re.compile(r'<(?:a|img|source)\b(?P<attributes>' + HELD + ')>', re.I)
ATTRIBUTE = re.compile(r'''(?P<name>[^\s"'>/=]+)\s*=\s*'''
                       r'''(?:"(?P<double>[^"]*)"|'(?P<single>[^']*)'|(?P<bare>[^\s"'=<>`]+))''')
#: The attributes that hold a URL, by their names lowercased.
URL_ATTRIBUTES = ('href', 'src', 'srcset')
#: A URL into this repository, capturing its kind, its branch and its path.
REPOSITORY = re.compile(r'https://(?:github\.com/JarryShaw/PyPCAPKit/(?P<kind>blob|tree|raw)'
                        r'|raw\.githubusercontent\.com/JarryShaw/PyPCAPKit)/(?P<ref>[^/?#]+)/(?P<path>[^?#]*)')


def text_alternative_faults(blocks: 'list[tuple[str, str, list[tuple[int, str]]]]') -> 'list[str]':
    """Each block's ``path:line`` with what it lacks: an ``accTitle`` or an ``accDescr`` with text."""
    faults = []
    for location, _, body in blocks:
        found = {}  # type: dict[str, str]
        lines = iter(text for _, text in body)
        for text in lines:
            match = ACC.match(text)
            if match is None:
                continue
            value = match['text'] if match['text'] is not None else match['rest']
            if match['text'] is None and match['end'] is None:
                for line in lines:
                    value += ' ' + line.split('}', 1)[0]
                    if '}' in line:
                        break
            found[match['name']] = found.get(match['name'], '') + value.strip()
        faults.extend(f'{location}: no {name}' for name in ('accTitle', 'accDescr') if not found.get(name))
    return faults


def definitions(text: 'str') -> 'dict[str, list[str]]':
    """The URLs of the link reference definitions in ``text``, in order, by their label as CommonMark matches
    one (:func:`reference_label`). CommonMark takes a label's first, but each is kept, so one read where none
    is (:func:`readme_urls`) cannot hide the one that counts."""
    found = {}  # type: dict[str, list[str]]
    for match in DEFINITION.finditer(text):
        url = match['url'][1:-1] if match['url'].startswith('<') else match['url']
        found.setdefault(reference_label(match['label']), []).append(url)
    return found


def reference_label(label: 'str') -> 'str':
    """The reference ``label``, as CommonMark matches one to its definition: case folded, its whitespace
    collapsed."""
    return ' '.join(label.split()).casefold()


def marked(pattern: 're.Pattern[str]', text: 'str', found: 'dict[str, list[str]]',
           group: 'str') -> 'Iterator[tuple[re.Match[str], str]]':
    """Each image or link the :data:`IMAGE` or :data:`LINK` ``pattern`` finds in ``text``, with its URL: its own,
    or each one the :func:`definitions` ``found`` give the label of its reference, its ``group`` but in a full
    one. A reference to no definition is text, so the search goes on past its first brackets."""
    position = 0
    while (match := pattern.search(text, position)) is not None:
        urls = ([match['url']] if match['url'] is not None
                else found.get(reference_label(match['label'] or match[group]), []))
        position = match.end() if urls else match.end(group) + 1
        yield from ((match, url) for url in urls)


def url_attributes(text: 'str') -> 'dict[str, str]':
    """The attributes of a tag holding ``text`` that hold a URL (:data:`URL_ATTRIBUTES`), by their names,
    lowercased as HTML reads them; the first of a name's counts."""
    found = {}  # type: dict[str, str]
    for match in ATTRIBUTE.finditer(text):
        value = next(value for value in (match['double'], match['single'], match['bare']) if value is not None)
        found.setdefault(match['name'].lower(), value)
    return {name: value for name, value in found.items() if name in URL_ATTRIBUTES}


def readme_urls(text: 'str') -> 'list[str]':
    """Each URL ``text`` links to or shows, in order: a Markdown image's or link's, inline or by a reference to
    its definition, or an HTML tag's.

    The images and the definitions are blanked before the links are read, as :data:`LINK`
    would read either as a link, so a linked image gives both URLs.

    Links and images are read in code spans, code blocks and HTML comments too, and so is
    a definition opening a line in a fenced block, an HTML comment or a paragraph's
    continuation line, all of which CommonMark reads as text. Each such read can only add
    a URL to check, and a reference checks every definition of its label
    (:func:`definitions`), so these over-reads fail safe: a fault may be named where
    nothing renders, and none is hidden.

    """
    found_definitions = definitions(text)
    images = list(marked(IMAGE, text, found_definitions, 'alt'))
    found = [(match.start(), url) for match, url in images]
    blanked = text
    for start, end in [match.span() for match, _ in images] + [match.span() for match in DEFINITION.finditer(text)]:
        blanked = blanked[:start] + re.sub(r'[^\n]', ' ', blanked[start:end]) + blanked[end:]
    found += [(match.start(), url) for match, url in marked(LINK, blanked, found_definitions, 'text')]
    for match in TAG.finditer(text):
        for name, value in url_attributes(match['attributes']).items():
            urls = value.split(',') if name == 'srcset' else [value]
            found += [(match.start(), url.split()[0]) for url in urls if url.split()]
    return [url for _, url in sorted(found)]


def readme_faults(text: 'str', root: 'pathlib.Path') -> 'list[str]':
    """Each URL in ``text`` that is relative, or into this repository off ``main`` or naming nothing under ``root``."""
    faults = []
    for url in readme_urls(text):
        parts, ours = urllib.parse.urlsplit(url), REPOSITORY.match(url)
        if url.startswith('#'):
            continue
        if not (parts.scheme and parts.netloc):
            faults.append(f'{url}: not an absolute URL')
        elif ours is not None and ours['ref'] != 'main':
            faults.append(f'{url}: not on main')
        elif ours is not None:
            path = root / urllib.parse.unquote(ours['path'])
            if not (path.is_dir() if ours['kind'] == 'tree' else path.is_file()):
                faults.append(f'{url}: names nothing in the tree')
    return faults


class MermaidTextTests(unittest.TestCase):
    """Each Mermaid diagram under :file:`docs/source/` has an ``accTitle`` and an ``accDescr``."""

    def test_every_diagram_has_a_text_alternative(self) -> 'None':
        blocks = mermaid_blocks()
        self.assertTrue(blocks, 'docs/source has no Mermaid diagram, so this guards nothing')
        self.assertEqual(text_alternative_faults(blocks), [],
                         'the raw HTML output drops :alt:, so a diagram is described by its accTitle and accDescr')

    def test_a_missing_or_empty_one_is_named(self) -> 'None':
        """A one-line and a block ``accDescr`` both count; a missing or empty one is named, and so is a title
        written as a block, which Mermaid's grammar has for ``accDescr`` alone."""
        def block(*lines: 'str') -> 'list[tuple[int, str]]':
            return [(number, f'       {text}') for number, text in enumerate(('flowchart TD',) + lines, 2)]

        blocks = [
            ('a.rst:1', 'flowchart', block('accTitle: A', 'accDescr: Flowchart: A to B.', 'A --> B')),
            ('b.rst:1', 'flowchart', block('accTitle: B', 'accDescr {', '    Flowchart:', '    B to C.', '}')),
            ('c.rst:1', 'flowchart', block('accDescr { Flowchart: C to D. }', 'C --> D')),
            ('d.rst:1', 'flowchart', block('accTitle: D', 'accDescr:', 'D --> E')),
            ('e.rst:1', 'flowchart', block('accTitle:', 'accDescr {', '}')),
            ('f.rst:1', 'flowchart', block('F --> G')),
            ('g.rst:1', 'flowchart', block('accTitle { G }', 'accDescr: Flowchart: G to H.', 'G --> H')),
        ]
        self.assertEqual(text_alternative_faults(blocks), [
            'c.rst:1: no accTitle', 'd.rst:1: no accDescr', 'e.rst:1: no accTitle', 'e.rst:1: no accDescr',
            'f.rst:1: no accTitle', 'f.rst:1: no accDescr', 'g.rst:1: no accTitle',
        ])


class ReadmeLinkTests(unittest.TestCase):
    """Each README link and image resolves on GitHub and on PyPI alike."""

    def test_the_readme_links_into_the_repository(self) -> 'None':
        """A README whose links the parser misses would pass the check below vacuously."""
        urls = readme_urls(README.read_text(encoding='utf-8'))
        self.assertTrue([url for url in urls if REPOSITORY.match(url)], 'README.md links to no file of this repository')

    def test_every_readme_link_and_image_resolves(self) -> 'None':
        self.assertEqual(readme_faults(README.read_text(encoding='utf-8'), ROOT), [])

    def test_the_check_names_each_fault(self) -> 'None':
        """A relative URL, one off ``main`` and one naming nothing are named, in Markdown and in a tag; a
        fragment, another site, and a file or a directory on ``main`` pass. A relative URL is named in each form a
        link or an image takes: with a title, by a full, collapsed or shortcut reference to a definition, its label
        matched in any case and its URL in angle brackets or not, and in a tag whose attributes are single-quoted,
        unquoted or in upper case, as the tag is, or a quoted value holds a ``>``. A reference to no definition is
        text, an inline link after one is still read, a reference image gives its URL once, and an attribute
        holding no URL gives none. A link to a release tag is named as one to ``develop`` is, and so is an ``href``
        spaced around its ``=``."""
        blob = 'https://github.com/JarryShaw/PyPCAPKit/blob/main/'
        develop = 'https://github.com/JarryShaw/PyPCAPKit/blob/develop/'
        tag = 'https://github.com/JarryShaw/PyPCAPKit/blob/v1.0.0/'
        raw = 'https://raw.githubusercontent.com/JarryShaw/PyPCAPKit/main/'
        with tempfile.TemporaryDirectory() as scratch:
            root = pathlib.Path(scratch)
            (root / 'HERE.md').write_text('', encoding='utf-8')
            (root / 'docs').mkdir()
            text = (f'[Here]({blob}HERE.md#a) [Relative](HERE.md "Title") [Develop]({develop}HERE.md) '
                    f'[Gone]({blob}GONE.md) [Tag]({tag}HERE.md) [Page](#usage) [Site](https://example.com/a.md) '
                    '![Image](a.svg) '
                    f'[![Raw]({raw}HERE.md)](badge.md) [Tree](https://github.com/JarryShaw/PyPCAPKit/tree/main/docs) '
                    f'<a href="docs/">Docs</a> <img src="{raw}GONE.svg"> <source srcset="b.svg 2x"> '
                    '[Guide][guide] [Manual][] [Index] [Undefined] [Text][undefined](after/) '
                    '![Titled](docs/titled.svg "Title") ![Full][full] ![Collapsed][] ![Shortcut] ![Undefined] '
                    "<a name='top'></a> <a href='single/'>Single</a> <a href=bare/>Bare</a> "
                    '<A HREF="upper/">Upper</A> <a title="a>b" href="quoted/">Quoted</a> '
                    '<a href = "spaced/">Spaced</a> '
                    '<img data-src="docs/data.svg" alt="Data"> '
                    "<img src='docs/single.svg' alt='Single'> <img src=docs/bare.svg alt=Bare> "
                    '<IMG SRC="docs/upper.svg" ALT="Upper"> <SOURCE SRCSET="docs/upper-source.svg 2x"> '
                    '<img alt="a>b" src="docs/quoted.svg"> <source title="a>b" srcset="docs/quoted-source.svg">\n\n'
                    '[guide]: guide/\n[manual]: manual/\n[INDEX]: <index/> "Title"\n'
                    '[full]: docs/full.svg\n[collapsed]: docs/collapsed.svg\n[SHORTCUT]: <docs/shortcut.svg> "Title"\n')
            self.assertEqual(readme_faults(text, root), [
                'HERE.md: not an absolute URL',
                f'{develop}HERE.md: not on main',
                f'{blob}GONE.md: names nothing in the tree',
                f'{tag}HERE.md: not on main',
                'a.svg: not an absolute URL',
                'badge.md: not an absolute URL',
                'docs/: not an absolute URL',
                f'{raw}GONE.svg: names nothing in the tree',
                'b.svg: not an absolute URL',
                *[f'{url}: not an absolute URL' for url in (
                    'guide/', 'manual/', 'index/', 'after/', 'docs/titled.svg', 'docs/full.svg', 'docs/collapsed.svg',
                    'docs/shortcut.svg', 'single/', 'bare/', 'upper/', 'quoted/', 'spaced/', 'docs/single.svg',
                    'docs/bare.svg', 'docs/upper.svg', 'docs/upper-source.svg', 'docs/quoted.svg',
                    'docs/quoted-source.svg')],
            ])

    def test_a_url_read_where_none_renders_fails_safe(self) -> 'None':
        """A code span, a fenced block, an HTML comment and a definition on a paragraph's continuation line are read
        as Markdown too, which only adds faults, since a reference checks every definition of its label: one read
        in a fenced block hides none after it."""
        text = ('`[code]` and\n```\n[Fenced](fenced/)\n[shadow]: https://example.com/\n```\n\n'
                '[Shadow][shadow] [Code]\n\n- Item\n  [continued]: continued/\n\n[Continued]\n\n'
                '<!-- [Commented](commented/) -->\n\n[shadow]: shadow/\n[code]: code/\n')
        with tempfile.TemporaryDirectory() as scratch:
            self.assertEqual(readme_faults(text, pathlib.Path(scratch)), [
                f'{name}/: not an absolute URL'
                for name in ('code', 'fenced', 'shadow', 'code', 'continued', 'commented')])

    def test_a_quote_opens_a_value_only_after_its_equals_sign(self) -> 'None':
        """As HTML reads a tag, a quote inside an unquoted value is text, though a later quote follows, and a quote
        never closed opens no value: that tag ends at its first ``>`` and names no ``href``, as CommonMark writes
        it as text."""
        with tempfile.TemporaryDirectory() as scratch:
            root = pathlib.Path(scratch)
            self.assertEqual(readme_faults("<a href=x/ title=it's>X</a>", root), ['x/: not an absolute URL'])
            self.assertEqual(readme_faults("<a title=it's href=\"rel/\">Rel</a> and 'q'", root),
                             ['rel/: not an absolute URL'])
        unclosed = '<a href="rel/>Rel</a> and more'
        self.assertEqual(TAG.search(unclosed)['attributes'], ' href="rel/')
        self.assertEqual(readme_urls(unclosed), [])

    def test_a_tag_with_no_end_fails_fast(self) -> 'None':
        """A tag has one parse (:data:`HELD`), so a search for an ``<a>``, an ``<img>`` or a ``<source>`` with no
        ``>`` fails in linear time, not trying every split of its quoted values; each runs in a subprocess, which a
        timeout stops."""
        held = ' b="c"' * 40
        code = 'import re, sys; re.compile(sys.argv[1], int(sys.argv[2])).search(sys.argv[3])'
        timeout = scale_timeout(30)
        for tag in ('a', 'img', 'source'):
            with self.subTest(tag=tag):
                try:
                    argv = [sys.executable, '-c', code, TAG.pattern, str(TAG.flags), f'<{tag}{held}']
                    subprocess.run(argv, check=True, timeout=timeout)  # nosec: B603
                except subprocess.TimeoutExpired:
                    self.fail(f'a search for <{tag}> with no end ran past {timeout} seconds')


if __name__ == '__main__':
    unittest.main()
