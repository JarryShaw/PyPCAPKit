# -*- coding: utf-8 -*-
"""#3892: each contributing-page diagram has a text alternative, and README.md's links resolve on PyPI.

* :class:`MermaidTextTests` -- each Mermaid diagram under :file:`docs/source/contributing/`
  has an ``accTitle`` and an ``accDescr``, which Mermaid writes into the SVG as its title
  and description, since the ``raw`` HTML output drops a directive's ``:alt:``.
* :class:`ReadmeLinkTests` -- each link and image in :file:`README.md` is an absolute URL,
  since PyPI renders the file and resolves no relative path, and one to a file of this
  repository names a file in the tree on ``main``, the released line. A fragment,
  ``#name``, is a place on the page, not a path.

"""

from __future__ import annotations

import pathlib
import re
import tempfile
import unittest
import urllib.parse

from tests.project.test_docs_mermaid_version_2950_unit import mermaid_blocks

#: Test tier (#1958): reads the repository's text.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[2]
README = ROOT / 'README.md'

#: An ``accTitle`` or ``accDescr`` statement: a one-line text, or a ``{`` block and what it holds.
ACC = re.compile(r'^\s*(?P<name>accTitle|accDescr)\s*(?::(?P<text>.*)|\{(?P<rest>[^}]*)(?P<end>\})?\s*)$')
#: A Markdown image, and a Markdown link, each capturing its URL ahead of any title.
IMAGE = re.compile(r'!\[[^\]]*\]\((?P<url>[^)\s]+)(?:\s[^)]*)?\)')
LINK = re.compile(r'\[[^\]]*\]\((?P<url>[^)\s]+)(?:\s[^)]*)?\)')
#: An HTML tag that can carry a URL, and the attributes that hold one.
TAG = re.compile(r'<(?:a|img|source)\b(?P<attributes>[^>]*)>')
ATTRIBUTE = re.compile(r'(?P<name>href|src|srcset)="(?P<value>[^"]*)"')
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


def readme_urls(text: 'str') -> 'list[str]':
    """Each URL ``text`` links to or shows, in order: a Markdown image's or link's, or an HTML tag's.

    The images are blanked before the links are read, so a linked image gives both URLs.

    """
    found = [(match.start(), match['url']) for match in IMAGE.finditer(text)]
    blanked = IMAGE.sub(lambda match: ' ' * len(match[0]), text)
    found += [(match.start(), match['url']) for match in LINK.finditer(blanked)]
    for match in TAG.finditer(text):
        for attribute in ATTRIBUTE.finditer(match['attributes']):
            urls = attribute['value'].split(',') if attribute['name'] == 'srcset' else [attribute['value']]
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
    """Each Mermaid diagram on the contributing pages has an ``accTitle`` and an ``accDescr``."""

    def test_every_contributing_diagram_has_a_text_alternative(self) -> 'None':
        blocks = [block for block in mermaid_blocks() if block[0].startswith('contributing/')]
        self.assertTrue(blocks, 'docs/source/contributing has no Mermaid diagram, so this guards nothing')
        self.assertEqual(text_alternative_faults(blocks), [],
                         'the raw HTML output drops :alt:, so a diagram is described by its accTitle and accDescr')

    def test_a_missing_or_empty_one_is_named(self) -> 'None':
        """A one-line and a block ``accDescr`` both count; a missing or empty one is named."""
        def block(*lines: 'str') -> 'list[tuple[int, str]]':
            return [(number, f'       {text}') for number, text in enumerate(('flowchart TD',) + lines, 2)]

        blocks = [
            ('a.rst:1', 'flowchart', block('accTitle: A', 'accDescr: Flowchart: A to B.', 'A --> B')),
            ('b.rst:1', 'flowchart', block('accTitle: B', 'accDescr {', '    Flowchart:', '    B to C.', '}')),
            ('c.rst:1', 'flowchart', block('accDescr { Flowchart: C to D. }', 'C --> D')),
            ('d.rst:1', 'flowchart', block('accTitle: D', 'accDescr:', 'D --> E')),
            ('e.rst:1', 'flowchart', block('accTitle:', 'accDescr {', '}')),
            ('f.rst:1', 'flowchart', block('F --> G')),
        ]
        self.assertEqual(text_alternative_faults(blocks), [
            'c.rst:1: no accTitle', 'd.rst:1: no accDescr', 'e.rst:1: no accTitle', 'e.rst:1: no accDescr',
            'f.rst:1: no accTitle', 'f.rst:1: no accDescr',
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
        fragment, another site, and a file or a directory on ``main`` pass."""
        blob = 'https://github.com/JarryShaw/PyPCAPKit/blob/main/'
        develop = 'https://github.com/JarryShaw/PyPCAPKit/blob/develop/'
        raw = 'https://raw.githubusercontent.com/JarryShaw/PyPCAPKit/main/'
        with tempfile.TemporaryDirectory() as scratch:
            root = pathlib.Path(scratch)
            (root / 'HERE.md').write_text('', encoding='utf-8')
            (root / 'docs').mkdir()
            text = (f'[Here]({blob}HERE.md#a) [Relative](HERE.md "Title") [Develop]({develop}HERE.md) '
                    f'[Gone]({blob}GONE.md) [Page](#usage) [Site](https://example.com/a.md) ![Image](a.svg) '
                    f'[![Raw]({raw}HERE.md)](badge.md) [Tree](https://github.com/JarryShaw/PyPCAPKit/tree/main/docs) '
                    f'<a href="docs/">Docs</a> <img src="{raw}GONE.svg"> <source srcset="b.svg 2x">')
            self.assertEqual(readme_faults(text, root), [
                'HERE.md: not an absolute URL',
                f'{develop}HERE.md: not on main',
                f'{blob}GONE.md: names nothing in the tree',
                'a.svg: not an absolute URL',
                'badge.md: not an absolute URL',
                'docs/: not an absolute URL',
                f'{raw}GONE.svg: names nothing in the tree',
                'b.svg: not an absolute URL',
            ])


if __name__ == '__main__':
    unittest.main()
