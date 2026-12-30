# -*- coding: utf-8 -*-
"""#4380: each docs-site link in README.md names a page under docs/source, and an anchor on it.

Sphinx does not build the README, so it follows none of its links, and a renamed
heading, target or object leaves one dead with no build reporting it. The check is
JarryShaw/DictDumper@21fa1d9's ``LinkTests`` (JarryShaw/DictDumper#550), which takes a
section title's or an explicit target's ``id``; here an anchor may also be an object's,
since the README links classes and functions by the ``id`` of their entries.

* :class:`LinkTests` -- each link into the docs site from :file:`README.md` names a
  page with a source under :file:`docs/source`, and its anchor an ``id`` on that page:
  a section title's or an explicit target's (:func:`sections`), an indexed autodoc
  entry's (:func:`anchors`), or a module directive's or a top-level hand-written
  Python-domain entry's (:func:`objects`).
* :class:`FaultTests` -- the check names a dead page and a dead anchor in a fixture tree.

The source distribution prunes :file:`docs/` but for the changelog pages, so there the
check skips.

"""
from __future__ import annotations

import pathlib
import re
import tempfile
import unittest

from tests.project.test_docs_diagram_sources_unit import DOCS, ROOT
from tests.project.test_docs_mermaid_links_4013_unit import MODULE, NO_INDEX, anchors, entry, sections
from tests.project.test_pages_versions_3077 import SITE

#: Test tier (#1958): reads README.md and the docs tree, a question about the tree.
__tier__ = 'LATEST'

#: The files at the repository root whose links into the docs site :class:`LinkTests` follows.
LINKED = ('README.md',)
#: A link into the docs site, up to the first character that ends one in Markdown, HTML or prose.
DOCS_LINK = re.compile(re.escape(SITE) + r'[^\s()<>\[\]"\'`|]*')
#: A module directive, which writes the target ``module-<name>``; ``currentmodule`` writes none.
MODULE_TARGET = re.compile(r'^\s*\.\. +(?:(?i:(?:py:)?module)|automodule):: +(?P<name>\S+)\s*$')
#: A hand-written directive of the Python domain at the page's top level, in any case, capturing its kind and what
#: it is given.
HANDWRITTEN = re.compile(r'^\.\. +(?i:(?:py:)?(?P<kind>class|exception|function|decorator|data|method|classmethod'
                         r'|staticmethod|attribute|property|type)):: +(?P<name>\S.*?)\s*$')
#: The autodoc kind :func:`entry` resolves a hand-written kind as, where the two differ.
KINDS = {'classmethod': 'method', 'staticmethod': 'method', 'type': 'data'}


def _indexed(lines: 'list[str]', index: 'int') -> 'bool':
    """Whether the directive at ``lines[index]`` carries no option keeping it out of the index."""
    indent = len(lines[index]) - len(lines[index].lstrip())
    for line in lines[index + 1:]:
        option = line.strip()
        if not option.startswith(':') or len(line) - len(line.lstrip()) <= indent:
            return True
        if option.split()[0] in NO_INDEX:
            return False
    return True


def objects(text: 'str') -> 'set[str]':
    """The ``id`` of each module directive's target in ``text``, and of each hand-written Python-domain entry at its
    top level, which takes the module the last ``module``, ``currentmodule`` or ``automodule`` directive above it
    names, as :func:`entry` derives it from its name without a signature."""
    lines, found = text.splitlines(), set()  # type: list[str], set[str]
    module = None  # type: str | None
    for index, line in enumerate(lines):
        if (match := MODULE.match(line)) is not None:
            module = None if match['name'] == 'None' else match['name']
            if (target := MODULE_TARGET.match(line)) is not None and _indexed(lines, index):
                found.add(f'module-{target["name"]}')
            continue
        match = HANDWRITTEN.match(line)
        if match is None or not _indexed(lines, index):
            continue
        kind = match['kind'].lower()
        name = entry(KINDS.get(kind, kind), match['name'].partition('(')[0].strip(), module, None)
        if name is not None:
            found.add(name)
    return found


def dead(text: 'str', source: 'pathlib.Path') -> 'list[str]':
    """Each link into the docs site in ``text`` whose page has no source under ``source``, or whose anchor is not the
    ``id`` of a section title, an explicit target or an object on that page. Punctuation closing a link is no part
    of it."""
    found = []  # type: list[str]
    for match in DOCS_LINK.finditer(text):
        url = match[0].rstrip('.,;:!?*')
        name, _, anchor = url[len(SITE):].partition('#')
        stem = name[:-len('.html')] if name.endswith('.html') else name
        page = source / f'{stem or "index"}.rst'
        if not page.is_file():
            found.append(f'{url}: names no page under {source.name}/')
            continue
        body = page.read_text(encoding='utf-8')
        if anchor and anchor not in sections(body) | anchors(body) | objects(body):
            found.append(f'{url}: names no section, target or object on {page.name}')
    return found


class LinkTests(unittest.TestCase):
    """The README's links into the docs site, against the pages and their anchors."""

    def setUp(self) -> 'None':
        if not (DOCS / 'conf.py').is_file():
            self.skipTest('docs/source/conf.py is not shipped in the source distribution')
        self.texts = {name: (ROOT / name).read_text(encoding='utf-8') for name in LINKED}

    def test_the_check_reads_the_links(self) -> 'None':
        """A pattern that missed every link would pass on nothing."""
        self.assertEqual([name for name, text in self.texts.items() if not DOCS_LINK.search(text)], [])

    def test_each_link_reaches_its_page_and_anchor(self) -> 'None':
        """A renamed heading, target or object, or a mistyped page or anchor, leaves a link no build reports."""
        self.assertEqual([f'{name}: {fault}' for name, text in self.texts.items() for fault in dead(text, DOCS)], [])


class FaultTests(unittest.TestCase):
    """The check names its fault on links written for it, right but for that fault."""

    def test_a_dead_page_or_anchor(self) -> 'None':
        """A heading's ``id``, a target's and an object's, each as the build spells it, are anchors; another anchor,
        or a page with no source, is not, and punctuation closing a link hides neither."""
        with tempfile.TemporaryDirectory() as scratch:
            source = pathlib.Path(scratch) / 'source'
            source.mkdir()
            (source / 'usage.rst').write_text(
                '.. _My_Label:\n\nUsage\n=====\n\nAppending Blocks & More\n-----------------------\n\n'
                '.. module:: pkg.usage\n\n.. autoclass:: pkg.usage.Reader\n\n.. autofunction:: helper\n\n'
                '.. data:: TABLE\n\n.. py:function:: build(data)\n\n.. module:: pkg.hidden\n   :no-index:\n',
                encoding='utf-8')
            links = ('usage.html', 'usage.html#usage', 'usage.html#my-label', 'usage.html#appending-blocks-more',
                     'usage.html#module-pkg.usage', 'usage.html#pkg.usage.Reader', 'usage.html#pkg.usage.helper',
                     'usage.html#pkg.usage.TABLE', 'usage.html#pkg.usage.build',
                     'usage.html#appending-blocks', 'ext.html#usage', '#label', 'usage.html#My_Label',
                     'usage.html#usage.x', 'sub/usage.html', 'usage.html#Reader', 'usage.html#pkg.usage.Writer',
                     'usage.html#module-pkg.hidden')
            self.assertEqual(dead(' '.join(f'({SITE}{link})' for link in links), source),
                             [f'{SITE}usage.html#appending-blocks: names no section, target or object on usage.rst',
                              f'{SITE}ext.html#usage: names no page under source/',
                              f'{SITE}#label: names no page under source/',
                              f'{SITE}usage.html#My_Label: names no section, target or object on usage.rst',
                              f'{SITE}usage.html#usage.x: names no section, target or object on usage.rst',
                              f'{SITE}sub/usage.html: names no page under source/',
                              f'{SITE}usage.html#Reader: names no section, target or object on usage.rst',
                              f'{SITE}usage.html#pkg.usage.Writer: names no section, target or object on usage.rst',
                              f'{SITE}usage.html#module-pkg.hidden: names no section, target or object on usage.rst'])
            prose = f'See {SITE}usage.html#usage, {SITE}usage.html. Not {SITE}usage.html#gone.'
            self.assertEqual(dead(prose, source),
                             [f'{SITE}usage.html#gone: names no section, target or object on usage.rst'])


if __name__ == '__main__':
    unittest.main()
