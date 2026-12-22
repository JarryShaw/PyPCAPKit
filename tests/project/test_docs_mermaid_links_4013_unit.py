# -*- coding: utf-8 -*-
"""#4013: each ``click`` link in a Mermaid diagram targets an entry, section or label its page writes.

A Mermaid node links to an API entry or a section with a ``click``, whose target reaches
the page as raw text that Sphinx never resolves, so nothing else checks it. The check is
JarryShaw/DictDumper@7a3ec3d's (JarryShaw/DictDumper#228, JarryShaw/DictDumper#319),
which takes autodoc entries only; here a click may name a section or a label too, as
:file:`docs/source/contributing/conventions/documentation.rst` gives
``../../ext.html#...`` as a target.

* :class:`ClickTargetTests` -- each ``click`` under :file:`docs/source/` is a link,
  ``"<page>.html#<anchor>"`` with or without ``href``, relative to its page, naming a
  document there, and ``<anchor>`` is the ``id`` the HTML builder gives a section title
  or a ``.. _label:`` target on that document, derived as docutils' ``make_id`` derives
  it, or the entry of an indexed ``auto…`` directive there, derived as the Python domain
  derives it. At the page's top level, a class's, exception's, function's, decorator's
  or data's bare name, or a method's, attribute's or property's with one dot, takes as
  its prefix the module the last ``module``, ``currentmodule`` or ``automodule``
  directive above it names, and any other dotted name is the ``id`` as written; a
  directive's name matches in any case, as docutils matches it, but an autodoc one only
  in lowercase, since autodoc writes no entry for any other. Directly under a class or
  exception directive there, a bare name, or a member's with one dot, takes that
  directive's ``id`` as its prefix, a member led by the class's own name or ``id``
  dropping it first. Any other directive gives no ``id`` -- a name with no module to
  take, a signature, a directive nested deeper or under a hand-written one of the Python
  domain, or any after a module directive indented under another and before the next at
  the top level -- so a click to it is a fault. The check knows only the entries a
  directive names, so a click to a member needs the member's own directive, and one to a
  member only ``:members:`` writes is a fault. A callback is a fault, since Mermaid's
  default ``securityLevel``, ``'strict'``, which :file:`docs/source/conf.py` keeps,
  drops it. A link into the DictDumper build :data:`BUILD` matches is left to
  :file:`tests/project/test_docs_dictdumper_inventory_unit.py`, which pins it.

"""

from __future__ import annotations

import pathlib
import posixpath
import re
import tempfile
import unicodedata
import unittest

from tests.project.test_docs_diagram_sources_unit import DOCS
from tests.project.test_docs_dictdumper_inventory_unit import BUILD

#: Test tier (#1958): reads the docs tree, and imports nothing.
__tier__ = 'LATEST'

#: A ``mermaid`` directive, its name in any case as docutils matches one, capturing its indent.
MERMAID = re.compile(r'^(?P<indent>\s*)\.\. +(?i:mermaid)::\s*$')
#: An autodoc directive that writes an entry, capturing its indent, its kind and what it is given. Lowercase only:
#: autodoc crashes on a name not opening with ``auto`` and writes no entry for a kind in another case.
AUTODOC = re.compile(r'^(?P<indent>\s*)\.\. +auto(?P<kind>class|exception|function|decorator|data|method|attribute'
                     r'|property):: +(?P<name>\S.*?)\s*$')
#: The kinds whose nested directives document their members.
SCOPES = ('class', 'exception')
#: The kinds autodoc resolves against a class.
MEMBERS = ('method', 'attribute', 'property')
#: A directive setting the module a name resolves against, capturing that module, ``None`` for none; ``automodule``
#: in lowercase only, as :data:`AUTODOC`.
MODULE = re.compile(r'^\s*\.\. +(?:(?i:(?:py:)?(?:current)?module)|automodule):: +(?P<name>\S+)\s*$')
#: A hand-written directive of the Python domain, in any case, which sets the class a directive nested in it
#: resolves against.
DOMAIN = re.compile(r'^\s*\.\. +(?i:(?:py:)?(?:class|exception|function|decorator|data|method|classmethod'
                    r'|staticmethod|attribute|property|type))::')
#: A dotted name with no signature, as a directive names an object.
DOTTED = re.compile(r'[^\W\d]\w*(?:\.[^\W\d]\w*)*')
#: The options that keep a directive's entry out of the index, and so without an ``id``.
NO_INDEX = (':no-index:', ':noindex:')
#: An internal hyperlink target, ``.. _label:``, capturing its label.
TARGET = re.compile(r'^\s*\.\. _(?P<name>[^`:\s][^:]*|`[^`]+`):\s*$')
#: A section title's underline: one punctuation character repeated, from the line's start.
UNDERLINE = re.compile(r'^([!-/:-@\[-`{-~])\1*\s*$')
#: A ``click`` statement, capturing its node and the rest.
CLICK = re.compile(r'^click\s+(?P<node>\S+)\s+(?P<rest>.*)$')
#: A ``click`` link, capturing its target; a tooltip and a link target may follow.
LINK = re.compile(r'^(?:href\s+)?"(?P<target>[^"]*)"(?:\s+"[^"]*")?(?:\s+_(?:self|blank|parent|top))?$')


def _body(lines: 'list[str]', index: 'int', indent: 'int') -> 'list[str]':
    """The lines after ``lines[index]`` up to the first non-blank one indented no deeper than ``indent``."""
    body = []  # type: list[str]
    for line in lines[index + 1:]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        body.append(line)
    return body


def diagrams(text: 'str') -> 'list[list[str]]':
    """The statements of each ``mermaid`` directive in ``text``, stripped, blank lines dropped."""
    lines = text.splitlines()
    return [[line.strip() for line in _body(lines, index, len(match['indent'])) if line.strip()]
            for index, line in enumerate(lines) if (match := MERMAID.match(line)) is not None]


def entry(kind: 'str', name: 'str', module: 'str | None', scope: 'str | None') -> 'str | None':
    """The ``id`` the Python domain gives the entry of an ``auto<kind>`` directive given ``name``, at the page's
    top level under ``module`` when ``scope`` is :data:`None`, else directly under the class or exception directive
    whose ``id`` is ``scope``; :data:`None` where autodoc finds no object or the check derives none."""
    head, _, tail = name.rpartition('.')
    if DOTTED.fullmatch(name) is None:
        return None
    if scope is None:  # as autodoc resolves it: a member needs a class; a bare name, or one dot, takes the module
        if not head and kind in MEMBERS:
            return None
        if not head or kind in MEMBERS and '.' not in head:
            return f'{module}.{name}' if module else None
        return name
    if not head:
        return f'{scope}.{name}'
    if kind in MEMBERS and head in (scope, scope.rpartition('.')[2]):  # handle_signature drops the class given again
        return f'{scope}.{tail}'
    return f'{scope}.{name}' if kind in MEMBERS and '.' not in head else None


def anchors(text: 'str') -> 'set[str]':
    """The ``id`` of each indexed autodoc directive's entry in ``text``, as :func:`entry` derives it.

    A name at the page's top level resolves against the module the last ``module``,
    ``currentmodule`` or ``automodule`` directive above it names, and one directly
    under a class or exception directive there against that directive's ``id``. One
    nested deeper, under any other autodoc directive or under a hand-written one of
    the Python domain, or after a module directive indented under another and before
    the next at the top level gives none, as does one :func:`entry` derives none for. A
    member only ``:members:`` writes is not among them.

    """
    lines, found = text.splitlines(), set()  # type: list[str], set[str]
    module, known = None, True  # type: str | None, bool
    scopes = []  # type: list[tuple[int, str | None]]  # each open directive's indent and, for a scope, its id
    for index, line in enumerate(lines):
        indent = len(line) - len(line.lstrip())
        while line.strip() and scopes and scopes[-1][0] >= indent:
            scopes.pop()
        if (match := MODULE.match(line)) is not None:
            known = not indent  # one indented under another is not tracked, up to the next at the top level
            module = None if match['name'] == 'None' else match['name']
            continue
        if DOMAIN.match(line) is not None:
            scopes.append((indent, None))
            continue
        match = AUTODOC.match(line)
        if match is None:
            continue
        if not known or scopes and scopes[-1][1] is None:  # only a top-level scope holds an id
            name = None
        else:
            name = entry(match['kind'], match['name'], module, scopes[-1][1] if scopes else None)
        scopes.append((indent, name if match['kind'] in SCOPES and not scopes else None))
        options = []  # type: list[str]
        for option in (body.strip() for body in _body(lines, index, indent)):
            if not option.startswith(':'):
                break
            options.append(option.split()[0])
        if name is not None and not any(option in NO_INDEX for option in options):
            found.add(name)
    return found


def make_id(name: 'str') -> 'str':
    """The ``id`` docutils' ``make_id`` gives ``name``, folded to ASCII by NFKD."""
    name = unicodedata.normalize('NFKD', name.lower()).encode('ascii', 'ignore').decode('ascii')
    return re.sub(r'^[-0-9]+|-+$', '', re.sub(r'[^a-z0-9]+', '-', ' '.join(name.split())))


def sections(text: 'str') -> 'set[str]':
    """The ``id`` of each internal hyperlink target and section title in ``text``, as :func:`make_id` derives it.

    A title is a line at the left margin over an underline as long, or of four characters or more, as docutils
    reads one, so an indented line, as in a literal block, is none.

    """
    lines, found = text.splitlines(), set()  # type: list[str], set[str]
    for title, underline in zip(lines, lines[1:] + ['']):
        if (match := TARGET.match(title)) is not None:
            found.add(make_id(match['name'].strip('`')))
        elif (title.strip() and not title[0].isspace() and UNDERLINE.match(underline) is not None
              and len(underline.rstrip()) >= min(len(title.rstrip()), 4)):
            found.add(make_id(title))
    return found


def faults(page: 'pathlib.Path', root: 'pathlib.Path') -> 'list[str]':
    """Each ``click`` in a diagram on ``page`` that is no link to an entry, section or label a document under
    ``root`` writes, bar one into the DictDumper build :data:`BUILD` matches."""
    found = []  # type: list[str]
    docname = page.relative_to(root).with_suffix('').as_posix()
    for statements in diagrams(page.read_text(encoding='utf-8')):
        for statement in statements:
            click = CLICK.match(statement)
            if click is None:
                continue
            where = f'{docname}: click {click["node"]}'
            link = LINK.match(click['rest'])
            if link is None:
                found.append(f"{where}: not a link, and securityLevel 'strict' drops a callback")
                continue
            target = link['target']
            if BUILD.match(target) is not None:  # test_docs_dictdumper_inventory_unit pins it
                continue
            href, _, anchor = target.partition('#')
            if href.startswith('/') or ':' in href or not href.endswith('.html') or not anchor:
                found.append(f'{where}: {target} is not <page>.html#<anchor> relative to its page')
                continue
            doc = posixpath.normpath(posixpath.join(posixpath.dirname(docname), href.removesuffix('.html')))
            source = root / f'{doc}.rst'
            if doc.startswith('..') or not source.is_file():
                found.append(f'{where}: {target} names no document under {root.name}/')
                continue
            text = source.read_text(encoding='utf-8')
            if anchor not in anchors(text) | sections(text):
                found.append(f'{where}: {target} names no indexed entry, section or label on {doc}.rst')
    return found


class ClickTargetTests(unittest.TestCase):
    """Each ``click`` target is the ``id`` the HTML build writes for an entry, a section or a label, as
    :func:`anchors` and :func:`sections` derive it."""

    def setUp(self) -> 'None':
        self.pages = sorted(DOCS.rglob('*.rst'))

    def test_every_link_names_an_entry_the_build_writes(self) -> 'None':
        """A target the build does not write leaves its node a dead link, and the build does not warn."""
        self.assertEqual([fault for page in self.pages for fault in faults(page, DOCS)], [])

    def test_the_check_reports_each_fault(self) -> 'None':
        """A callback, an absolute target, a missing document or one above the root, a missing entry, an unindexed
        one, a member clicked by its bare name and one only ``:members:`` writes are each named, as is a name under a
        module, a class or an exception clicked by any ``id`` but the one the build writes, and an entry the check
        derives none for; a ``mermaid`` directive in another case is read too, and an autodoc one is not. A label
        or heading the page does not hold is named, and so is a link to any other site, while one into the
        DictDumper build passes. A click on a node whose id is no bare word, or spaced wider, is read too, and one
        Mermaid takes for a callback, its ``href`` unspaced or in another case, is named."""
        # Each other kind DOMAIN names, hand-written on 'odd' with an autodoc directive in it, whose entry the build
        # writes under the class the hand-written one names or is: the id it would take at the top level is dead.
        hands = ('exception', 'function', 'decorator', 'data', 'method', 'classmethod', 'attribute', 'property')
        pages = {
            'api': ['.. autoclass:: pkg.mod.Cls', '   :members:', '', '   .. autoattribute:: pkg.mod.Cls.attr',
                    '   .. automethod:: meth', '', '.. autoclass:: pkg.mod.Hidden', '   :members:', '   :no-index:', '',
                    '.. autoclass:: pkg.mod.Old', '   :noindex:', '', '.. autoclass:: pkg.mod.Shown', '',
                    '   :no-index:'],
            'mod': ['.. module:: pkg.mod', '', '.. autofunction:: foo', '.. automethod:: Inner.y',
                    '.. automethod:: pkg.mod.Inner.z', '.. automethod:: lone', '.. autofunction:: othermod.foo',
                    '.. autodecorator:: deco', '.. autoproperty:: Inner.p', '.. autodata:: othermod.D',
                    '.. autofunction:: outerf', '', '   .. autofunction:: innerf', '', '.. autoclass:: Cls', '',
                    '   .. automethod:: meth', '   .. automethod:: Inner.x', '   .. automethod:: Cls.other',
                    '   .. autoproperty:: prop', '   .. autofunction:: pkg.mod.foo', '   .. autofunction:: Inner.f',
                    '   .. autofunction:: Cls.g', '   .. automethod:: pkg.mod.Inner.w', '',
                    '.. autoexception:: Err', '', '   .. autoattribute:: code', '', '.. currentmodule:: None', '',
                    '.. autofunction:: bar'],
            'odd': ['.. automodule:: pkg.odd', '', '.. autofunction:: top', '', '.. autoclass:: pkg.odd.Outer', '',
                    '   .. autoclass:: Inner', '', '      .. automethod:: deep', '', '.. class:: Hand', '',
                    '   .. automethod:: meth', '   .. autofunction:: helper', '', '.. py:class:: PyHand', '',
                    '   .. autofunction:: py_helper', '', '.. staticmethod:: smeth', '',
                    '   .. autofunction:: s_helper', '', '.. py:type:: Alias', '', '   .. autofunction:: t_helper',
                    '', '.. CLASS:: Hand2', '', '   .. autofunction:: c_helper', '',
                    *(line for hand in hands for line in (f'.. {hand}:: Hand.h_{hand}', '',
                                                          f'   .. autofunction:: {hand}_helper', '')),
                    '.. autofunction:: sig(a)', '',
                    '.. py:currentmodule:: pkg.other', '', '.. autofunction:: other', '', '.. MODULE:: pkg.third',
                    '', '.. autofunction:: third', '', '.. only:: html', '', '   .. module:: pkg.odd', '',
                    '.. autofunction:: after', '', '.. module:: pkg.odd', '', '.. autofunction:: again'],
            # Not built: autodoc crashes the build on a directive not opening with a lowercase ``auto``, and writes
            # no entry for one whose kind is in another case, logging an error.
            'up': ['.. module:: pkg.up', '', '.. AUTOFUNCTION:: foo', '.. autoFunction:: baz',
                   '.. AUTOMODULE:: pkg.up2', '', '.. autofunction:: bar'],
            # Sections and labels, which DictDumper's check does not take: a heading over a short underline of four
            # characters or more is a title, one under four is text, and so is an indented one in a literal block.
            'guide': ['.. _guide-label:', '', 'Guide Title', '===========', '', '.. _second-label:', '', 'Text::', '',
                      '   Indented Title', '   ==============', '', '3. Next-Layer Dispatch!',
                      '-----------------------', '', 'Café Heading', '~~~~~~~~~~~~', '', 'Short Rule', '----', '',
                      'Tiny', '---', '', '.. _external: https://example.com/'],
        }
        # live: ids a Sphinx 9.2.0 build of these pages writes and the check derives, the guide's as docutils 0.22.4
        # parses it; dead: a shape's misreadings, and ids that build writes for a shape the check derives none for.
        live = ('api.html#pkg.mod.Shown', 'mod.html#pkg.mod.foo', 'mod.html#pkg.mod.Inner.y',
                'mod.html#pkg.mod.Inner.z', 'mod.html#othermod.foo', 'mod.html#pkg.mod.deco',
                'mod.html#pkg.mod.Inner.p', 'mod.html#othermod.D', 'mod.html#pkg.mod.outerf',
                'mod.html#pkg.mod.Cls', 'mod.html#pkg.mod.Cls.Inner.x',
                'mod.html#pkg.mod.Cls.other', 'mod.html#pkg.mod.Cls.prop', 'mod.html#pkg.mod.Err',
                'mod.html#pkg.mod.Err.code', 'odd.html#pkg.odd.top', 'odd.html#pkg.odd.Outer.Inner',
                'odd.html#pkg.other.other', 'odd.html#pkg.third.third', 'odd.html#pkg.odd.again',
                'guide.html#guide-label', 'guide.html#guide-title', 'guide.html#second-label',
                'guide.html#next-layer-dispatch', 'guide.html#cafe-heading', 'guide.html#short-rule')
        dead = ('api.html#pkg.mod.Old', 'mod.html#foo', 'mod.html#Inner.y', 'mod.html#pkg.mod.lone',
                'mod.html#pkg.mod.othermod.foo', 'mod.html#Inner.p', 'mod.html#Cls', 'mod.html#Inner.x',
                'mod.html#pkg.mod.Inner.x', 'mod.html#pkg.mod.Cls.Cls.other', 'mod.html#pkg.mod.Cls.foo',
                'mod.html#pkg.mod.Cls.pkg.mod.foo', 'mod.html#pkg.mod.Cls.Inner.f', 'mod.html#pkg.mod.Cls.g',
                'mod.html#pkg.mod.Cls.pkg.mod.Inner.w', 'mod.html#Err.code', 'mod.html#code',
                'mod.html#pkg.mod.bar', 'mod.html#None.bar', 'mod.html#bar', 'odd.html#top',
                'odd.html#pkg.odd.Outer.Inner.deep', *(f'odd.html#pkg.odd.{hand}_helper' for hand in hands),
                'odd.html#pkg.odd.Hand.meth', 'odd.html#pkg.odd.helper', 'odd.html#pkg.odd.py_helper',
                'odd.html#pkg.odd.s_helper', 'odd.html#pkg.odd.t_helper', 'odd.html#pkg.odd.c_helper',
                'odd.html#pkg.odd.sig', 'odd.html#pkg.odd.sig(a)', 'odd.html#pkg.other.third',
                'odd.html#pkg.odd.after', 'mod.html#pkg.mod.othermod.D', 'mod.html#pkg.mod.outerf.innerf',
                'mod.html#pkg.mod.innerf', 'up.html#pkg.up.foo', 'up.html#pkg.up.baz', 'up.html#pkg.up2.bar',
                'guide.html#wrong-label', 'guide.html#old-title', 'guide.html#indented-title', 'guide.html#tiny',
                'guide.html#external', 'guide.html#caf-heading')
        with tempfile.TemporaryDirectory() as scratch:
            root = pathlib.Path(scratch) / 'source'
            (root / 'sub').mkdir(parents=True)
            for name, lines in pages.items():
                (root / f'{name}.rst').write_text('\n'.join(lines) + '\n', encoding='utf-8')
            # A document above the root, where click H's target lands, is still none under it.
            (root.parent / 'api.rst').write_text('\n'.join(pages['api']) + '\n', encoding='utf-8')
            (root / 'sub' / 'page.rst').write_text('click A href "../api.html#pkg.mod.Cls"\n'
                                                   '\n'
                                                   '.. mermaid::\n'
                                                   '\n'
                                                   '   flowchart TD\n'
                                                   '       click A href "../api.html#pkg.mod.Cls"\n'
                                                   '       click B "../api.html#pkg.mod.Cls.attr" "tooltip" _self\n'
                                                   '       click C callback\n'
                                                   '       click D href "/api.html#pkg.mod.Cls"\n'
                                                   '       click E href "https://example.com/api.html#pkg.mod.Cls"\n'
                                                   '       click F href "../api.html"\n'
                                                   '       click G href "gone.html#pkg.mod.Cls"\n'
                                                   '       click H href "../../api.html#pkg.mod.Cls"\n'
                                                   '       click I href "../api.html#pkg.mod.Gone"\n'
                                                   '       click J href "../api.html#pkg.mod.Hidden"\n'
                                                   '       click L href "../api.html#meth"\n'
                                                   '       click M href "../api.html#pkg.mod.Cls.meth"\n'
                                                   '       click N href "../api.html#pkg.mod.Cls.other"\n'
                                                   '       click P href "https://dictdumper.jarryshaw.me/en/v0.8.5/'
                                                   'dictdumper.dumper.html#dictdumper.dumper.Dumper"\n'
                                                   '       click Q href "https://dictdumper.jarryshaw.me/'
                                                   'dictdumper.dumper.html#dictdumper.dumper.Dumper"\n'
                                                   '       click R-1 href "../api.html#pkg.mod.Gone"\n'
                                                   '       click  S href "../api.html#pkg.mod.Gone"\n'
                                                   '       click T href"../api.html#pkg.mod.Cls"\n'
                                                   '       click U HREF "../api.html#pkg.mod.Cls"\n'
                                                   + ''.join(f'       click {kind}{index} href "../{target}"\n'
                                                             for kind, targets in (('L', live), ('D', dead))
                                                             for index, target in enumerate(targets)) +
                                                   '\n'
                                                   'click K href "../api.html#pkg.mod.Gone"\n'
                                                   '\n'
                                                   '.. MERMAID::\n'
                                                   '\n'
                                                   '   flowchart TD\n'
                                                   '       click O href "../api.html#pkg.mod.Gone"\n', encoding='utf-8')
            self.assertEqual(faults(root / 'sub' / 'page.rst', root), [
                "sub/page: click C: not a link, and securityLevel 'strict' drops a callback",
                'sub/page: click D: /api.html#pkg.mod.Cls is not <page>.html#<anchor> relative to its page',
                'sub/page: click E: https://example.com/api.html#pkg.mod.Cls'
                ' is not <page>.html#<anchor> relative to its page',
                'sub/page: click F: ../api.html is not <page>.html#<anchor> relative to its page',
                'sub/page: click G: gone.html#pkg.mod.Cls names no document under source/',
                'sub/page: click H: ../../api.html#pkg.mod.Cls names no document under source/',
                'sub/page: click I: ../api.html#pkg.mod.Gone names no indexed entry, section or label on api.rst',
                'sub/page: click J: ../api.html#pkg.mod.Hidden names no indexed entry, section or label on api.rst',
                'sub/page: click L: ../api.html#meth names no indexed entry, section or label on api.rst',
                'sub/page: click N: ../api.html#pkg.mod.Cls.other'
                ' names no indexed entry, section or label on api.rst',
                'sub/page: click Q: https://dictdumper.jarryshaw.me/dictdumper.dumper.html#dictdumper.dumper.Dumper'
                ' is not <page>.html#<anchor> relative to its page',
                'sub/page: click R-1: ../api.html#pkg.mod.Gone names no indexed entry, section or label on api.rst',
                'sub/page: click S: ../api.html#pkg.mod.Gone names no indexed entry, section or label on api.rst',
                "sub/page: click T: not a link, and securityLevel 'strict' drops a callback",
                "sub/page: click U: not a link, and securityLevel 'strict' drops a callback",
                *(f'sub/page: click D{index}: ../{target} names no indexed entry, section or label on '
                  f'{target.split(".")[0]}.rst'
                  for index, target in enumerate(dead)),
                'sub/page: click O: ../api.html#pkg.mod.Gone names no indexed entry, section or label on api.rst',
            ])


if __name__ == '__main__':
    unittest.main()
