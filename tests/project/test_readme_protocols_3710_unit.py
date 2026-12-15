# -*- coding: utf-8 -*-
"""The README's *Supported Protocols* lists every documented protocol, and only those (#3710).

A documented protocol is an entry of ``ProtocolBase.__registry__`` whose class is
in the link, internet, transport or application package and is ``autoclass``-ed
on its page in that layer's ``index.rst`` toctree. The family bases count,
abstract or not: each has a page and heads its family. ``pcapkit.protocols.misc``
does not: the capture file records, ``Raw``, ``NoPayload`` and ``IP_Pseudo`` are
the auxiliary protocols, which the docs index apart from the layers.

Each entry links to its class's anchor on the docs site, under its layer's
heading, so the anchor names the class and these tests read it rather than the
link text.

"""
from __future__ import annotations

import importlib.util
import pathlib
import re
import unittest

#: Test tier (#1958): checks the README against the registry and the docs pages,
#: a question about the tree.
__tier__ = 'LATEST'

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

ROOT = pathlib.Path(__file__).resolve().parents[2]
README = ROOT / 'README.md'
PROTOCOLS_DOCS = ROOT / 'docs' / 'source' / 'pcapkit' / 'protocols'

#: The layer packages, in the order of the ``pcapkit/protocols/index`` toctree.
LAYERS = ('link', 'internet', 'transport', 'application')

#: The docs site the README links into.
SITE = 'https://jarryshaw.github.io/PyPCAPKit/pcapkit/protocols/'

#: A protocol entry: its layer, its page and the class anchor on that page.
ENTRY = re.compile(re.escape(SITE) + r'(?P<layer>\w+)/(?P<page>\w+)\.html#(?P<target>pcapkit\.protocols\.[\w.]+)')

#: A layer heading, linked to the layer's index page.
HEADING = re.compile(r'^### \[[^\]]+\]\(' + re.escape(SITE) + r'(?P<layer>\w+)/index\.html\)$', re.M)

#: A Markdown link's target.
LINK = re.compile(r'\]\((?P<url>[^)\s]+)\)')


def readme_section() -> 'str':
    """Return the README's *Supported Protocols* section, up to the next ``##`` heading."""
    text = README.read_text(encoding='utf-8')
    _, sep, rest = text.partition('\n## Supported Protocols\n')
    if not sep:
        raise AssertionError('README.md has no "## Supported Protocols" section')
    return rest.split('\n## ', 1)[0]


def readme_entries() -> 'list[tuple[str, str, str, str]]':
    """Return each entry's ``(layer of its heading, layer of its link, page, target)``, in order."""
    section = readme_section()
    headings = [(match.start(), match.group('layer')) for match in HEADING.finditer(section)]
    entries = []
    for match in ENTRY.finditer(section):
        under = [layer for start, layer in headings if start < match.start()]
        entries.append((under[-1] if under else '', match.group('layer'), match.group('page'),
                        match.group('target')))
    return entries


def toctree(layer: 'str') -> 'list[str]':
    """Return the pages of ``layer``'s ``index.rst`` toctree, in order."""
    lines = (PROTOCOLS_DOCS / layer / 'index.rst').read_text(encoding='utf-8').splitlines()
    start = lines.index('.. toctree::') + 1
    pages = []
    for line in lines[start:]:
        if line and not line.startswith('   '):
            break
        entry = line.strip()
        if entry and not entry.startswith(':'):
            pages.append(entry)
    return pages


def registered() -> 'set[tuple[str, str]]':
    """Return each registered protocol's ``(module, class name)``."""
    from pcapkit.corekit.module import ModuleDescriptor  # pylint: disable=import-outside-toplevel
    from pcapkit.protocols.protocol import ProtocolBase  # pylint: disable=import-outside-toplevel

    names = set()  # type: set[tuple[str, str]]
    for entry in ProtocolBase.__registry__.values():
        if isinstance(entry, ModuleDescriptor):
            names.add((entry.module, str(entry.name)))
        else:
            names.add((entry.__module__, entry.__name__))
    return names


def documented(names: 'set[tuple[str, str]]') -> 'set[tuple[str, str]]':
    """Return those of ``names`` that are documented protocols, as the module docstring defines."""
    found = set()  # type: set[tuple[str, str]]
    pages = {layer: toctree(layer) for layer in LAYERS}
    for module, name in names:
        parts = module.split('.')
        if len(parts) != 5 or parts[:2] != ['pcapkit', 'protocols'] or parts[2] not in LAYERS \
                or parts[4] != 'protocol':
            continue
        layer, page = parts[2], parts[3]
        if page not in pages[layer]:
            continue
        text = (PROTOCOLS_DOCS / layer / f'{page}.rst').read_text(encoding='utf-8')
        if re.search(rf'^\.\. autoclass:: {re.escape(module)}\.{name}$', text, re.M):
            found.add((module, name))
    return found


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ReadmeProtocolsTests(unittest.TestCase):
    """The README lists the documented protocols, each linked to its page under its layer."""

    entries: 'list[tuple[str, str, str, str]]'
    listed: 'set[tuple[str, str]]'
    registered: 'set[tuple[str, str]]'
    documented: 'set[tuple[str, str]]'

    @classmethod
    def setUpClass(cls) -> 'None':
        cls.entries = readme_entries()
        cls.listed = {tuple(target.rsplit('.', 1)) for *_, target in cls.entries}  # type: ignore[misc]
        cls.registered = registered()
        cls.documented = documented(cls.registered)

    def test_the_sets_reach_every_layer(self) -> 'None':
        # a protocol from each layer, so the comparisons below cannot pass on nothing
        for name in (('pcapkit.protocols.link.ethernet.protocol', 'Ethernet'),
                     ('pcapkit.protocols.internet.ip.protocol', 'IP'),
                     ('pcapkit.protocols.transport.tcp.protocol', 'TCP'),
                     ('pcapkit.protocols.application.dhcpv6.protocol', 'DHCPv6')):
            with self.subTest(name=name):
                self.assertIn(name, self.documented)
                self.assertIn(name, self.listed)

    def test_auxiliary_protocols_are_not_documented_protocols(self) -> 'None':
        for name in (('pcapkit.protocols.misc.raw.protocol', 'Raw'),
                     ('pcapkit.protocols.misc.no_payload.protocol', 'NoPayload')):
            with self.subTest(name=name):
                self.assertIn(name, self.registered)
                self.assertNotIn(name, self.documented)

    def test_every_documented_protocol_is_listed(self) -> 'None':
        missing = sorted('.'.join(name) for name in self.documented - self.listed)
        self.assertEqual(missing, [], 'add each to the Supported Protocols section of README.md')

    def test_every_listed_protocol_is_documented(self) -> 'None':
        stray = sorted('.'.join(name) for name in self.listed - self.documented)
        self.assertEqual(stray, [], 'each is not a registered protocol with a page in its layer toctree')

    def test_each_protocol_is_listed_once(self) -> 'None':
        targets = [target for *_, target in self.entries]
        self.assertEqual(sorted({t for t in targets if targets.count(t) > 1}), [])

    def test_each_link_names_its_own_page_under_its_layer(self) -> 'None':
        wrong = []
        for heading, layer, page, target in self.entries:
            # pcapkit.protocols.<layer>.<page>.protocol.<class>
            parts = target.split('.')
            if heading != parts[2] or layer != parts[2] or page != parts[3]:
                wrong.append(target)
        self.assertEqual(wrong, [])

    def test_the_layers_follow_the_docs(self) -> 'None':
        index = (PROTOCOLS_DOCS / 'index.rst').read_text(encoding='utf-8')
        order = [page.split('/')[0] for page in re.findall(r'^   (\w+)/index$', index, re.M)]
        self.assertEqual([layer for layer in order if layer in LAYERS], list(LAYERS))
        self.assertEqual(HEADING.findall(readme_section()), list(LAYERS))

    def test_every_link_into_the_protocols_docs_is_an_entry_or_an_index(self) -> 'None':
        # a mistyped entry would otherwise drop out of the parse unnoticed
        indexes = {SITE + 'index.html', SITE + 'misc/index.html'} | {SITE + f'{layer}/index.html' for layer in LAYERS}
        odd = [url for url in LINK.findall(readme_section())
               if url.startswith(SITE) and url not in indexes and not ENTRY.fullmatch(url)]
        self.assertEqual(odd, [])


if __name__ == '__main__':
    unittest.main()
