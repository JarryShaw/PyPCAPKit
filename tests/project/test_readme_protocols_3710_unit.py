# -*- coding: utf-8 -*-
"""The README's *Supported Protocols* lists every documented protocol, and only those (#3710).

A documented protocol is an entry of ``ProtocolBase.__registry__`` whose class is
in the link, internet, transport or application package and is ``autoclass``-ed
on its page in that layer's ``index.rst`` toctree. The family bases count,
abstract or not: each has a page and heads its family. ``pcapkit.protocols.misc``
does not: the capture file records, ``Raw``, ``NoPayload`` and ``IP_Pseudo`` are
the auxiliary protocols, which the docs index apart from the layers.

The list is one HTML table, as ruled on #3728, since PyPI keeps ``colspan`` and
``rowspan`` on a ``<td>`` alone. Its ``Protocol`` header cell spans two columns,
and each layer's cell, linked to its index page, spans that layer's rows. A row
is a family (#3717): its base, then a cell of the classes deriving from it, or one
cell spanning both columns where none do. The layers follow the order of the
``pcapkit/protocols/index`` toctree, and a layer's rows, by their bases, the order
of that layer's ``index.rst`` toctree. Each link targets its class's anchor on
the docs site, in its layer's rows. Its text is the class's display name, as ruled
on #3728: the ``alias`` read before a packet is parsed, or the class name for an
abstract base and for a member whose alias repeats its base's, as
``NTPMessage``'s ``NTP`` does. A class whose alias names the version a packet
carries, as TLS's, shows its alias before a read, never a range of versions.

"""
from __future__ import annotations

import html.parser
import importlib
import importlib.util
import inspect
import pathlib
import pkgutil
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

#: A layer's index page.
LAYER_INDEX = re.compile(re.escape(SITE) + r'(?P<layer>\w+)/index\.html')

#: A Markdown link.
LINK = re.compile(r'\[(?P<text>[^\]]+)\]\((?P<url>[^)\s]+)\)')

#: The header row: each cell's tag, attributes and text.
TABLE_HEAD = [('th', {}, 'Layer'), ('td', {'colspan': '2'}, 'Protocol')]

#: ``module.Class`` path of each class whose alias depends on the packet: its link text.
RULED = {
    'pcapkit.protocols.application.tls.protocol.TLS': 'TLS',
    'pcapkit.protocols.application.dtls.protocol.DTLS': 'DTLS',
    'pcapkit.protocols.application.httpv1.protocol.HTTPv1': 'HTTP/1.x',
    'pcapkit.protocols.application.ntp_message.protocol.NTPMessage': 'NTPMessage',
    'pcapkit.protocols.internet.hip.protocol.HIP': 'HIP',
    'pcapkit.protocols.link.arp.protocol.ARP': 'ARP',
}


def readme_section() -> 'str':
    """Return the README's *Supported Protocols* section, up to the next ``##`` heading."""
    text = README.read_text(encoding='utf-8')
    _, sep, rest = text.partition('\n## Supported Protocols\n')
    if not sep:
        raise AssertionError('README.md has no "## Supported Protocols" section')
    return rest.split('\n## ', 1)[0]


class TableParser(html.parser.HTMLParser):
    """Collect each ``<table>`` row's cells, and every ``<a>`` link, of an HTML fragment.

    A cell is a dict of its ``tag``, ``attrs``, ``text`` and ``links``; a link is its
    ``(text, url)``.

    """

    def __init__(self) -> 'None':
        super().__init__(convert_charrefs=True)
        self.tables = 0
        self.rows = []  # type: list[list[dict]]
        self.links = []  # type: list[tuple[str, str]]
        self._cell = None  # type: dict | None
        self._link = None  # type: list[str] | None

    def handle_starttag(self, tag: 'str', attrs: 'list[tuple[str, str | None]]') -> 'None':
        if tag == 'table':
            self.tables += 1
        elif tag == 'tr':
            self.rows.append([])
        elif tag in ('td', 'th') and self.rows:
            self._cell = {'tag': tag, 'attrs': {k: v or '' for k, v in attrs}, 'text': '', 'links': []}
            self.rows[-1].append(self._cell)
        elif tag == 'a':
            self._link = [dict(attrs).get('href') or '', '']

    def handle_endtag(self, tag: 'str') -> 'None':
        if tag in ('td', 'th'):
            self._cell = None
        elif tag == 'a' and self._link is not None:
            link = (self._link[1], self._link[0])
            self.links.append(link)
            if self._cell is not None:
                self._cell['links'].append(link)
            self._link = None

    def handle_data(self, data: 'str') -> 'None':
        if self._cell is not None:
            self._cell['text'] += data
        if self._link is not None:
            self._link[1] += data


def readme_table() -> 'TableParser':
    """Return the parsed HTML of the README's *Supported Protocols* section."""
    parser = TableParser()
    parser.feed(readme_section())
    parser.close()
    return parser


def split_row(row: 'list[dict]') -> 'tuple[dict | None, list[dict]]':
    """Return a body row's layer cell, if it starts a layer, and its protocol cells."""
    if row and 'rowspan' in row[0]['attrs']:
        return row[0], row[1:]
    return None, row


def readme_rows() -> 'list[tuple[str, list[tuple[str, str]], list[tuple[str, str]]]]':
    """Return each table body row's ``(layer of its rows, lead links, member links)``.

    A link is its ``(text, url)``.

    """
    rows, layer = [], ''
    for row in readme_table().rows[1:]:
        head, cells = split_row(row)
        if head is not None:
            match = LAYER_INDEX.fullmatch(head['links'][0][1]) if head['links'] else None
            layer = match.group('layer') if match else ''
        lead = cells[0]['links'] if cells else []
        rows.append((layer, lead, [link for cell in cells[1:] for link in cell['links']]))
    return rows


def readme_links() -> 'list[tuple[str, str]]':
    """Return every link of the section, Markdown and HTML, as ``(text, url)``."""
    section = readme_section()
    return LINK.findall(section) + readme_table().links


def readme_entries() -> 'list[tuple[str, str, str, str, str]]':
    """Return each row link's ``(layer of its rows, layer of its link, page, target, text)``, in order."""
    entries = []
    for heading, lead, members in readme_rows():
        for text, url in lead + members:
            match = ENTRY.fullmatch(url)
            if match is not None:
                entries.append((heading, match.group('layer'), match.group('page'), match.group('target'), text))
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


def load(name: 'tuple[str, str]') -> 'type':
    """Return the class a ``(module, class name)`` names."""
    return getattr(importlib.import_module(name[0]), name[1])


def is_protocol(obj: 'object') -> 'bool':
    """Whether ``obj`` is a ``ProtocolBase`` subclass, by name, so a re-import cannot split the two."""
    return inspect.isclass(obj) and any(
        (base.__module__, base.__qualname__) == ('pcapkit.protocols.protocol', 'ProtocolBase')
        for base in obj.__mro__[1:])


def concrete_classes() -> 'set[tuple[str, str]]':
    """Return each concrete protocol class the layer packages define, as ``(module, class name)``."""
    found = set()  # type: set[tuple[str, str]]
    for layer in LAYERS:
        package = importlib.import_module(f'pcapkit.protocols.{layer}')
        for info in pkgutil.walk_packages(package.__path__, prefix=f'{package.__name__}.'):
            try:
                module = importlib.import_module(info.name)
            except ModuleNotFoundError as error:
                # SNMP's vendored ASN.1 modules need pycrate, an optional parser
                if (error.name or 'pcapkit').startswith('pcapkit'):
                    raise
                continue
            for name, obj in vars(module).items():
                if is_protocol(obj) and obj.__module__ == module.__name__ and not inspect.isabstract(obj):
                    found.add((module.__name__, name))
    return found


def display_name(cls: 'type', protocols: 'set[tuple[str, str]]') -> 'str':
    """Return the name ``cls`` is listed by, as the module docstring states.

    Args:
        cls: A documented protocol class.
        protocols: The documented classes; a base outside them heads no family.

    """
    if inspect.isabstract(cls):
        return cls.__name__
    # object.__new__ skips a dispatching __new__, so the alias is the one before a read
    alias = object.__new__(cls).alias
    for base in cls.__bases__:
        if (base.__module__, base.__name__) in protocols \
                and display_name(base, protocols).upper() == alias.upper():
            return cls.__name__
    return alias


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class ReadmeProtocolsTests(unittest.TestCase):
    """The README lists the documented protocols, each linked to its page under its layer."""

    entries: 'list[tuple[str, str, str, str, str]]'
    listed: 'set[tuple[str, str]]'
    registered: 'set[tuple[str, str]]'
    documented: 'set[tuple[str, str]]'

    @classmethod
    def setUpClass(cls) -> 'None':
        cls.entries = readme_entries()
        cls.listed = {tuple(entry[3].rsplit('.', 1)) for entry in cls.entries}  # type: ignore[misc]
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

    def test_every_concrete_protocol_class_is_on_a_row(self) -> 'None':
        concrete = concrete_classes()
        self.assertIn(('pcapkit.protocols.application.sslv3.protocol', 'SSLv3'), concrete)
        self.assertNotIn(('pcapkit.protocols.link.vlan.protocol', 'VLAN'), concrete)
        missing = sorted('.'.join(name) for name in concrete - self.listed)
        self.assertEqual(missing, [], 'add each to a row of its layer table in README.md')

    def test_each_protocol_is_listed_once(self) -> 'None':
        targets = [entry[3] for entry in self.entries]
        self.assertEqual(sorted({t for t in targets if targets.count(t) > 1}), [])

    def test_each_link_names_its_own_page_under_its_layer(self) -> 'None':
        wrong = []
        for heading, layer, page, target, _ in self.entries:
            # pcapkit.protocols.<layer>.<page>.protocol.<class>
            parts = target.split('.')
            if heading != parts[2] or layer != parts[2] or page != parts[3]:
                wrong.append(target)
        self.assertEqual(wrong, [])

    def test_each_link_text_is_its_display_name(self) -> 'None':
        self.assertTrue(self.entries)
        for *_, target, text in self.entries:
            name = tuple(target.rsplit('.', 1))
            if name in self.documented:
                with self.subTest(target=target):
                    self.assertEqual(text, display_name(load(name), self.documented))  # type: ignore[arg-type]

    def test_each_per_packet_class_shows_its_ruled_name(self) -> 'None':
        texts = {target: text for *_, target, text in self.entries}
        for path, text in RULED.items():
            with self.subTest(protocol=path):
                self.assertEqual(texts.get(path), text)

    def test_no_link_text_is_a_version_range(self) -> 'None':
        ranges = [text for *_, text in self.entries if re.search(r'\d\s*[–-]\s*v?\d', text)]
        self.assertEqual(ranges, [])

    def test_the_list_is_one_html_table(self) -> 'None':
        table = readme_table()
        self.assertEqual(table.tables, 1)
        self.assertGreater(len(table.rows), 1)
        # no pipe table or layer heading is left beside it
        self.assertNotRegex(readme_section(), r'(?m)^(\||### )')

    def test_the_protocol_header_spans_two_columns(self) -> 'None':
        head = readme_table().rows[0]
        self.assertEqual([(cell['tag'], cell['attrs'], cell['text'].strip()) for cell in head], TABLE_HEAD)

    def test_each_layer_cell_spans_its_rows(self) -> 'None':
        body = readme_table().rows[1:]
        starts = [(number, split_row(row)[0]) for number, row in enumerate(body) if split_row(row)[0] is not None]
        self.assertEqual(starts[0][0] if starts else None, 0, 'the first row starts a layer')
        for index, (number, head) in enumerate(starts):
            end = starts[index + 1][0] if index + 1 < len(starts) else len(body)
            with self.subTest(layer=head['text'].strip()):  # type: ignore[index]
                self.assertEqual(head['tag'], 'td')  # type: ignore[index]
                self.assertEqual(head['attrs'], {'rowspan': str(end - number)})  # type: ignore[index]
                self.assertEqual(len(head['links']), 1)  # type: ignore[index]
                self.assertRegex(head['links'][0][1], LAYER_INDEX)  # type: ignore[index]

    def test_each_row_is_a_base_and_its_members_or_one_spanning_cell(self) -> 'None':
        for row in readme_table().rows[1:]:
            _, cells = split_row(row)
            with self.subTest(row=[cell['text'].strip() for cell in cells]):
                self.assertTrue(cells)
                self.assertTrue(all(cell['tag'] == 'td' and cell['links'] for cell in cells))
                if len(cells) == 1:
                    self.assertEqual(cells[0]['attrs'], {'colspan': '2'})
                else:
                    self.assertEqual([cell['attrs'] for cell in cells], [{}, {}])

    def test_each_row_is_one_family(self) -> 'None':
        # a lead derives from no documented class of its layer; each member from a lead
        for layer, lead, members in readme_rows():
            heads = [load(tuple(ENTRY.fullmatch(url).group('target').rsplit('.', 1)))  # type: ignore[union-attr,arg-type]
                     for _, url in lead]
            with self.subTest(row=[text for text, _ in lead]):
                self.assertTrue(heads)
                for head in heads:
                    above = [base.__name__ for base in head.__mro__[1:]
                             if (base.__module__, base.__name__) in self.documented
                             and base.__module__.split('.')[2] == layer]
                    self.assertEqual(above, [], head.__name__)
                for text, url in members:
                    member = load(tuple(ENTRY.fullmatch(url).group('target').rsplit('.', 1)))  # type: ignore[union-attr,arg-type]
                    self.assertTrue(any(issubclass(member, head) for head in heads), text)

    def test_the_layers_follow_the_docs(self) -> 'None':
        index = (PROTOCOLS_DOCS / 'index.rst').read_text(encoding='utf-8')
        order = [page.split('/')[0] for page in re.findall(r'^   (\w+)/index$', index, re.M)]
        self.assertEqual([layer for layer in order if layer in LAYERS], list(LAYERS))
        layers = [layer for layer, *_ in readme_rows()]
        self.assertEqual(sorted(set(layers), key=layers.index), list(LAYERS))

    def test_each_layers_rows_follow_its_toctree(self) -> 'None':
        # the members need not: HIP, under IPv6-Ext, has its page after ICMPv6's
        for layer in LAYERS:
            leads = [ENTRY.fullmatch(url).group('page')  # type: ignore[union-attr]
                     for row_layer, lead, _ in readme_rows() if row_layer == layer for _, url in lead]
            with self.subTest(layer=layer):
                self.assertTrue(leads)
                self.assertEqual(leads, [page for page in toctree(layer) if page in leads])

    def test_every_link_into_the_protocols_docs_is_an_entry_or_an_index(self) -> 'None':
        # a mistyped entry would otherwise drop out of the parse unnoticed
        indexes = {SITE + 'index.html', SITE + 'misc/index.html'} | {SITE + f'{layer}/index.html' for layer in LAYERS}
        odd = [url for _, url in readme_links()
               if url.startswith(SITE) and url not in indexes and not ENTRY.fullmatch(url)]
        self.assertEqual(odd, [])

    def test_every_entry_is_on_a_row(self) -> 'None':
        # an entry outside the table escapes the checks above
        on_rows = {url for _, lead, members in readme_rows() for _, url in lead + members}
        stray = [url for _, url in readme_links() if ENTRY.fullmatch(url) and url not in on_rows]
        self.assertEqual(stray, [])


class IndexPointerTests(unittest.TestCase):
    """``docs/source/index.rst`` points at the protocol list rather than copying it (#3717)."""

    def test_the_section_links_the_list_and_lists_nothing(self) -> 'None':
        text = (ROOT / 'docs' / 'source' / 'index.rst').read_text(encoding='utf-8')
        _, sep, rest = text.partition('\n-------------------\nSupported Protocols\n-------------------\n')
        self.assertTrue(sep, 'index.rst has no "Supported Protocols" section')
        body = re.split(r'\n\S[^\n]*\n[-=]{3,}\n', rest, maxsplit=1)[0]
        self.assertIn(':doc:`pcapkit/protocols/index`', body)
        self.assertNotIn(':class:', body)


if __name__ == '__main__':
    unittest.main()
