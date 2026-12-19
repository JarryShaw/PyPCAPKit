# -*- coding: utf-8 -*-
"""The reader every module of :mod:`tests.protocols.undissected` shares (#3008).

A module pins one owner's share of what is left undissected, so that an item which
gives a code a handler, or lands a placeholder's protocol, edits that owner's module
alone, and no item edits this one (#2615).

A **codes module** subclasses :class:`CodesLedger`. Per family of its module under
:file:`examples/generators/option_families/`, it files each code of the family's
enumeration with no per-entry handler, in wire order, in one of three tables:
``FORMATLESS`` those an experimental or private-use range, or the registry's own
Reserved or Unassigned entry, leaves without a format, each citing it; ``WONTFIX``
those an issue closed as not planned, each with its issue and reason; and
``UNDISSECTED`` the rest, the codes still waiting for a handler. Each filed code must
round-trip byte for byte through the family's generic reader. The module fails when a
code gains or loses a handler or the crawler adds one, and names itself as the file to
change.

A **stub module** subclasses :class:`StubLedger`. ``STUB`` names a placeholder under
:file:`pcapkit/protocols/*/NotImplemented/`, and each of ``PROBES`` carries a message
of its protocol to a code or port, and pins what it reaches. The module fails when the
stub is deleted or the message reaches anything else, so an item landing the protocol
deletes the module together with the stub.

:mod:`tests.protocols.undissected.test_ledger_unit` holds the modules to the families
and the stubs of the tree. Nothing here imports :mod:`pcapkit` at module level: each
test imports it, and loads the generators after that.

"""
from __future__ import annotations

import importlib.util
import pathlib
import re
import sys
import unittest
import warnings
from typing import TYPE_CHECKING, NamedTuple

from tests._support import load_source, time_limit
from tests._tiers import ROOT
from util.wontfix_ledger import ENTRY

if TYPE_CHECKING:
    from types import ModuleType
    from typing import Any

__all__ = ['CodesLedger', 'StubLedger', 'Probe', 'RAW',
           'tcp', 'udp', 'ipv4', 'ethertype', 'linktype']

RUNTIME_DEPS = ('tbtrim', 'aenum', 'chardet', 'dictdumper')
HAS_RUNTIME = all(importlib.util.find_spec(name) is not None for name in RUNTIME_DEPS)

#: Whole seconds one case may take, as in the option round-trip suite.
CASE_TIMEOUT = 30

#: :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, as ``module:QualName``.
RAW = 'pcapkit.protocols.misc.raw.protocol:Raw'

#: The issue a ``WONTFIX`` entry starts with, the one that closed the code as not planned.
ISSUE = re.compile(r'#[1-9][0-9]*')

#: What a ``FORMATLESS`` entry holds: the RFC, draft or NTCIP section, the ETSI clause,
#: the IANA registry, or the IEEE standard or registry, then the entry there that leaves
#: the code without a format.
CITATION = re.compile(r'^(RFC [1-9][0-9]* section [1-9][0-9.]*|draft-[a-z0-9-]+ section [1-9][0-9.]*'
                      r'|NTCIP [1-9][0-9]* section [1-9][0-9.]*|ETSI EN [1-9][0-9 -]* clause [1-9][0-9.]*'
                      r'|IANA [^:]+|IEEE [^:]+): \S')


def generator(test: 'unittest.TestCase', name: 'str') -> 'ModuleType':
    """:file:`examples/generators/{name}.py`, loaded once for ``test``'s class.

    Loaded from the class's first test, so it reaches the :mod:`pcapkit` import
    the class's tests run on.

    """
    cls = type(test)
    attr = f'_generator_{name}'
    module = cls.__dict__.get(attr)
    if module is None:
        module = load_source(ROOT / 'examples' / 'generators' / f'{name}.py',
                             f'pcapkit_samples_{name}', register=True)
        setattr(cls, attr, module)
        cls.addClassCleanup(delattr, cls, attr)
    return module


def here(test: 'unittest.TestCase') -> 'str':
    """The file of ``test``'s module, relative to the repository root."""
    path = pathlib.Path(sys.modules[type(test).__module__].__file__ or '').resolve()
    return path.relative_to(ROOT).as_posix()


def class_path(obj: 'Any') -> 'str':
    """The class of ``obj``, as ``module:QualName``."""
    return f'{type(obj).__module__}:{type(obj).__qualname__}'


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class CodesLedger(unittest.TestCase):
    """Pins the codes of a family module's families that have no per-entry handler.

    A subclass names the family module and fills the tables. A hook that it
    overrides changes how one family enumerates its codes, which of them count as
    handled, or what its generic reader is.

    """

    #: The stem of the module under :file:`examples/generators/option_families/`.
    FAMILY_MODULE = ''  # type: str | None
    #: Per family label, the names of its codes with no per-entry handler, in wire
    #: order, those in :attr:`FORMATLESS` and :attr:`WONTFIX` left out.
    UNDISSECTED = {}  # type: dict[str, tuple[str, ...]]
    #: Per family label, its codes with no per-entry handler that an experimental or
    #: private-use range, or the registry's own Reserved or Unassigned entry, leaves
    #: without a format, in wire order, each with that citation.
    FORMATLESS = {}  # type: dict[str, dict[str, str]]
    #: Per family label, its codes with no per-entry handler that an issue closed as
    #: not planned, in wire order, each with that issue and its reason, as ``#NNN: reason``.
    WONTFIX = {}  # type: dict[str, dict[str, str]]
    #: Per family label, why the family has no enumeration to pin.
    UNENUMERATED = {}  # type: dict[str, str]

    # -- hooks -------------------------------------------------------------

    def families(self) -> 'dict[str, Any]':
        """The families pinned, by label: those of :attr:`FAMILY_MODULE`."""
        module = generator(self, 'options').FAMILY_MODULES[self.FAMILY_MODULE]
        return {family.label: family for family in module.FAMILIES}

    def registry(self, label: 'str') -> 'Any':
        """The per-entry handlers of family ``label``."""
        return self.families()[label].registry()

    def codes(self, label: 'str') -> 'dict[str, Any]':
        """Every code of family ``label``, by name: the enumeration its registry is keyed by."""
        kinds = {type(key) for key in self.registry(label)}
        self.assertEqual(len(kinds), 1, f'{label}: the registry is keyed by more than one type')
        enum = kinds.pop()
        self.assertTrue(hasattr(enum, '__members__'), f'{label}: the registry is keyed by no enumeration')
        return {member.name: member for member in enum}

    def handled(self, label: 'str') -> 'set[Any]':
        """The codes of family ``label`` that have a per-entry handler."""
        return set(self.registry(label))

    def round_trip(self, label: 'str', name: 'str', code: 'Any') -> 'str':
        """Construct, parse and construct ``code`` again through the generic reader.

        Returns:
            What went wrong, or ``''`` when the octets came back identical.

        """
        options = generator(self, 'options')
        registry = self.registry(label)
        fallback = registry.default_factory()
        resolved = options.handler(registry, code)
        if resolved != fallback:
            return f'resolves to {resolved!r} rather than the generic {fallback!r}'
        case = options.Case(label, code, name, {})
        try:
            with time_limit(CASE_TIMEOUT):
                outcome = options.roundtrip(case, deadline=0)
        except TimeoutError as exc:
            return f'TIMEOUT: {exc}'
        return '' if outcome.status == 'OK' else f'{outcome.status}: {outcome.detail}'

    # -- the tests ---------------------------------------------------------

    def unhandled(self, label: 'str') -> 'dict[str, Any]':
        """The codes of family ``label`` with no per-entry handler, by name, in wire order."""
        sort_key = generator(self, 'options').sort_key
        handled = self.handled(label)
        codes = sorted(self.codes(label).items(), key=lambda item: sort_key(item[1]))
        return {name: code for name, code in codes if code not in handled}

    def test_every_family_is_pinned(self) -> None:
        """Each family is in ``UNDISSECTED`` or ``UNENUMERATED``, and nothing else is."""
        labels = set(self.families())
        pinned, unlisted = set(self.UNDISSECTED), set(self.UNENUMERATED)
        self.assertEqual(sorted(pinned & unlisted), [], f'{here(self)}: a family is pinned and unenumerated')
        self.assertEqual(sorted(labels - pinned - unlisted), [],
                         f'{here(self)}: give each family an UNDISSECTED entry, even an empty one')
        self.assertEqual(sorted((pinned | unlisted | set(self.FORMATLESS) | set(self.WONTFIX)) - labels), [],
                         f'{here(self)}: delete the entries of a family that is gone')

    def test_unenumerated_families_have_no_enumeration(self) -> None:
        """A family in ``UNENUMERATED`` is keyed by no enumeration its codes could be read from."""
        for label in self.UNENUMERATED:
            with self.subTest(family=label):
                kinds = {type(key) for key in self.registry(label)}
                self.assertFalse(any(hasattr(kind, '__members__') for kind in kinds),
                                 f'{label} is keyed by an enumeration now: move it from '
                                 f'UNENUMERATED to UNDISSECTED in {here(self)}')

    def tables(self, label: 'str') -> 'dict[str, Any]':
        """The codes of family ``label`` filed in each table, by the table's name."""
        return {'UNDISSECTED': self.UNDISSECTED[label], 'FORMATLESS': self.FORMATLESS.get(label, {}),
                'WONTFIX': self.WONTFIX.get(label, {})}

    def test_the_pins_match_the_registries(self) -> None:
        """The filed codes are exactly those with no per-entry handler, each once, in wire order."""
        for label in self.UNDISSECTED:
            with self.subTest(family=label):
                tables = self.tables(label)
                filed = [name for names in tables.values() for name in names]
                unhandled = list(self.unhandled(label))
                self.assertEqual(sorted({name for name in filed if filed.count(name) > 1}), [],
                                 f'{label}: these codes are filed twice in {here(self)}')
                self.assertEqual(sorted(set(filed) - set(unhandled)), [],
                                 f'{label}: these codes now have a per-entry handler or are gone, '
                                 f'so delete them from {here(self)}')
                self.assertEqual(sorted(set(unhandled) - set(filed)), [],
                                 f'{label}: these codes have no per-entry handler. If one had a '
                                 f'handler, it has lost it, a regression: restore the handler rather '
                                 f'than file the code. File any other in {here(self)}: in FORMATLESS '
                                 f'citing what leaves it without a format, in WONTFIX as #NNN: reason '
                                 f'with the issue that closed it as not planned, or else in UNDISSECTED')
                for table, names in tables.items():
                    self.assertEqual(list(names), [name for name in unhandled if name in names],
                                     f'{label}: keep {table} in {here(self)} in wire order')

    def test_formatless_entries_cite_their_status(self) -> None:
        """Each ``FORMATLESS`` entry cites what leaves its code without a format."""
        for label, entries in self.FORMATLESS.items():
            for name, citation in entries.items():
                with self.subTest(family=label, code=name):
                    self.assertRegex(citation, CITATION, f'{label}: cite the RFC, draft or NTCIP section, the '
                                                         f'ETSI clause, the IANA registry, or the IEEE '
                                                         f'standard or registry, leaving {name} without a '
                                                         f'format in {here(self)}')

    def test_wontfix_entries_name_their_issue(self) -> None:
        """Each ``WONTFIX`` entry is ``#NNN: reason``, the form :file:`util/wontfix_ledger.py` reads."""
        for label, entries in self.WONTFIX.items():
            for name, entry in entries.items():
                with self.subTest(family=label, code=name):
                    self.assertIsNotNone(ENTRY.fullmatch(entry), f'{label}: write {name} as #NNN: reason, the '
                                                                 f'issue closing it and why, in {here(self)}')

    def test_each_pinned_code_round_trips_through_the_generic_reader(self) -> None:
        """Each filed code that still has no handler round-trips byte for byte."""
        for label in self.UNDISSECTED:
            unhandled = self.unhandled(label)
            registry = self.registry(label)
            before = len(registry)
            for name in (name for names in self.tables(label).values() for name in names):
                if name not in unhandled:  # test_the_pins_match_the_registries says so
                    continue
                with self.subTest(family=label, code=name):
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore')
                        problem = self.round_trip(label, name, unhandled[name])
                    self.assertEqual(problem, '', f'{label}/{name} no longer round-trips through '
                                                  f'the generic reader')
            self.assertEqual(len(registry), before, f'{label}: a round trip grew the registry')


class Probe(NamedTuple):
    """A message of a placeholder's protocol, sent to one code or port."""

    #: What the message is sent to, e.g. ``'TCP port 179'``.
    label: 'str'
    #: The layers carrying it, outermost first, as ``(kind, code)``: ``'ethernet'``
    #: and an EtherType, ``'ipv4'`` or ``'ipv6'`` and a protocol number, ``'tcp'``
    #: or ``'udp'`` and a destination port. Empty for a message that is the whole
    #: record.
    layers: 'tuple[tuple[str, int], ...]'
    #: The message, as its specification lays it out.
    message: 'bytes'
    #: The record's LinkType.
    link: 'int' = 1
    #: The capture format, ``'.pcap'`` or ``'.pcapng'``.
    suffix: 'str' = '.pcap'
    #: What the innermost layer hands the message to, as ``module:QualName``.
    reaches: 'str' = RAW


#: The class each kind of :attr:`Probe.layers` parses as, by name.
CARRIERS = {'ethernet': 'Ethernet', 'ipv4': 'IPv4', 'ipv6': 'IPv6', 'tcp': 'TCP', 'udp': 'UDP'}


def _ip(protocol: 'int', v6: 'bool') -> 'tuple[tuple[str, int], ...]':
    """Ethernet and the IP header carrying ``protocol``."""
    return (('ethernet', 0x86DD), ('ipv6', protocol)) if v6 else (('ethernet', 0x0800), ('ipv4', protocol))


def tcp(port: 'int', message: 'bytes', v6: 'bool' = False) -> 'Probe':
    """``message`` in a TCP segment to ``port``, over IPv4, or IPv6 if ``v6``, and Ethernet."""
    return Probe(f'TCP port {port}{" over IPv6" if v6 else ""}', (*_ip(6, v6), ('tcp', port)), message)


def udp(port: 'int', message: 'bytes', v6: 'bool' = False) -> 'Probe':
    """``message`` in a UDP datagram to ``port``, over IPv4, or IPv6 if ``v6``, and Ethernet."""
    return Probe(f'UDP port {port}{" over IPv6" if v6 else ""}', (*_ip(17, v6), ('udp', port)), message)


def ipv4(protocol: 'int', message: 'bytes') -> 'Probe':
    """``message`` in an IPv4 datagram of ``protocol``, over Ethernet."""
    return Probe(f'IPv4 protocol {protocol}', _ip(protocol, False), message)


def ethertype(code: 'int', message: 'bytes') -> 'Probe':
    """``message`` in an Ethernet frame of EtherType ``code``."""
    return Probe(f'EtherType {code:#06x}', (('ethernet', code),), message)


def linktype(code: 'int', message: 'bytes', suffix: 'str' = '.pcap') -> 'Probe':
    """``message`` as the whole record of a capture of LinkType ``code``."""
    return Probe(f'LinkType {code} in a {suffix[1:].upper()} file', (), message, code, suffix)


@unittest.skipUnless(HAS_RUNTIME, 'runtime dependencies not installed')
class StubLedger(unittest.TestCase):
    """Pins what the code or port of a placeholder protocol reaches."""

    #: The placeholder, relative to the repository root.
    STUB = ''
    #: Messages of its protocol, and what each reaches.
    PROBES = ()  # type: tuple[Probe, ...]

    def landed(self) -> 'str':
        """What an item landing the stub's protocol does here."""
        return f'if its protocol has landed, delete {self.STUB} and {here(self)}'

    def test_the_stub_is_still_there(self) -> None:
        """The placeholder is still in the tree."""
        self.assertTrue((ROOT / self.STUB).is_file(), f'{self.STUB} is gone, so delete {here(self)} too')

    def test_each_probe_reaches_its_pinned_class(self) -> None:
        """Each probe reaches :attr:`Probe.reaches`, holding the message, through carriers that rebuild."""
        dispatch = generator(self, 'dispatch')
        build = {'ethernet': dispatch._ethernet, 'ipv4': dispatch._ip4, 'ipv6': dispatch._ip6,
                 'tcp': dispatch._tcp, 'udp': dispatch._udp}
        if not self.PROBES:
            own = [name for name in vars(type(self)) if name.startswith('test_')]
            self.assertTrue(own, f'{here(self)}: give {self.STUB} a probe, or a test of its own')
        for probe in self.PROBES:
            with self.subTest(probe=probe.label):
                octets = probe.message
                for kind, code in reversed(probe.layers):
                    octets = build[kind](code, octets)
                capture = (dispatch._pcap_bytes((octets,), linktype=probe.link) if probe.suffix == '.pcap'
                           else dispatch._pcapng_bytes(probe.link, octets))
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    layer = dispatch._extract_first(capture, probe.suffix)
                for kind, _ in probe.layers:
                    layer = layer.payload
                    self.assertEqual(type(layer).__name__, CARRIERS[kind], f'{probe.label}: the carrier')
                reached = layer.payload
                self.assertEqual(class_path(reached), probe.reaches,
                                 f'{probe.label} reaches another class: {self.landed()}')
                self.assertEqual(reached.data, probe.message,
                                 f'{probe.label}: the {probe.reaches} reached holds other octets')
                if probe.layers:
                    self.assertEqual(type(layer).from_data(layer.info).data, layer.data,
                                     f'{probe.label}: the carrier does not rebuild byte for byte')
