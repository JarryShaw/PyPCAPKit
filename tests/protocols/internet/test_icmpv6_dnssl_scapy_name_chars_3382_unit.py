# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=scapy``, a DNSSL name ``read_name`` accepts reads by characters as ``m2i`` reads it.

GitHub issue #3382, after #3331. Scapy 2.7.0's ``DomainNameListField.m2i`` in
``scapy/layers/inet6.py`` decodes the option's names with ``plain_str`` in
``scapy/compat.py``, as UTF-8 with a four-character backslash escape for an octet that is
not, and counts each label in characters. So a name of plain labels holding an octet over
0x7F, which RFC 2181 section 11 allows, or ending at a compression pointer, whose first
octet is one, reads otherwise than by its octets: its labels and its end move. Under
``scapy``:

* such a name is a ``RawName`` of its octets, named by the labels ``m2i`` reads, each as
  UTF-8, in presentation form, as #3331 reads one whose own labels the RFC refuses; one
  running past ends the list, and another goes on;
* a name of octets under 0x80 alone stays text, as ``m2i`` reads it by its octets;
* the read is silent, a rebuild is byte-exact, and a construction builds such a
  ``RawName``, or a name given as text holding such an octet; padding opening with a name
  holding a pointer is refused, as ``m2i`` reads it as a name.

Unset, ``dpkt`` and ``wireshark`` read such a name by its octets. #3331's port of ``m2i``
is the oracle the reads are held to, and the installed Scapy, where there is one, reads as
it does, up to the zero runs #3383 covers. Every octet string is built here.

"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import random
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_dnssl_scapy_own_labels_3331_unit import m2i, random_names, text
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_name_3304_unit import MTU, RA, dnssl, ipv6, label, pointer
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_own_labels_3326_unit import BODY

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at one
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Whether Scapy is installed, for :meth:`TestDNSSLScapyNameChars.test_the_installed_scapy_agrees`.
HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: The values that read such a name by its octets.
OCTETS = (None, 'dpkt', 'wireshark')

#: The issue's case: ``a``, ``0xFF`` and ``b``, which ``m2i`` reads as a 3-character label then a
#: 102-character one from the escape's ``f``, cut at the option's end.
ISSUE = b'\x03a\xffb\x00\x00\x00\x00'
#: A name ending at a pointer to offset 10: the escape's backslash opens a 92-character label, cut.
POINTED = b'\x03foo' + pointer(10) + b'\x00\x00'
#: A pointer whose 92-character label ends at a zero, then a name the list goes on to.
POINTED_ON = pointer(0x62) + b'b' * 88 + b'\x00\x03net\x00'

#: Octets a generated label holds: under and over 0x80, escapes, whole and cut UTF-8, zeros.
POOL = (b'n', b'b', b'.', b'\\', b'\x00', b'\x01', b'\x05', b'\x3f', b'\x7f', b'\x80', b'\xbf', b'\xc0', b'\xc3',
        b'\xff', b'\xc3\xa9', b'\xe2\x82\xac', b'\xf0\x9f\x98\x80', b'\xe2\x82', b'\xed\xa0\x80')


def accepted_names(rng: random.Random) -> bytes:
    """A DNSSL option's names of plain labels drawn from :data:`POOL`, then maybe a pointer or a zero run."""
    def plain() -> bytes:
        content = b''.join(rng.choice(POOL) for _ in range(rng.randint(1, 14)))[:63]
        return bytes([len(content)]) + content

    def name() -> bytes:
        return b''.join(plain() for _ in range(rng.randint(1, 3))) + b'\x00'

    names = b''.join(name() for _ in range(rng.randint(1, 4)))
    if rng.random() < 0.15:
        names += plain() + bytes([0xC0, rng.randint(0, 255)])
    if rng.random() < 0.15:
        names += bytes(rng.randint(1, 3)) + name()
    return names


class TestDNSSLScapyNameChars(unittest.TestCase):
    """Each read, rebuild and construction of a DNSSL name ``m2i`` reads by characters under ``scapy``."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    @contextlib.contextmanager
    def mimic(self, value: 'Optional[str]') -> 'Iterator[None]':
        """Set :data:`pcapkit.utilities.config.MIMIC` to ``value``."""
        from pcapkit.utilities import config

        with mock.patch.object(config, 'MIMIC', value):
            yield

    def parse(self, packet: bytes) -> 'Any':
        """``packet`` parsed on its own."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        return ICMPv6(io.BytesIO(packet), len(packet))

    def raw(self, name: 'Optional[str]', data: bytes) -> 'Any':
        """A :class:`~pcapkit.protocols.internet.icmpv6.data.RawName`."""
        from pcapkit.protocols.internet.icmpv6.data import RawName

        return RawName(name=name, data=data)

    def build(self, names: 'list[Any]', *later: bytes, **kwargs: 'Any') -> 'Any':
        """A Router Advertisement of a DNSSL option of ``names``, then the options ``later``."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        options = [(31, {'lifetime': 3600, 'domain_names': names, **kwargs}), *later]
        return ICMPv6.from_fields(type=134, checksum=b'\xab\xcd', body={**BODY, 'options': options})

    def read(self, packet: bytes, value: 'Optional[str]' = 'scapy') -> 'tuple[Any, Any]':
        """``packet`` under ``value``: its layer and DNSSL option, reporting nothing."""
        with self.mimic(value):
            with reported() as messages:
                layer = self.parse(packet)
        self.assertEqual(messages, [])
        return layer, layer.info.options[31]

    def assertRebuilds(self, layer: 'Any') -> None:  # pylint: disable=invalid-name
        """``layer`` rebuilt under ``scapy`` from its data model and its dict, silently and byte-exactly."""
        for path, data in (('model', layer.info), ('dict', layer.info.to_dict())):
            with self.subTest(path=path), self.mimic('scapy'):
                with reported() as messages:
                    rebuilt = type(layer).from_data(data)
                self.assertEqual((rebuilt.data.hex(), rebuilt.info, messages), (layer.data.hex(), layer.info, []))

    def assertHeld(self, option: 'Any', field: bytes) -> None:  # pylint: disable=invalid-name
        """``option``'s names read from ``field`` as :func:`m2i` reads them, but for a zero run (#3383)."""
        from pcapkit.corekit.schema.domain_name import make_name, text_to_labels
        from pcapkit.protocols.internet.icmpv6.data import RawName

        names, ported = option.domain_names, m2i(field)
        octets = b''.join(make_name(text_to_labels(name)) if isinstance(name, str) else name.data for name in names)
        self.assertEqual(octets + option.padding, field)
        self.assertEqual([name if isinstance(name, str) else name.name for name in names],
                         [text(labels) for labels in ported[:len(names)]])
        for name, labels in zip(names, ported):
            if isinstance(name, RawName):
                self.assertEqual(m2i(name.data), [labels])
            else:
                self.assertTrue(make_name(text_to_labels(name)).isascii())
        if len(ported) > len(names):
            # m2i reads on past the zeros the list ends at (#3383).
            self.assertEqual(option.padding[:1], b'\x00')

    def assertReads(self, names: bytes, *expected: 'Any', padding: bytes = b'') -> None:  # pylint: disable=invalid-name
        """``names`` read under ``scapy`` as ``expected`` and as :func:`m2i` reads them, then rebuilt."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        packet = RA + dnssl(names) + MTU
        layer, option = self.read(packet)
        self.assertEqual((option.domain_names, option.padding), (expected, padding))
        self.assertHeld(option, dnssl(names)[8:])
        self.assertEqual(layer.info.options[5].mtu, 1500)
        self.assertRebuilds(layer)
        frame = ipv6(packet)
        with self.mimic('scapy'), reported() as messages:
            outer = IPv6(io.BytesIO(frame), len(frame))
        self.assertEqual((outer.payload.info.options[31].domain_names, messages), (expected, []))
        self.assertRebuilds(outer)

    def test_the_issue_case(self) -> None:
        self.assertEqual(['.'.join(labels) + '.' for labels in m2i(ISSUE)], ['a\\x.fb\x00\x00\x00\x00.'])
        self.assertEqual(len(dnssl(ISSUE)), 8 + len(ISSUE))
        self.assertReads(ISSUE, self.raw('a\\\\x.fb\\000\\000\\000\\000.', ISSUE))
        for value in OCTETS:
            with self.subTest(mimic=value):
                option = self.read(RA + dnssl(ISSUE), value)[1]
                self.assertEqual((option.domain_names, option.padding), (('a\\255b.',), bytes(3)))

    def test_labels_count_characters(self) -> None:
        for case, names, expected, padding, by_octets in (
                # The label is one character and the zero after it, so the name runs on into net.
                ('a multibyte character', b'\x02\xc3\xa9\x00\x03net\x00',
                 (self.raw('\\195\\169\\000.net.', b'\x02\xc3\xa9\x00\x03net\x00'),), bytes(7),
                 ('\\195\\169.', 'net.')),
                # The label is the escape's four characters, so the zero read_name takes as a label's ends it.
                ('an escape', b'\x04\xff\x00\x01a\x00', (self.raw('\\\\xff.', b'\x04\xff\x00'), 'a.'), bytes(2),
                 ('\\255\\000\\001a.',)),
                # A four-octet character and an escape of four are five characters in five octets.
                ('the same end', b'\x05\xf0\x9f\x98\x80\xff\x00\x03net\x00',
                 (self.raw('\\240\\159\\152\\128\\\\xff.', b'\x05\xf0\x9f\x98\x80\xff\x00'), 'net.'), bytes(4),
                 ('\\240\\159\\152\\128\\255.', 'net.')),
                ('after a name', b'\x03net\x00' + ISSUE[:5],
                 ('net.', self.raw('a\\\\x.fb' + '\\000' * 7 + '.', ISSUE[:5] + bytes(6))), b'',
                 ('net.', 'a\\255b.')),
                # Octets under 0x80 alone read alike.
                ('no such octet', b'\x03net\x00\x03a.\x7f\x00', ('net.', 'a\\.\\127.'), bytes(6),
                 ('net.', 'a\\.\\127.')),
        ):
            with self.subTest(case=case):
                self.assertReads(names, *expected, padding=padding)
                for value in OCTETS:
                    with self.subTest(mimic=value):
                        option = self.read(RA + dnssl(names), value)[1]
                        self.assertEqual(option.domain_names, by_octets)

    def test_a_name_over_255_octets(self) -> None:
        # Unset warns of it; m2i checks no length, and its label takes the zero ending it.
        names = label(63, b'n') * 4 + b'\x02\xc3\xa9\x00'
        name = '.'.join(['n' * 63] * 4) + '.\\195\\169\\000.'
        self.assertReads(names, self.raw(name, names + b'\x00'), padding=bytes(3))

    def test_a_name_ending_at_a_pointer(self) -> None:
        for case, names, expected in (
                ('after a label', POINTED, (self.raw('foo.xc0\\010\\000\\000.', POINTED),)),
                ('opening the field', pointer(3) + b'\x00\x41\x08\xff\x00',
                 (self.raw('xc0\\003\\000A\\008\\\\xff\\000\\000.', pointer(3) + b'\x00\x41\x08\xff\x00\x00'),)),
                # c2 85 decodes as U+0085, a 133-character label.
                ('a character', b'\x03foo\xc2\x85', (self.raw('foo.\\000\\000.', b'\x03foo\xc2\x85\x00\x00'),)),
                ('the list going on', POINTED_ON, (self.raw('xc0' + 'b' * 89 + '.', POINTED_ON[:-5]), 'net.')),
        ):
            with self.subTest(case=case):
                self.assertReads(names, *expected)

    def test_a_construction(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for given, packet in (
                ([{'data': ISSUE}], RA + dnssl(ISSUE)),
                ([{'data': b'\x04\xff\x00'}, 'a'], RA + dnssl(b'\x04\xff\x00\x01a\x00')),
                ([self.raw(None, POINTED)], RA + dnssl(POINTED)),
                ([{'data': POINTED_ON[:-5]}, 'net'], RA + dnssl(POINTED_ON)),
        ):
            with self.subTest(given=given):
                with self.mimic('scapy'), reported() as messages:
                    made = self.build(given)
                self.assertEqual((made.data.hex(), messages), (packet.hex(), []))
                self.assertEqual(made.info, self.read(packet)[0].info)
                self.assertRebuilds(made)
                for value in OCTETS:
                    with self.subTest(mimic=value), self.mimic(value), reported():
                        with self.assertRaises(ProtocolError):
                            self.build(given)
                        with self.assertRaises(ProtocolError):
                            type(made).from_data(made.info)

        # A name given as text is written by its octets, which m2i reads by characters.
        for value in ('scapy', *OCTETS):
            with self.subTest(given='text', mimic=value), self.mimic(value), reported() as messages:
                made = self.build(['a\\255b'])
            self.assertEqual((made.data.hex(), messages), ((RA + dnssl(ISSUE)).hex(), []))
            self.assertEqual(made.info, self.read(RA + dnssl(ISSUE), value)[0].info)

        with self.mimic('scapy'), reported():
            for given, kwargs, error in (
                    ([{'data': b'\x04\xff\x00\x01a\x00'}], {}, 'is not one name as Scapy reads it'),
                    (['net'], {'padding': POINTED + bytes(3)}, 'invalid padding'),
            ):
                with self.subTest(given=given, kwargs=kwargs), self.assertRaisesRegex(ProtocolError, error):
                    self.build(given, **kwargs)

    def test_the_oracle(self) -> None:
        """Random names of plain labels, held to :func:`m2i` under ``scapy`` and read by octets otherwise."""
        from pcapkit.corekit.schema.domain_name import make_name, read_name, text_to_labels
        from pcapkit.protocols.internet.icmpv6.data import RawName
        from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError

        rng = random.Random(3382)
        outcomes = set()
        for _ in range(600):
            names = accepted_names(rng)
            option = dnssl(names)
            packet = RA + option
            with self.subTest(packet=packet.hex()):
                layer, read = self.read(packet)
                self.assertRebuilds(layer)
                self.assertHeld(read, option[8:])
                with self.mimic(None), reported():
                    unset = self.parse(packet).info.options[31]
                self.assertTrue(all(isinstance(name, str) for name in unset.domain_names))
            pos = 0
            for index, name in enumerate(read.domain_names):
                if isinstance(name, str):
                    outcomes.add('str')
                    pos += len(make_name(text_to_labels(name)))
                    continue
                outcomes.add('on' if index < len(read.domain_names) - 1 else 'last')
                try:
                    with CaughtByCaller(ProtocolError):
                        found = read_name(option[8:], pos, follow=False)
                except ProtocolError:
                    outcomes.add('refused')
                else:
                    outcomes.add('high' if found[2] is None else 'pointer')
                pos += len(name.data)
            if read.padding[:1] == b'\x00' and read.padding.strip(b'\x00'):
                outcomes.add('zero run')
            if not read.padding:
                outcomes.add('past')
        self.assertTrue({'str', 'high', 'pointer', 'on', 'last', 'past', 'zero run'} <= outcomes, outcomes)

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_the_installed_scapy_agrees(self) -> None:
        """Every name read under ``scapy`` is one ``ICMPv6NDOptDNSSL`` reads, over both generators."""
        from scapy.layers.inet6 import ICMPv6NDOptDNSSL

        rng = random.Random(33820)
        fixed = [ISSUE, POINTED, POINTED_ON, b'\x02\xc3\xa9\x00\x03net\x00', b'\x04\xff\x00\x01a\x00',
                 b'\x03foo\xc2\x85', pointer(3) + b'\x00\x41\x08\xff\x00']
        generated = [accepted_names(rng) for _ in range(500)] + [random_names(rng) for _ in range(500)]
        for names in fixed + generated:
            option = dnssl(names)
            with self.subTest(option=option.hex()):
                searchlist = ICMPv6NDOptDNSSL(option).searchlist
                self.assertEqual(['.'.join(labels) + '.' for labels in m2i(option[8:])], searchlist)
                read = self.read(RA + option)[1]
                self.assertEqual([name if isinstance(name, str) else name.name for name in read.domain_names],
                                 [text(labels) for labels in m2i(option[8:])][:len(read.domain_names)])
                if len(searchlist) > len(read.domain_names):
                    self.assertEqual(read.padding[:1], b'\x00')


if __name__ == '__main__':
    unittest.main()
