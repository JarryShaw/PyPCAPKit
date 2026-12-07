# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=scapy``, DNSSL names after a run of zero octets read on as ``m2i`` reads them.

GitHub issue #3383, after #3331 and #3382. Scapy 2.7.0's ``DomainNameListField.m2i`` in
``scapy/layers/inet6.py``, ``padded`` for ``ICMPv6NDOptDNSSL``, skips the zero ending a
name, then each zero that starts no name, one at a time, and reads on: ``03 foo 00 00 00
03 bar 00`` is ``foo.`` and ``bar.``, and ``00 00 03 foo 00`` is ``foo.``. Under ``scapy``:

* a name after a run of zero octets is a ``RawName`` of its octets from the first of
  them, named as ``m2i`` reads it, as #3331 and #3382 read theirs; the padding is zeros
  alone;
* the read is silent, a rebuild is byte-exact, and a construction builds such a
  ``RawName``, and refuses padding holding a nonzero octet, which ``m2i`` reads as a name.

Unset, ``dpkt`` and ``wireshark`` end the list at the first zero that starts no name, the
rest kept as padding (RFC 8106 section 5.2). #3331's port of ``m2i`` is the oracle the
reads are held to, and the installed Scapy, where there is one, reads as it does. Every
octet string is built here.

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
from tests.protocols.internet.test_icmpv6_dnssl_scapy_name_chars_3382_unit import POOL
from tests.protocols.internet.test_icmpv6_dnssl_scapy_own_labels_3331_unit import m2i, text
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_name_3304_unit import MTU, RA, dnssl, ipv6, pointer
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_own_labels_3326_unit import BODY

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at one
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Whether Scapy is installed, for :meth:`TestDNSSLScapyZeroRuns.test_the_installed_scapy_agrees`.
HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: The values that end the list at the first zero that starts no name.
PADDED = (None, 'dpkt', 'wireshark')

#: The issue's first case: ``foo``, two zeros past its own, then ``bar``.
ISSUE = b'\x03foo\x00\x00\x00\x03bar\x00'
#: The issue's second case: two zeros, then ``foo``.
LEADING = b'\x00\x00\x03foo\x00'
#: ``net``, then, past two zeros, a 9-character label cut at the option's end.
PAST = b'\x03net\x00\x00\x00\x09ab'


def zero_run_names(rng: random.Random) -> bytes:
    """A DNSSL option's names, biased toward runs of zeros between them, octets over 0x7F and pointers."""
    def content() -> bytes:
        pool = POOL if rng.random() < 0.5 else (b'n', b'b')
        return b''.join(rng.choice(pool) for _ in range(rng.randint(1, 12)))[:63]

    def plain() -> bytes:
        octets = content()
        return bytes([len(octets)]) + octets

    def zeros() -> bytes:
        return bytes(rng.choice((1, 1, 2, 3, 4, 9)))

    parts = [zeros()] if rng.random() < 0.4 else []
    for _ in range(rng.randint(1, 5)):
        kind = rng.random()
        if kind < 0.35:
            parts.append(b''.join(plain() for _ in range(rng.randint(1, 3))) + b'\x00')
        elif kind < 0.6:
            parts.append(zeros())
        elif kind < 0.75:
            parts.append(plain() + bytes([0xC0 | rng.randint(0, 3), rng.randint(0, 255)]))
        elif kind < 0.9:
            parts.append(bytes([rng.randint(0x40, 0xFF)]) + content() + b'\x00')
        else:
            parts.append(bytes(rng.randint(0, 255) for _ in range(rng.randint(1, 12))))
    names = b''.join(parts)
    if rng.random() < 0.2:
        # Fill the last unit, so that no zero padding ends the names.
        names += bytes(rng.randint(1, 255) for _ in range(-(8 + len(names)) % 8))
    return names


class TestDNSSLScapyZeroRuns(unittest.TestCase):
    """Each read, rebuild and construction of a DNSSL name after a run of zero octets under ``scapy``."""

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

    def build(self, names: 'list[Any]', **kwargs: 'Any') -> 'Any':
        """A Router Advertisement of a DNSSL option of ``names``."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        options = [(31, {'lifetime': 3600, 'domain_names': names, **kwargs})]
        return ICMPv6.from_fields(type=134, checksum=b'\xab\xcd', body={**BODY, 'options': options})

    def read(self, packet: bytes, value: 'Optional[str]' = 'scapy') -> 'tuple[Any, Any]':
        """``packet`` under ``value``: its layer and DNSSL option, reporting nothing."""
        with self.mimic(value):
            with reported() as messages:
                layer = self.parse(packet)
        self.assertEqual(messages, [])
        return layer, layer.info.options[31]

    def octets(self, name: 'Any') -> bytes:
        """The octets of ``name`` as read: a ``RawName``'s data, or a name of plain labels as written."""
        from pcapkit.corekit.schema.domain_name import make_name, text_to_labels

        return make_name(text_to_labels(name)) if isinstance(name, str) else name.data

    def assertRebuilds(self, layer: 'Any') -> None:  # pylint: disable=invalid-name
        """``layer`` rebuilt under ``scapy`` from its data model and its dict, silently and byte-exactly."""
        for path, data in (('model', layer.info), ('dict', layer.info.to_dict())):
            with self.subTest(path=path), self.mimic('scapy'):
                with reported() as messages:
                    rebuilt = type(layer).from_data(data)
                self.assertEqual((rebuilt.data.hex(), rebuilt.info, messages), (layer.data.hex(), layer.info, []))

    def assertHeld(self, option: 'Any', field: bytes) -> None:  # pylint: disable=invalid-name
        """``option``'s names read from ``field`` as :func:`m2i` reads them, each alone as one, then zeros."""
        from pcapkit.protocols.internet.icmpv6.data import RawName

        names, ported = option.domain_names, m2i(field)
        self.assertEqual(b''.join(self.octets(name) for name in names) + option.padding, field)
        self.assertEqual([name if isinstance(name, str) else name.name for name in names],
                         [text(labels) for labels in ported])
        for name, labels in zip(names, ported):
            if isinstance(name, RawName):
                self.assertEqual(m2i(name.data), [labels])
        self.assertFalse(option.padding.strip(b'\x00'))

    def assertPadded(self, option: 'Any', field: bytes) -> None:  # pylint: disable=invalid-name
        """``option``'s list ended at the first zero of ``field`` that starts no name, the rest its padding."""
        from pcapkit.protocols.internet.icmpv6.data import RawName

        names = option.domain_names
        self.assertFalse([name for name in names if isinstance(name, RawName) and not name.data[0]])
        self.assertEqual(b''.join(self.octets(name) for name in names) + option.padding, field)
        self.assertIn(option.padding[:1], (b'', b'\x00'))

    def assertReads(self, names: bytes, *expected: 'Any', padding: bytes) -> None:  # pylint: disable=invalid-name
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
        for value in PADDED:
            with self.subTest(mimic=value):
                layer, option = self.read(packet, value)
                self.assertPadded(option, dnssl(names)[8:])
                self.assertEqual(layer.info.options[5].mtu, 1500)

    def test_the_issue_cases(self) -> None:
        self.assertEqual(['.'.join(labels) + '.' for labels in m2i(ISSUE)], ['foo.', 'bar.'])
        self.assertEqual(['.'.join(labels) + '.' for labels in m2i(LEADING)], ['foo.'])
        self.assertReads(ISSUE, 'foo.', self.raw('bar.', b'\x00\x00\x03bar\x00'), padding=bytes(4))
        self.assertReads(LEADING, self.raw('foo.', LEADING), padding=bytes(1))
        for value in PADDED:
            with self.subTest(mimic=value):
                option = self.read(RA + dnssl(ISSUE), value)[1]
                self.assertEqual((option.domain_names, option.padding), (('foo.',), ISSUE[5:] + bytes(4)))
                option = self.read(RA + dnssl(LEADING), value)[1]
                self.assertEqual((option.domain_names, option.padding), ((), LEADING + bytes(1)))

    def test_names_after_zeros(self) -> None:
        for case, names, expected, padding in (
                # A two-octet character is one, so read_name would refuse the label 0xA9 opens.
                ('by characters', b'\x03net\x00\x00\x01\xc3\xa9\x00',
                 ('net.', self.raw('\\195\\169.', b'\x00\x01\xc3\xa9\x00')), bytes(6)),
                ('another label type', b'\x03net\x00\x00\x41' + b'b' * 65 + b'\x00',
                 ('net.', self.raw('b' * 65 + '.', b'\x00\x41' + b'b' * 65 + b'\x00')), bytes(7)),
                # The pointer's escape opens a 92-character label, cut at the option's end.
                ('a pointer', b'\x03net\x00\x00\x03foo' + pointer(3) + b'\x00',
                 ('net.', self.raw('foo.xc0\\003' + '\\000' * 4 + '.', b'\x00\x03foo' + pointer(3) + bytes(4))), b''),
                ('running past', PAST, ('net.', self.raw('ab' + '\\000' * 6 + '.', PAST[5:] + bytes(6))), b''),
                ('several runs', b'\x00\x01a\x00\x00\x00\x01b\x00\x00\x01c\x00',
                 (self.raw('a.', b'\x00\x01a\x00'), self.raw('b.', b'\x00\x00\x01b\x00'),
                  self.raw('c.', b'\x00\x01c\x00')), bytes(3)),
                ('a long run', bytes(9) + b'\x03foo\x00', (self.raw('foo.', bytes(9) + b'\x03foo\x00'),), bytes(2)),
                ('the list going on', b'\x00\x03foo\x00\x03bar\x00', (self.raw('foo.', b'\x00\x03foo\x00'), 'bar.'),
                 bytes(5)),
                ('after a RawName', b'\x04\xff\x00\x00\x00\x03net\x00',
                 (self.raw('\\\\xff.', b'\x04\xff\x00'), self.raw('net.', b'\x00\x00\x03net\x00')), bytes(6)),
        ):
            with self.subTest(case=case):
                self.assertReads(names, *expected, padding=padding)

    def test_a_construction(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for given, names in (
                ([{'data': LEADING}], LEADING),
                (['foo', self.raw('bar.', b'\x00\x00\x03bar\x00')], ISSUE),
                ([{'data': b'\x00\x03foo\x00'}, 'bar'], b'\x00\x03foo\x00\x03bar\x00'),
                ([{'data': b'\x04\xff\x00'}, {'data': b'\x00\x00\x03net\x00'}], b'\x04\xff\x00\x00\x00\x03net\x00'),
                (['net', self.raw(None, PAST[5:] + bytes(6))], PAST),
        ):
            packet = RA + dnssl(names)
            with self.subTest(given=given):
                with self.mimic('scapy'), reported() as messages:
                    made = self.build(given)
                self.assertEqual((made.data.hex(), messages), (packet.hex(), []))
                self.assertEqual(made.info, self.read(packet)[0].info)
                self.assertRebuilds(made)
                for value in PADDED:
                    with self.subTest(mimic=value), self.mimic(value), reported():
                        with self.assertRaises(ProtocolError):
                            self.build(given)
                        with self.assertRaises(ProtocolError):
                            type(made).from_data(made.info)

        with self.mimic('scapy'), reported():
            for given, kwargs, error in (
                    ([{'data': bytes(3)}], {}, 'reads as padding'),
                    ([{'data': b'\x00\x03foo\x00\x00'}], {}, 'is not one name as Scapy reads it'),
                    ([{'data': b'\x00\x05ab'}, 'net'], {}, 'runs past the option, so must end it'),
                    (['foo'], {'padding': ISSUE[5:] + bytes(4)}, 'invalid padding'),
            ):
                with self.subTest(given=given, kwargs=kwargs), self.assertRaisesRegex(ProtocolError, error):
                    self.build(given, **kwargs)

        # Padding holding a name after zeros is built as given where the list ends at the zeros.
        for value in PADDED:
            with self.subTest(given='padding', mimic=value), self.mimic(value), reported() as messages:
                made = self.build(['foo'], padding=ISSUE[5:] + bytes(4))
            self.assertEqual((made.data.hex(), messages), ((RA + dnssl(ISSUE)).hex(), []))
            self.assertEqual(made.info, self.read(RA + dnssl(ISSUE), value)[0].info)

    def test_the_oracle(self) -> None:
        """Random names with runs of zeros among them, held to :func:`m2i` under ``scapy``."""
        from pcapkit.protocols.internet.icmpv6.data import RawName

        rng = random.Random(3383)
        outcomes = set()
        for _ in range(600):
            option = dnssl(zero_run_names(rng))
            with self.subTest(option=option.hex()):
                layer, read = self.read(RA + option + MTU)
                self.assertHeld(read, option[8:])
                self.assertRebuilds(layer)
            names = read.domain_names
            for index, name in enumerate(names):
                if not isinstance(name, RawName) or name.data[0]:
                    continue
                outcomes.add('leading' if index == 0 else
                             'after text' if isinstance(names[index - 1], str) else 'after RawName')
                if max(name.data) > 0x7F:
                    outcomes.add('high')
                if index == len(names) - 1 and not read.padding:
                    outcomes.add('past')
                if index < len(names) - 1:
                    outcomes.add('on')
        self.assertEqual(outcomes, {'leading', 'after text', 'after RawName', 'high', 'past', 'on'})

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_the_installed_scapy_agrees(self) -> None:
        """Every name read under ``scapy`` is one ``ICMPv6NDOptDNSSL`` reads, each alone as one."""
        from scapy.layers.inet6 import DomainNameListField, ICMPv6NDOptDNSSL

        field = DomainNameListField('searchlist', [], padded=True)
        rng = random.Random(33830)
        fixed = [ISSUE, LEADING, PAST, bytes(9) + b'\x03foo\x00', b'\x04\xff\x00\x00\x00\x03net\x00']
        for names in fixed + [zero_run_names(rng) for _ in range(2000)]:
            option = dnssl(names)
            with self.subTest(option=option.hex()):
                searchlist = ICMPv6NDOptDNSSL(option).searchlist
                self.assertEqual(['.'.join(labels) + '.' for labels in m2i(option[8:])], searchlist)
                read = self.read(RA + option)[1]
                self.assertEqual([name if isinstance(name, str) else name.name for name in read.domain_names],
                                 [text(labels) for labels in m2i(option[8:])])
                self.assertEqual([field.m2i(None, self.octets(name)) for name in read.domain_names],
                                 [[name] for name in searchlist])
                self.assertFalse(read.padding.strip(b'\x00'))


if __name__ == '__main__':
    unittest.main()
