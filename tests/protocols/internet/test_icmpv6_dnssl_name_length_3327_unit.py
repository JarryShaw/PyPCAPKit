# -*- coding: utf-8 -*-
"""A DNSSL name over 255 octets is warned of and refused, and under ``PCAPKIT_MIMIC=wireshark`` has no text.

GitHub issue #3327. RFC 8106 section 5.2 encodes each DNS Search List name as RFC 1035
section 3.1 lays it out, and RFC 1035 section 2.3.4 caps a name at 255 octets, its label
octets and label length octets. As ruled on #3234, a length cap is a value rule:

* unset, and under ``dpkt``, which reads no ND option, a parse warns once per such name
  and reads on, a rebuild warns and gives the octets back, and a construction is refused;
* under ``scapy``, ``DomainNameListField`` in ``scapy/layers/inet6.py`` checks no length,
  so such a name is read and built silently;
* under ``wireshark``, ``expand_dns_name`` in ``epan/dissectors/packet-dns.c`` names it
  ``<Name too long>``, with no expert info, so it is read silently as a ``RawName`` of
  its octets whose name is None, as for a name ending at a pointer, and built; the list
  goes on.

#3304's port of ``expand_dns_name`` is the oracle the ``wireshark`` reads are held to; tshark
4.6.10 reads the fixed cases as it does. Every octet string is built here.

"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import random
import re
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_name_3304_unit import (LONG, RA, dnssl, ipv6, label,
                                                                                  pointer, wireshark_dnssl)
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_own_labels_3326_unit import BODY, names_of

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at one
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Whether Scapy is installed, for :meth:`TestDNSSLNameLength.test_the_installed_scapy_agrees`.
HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: The values that warn of such a name and refuse to build it.
STRICT = (None, 'dpkt')

#: A name of 255 octets, the most RFC 1035 section 2.3.4 allows.
AT_CAP = label(63) * 3 + label(61) + b'\x00'
#: A name of 256 octets, one past the cap.
PAST_CAP = label(63) * 3 + label(62) + b'\x00'
#: Five 63-octet labels: 321 octets, a 320-character name.
FIVE = label(63) * 5 + b'\x00'
#: A name well within the cap.
NET = b'\x03net\x00'


def text(name: bytes) -> str:
    """``name``'s labels in presentation form; every label here is plain ASCII."""
    from pcapkit.corekit.schema.domain_name import name_to_text, read_name

    return name_to_text(read_name(name, 0, follow=False)[0])


def message(octets: int) -> str:
    """The warning for a name of ``octets`` octets."""
    return f'ICMPv6: [OptNo 31] invalid DNSSL domain name: {octets} octets, over 255'


def warned(*octets: int) -> 'list[str]':
    """What :func:`~tests.protocols._rebuild.reported` collects for names of ``octets`` octets: logged, then warned."""
    return [f'logged: {message(size)}' for size in octets] + [f'warned: {message(size)}' for size in octets]


class TestDNSSLNameLength(unittest.TestCase):
    """Parse, rebuild and construction of a DNSSL name over 255 octets, under each ``PCAPKIT_MIMIC`` value."""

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

    def build(self, names: 'list[Any]') -> 'Any':
        """A Router Advertisement of a DNSSL option of ``names``."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        return ICMPv6.from_fields(type=134, checksum=b'\xab\xcd',
                                  body={**BODY, 'options': [(31, {'lifetime': 3600, 'domain_names': names})]})

    def assertRebuilds(self, layer: 'Any', expected: 'list[str]') -> None:  # pylint: disable=invalid-name
        """``layer`` rebuilt from its data model and its dict: its octets and info, reporting ``expected``."""
        for path, data in (('model', layer.info), ('dict', layer.info.to_dict())):
            with self.subTest(path=path):
                with reported() as messages:
                    rebuilt = type(layer).from_data(data)
                self.assertEqual((rebuilt.data.hex(), rebuilt.info, messages),
                                 (layer.data.hex(), layer.info, expected))

    def observed(self, name: 'Any') -> 'tuple[Optional[bytes], int]':
        """A name read under ``wireshark``, as the text Wireshark writes and its octets; None for too long."""
        from pcapkit.corekit.schema.domain_name import text_to_labels

        if isinstance(name, str):
            labels = text_to_labels(name)
            return b'.'.join(labels), sum(len(item) + 1 for item in labels) + 1
        self.assertIsNone(name.name)
        return None, len(name.data)

    def test_the_cap_and_the_cases(self) -> None:
        from pcapkit.protocols.internet.icmpv6.const import DNSSL_NAME_LIMIT

        self.assertEqual(DNSSL_NAME_LIMIT, 255)
        self.assertEqual((len(AT_CAP), len(PAST_CAP), len(FIVE)), (255, 256, 321))
        self.assertEqual(len(text(FIVE)), 320)
        # tshark 4.6.10: the 255-octet name in full, the longer two as <Name too long>.
        packet = RA + dnssl(AT_CAP + PAST_CAP + FIVE + NET)
        self.assertEqual([name for name, _, _ in wireshark_dnssl(packet, len(RA))],
                         [text(AT_CAP)[:-1].encode(), LONG, LONG, b'net'])

    def test_a_name_at_the_cap_reads_silently(self) -> None:
        packet = RA + dnssl(AT_CAP + NET)
        for value in (*STRICT, 'wireshark', 'scapy'):
            with self.subTest(mimic=value), self.mimic(value):
                with reported() as messages:
                    layer = self.parse(packet)
                self.assertEqual((layer.info.options[31].domain_names, messages), ((text(AT_CAP), 'net.'), []))
                self.assertRebuilds(layer, [])
                with reported() as messages:
                    made = self.build([text(AT_CAP), 'net'])
                self.assertEqual((made.data.hex(), messages), (packet.hex(), []))

    def test_a_parse_warns_and_reads_on(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for case, names, sizes in (
                ('256 octets', PAST_CAP + NET, (256,)),
                ('321 octets', FIVE + NET, (321,)),
                ('after a name', NET + PAST_CAP, (256,)),
                # Warned of once per name.
                ('two names', FIVE + NET + PAST_CAP, (321, 256)),
        ):
            packet = RA + dnssl(names)
            expected = tuple(text(item + b'\x00') for item in names.split(b'\x00')[:-1])
            for value in STRICT:
                with self.subTest(case=case, mimic=value), self.mimic(value):
                    with reported() as messages:
                        layer = self.parse(packet)
                    option = layer.info.options[31]
                    self.assertEqual((option.domain_names, option.padding, messages),
                                     (expected, bytes(len(dnssl(names)) - 8 - len(names)), warned(*sizes)))
                    self.assertRebuilds(layer, warned(*sizes))
                    # Behind IPv6, it decodes too.
                    frame = ipv6(packet)
                    with reported() as messages:
                        outer = IPv6(io.BytesIO(frame), len(frame))
                    self.assertEqual((type(outer.payload).__name__, outer.payload.info.options[31].domain_names,
                                      messages), ('ICMPv6', expected, warned(*sizes)))
                    self.assertRebuilds(outer, warned(*sizes))

    def test_a_construction_is_refused(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for value in STRICT:
            with self.mimic(value):
                with reported():
                    parsed = self.parse(RA + dnssl(PAST_CAP + NET))
                for case, build in (
                        ('a name', lambda: self.build([text(PAST_CAP), 'net'])),
                        ('its octets', lambda: self.build([{'data': PAST_CAP}, 'net'])),
                        ('a RawName', lambda: self.build([self.raw(None, FIVE)])),
                        ('the class',
                         lambda: ICMPv6(type=134, body={'options': [(31, {'domain_names': [text(FIVE)]})]})),
                        ('parsed data', lambda: ICMPv6.from_fields(type=134, body=parsed.info)),
                ):
                    with self.subTest(mimic=value, call=case), reported():
                        size = 321 if case in ('a RawName', 'the class') else 256
                        with self.assertRaisesRegex(ProtocolError, f'^{re.escape(message(size))}$'):
                            build()

    def test_scapy_reads_and_builds_it_silently(self) -> None:
        packet = RA + dnssl(FIVE + NET + PAST_CAP)
        with self.mimic('scapy'):
            with reported() as messages:
                layer = self.parse(packet)
            self.assertEqual((layer.info.options[31].domain_names, messages),
                             ((text(FIVE), 'net.', text(PAST_CAP)), []))
            self.assertRebuilds(layer, [])
            with reported() as messages:
                made = self.build([text(FIVE), 'net', text(PAST_CAP)])
            self.assertEqual((made.data.hex(), made.info, messages), (packet.hex(), layer.info, []))

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_the_installed_scapy_agrees(self) -> None:
        from scapy.layers.inet6 import ICMPv6NDOptDNSSL

        option = dnssl(FIVE + NET + PAST_CAP)
        self.assertEqual(ICMPv6NDOptDNSSL(option).searchlist, [text(FIVE), 'net.', text(PAST_CAP)])

    def test_wireshark_reads_it_silently_as_a_raw_name(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for case, names, expected in (
                ('256 octets', PAST_CAP + NET, (self.raw(None, PAST_CAP), 'net.')),
                ('321 octets', FIVE + NET, (self.raw(None, FIVE), 'net.')),
                ('between names', NET + PAST_CAP + b'\x03org\x00', ('net.', self.raw(None, PAST_CAP), 'org.')),
                ('two names', FIVE + PAST_CAP, (self.raw(None, FIVE), self.raw(None, PAST_CAP))),
        ):
            packet = RA + dnssl(names)
            with self.subTest(case=case), self.mimic('wireshark'):
                with reported() as messages:
                    layer = self.parse(packet)
                option = layer.info.options[31]
                self.assertEqual((option.domain_names, option.padding, messages),
                                 (expected, bytes(len(dnssl(names)) - 8 - len(names)), []))
                self.assertEqual([self.observed(name) for name in option.domain_names], names_of(packet))
                self.assertRebuilds(layer, [])
                frame = ipv6(packet)
                with reported() as messages:
                    outer = IPv6(io.BytesIO(frame), len(frame))
                self.assertEqual((outer.payload.info.options[31].domain_names, messages), (expected, []))
                self.assertRebuilds(outer, [])

    def test_wireshark_builds_it(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        packet = RA + dnssl(PAST_CAP + NET)
        expected = (self.raw(None, PAST_CAP), 'net.')
        with self.mimic('wireshark'):
            for given in ([text(PAST_CAP), 'net'], [self.raw(None, PAST_CAP), 'net'],
                          [{'data': PAST_CAP}, 'net'], [self.raw(text(PAST_CAP), PAST_CAP), 'net']):
                with self.subTest(given=type(given[0]).__name__):
                    with reported() as messages:
                        made = self.build(given)
                    self.assertEqual((made.data.hex(), made.info.options[31].domain_names, messages),
                                     (packet.hex(), expected, []))
                    self.assertRebuilds(made, [])

            # A RawName of plain labels reads as one only over the cap, and ending at the root.
            for data in (AT_CAP, NET, label(63) * 4 + pointer(5)):
                with self.subTest(data=len(data)), reported():
                    with self.assertRaisesRegex(ProtocolError, 'is not one name holding an extended label or '
                                                               'over 255 octets'):
                        self.build([{'data': data}])

    def test_the_oracle(self) -> None:
        """Random names of plain labels around the cap, held to the port of ``expand_dns_name`` and to the cap."""
        rng = random.Random(3327)
        seen = set()
        for _ in range(300):
            names, sizes = b'', []
            for _ in range(rng.randint(1, 3)):
                target, name = rng.randint(200, 300), b''
                while len(name) + 1 < target:
                    name += label(rng.randint(1, min(63, max(1, target - len(name) - 2))), b'n')
                names += name + b'\x00'
                sizes.append(len(name) + 1)
            packet = RA + dnssl(names)
            if len(packet) - len(RA) > 255 * 8:
                continue
            over = [size for size in sizes if size > 255]
            seen.add(bool(over))
            with self.subTest(packet=packet.hex()):
                with self.mimic('wireshark'), reported() as messages:
                    layer = self.parse(packet)
                self.assertEqual(messages, [])
                self.assertEqual([self.observed(name) for name in layer.info.options[31].domain_names],
                                 names_of(packet))
                with self.mimic(None), reported() as messages:
                    layer = self.parse(packet)
                self.assertEqual(messages, warned(*over))
                self.assertEqual(len(layer.info.options[31].domain_names), len(sizes))
        self.assertEqual(seen, {False, True})


if __name__ == '__main__':
    unittest.main()
