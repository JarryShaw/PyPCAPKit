# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=wireshark``, a DNSSL name holding another extended label reads as ``<Unknown extended label>``.

GitHub issue #3330, after #3326 and #3327. In Wireshark v4.6.10's
``epan/dissectors/packet-dns.c``, ``expand_dns_name`` takes a label type ``0b01`` other
than the ``0x41`` bitstring label to its ``default:`` branch: it names the name
``<Unknown extended label>``, with no expert info, and returns
``len = offset - start_offset``, so the name ends past that label's first octet and
``dissect_icmpv6_nd_opt`` reads the next name from the octet after it. Under ``wireshark``:

* such a label among a name's own labels ends the name there, as a ``RawName`` of its
  octets in the option whose name is None, as for Wireshark's other placeholders, and the
  list goes on; one past the option ends the list;
* that octet alone is refused, as ``get_dns_name`` throws on a ``len`` below
  ``MIN_DNAME_LEN``; such a label at a pointer's target stays refused;
* a rebuild is byte-exact, and a construction builds such a ``RawName``, which unset
  and ``dpkt`` refuse; ``scapy`` reads these names as #3331's module tests.

tshark 4.6.10 reads each case as the port of ``expand_dns_name`` in #3304's module does.
Every octet string is built here.

"""
from __future__ import annotations

import contextlib
import io
import random
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import reimport_once_per_class
from tests.protocols._rebuild import reported
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_name_3304_unit import (MTU, RA, ROOT, UNKNOWN, Malformed,
                                                                                  dnssl, ipv6, label, pointer,
                                                                                  unknown, wireshark_dnssl,
                                                                                  wireshark_text)
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_own_labels_3326_unit import (BODY, STRICT,
                                                                                       extended_among_own, names_of)

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at one
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Four 63-octet labels: past ``MAX_DNAME_LEN``, which ``<Unknown extended label>`` still wins over.
LONG_LABELS = label(63) * 4

#: An option of the unassigned type 66, whose type octet reads as another extended label.
EXTENDED = bytes([0x42, 1]) + bytes(6)


class TestDNSSLWiresharkUnknownLabel(unittest.TestCase):
    """Each read, rebuild and construction of a DNSSL name holding another extended label under ``wireshark``."""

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

    def raw(self, data: bytes) -> 'Any':
        """A :class:`~pcapkit.protocols.internet.icmpv6.data.RawName` of ``data`` with no name."""
        from pcapkit.protocols.internet.icmpv6.data import RawName

        return RawName(name=None, data=data)

    def build(self, names: 'list[Any]', *later: bytes) -> 'Any':
        """A Router Advertisement of a DNSSL option of ``names``, then the options ``later``."""
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        options = [(31, {'lifetime': 3600, 'domain_names': names}), *later]
        return ICMPv6.from_fields(type=134, checksum=b'\xab\xcd', body={**BODY, 'options': options})

    def read(self, packet: bytes) -> 'tuple[Any, Any]':
        """``packet`` under ``wireshark``: its layer and DNSSL option, reporting nothing."""
        with self.mimic('wireshark'):
            with reported() as messages:
                layer = self.parse(packet)
        self.assertEqual(messages, [])
        return layer, layer.info.options[31]

    def observed(self, name: 'Any') -> 'tuple[Optional[bytes | str], int]':
        """A name read, as the text Wireshark writes and its octets in the option; None for a loop, too long or unknown."""
        from pcapkit.corekit.schema.domain_name import text_to_labels
        from pcapkit.protocols.internet.icmpv6.data import RawName

        if isinstance(name, str):
            labels = text_to_labels(name)
            return b'.'.join(labels), sum(len(item) + 1 for item in labels) + 1
        used = len(name.data) if isinstance(name, RawName) else sum(len(item) + 1 for item in name.labels) + 2
        if name.name is None:
            return None, used
        return ROOT if name.name == '.' else wireshark_text(name.name), used

    def assertRebuilds(self, layer: 'Any') -> None:  # pylint: disable=invalid-name
        """``layer`` rebuilt under ``wireshark`` from its data model and its dict, silently and byte-exactly."""
        for path, data in (('model', layer.info), ('dict', layer.info.to_dict())):
            with self.subTest(path=path), self.mimic('wireshark'):
                with reported() as messages:
                    rebuilt = type(layer).from_data(data)
                self.assertEqual((rebuilt.data.hex(), rebuilt.info, messages), (layer.data.hex(), layer.info, []))

    def assertRefused(self, packet: bytes, value: 'Optional[str]' = 'wireshark') -> None:  # pylint: disable=invalid-name
        """``packet`` refused under ``value``, on its own and, quietly, behind IPv6."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.utilities.exceptions import ProtocolError

        with self.mimic(value):
            with reported(), self.assertRaisesRegex(ProtocolError, '^ICMPv6: invalid format: '):
                self.parse(packet)
            frame = ipv6(packet)
            with reported() as messages:
                layer = IPv6(io.BytesIO(frame), len(frame)).payload
            self.assertEqual((type(layer), messages), (Raw, []))

    def assertReads(self, packet: bytes, *expected: 'Any') -> 'Any':  # pylint: disable=invalid-name
        """``packet``'s names read as ``expected``, as :func:`names_of` reads them, rebuilt; refused under :data:`STRICT`."""
        layer, option = self.read(packet)
        self.assertEqual(option.domain_names, expected)
        self.assertEqual([self.observed(name) for name in option.domain_names], names_of(packet))
        self.assertRebuilds(layer)
        for value in STRICT:
            with self.subTest(mimic=value):
                self.assertRefused(packet, value)
        return layer

    def test_another_extended_label_among_its_own_labels(self) -> None:
        for value in (0x40, 0x42, 0x7F):
            names = b'\x03foo' + bytes([value]) + b'\x03bar\x00'
            with self.subTest(label=f'{value:#04x}'):
                # tshark: <Unknown extended label> over 5 octets, then bar from the octet after that label's first.
                self.assertEqual([item[:2] for item in wireshark_dnssl(RA + dnssl(names), len(RA))],
                                 [(UNKNOWN, 5), (b'bar', 5)])
                self.assertReads(RA + dnssl(names), self.raw(names[:5]), 'bar.')

        for case, names, expected, padding in (
                # tshark: <Unknown extended label> over 4 octets, though get_dns_name refuses \[xab/8] alone.
                ('after a bitstring', b'\x41\x08\xab\x42\x03bar\x00', (self.raw(b'\x41\x08\xab\x42'), 'bar.'),
                 bytes(7)),
                # tshark: <Unknown extended label>,xxa.az,xxa.az, as the issue has it.
                ("the issue's", b'\x02xx\x42\x03xxa\x02az\x00\x03xxa\x02az\x00',
                 (self.raw(b'\x02xx\x42'), 'xxa.az.', 'xxa.az.'), bytes(4)),
                # Not <Name too long>: the default: branch returns before that.
                ('too long', LONG_LABELS + b'\x03abc\x42\x03bar\x00',
                 (self.raw(LONG_LABELS + b'\x03abc\x42'), 'bar.'), bytes(6)),
                ('then the padding', b'\x03foo\x42\x00', (self.raw(b'\x03foo\x42'),), bytes(3)),
                # Its octet the option's last: two names, then the MTU option.
                ('filling the option', b'\x03foo\x42\x01a\x42', (self.raw(b'\x03foo\x42'), self.raw(b'\x01a\x42')),
                 b''),
        ):
            with self.subTest(case=case):
                layer = self.assertReads(RA + dnssl(names) + MTU, *expected)
                self.assertEqual((layer.info.options[31].padding, layer.info.options[5].mtu), (padding, 1500))

    def test_another_extended_label_past_the_option(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        for case, later in (
                # tshark: <Unknown extended label> over 9 octets, then option 66.
                ('the next option type', EXTENDED),
                # Its last label takes the next option's type and length octets.
                ("in the next option's body", unknown(b'\x7f')),
        ):
            names = b'\x03abc\x03def' if later == EXTENDED else b'\x03abc\x05def'
            packet = RA + dnssl(names) + later
            with self.subTest(case=case):
                self.assertEqual(len(dnssl(names)), 8 + len(names))
                layer = self.assertReads(packet, self.raw(names))
                self.assertEqual(layer.info.options[31].padding, b'')
                self.assertEqual(bytes(layer.__header__.data.options[1]), later)
                frame = ipv6(packet)
                with self.mimic('wireshark'), reported() as messages:
                    outer = IPv6(io.BytesIO(frame), len(frame))
                self.assertEqual((outer.payload.info.options[31].domain_names, messages), ((self.raw(names),), []))
                self.assertRebuilds(outer)

        # Its octet the message's last.
        layer = self.assertReads(RA + dnssl(b'\x03foo\x02ba\x42'), self.raw(b'\x03foo\x02ba\x42'))
        self.assertEqual(layer.info.options[31].padding, b'')

    def test_that_label_alone_or_at_a_target_is_refused(self) -> None:
        for case, names in (
                ('alone', b'\x42\x03bar\x00'),
                ('alone, after a name', b'\x03net\x00\x7f\x03bar\x00'),
                ('a label type 0b10', b'\x01a\x80\x00'),
        ):
            with self.subTest(case=case):
                with self.assertRaises(Malformed):
                    wireshark_dnssl(RA + dnssl(names), len(RA))
                self.assertRefused(RA + dnssl(names))

        for case, names, used in (
                ('past the pointer', b'\x03foo' + pointer(7) + b'\x00\x42\x03bar\x00', 8),
                # The next name would start inside this one's own label.
                ('inside its own labels', b'\x02\x42\x03' + pointer(1) + b'\x00', 2),
        ):
            with self.subTest(case=case):
                self.assertEqual(wireshark_dnssl(RA + dnssl(names), len(RA))[0][:2], (UNKNOWN, used))
                self.assertFalse(extended_among_own(RA + dnssl(names), len(RA) + 8))
                self.assertRefused(RA + dnssl(names))

    def test_a_construction(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for given, later, packet in (
                (['net', self.raw(b'\x03foo\x42')], (), RA + dnssl(b'\x03net\x00\x03foo\x42')),
                ([{'data': b'\x03foo\x42'}, 'bar'], (), RA + dnssl(b'\x03foo\x42\x03bar\x00')),
                ([{'data': b'\x41\x08\xab\x7f'}], (), RA + dnssl(b'\x41\x08\xab\x7f')),
                ([{'data': b'\x03abc\x03def'}], (EXTENDED,), RA + dnssl(b'\x03abc\x03def') + EXTENDED),
        ):
            with self.subTest(given=given):
                with self.mimic('wireshark'), reported() as messages:
                    made = self.build(given, *later)
                self.assertEqual((made.data.hex(), messages), (packet.hex(), []))
                self.assertEqual(made.info, self.read(packet)[0].info)
                self.assertRebuilds(made)
                for value in STRICT:
                    with self.subTest(mimic=value), self.mimic(value), reported():
                        with self.assertRaisesRegex(ProtocolError, 'ICMPv6: invalid format: '):
                            self.build(given, *later)
                        with self.assertRaisesRegex(ProtocolError, 'ICMPv6: invalid format: '):
                            type(made).from_data(made.info)

        with self.mimic('wireshark'), reported():
            for given, error in (
                    ([{'data': b'\x03foo\x42\x00'}], 'is not one name holding an extended label'),
                    ([{'data': b'\x03foo\x42\x03bar\x00'}], 'is not one name holding an extended label'),
                    ([{'data': b'\x42'}], 'unsupported label type 0b01'),
                    (['net', {'data': b'\x7f'}], 'unsupported label type 0b01'),
                    ([{'data': b'\x03foo\x80'}], 'unsupported label type 0b10'),
            ):
                with self.subTest(given=given), self.assertRaisesRegex(ProtocolError, error):
                    self.build(given)

    def test_the_oracle(self) -> None:
        """Random names of plain, bitstring and other extended labels, held to the port of ``expand_dns_name``."""
        from pcapkit.utilities.exceptions import ProtocolError

        rng = random.Random(3330)

        def extended() -> bytes:
            """An extended label's first octet but ``0x41``."""
            return bytes([rng.choice([0x40, 0x42, 0x7F, rng.choice([*range(0x40, 0x41), *range(0x42, 0x80)])])])

        def own() -> bytes:
            """A name's own label: plain, bitstring or another extended label."""
            draw = rng.random()
            if draw < 0.45:
                return label(rng.randint(1, 3), b'n')
            if draw < 0.65:
                bit_count = rng.choice([0, 8, 9, rng.randint(0, 255)])
                return bytes([0x41, bit_count]) + bytes(rng.randint(0, 255) for _ in range(int((bit_count - 1) / 8) + 1))
            return extended()

        def token() -> bytes:
            """Octets of a later option: a plain label, a pointer, a zero, or an extended label."""
            draw = rng.random()
            if draw < 0.35:
                return label(rng.randint(1, 8), b'b')
            if draw < 0.5:
                return pointer(rng.randint(0, 120))
            if draw < 0.75:
                return b'\x00'
            return b'\x41\x08\xab' if draw < 0.85 else extended()

        outcomes = set()
        for _ in range(600):
            names = b''
            for _ in range(rng.randint(0, 2)):
                names += b''.join(own() for _ in range(rng.randint(1, 3)))
                names += pointer(rng.randint(0, 60)) if rng.random() < 0.3 else b'\x00'
            # The last name ends in the option, or runs past it in a label, or ends at its last octet.
            names += b''.join(own() for _ in range(rng.randint(0, 2)))
            end = rng.choice(['zero', 'open', 'extended'])
            fill = -(8 + len(names) + 1) % 8
            if end == 'zero':
                names += b'\x00'
            elif end == 'open' or fill == 1:
                names += bytes([fill + rng.randint(1, 20)]) + b'n' * fill
            else:
                names += (label(fill - 1, b'n') if fill else b'') + extended()
            if names[:1] in (b'', b'\x00'):
                continue
            later = b''.join(rng.choice([MTU, EXTENDED, unknown(b''.join(token() for _ in range(rng.randint(1, 6))))])
                             for _ in range(rng.randint(0, 3)))
            packet = RA + dnssl(names) + later
            try:
                expected = names_of(packet)  # type: Any
                if any(name == UNKNOWN for name, _ in expected):
                    expected = 'refused'
                    outcomes.add('at a target')
            except Malformed:
                expected = 'refused'
            with self.subTest(packet=packet.hex()), self.mimic('wireshark'):
                try:
                    with reported() as messages:
                        layer = self.parse(packet)
                except ProtocolError:
                    actual = 'refused'  # type: Any
                else:
                    self.assertEqual(messages, [])
                    actual = [self.observed(name) for name in layer.info.options[31].domain_names]
                    self.assertRebuilds(layer)
                self.assertEqual(actual, expected)
            if expected == 'refused':
                outcomes.add('refused')
                continue
            start, close = len(RA) + 8, len(RA + dnssl(names))
            for name, used, _ in wireshark_dnssl(packet, len(RA)):
                if name == UNKNOWN:
                    outcomes.add('past' if start + used > close else 'in the option')
                start += used
        self.assertEqual(outcomes, {'refused', 'at a target', 'in the option', 'past'})


if __name__ == '__main__':
    unittest.main()
