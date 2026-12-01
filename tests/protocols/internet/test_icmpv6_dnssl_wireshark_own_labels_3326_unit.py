# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=wireshark``, a DNSSL name's own labels follow ``expand_dns_name``.

GitHub issue #3326, after #3304. Wireshark v4.6.10's ``epan/dissectors/packet-icmpv6.c``
reads each DNS Search List name with ``get_dns_name(..., opt_offset, 0, opt_offset, ...)``:
with ``max_len`` 0, ``expand_dns_name`` in ``epan/dissectors/packet-dns.c`` reads the
name's own labels as it reads a pointer's target. Under ``wireshark``:

* a ``0x41`` bitstring label among them is read, and the name is a ``RawName`` of its
  octets; a name whose text holds no plain label and that is no pointer alone is refused,
  as ``get_dns_name`` throws on its ``name_len`` of 0;
* labels running past the option read on into the options after it, and the name is a
  ``RawName`` of its octets in the option, which ends the list; one running past the
  message is refused;
* another extended label among them stays refused, though Wireshark names the name
  ``<Unknown extended label>``, as the engines page says;
* a rebuild is byte-exact, and a construction builds a ``RawName`` only under
  ``wireshark``.

tshark 4.6.10 reads each case as the oracle of #3304's module does, the port of
``expand_dns_name`` this module holds the reads to. Every octet string is built here.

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
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_name_3304_unit import (LONG, LOOP, MTU, RA, ROOT,
                                                                                  UNKNOWN, Malformed, dnssl, ipv6,
                                                                                  label, pointer, unknown,
                                                                                  wireshark_dnssl, wireshark_text)

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at one
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Every ``PCAPKIT_MIMIC`` value but ``wireshark``.
OTHERS = (None, 'dpkt', 'scapy')

#: Four 255-bit bitstring labels: 288 characters of text, past ``MAX_DNAME_LEN``.
BITSTRINGS = (b'\x41\xff' + bytes(range(32))) * 4

#: An option of type 200 of 32 units, ``foo.ab``'s pointer target 200 octets past the name.
FAR = bytes([200, 32]) + bytes(190) + b'\x03bar\x00' + bytes(59)

#: An option of type 200 of 32 units: four 63-octet labels for ``foo.ab``'s last one to run into.
LABELS = bytes([200, 32]) + b'a' * 61 + (b'\x3f' + b'a' * 63) * 3 + b'\x00'

#: A Router Advertisement's fields for :meth:`TestDNSSLWiresharkOwnLabels.build`.
BODY = {'cur_hop_limit': 64, 'm_flag': True, 'o_flag': True, 'router_lifetime': 1800,
        'reachable_time': 30000, 'retrans_timer': 1000}


def names_of(packet: bytes) -> 'list[tuple[Optional[bytes | str], int]]':
    """What :func:`wireshark_dnssl` reads from ``packet``'s DNSSL option, each name's octets cut at the option's end.

    A name is its text, :data:`ROOT`, or None where Wireshark shows it looping or too long.

    """
    end, start, names = len(RA) + packet[len(RA) + 1] * 8, len(RA) + 8, []
    for name, used, _ in wireshark_dnssl(packet, len(RA)):
        names.append((None if name in (LOOP, LONG) else name, min(used, end - start)))
        start += used
    return names


class TestDNSSLWiresharkOwnLabels(unittest.TestCase):
    """Each read, rebuild and construction of a DNSSL name's own labels under ``wireshark``."""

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

    def read(self, packet: bytes) -> 'tuple[Any, Any]':
        """``packet`` under ``wireshark``: its layer and DNSSL option, reporting nothing."""
        with self.mimic('wireshark'):
            with reported() as messages:
                layer = self.parse(packet)
        self.assertEqual(messages, [])
        return layer, layer.info.options[31]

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
        """``packet``'s names read as ``expected``, as :func:`names_of` reads them, rebuilt; refused but by ``wireshark``."""
        layer, option = self.read(packet)
        self.assertEqual(option.domain_names, expected)
        self.assertEqual([self.observed(name) for name in option.domain_names], names_of(packet))
        self.assertRebuilds(layer)
        for value in OTHERS:
            with self.subTest(mimic=value):
                self.assertRefused(packet, value)
        return option

    def observed(self, name: 'Any') -> 'tuple[Optional[bytes | str], int]':
        """A name read, as the text Wireshark writes and its octets in the option; None for a loop or too long."""
        from pcapkit.corekit.schema.domain_name import text_to_labels
        from pcapkit.protocols.internet.icmpv6.data import RawName

        if isinstance(name, str):
            labels = text_to_labels(name)
            return b'.'.join(labels), sum(len(item) + 1 for item in labels) + 1
        used = len(name.data) if isinstance(name, RawName) else sum(len(item) + 1 for item in name.labels) + 2
        if name.name is None:
            return None, used
        return ROOT if name.name == '.' else wireshark_text(name.name), used

    def test_a_bitstring_label_among_its_own_labels(self) -> None:
        for case, names, expected in (
                ('after a label', b'\x01a\x41\x08\xab\x00', 'a.\\[xab/8].'),
                # One octet for a count of 0, by C's division.
                ('a count of 0', b'\x01a\x41\x00\xab\x00', 'a.\\[xab/0].'),
                ('between labels', b'\x03foo\x41\x08\xab\x03bar\x00', 'foo.\\[xab/8].bar.'),
                ('first', b'\x41\x09\xab\xcd\x01a\x00', '\\[xabcd/9].a.'),
                ('too long', BITSTRINGS + b'\x00', None),
        ):
            with self.subTest(case=case):
                self.assertReads(RA + dnssl(names + b'\x03net\x00'), self.raw(expected, names), 'net.')

        # Then a pointer to the next name: tshark shows the first as \[xa, then foo.
        self.assertReads(RA + dnssl(b'\x41\x08\xab' + pointer(5) + b'\x03foo\x00'),
                         self.raw('\\[xab/8].foo.', b'\x41\x08\xab' + pointer(5)), 'foo.')
        # A pointer 4 octets past its own first octet loops.
        option = self.assertReads(RA + dnssl(b'\x01a\x41\x08\xab' + pointer(9) + b'\x00'),
                                  self.raw(None, b'\x01a\x41\x08\xab' + pointer(9)))
        self.assertEqual(option.padding, bytes(1))

    def test_a_name_of_bitstring_labels_alone_is_refused(self) -> None:
        for case, names in (
                ('alone', b'\x41\x08\xab\x00'),
                ('to a bitstring', b'\x41\x08\xab' + pointer(5) + b'\x41\x08\xcd\x00'),
                ('to the root', b'\x41\x08\xab' + pointer(5) + b'\x00'),
        ):
            with self.subTest(case=case):
                with self.assertRaises(Malformed):
                    wireshark_dnssl(RA + dnssl(names), len(RA))
                self.assertRefused(RA + dnssl(names))

        # The pointer alone to one is read, as get_dns_name reads its 2 octets (#3304).
        self.assertEqual(self.read(RA + dnssl(pointer(3) + b'\x00\x41\x08\xab\x00'))[1].domain_names[0].name,
                         '\\[xab/8].')

    def test_labels_running_past_the_option(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        abc = b'\x03abc\x05def'
        for case, names, later, expected in (
                # tshark: abc.def\xc8\001, then option 200.
                ('into the next option', abc, unknown(b'\x00'), (self.raw('abc.def\\200\\001.', abc),)),
                ('into its fields', abc, MTU, (self.raw('abc.def\\005\\001.', abc),)),
                ('after a name', b'\x03net\x00\x05ab', unknown(b'\x00'),
                 ('net.', self.raw('ab\\200\\001\\000.', b'\x05ab'))),
                ('to its pointer', b'\x03foo\x02ab\xc0', FAR, (self.raw('foo.ab.bar.', b'\x03foo\x02ab\xc0'),)),
                ('to its bitstring', b'\x03foo\x02ab\x41', bytes([200, 4]) + bytes(30),
                 (self.raw(f'foo.ab.\\[x04{"00" * 24}/200].', b'\x03foo\x02ab\x41'),)),
                ('too long', b'\x03foo\x02ab\x3f', LABELS, (self.raw(None, b'\x03foo\x02ab\x3f'),)),
        ):
            packet = RA + dnssl(names) + later
            with self.subTest(case=case):
                self.assertEqual(len(dnssl(names)), 8 + len(names))
                option = self.assertReads(packet, *expected)
                self.assertEqual(option.padding, b'')
                # The option after it is read as well, over the same octets.
                self.assertEqual(bytes(self.read(packet)[0].__header__.data.options[1]), later)
                frame = ipv6(packet)
                with self.mimic('wireshark'), reported() as messages:
                    outer = IPv6(io.BytesIO(frame), len(frame))
                self.assertEqual((outer.payload.info.options[31].domain_names, messages), (expected, []))
                self.assertRebuilds(outer)

        layer = self.read(RA + dnssl(b'\x03abc\x05def') + MTU)[0]
        self.assertEqual(layer.info.options[5].mtu, 1500)

        for case, later in (
                ('past the message', b''),
                ('a label past it', unknown(b'\x05xy')),
                ('a pointer past it', bytes([200, 1]) + pointer(255) + bytes(4)),
        ):
            packet = RA + dnssl(b'\x03abc\x05def') + later
            with self.subTest(case=case):
                with self.assertRaises(Malformed):
                    wireshark_dnssl(packet, len(RA))
                self.assertRefused(packet)

    def test_another_extended_label_among_its_own_labels_is_refused(self) -> None:
        for value in (0x40, 0x42, 0x7F):
            names = b'\x03foo' + bytes([value]) + b'\x03bar\x00'
            with self.subTest(label=f'{value:#04x}'):
                # Wireshark ends the name at that label's first octet, then reads bar after it.
                self.assertEqual([item[:2] for item in wireshark_dnssl(RA + dnssl(names), len(RA))],
                                 [(UNKNOWN, 5), (b'bar', 5)])
                self.assertRefused(RA + dnssl(names))
        for names in (b'\x42\x03bar\x00', b'\x01a\x80\x00'):
            with self.subTest(names=names.hex()):
                with self.assertRaises(Malformed):
                    wireshark_dnssl(RA + dnssl(names), len(RA))
                self.assertRefused(RA + dnssl(names))

    def test_a_construction(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        name = b'\x01a\x41\x08\xab\x00'
        overrun = b'\x03abc\x05def'
        for given, later, packet in (
                (['net', self.raw('a.\\[xab/8].', name)], (), RA + dnssl(b'\x03net\x00' + name)),
                (['net', {'data': name}], (), RA + dnssl(b'\x03net\x00' + name)),
                ([self.raw(None, overrun)], (MTU,), RA + dnssl(overrun) + MTU),
                ([{'data': overrun}], (MTU,), RA + dnssl(overrun) + MTU),
        ):
            with self.subTest(given=given):
                with self.mimic('wireshark'), reported() as messages:
                    made = self.build(given, *later)
                self.assertEqual((made.data.hex(), messages), (packet.hex(), []))
                self.assertEqual(made.info, self.read(packet)[0].info)
                self.assertRebuilds(made)
                for value in OTHERS:
                    with self.subTest(mimic=value), self.mimic(value), reported():
                        with self.assertRaisesRegex(ProtocolError, 'ICMPv6: invalid format: '):
                            self.build(given, *later)
                        with self.assertRaisesRegex(ProtocolError, 'ICMPv6: invalid format: '):
                            type(made).from_data(made.info)

        with self.mimic('wireshark'), reported():
            for given, later, kwargs, error in (
                    ([{'data': b'\x03foo\x00'}], (), {}, 'is not one name holding a bitstring label'),
                    ([{'data': b'\x03foo' + pointer(5)}], (), {}, 'is not one name holding a bitstring label'),
                    ([{'data': name + b'\x03net\x00'}], (), {}, 'is not one name holding a bitstring label'),
                    ([{'data': b''}], (), {}, 'reads as padding'),
                    ([{'data': b'\x00\x01a'}], (), {}, 'reads as padding'),
                    ([{'data': b'\x01a\x42\x00'}], (), {}, 'unsupported label type 0b01'),
                    ([{'data': overrun}, 'net'], (MTU,), {}, 'runs past the option, so must end it'),
                    ([{'data': overrun}], (MTU,), {'padding': bytes(8)}, 'runs past the option, so must end it'),
                    ([{'data': overrun[:-1]}], (MTU,), {}, 'no whole number of 8-octet units'),
                    ([{'data': overrun}], (), {}, 'runs past the end of the buffer'),
                    ([{'data': b'\x41\x08\xab\x00'}], (), {}, 'holds no plain label'),
            ):
                with self.subTest(given=given, kwargs=kwargs), self.assertRaisesRegex(ProtocolError, error):
                    self.build(given, *later, **kwargs)

    def test_the_oracle(self) -> None:
        """Random names of plain, bitstring and other labels, the last running past the option or not."""
        from pcapkit.utilities.exceptions import ProtocolError

        rng = random.Random(3326)

        def own() -> bytes:
            """A name's own label: plain, bitstring or another extended label."""
            draw = rng.random()
            if draw < 0.5:
                return label(rng.randint(1, 3), b'n')
            if draw < 0.9:
                bit_count = rng.choice([0, 1, 8, 9, rng.randint(0, 255)])
                return bytes([0x41, bit_count]) + bytes(rng.randint(0, 255) for _ in range(int((bit_count - 1) / 8) + 1))
            return bytes([rng.choice([0x40, 0x42, 0x80])])

        def token() -> bytes:
            """Octets of a later option: a plain label, a pointer, a zero or a bitstring label."""
            draw = rng.random()
            if draw < 0.4:
                return label(rng.randint(1, 63), b'b')
            if draw < 0.55:
                return pointer(rng.randint(0, 120))
            if draw < 0.85:
                return b'\x00'
            return b'\x41\x08\xab'

        outcomes = set()
        for _ in range(800):
            names = b''
            for _ in range(rng.randint(0, 2)):
                names += b''.join(own() for _ in range(rng.randint(1, 2)))
                names += pointer(rng.randint(0, 60)) if rng.random() < 0.3 else b'\x00'
            # The last name ends in the option, or runs past it in a label, a count or a pointer.
            names += b''.join(own() for _ in range(rng.randint(0, 2)))
            end = rng.choice([b'\x00', b'\x41', b'\xc0', b'open'])
            fill = -(8 + len(names) + 1) % 8
            if end == b'\x00':
                names += end
            elif end == b'open' or fill == 1:
                names += bytes([fill + rng.randint(1, 20)]) + b'n' * fill
            else:
                names += (label(fill - 1, b'n') if fill else b'') + end
            if names[:1] in (b'', b'\x00'):
                continue
            later = b''.join(rng.choice([MTU, unknown(b''.join(token() for _ in range(rng.randint(1, 6))))])
                             for _ in range(rng.randint(0, 3)))
            packet = RA + dnssl(names) + later
            try:
                expected = names_of(packet)  # type: Any
                if any(name == UNKNOWN for name, _ in expected):
                    expected = 'refused'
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
            for item in layer.info.options[31].domain_names:
                outcomes.add('str' if isinstance(item, str) else 'None' if item.name is None else type(item).__name__)
            start = len(RA) + 8
            for _, used, _ in wireshark_dnssl(packet, len(RA)):
                start += used
            if start > len(RA + dnssl(names)):
                outcomes.add('past')
        self.assertEqual(outcomes, {'refused', 'str', 'CompressedName', 'RawName', 'past', 'None'})


if __name__ == '__main__':
    unittest.main()
