# -*- coding: utf-8 -*-
"""Under ``PCAPKIT_MIMIC=scapy``, a DNSSL name's own labels read as ``DomainNameListField.m2i`` reads them.

GitHub issue #3331, after #3326 and #3330. Scapy 2.7.0's ``ICMPv6NDOptDNSSL`` reads its
names with ``DomainNameListField.m2i`` in ``scapy/layers/inet6.py``, the same in 2.8.0. It
decodes them with ``plain_str`` in ``scapy/compat.py``, as UTF-8 with a four-character
backslash escape for an octet that is not, then reads each label as the code point of its
first character and that many characters, cut at the option's end, up to a zero character.
Under ``scapy``:

* a name whose own labels hold a label type other than a plain label or a pointer, or run
  past the option, a pointer cut there included, which unset refuses (RFC 8106 section 5.2,
  RFC 1035 section 3.1), is a ``RawName`` of its octets, named by those labels, each as
  UTF-8, in presentation form; one running past ends the list, and another goes on;
* a rebuild is byte-exact, and a construction builds such a ``RawName``, which unset and
  ``dpkt`` refuse, as they refuse a rebuild of one.

:func:`m2i` ports ``m2i`` line by line as the oracle the reads are held to, and the
installed Scapy, where there is one, reads as it does. Every octet string is built here.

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
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_name_3304_unit import MTU, RA, dnssl, ipv6, label
from tests.protocols.internet.test_icmpv6_dnssl_wireshark_own_labels_3326_unit import BODY

if TYPE_CHECKING:
    from typing import Any, Iterator, Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at one
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Whether Scapy is installed, for :meth:`TestDNSSLScapyOwnLabels.test_the_installed_scapy_agrees`.
HAS_SCAPY = importlib.util.find_spec('scapy') is not None

#: The values that refuse such a name, as RFC 8106 section 5.2 has it.
STRICT = (None, 'dpkt')

#: The issue's first case: a ``0x41`` label after ``a``, a 65-character label cut at the option's end.
BITSTRING = b'\x01a\x41\x08\xab\x00\x00\x00'
#: The issue's second case: a 5-octet label cut at the option's end.
OVERRUN = b'\x03abc\x05def'
#: A ``0x41`` label of 65 octets, after ``foo``, ending at a zero.
LONG = b'\x03foo\x41' + b'b' * 65 + b'\x00'
#: A ``0x41`` label of sixteen escapes and ``a``, 65 characters over 17 octets, ending at a zero.
ESCAPED = b'\x41' + b'\xff' * 16 + b'a\x00'


def m2i(x: bytes) -> 'list[list[str]]':
    """``DomainNameListField.m2i`` of Scapy 2.7.0, padded, with ``plain_str``: each name as its labels."""
    rest = x.decode(errors='backslashreplace')
    res = []
    while rest:
        cur = []
        while rest and ord(rest[0]) != 0:
            tmp_len = ord(rest[0])
            cur.append(rest[1:tmp_len + 1])
            rest = rest[tmp_len + 1:]
        if len(cur):
            res.append(cur)
        if rest and ord(rest[0]) == 0:
            rest = rest[1:]
    return res


def ended(x: bytes) -> bool:
    """Whether :func:`m2i` ends the first name of ``x`` at a zero character, rather than at its end."""
    rest = x.decode(errors='backslashreplace')
    while rest and ord(rest[0]) != 0:
        rest = rest[ord(rest[0]) + 1:]
    return bool(rest)


def text(labels: 'list[str]') -> str:
    """``labels`` as :meth:`ICMPv6._read_dnssl_m2i` names them: each as UTF-8, in presentation form."""
    from pcapkit.corekit.schema.domain_name import name_to_text

    return name_to_text([item.encode('utf-8') for item in labels])


def random_names(rng: random.Random) -> bytes:
    """A DNSSL option's names: plain names, then one whose own labels the RFC refuses, then maybe more."""
    def plain() -> bytes:
        return b''.join(label(rng.randint(1, 5), b'n') for _ in range(rng.randint(1, 2))) + b'\x00'

    def content() -> bytes:
        pool = [b'b', b'\x00', b'\xff', b'\x80', b'\x05', b'\xc0', b'\xc3', b'\xc3\xa9', b'\xe2\x82\xac']
        return b''.join(rng.choice(pool) for _ in range(rng.randint(0, 40)))

    names = b''.join(plain() for _ in range(rng.randint(0, 2)))
    names += b''.join(label(rng.randint(1, 3), b'n') for _ in range(rng.randint(0, 1)))
    names += bytes([rng.choice([0x40, 0x41, 0x42, 0x7F, 0x80, 0xBF, rng.randint(0x40, 0xBF)])]) + content()
    if rng.random() < 0.4:
        names += b'\x00' + b''.join(plain() for _ in range(rng.randint(0, 2)))
    if rng.random() < 0.5:
        # Fill the last unit, so that no zero padding ends the names.
        names += b'n' * (-(8 + len(names)) % 8)
    return names


class TestDNSSLScapyOwnLabels(unittest.TestCase):
    """Each read, rebuild and construction of a DNSSL name's own labels under ``scapy``."""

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
        """``packet`` under ``scapy``: its layer and DNSSL option, reporting nothing."""
        with self.mimic('scapy'):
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

    def assertRefused(self, packet: bytes, value: 'Optional[str]') -> None:  # pylint: disable=invalid-name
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

    def assertHeld(self, option: 'Any', field: bytes) -> None:  # pylint: disable=invalid-name
        """``option``'s names, each read alone by :func:`m2i` as one name, read from ``field`` as it reads them."""
        from pcapkit.protocols.internet.icmpv6.data import RawName

        names = option.domain_names
        self.assertEqual(b''.join(self.octets(name) for name in names) + option.padding, field)
        ported = m2i(field)
        for index, name in enumerate(names):
            if isinstance(name, RawName):
                self.assertEqual(m2i(name.data), [ported[index]])
            self.assertEqual(name if isinstance(name, str) else name.name, text(ported[index]))

    def assertReads(self, packet: bytes, *expected: 'Any') -> 'Any':  # pylint: disable=invalid-name
        """``packet``'s names read as ``expected``, and as :func:`m2i` reads them, rebuilt; refused but by ``scapy``."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6

        layer, option = self.read(packet)
        self.assertEqual(option.domain_names, expected)
        self.assertHeld(option, packet[len(RA) + 8:len(RA) + packet[len(RA) + 1] * 8])
        self.assertRebuilds(layer)
        frame = ipv6(packet)
        with self.mimic('scapy'), reported() as messages:
            outer = IPv6(io.BytesIO(frame), len(frame))
        self.assertEqual((outer.payload.info.options[31].domain_names, messages), (expected, []))
        self.assertRebuilds(outer)
        for value in STRICT:
            with self.subTest(mimic=value):
                self.assertRefused(packet, value)
        return option

    def test_the_issue_cases(self) -> None:
        # Scapy holds 0xab as a backslash escape, the four characters \xab.
        self.assertEqual(['.'.join(labels) + '.' for labels in m2i(BITSTRING)], ['a.\x08\\xab\x00\x00\x00.'])
        self.assertEqual(['.'.join(labels) + '.' for labels in m2i(OVERRUN)], ['abc.def.'])
        for names, expected in ((BITSTRING, 'a.\\008\\\\xab\\000\\000\\000.'), (OVERRUN, 'abc.def.')):
            with self.subTest(names=names):
                self.assertEqual(len(dnssl(names)), 8 + len(names))
                option = self.assertReads(RA + dnssl(names), self.raw(expected, names))
                self.assertEqual(option.padding, b'')

    def test_another_label_type_among_its_own_labels(self) -> None:
        for octet, size in ((0x40, 64), (0x41, 65), (0x42, 66), (0x7F, 127)):
            name = b'\x03foo' + bytes([octet]) + b'b' * size + b'\x00'
            with self.subTest(label=f'{octet:#04x}'):
                self.assertReads(RA + dnssl(name + b'\x03net\x00'), self.raw('foo.' + 'b' * size + '.', name), 'net.')
        # An octet of 0x80 to 0xBF decodes as a backslash escape, so the label holds 92 characters.
        for octet in (0x80, 0xBF):
            name = b'\x03foo' + bytes([octet]) + b'b' * 89 + b'\x00'
            with self.subTest(label=f'{octet:#04x}'):
                self.assertReads(RA + dnssl(name + b'\x03net\x00'),
                                 self.raw(f'foo.x{octet:02x}' + 'b' * 89 + '.', name), 'net.')
        name = b'\x41' + b'b' * 65 + b'\x00'
        with self.subTest(label='first'):
            self.assertReads(RA + dnssl(b'\x03net\x00' + name + b'\x03org\x00'),
                             'net.', self.raw('b' * 65 + '.', name), 'org.')

    def test_labels_running_past_the_option(self) -> None:
        for case, names, expected in (
                ('a label cut', OVERRUN, (self.raw('abc.def.', OVERRUN),)),
                ('to the end', b'\x07abcdefg', (self.raw('abcdefg.', b'\x07abcdefg'),)),
                ('a count octet last', b'\x06abcdef\x05', (self.raw('abcdef..', b'\x06abcdef\x05'),)),
                ('a pointer cut', b'\x06abcdef\xc0', (self.raw('abcdef.xc0.', b'\x06abcdef\xc0'),)),
                ('after a name', b'\x03net\x00\x05ab', ('net.', self.raw('ab.', b'\x05ab'))),
        ):
            packet = RA + dnssl(names) + MTU
            with self.subTest(case=case):
                self.assertEqual(len(dnssl(names)), 8 + len(names))
                option = self.assertReads(packet, *expected)
                self.assertEqual(option.padding, b'')
                # The option after it is read as well.
                self.assertEqual(self.read(packet)[0].info.options[5].mtu, 1500)

    def test_labels_count_characters(self) -> None:
        for case, name, expected in (
                ('an escape', ESCAPED, '\\\\xff' * 16 + 'a.'),
                ('a multibyte character', b'\x41' + 'é'.encode() * 65 + b'\x00', '\\195\\169' * 65 + '.'),
                # Each zero character is a zero octet, so the name ends at the 66th.
                ('zeros', b'\x41' + bytes(65) + b'\x00', '\\000' * 65 + '.'),
                ('escapes and zeros', b'\x41' + b'\xff\x00' * 13 + b'\x00', '\\\\xff\\000' * 13 + '.'),
        ):
            with self.subTest(case=case):
                self.assertReads(RA + dnssl(name + b'\x03net\x00'), self.raw(expected, name), 'net.')

        # A code point past 255 takes what is left.
        names = b'\x40' + b'b' * 64 + '€'.encode() + b'tail'
        self.assertReads(RA + dnssl(names), self.raw('b' * 64 + '.tail.', names))

    def test_a_construction(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for given, later, packet in (
                ([{'data': BITSTRING}], (), RA + dnssl(BITSTRING)),
                ([self.raw(None, OVERRUN)], (MTU,), RA + dnssl(OVERRUN) + MTU),
                (['net', self.raw('foo.', LONG)], (), RA + dnssl(b'\x03net\x00' + LONG)),
                ([{'data': ESCAPED}, 'net'], (), RA + dnssl(ESCAPED + b'\x03net\x00')),
        ):
            with self.subTest(given=given):
                with self.mimic('scapy'), reported() as messages:
                    made = self.build(given, *later)
                self.assertEqual((made.data.hex(), messages), (packet.hex(), []))
                self.assertEqual(made.info, self.read(packet)[0].info)
                self.assertRebuilds(made)
                for value in STRICT:
                    with self.subTest(mimic=value), self.mimic(value), reported():
                        with self.assertRaises(ProtocolError):
                            self.build(given, *later)
                        with self.assertRaises(ProtocolError):
                            type(made).from_data(made.info)

        refused = 'is not one name whose own labels the RFC refuses'
        with self.mimic('scapy'), reported():
            for given, later, kwargs, error in (
                    ([{'data': b'\x03foo\x00'}], (), {}, refused),
                    # Written before a, read_name reads one label of ff 00 01 61, as a parse would.
                    ([{'data': b'\x04\xff\x00'}, 'a'], (), {}, refused),
                    ([{'data': b'\x03foo\xc0\x05'}], (), {}, refused),
                    ([{'data': LONG + b'\x03net\x00'}], (), {}, refused),
                    ([{'data': b''}], (), {}, 'reads as padding'),
                    ([{'data': b'\x00\x01a'}], (), {}, 'reads as padding'),
                    ([{'data': OVERRUN}, 'net'], (MTU,), {}, 'runs past the option, so must end it'),
                    ([{'data': OVERRUN}], (MTU,), {'padding': bytes(8)}, 'runs past the option, so must end it'),
                    ([{'data': OVERRUN[:-1]}], (MTU,), {}, 'no whole number of 8-octet units'),
            ):
                with self.subTest(given=given, kwargs=kwargs), self.assertRaisesRegex(ProtocolError, error):
                    self.build(given, *later, **kwargs)

    def test_the_oracle(self) -> None:
        """Random names, one whose own labels the RFC refuses among them, held to :func:`m2i`."""
        from pcapkit.protocols.internet.icmpv6.data import RawName
        from pcapkit.utilities.exceptions import ProtocolError

        rng = random.Random(3331)
        outcomes = set()
        for _ in range(600):
            names = random_names(rng)
            option = dnssl(names)
            packet = RA + option
            with self.subTest(packet=packet.hex()):
                layer, read = self.read(packet)
                self.assertRebuilds(layer)
                # read_name reads a name past an octet over 0x7F otherwise, so m2i holds those before.
                if not any(isinstance(name, str) and max(self.octets(name)) > 0x7F for name in read.domain_names):
                    self.assertHeld(read, option[8:])
                with self.mimic(None), reported():
                    try:
                        self.parse(packet)
                    except ProtocolError:
                        refused = True
                    else:
                        refused = False
                self.assertEqual(refused, any(isinstance(name, RawName) for name in read.domain_names))
            last = len(read.domain_names) - 1
            for index, name in enumerate(read.domain_names):
                if not isinstance(name, RawName):
                    outcomes.add('str')
                    continue
                outcomes.add('RawName' if ended(name.data) else 'past')
                if max(name.data) > 0x7F:
                    outcomes.add('high')
                if index < last:
                    outcomes.add('on')
        self.assertEqual(outcomes, {'str', 'RawName', 'past', 'high', 'on'})

    @unittest.skipUnless(HAS_SCAPY, 'scapy not installed')
    def test_the_installed_scapy_agrees(self) -> None:
        from scapy.layers.inet6 import ICMPv6NDOptDNSSL

        rng = random.Random(33310)
        fixed = [BITSTRING, OVERRUN, LONG, ESCAPED, b'\x06abcdef\xc0', b'\x80abc\x00', b'\x03abc\x00\x00\x03def\x00']
        for names in fixed + [random_names(rng) for _ in range(400)]:
            option = dnssl(names)
            with self.subTest(option=option.hex()):
                self.assertEqual(['.'.join(labels) + '.' for labels in m2i(option[8:])],
                                 ICMPv6NDOptDNSSL(option).searchlist)


if __name__ == '__main__':
    unittest.main()
