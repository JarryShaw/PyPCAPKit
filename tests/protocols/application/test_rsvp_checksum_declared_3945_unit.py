# -*- coding: utf-8 -*-
"""RSVP checks its checksum through ``__checksum__``.

GitHub issue #3945 (item 4) moves RSVP onto
:class:`~pcapkit.corekit.checksum.spec.Checksum`, with no change in behaviour. The checksum is
the Internet checksum of the message to its RSVP Length, with no pseudo-header, and all zeros
means none was sent (:rfc:`2205#section-3.1.1`). ``test_rsvp_unit`` holds the RFC cases; this
module pins the declaration under each flag, with the field right, wrong and zero, on its own,
over IPv4 whole and as a fragment and over IPv6, and cut at every octet. Its checksums are
summed here, not by :mod:`pcapkit`.

"""
from __future__ import annotations

import dataclasses
import ipaddress
import struct
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

if TYPE_CHECKING:
    from typing import Any, Callable

#: Test tier (#1958): hand-built parse and make cases of the declaration, no capture.
__tier__ = 'ALL'


def internet(data: bytes) -> int:
    """The Internet checksum of ``data`` (RFC 1071)."""
    data += bytes(len(data) % 2)
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def obj(class_num: int, c_type: int, contents: bytes) -> bytes:
    """An object: its Length, ``class_num``, ``c_type`` and ``contents``."""
    return struct.pack('!HBB', 4 + len(contents), class_num, c_type) + contents


def rsvp(*objects: bytes, type_: int = 1, length: 'int | None' = None, checksum: 'int | str' = 'good') -> bytes:
    """A message of ``objects``, its RSVP Length theirs by default, its checksum right if ``'good'``."""
    body = b''.join(objects)
    head = bytes((0x10, type_)) + bytes(2) + bytes((63, 0)) + struct.pack('!H', 8 + len(body) if length is None
                                                                         else length)
    message = head + body
    value = internet(message[:max(8, int.from_bytes(head[6:], 'big'))]) if checksum == 'good' else checksum
    return message[:2] + int(value).to_bytes(2, 'big') + message[4:]


def ipv4(payload: bytes, *, mf: bool = False) -> bytes:
    """An IPv4 datagram of protocol 46 carrying ``payload``, its header checksum right."""
    head = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), 1, 0x2000 if mf else 0, 64, 46, 0,
                       bytes((192, 0, 2, 1)), bytes((198, 51, 100, 1)))
    return head[:10] + internet(head).to_bytes(2, 'big') + head[12:] + payload


def ipv6(payload: bytes) -> bytes:
    """An IPv6 packet of Next Header 46 carrying ``payload``."""
    return struct.pack('!IHBB16s16s', 0x60000000, len(payload), 46, 64, ipaddress.ip_address('2001:db8::1').packed,
                       ipaddress.ip_address('2001:db8::2').packed) + payload


SESSION = obj(1, 1, bytes((198, 51, 100, 1, 17, 0x01)) + struct.pack('!H', 5004))
HOP = obj(3, 1, bytes((192, 0, 2, 1)) + struct.pack('!I', 7))
#: An INTEGRITY of an HMAC-MD5 digest (RFC 2747 section 2.1), added with #4147.
INTEGRITY = obj(4, 1, bytes((0x80, 0)) + bytes(range(1, 7)) + bytes(8) + bytes(range(16)))
TIME_VALUES = obj(5, 1, struct.pack('!I', 30000))
#: A POLICY_DATA of an RSVP_HOP option and one policy element (RFC 2750 section 3.1), added with #4157.
POLICY = obj(14, 1, struct.pack('!HH', 8 + len(HOP), 0) + HOP + struct.pack('!HH', 8, 2) + b'user')
#: The objects of a Path message, an INTEGRITY and a POLICY_DATA among them.
OBJECTS = (SESSION, HOP, INTEGRITY, TIME_VALUES, POLICY)


class DeclaredChecksumTests(unittest.TestCase):
    """The declaration is what ``read()`` and ``make()`` check."""

    def setUp(self) -> None:
        from pcapkit.corekit.checksum.internet import ChecksumStatus
        from pcapkit.corekit.checksum.spec import INTERNET, Checksum
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.utilities import config
        from pcapkit.utilities.warnings import ChecksumWarning

        self.Checksum, self.INTERNET, self.Status, self.ChecksumWarning = Checksum, INTERNET, ChecksumStatus, \
            ChecksumWarning
        self.config, self.RSVP, self.IPv4, self.IPv6 = config, RSVP, IPv4, IPv6

    def outcome(self, parse: 'Callable[[], Any]', *, verify: bool = True) -> 'tuple[Any, list[str]]':
        """The RSVP layer's ``checksum_status`` and the checksum warnings ``parse()`` gives."""
        with mock.patch.object(self.config, 'CHECKSUM_VERIFY', verify), \
                warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            layer = parse()
            info = (layer if isinstance(layer, self.RSVP) else layer['RSVP']).info
        return info.get('checksum_status'), [str(item.message) for item in caught
                                             if issubclass(item.category, self.ChecksumWarning)]

    def made(self, compute: bool, **fields: 'Any') -> bytes:
        """The octets RSVP builds from ``fields``."""
        with mock.patch.object(self.config, 'CHECKSUM_COMPUTE', compute):
            return self.RSVP.from_fields(ttl=63, **fields).data

    def test_rsvp_declares_its_checksum(self) -> None:
        spec = vars(self.RSVP).get('__checksum__')
        self.assertIsInstance(spec, self.Checksum)
        self.assertEqual((spec.field, spec.algorithm, spec.pseudo, spec.absent, spec.offload),
                         ('checksum', self.INTERNET, False, True, ()))

    def test_each_checksum_is_read_over_each_layer(self) -> None:
        good = rsvp(*OBJECTS)
        value = int.from_bytes(good[2:4], 'big')
        self.assertNotEqual(good[2], good[3], 'a byte-swapped field would read the same')
        wrong = f'RSVP: checksum {value ^ 0x0101:#06x} is wrong; {value:#06x} expected'
        cases = {
            'good': (good, self.Status.VALID, []),
            'bad': (rsvp(*OBJECTS, checksum=value ^ 0x0101), self.Status.INVALID, [wrong]),
            'zero': (rsvp(*OBJECTS, checksum=0), self.Status.NOT_COMPUTED, []),
        }
        for name, (message, status, messages) in cases.items():
            # NOTE: With no pseudo-header, an all-zero field is no checksum over IPv6 as over IPv4.
            for over, parse in (('own', lambda m=message: self.RSVP(m)),
                                ('ipv4', lambda m=message: self.IPv4(ipv4(m))),
                                ('fragment', lambda m=message: self.IPv4(ipv4(m, mf=True))),
                                ('ipv6', lambda m=message: self.IPv6(ipv6(m)))):
                with self.subTest(name, over=over):
                    self.assertEqual(self.outcome(parse), (status, messages))
                    self.assertEqual(self.outcome(parse, verify=False), (None, []))

    def test_the_checksum_covers_each_object_and_no_more(self) -> None:
        good = rsvp(*OBJECTS)
        value = int.from_bytes(good[2:4], 'big')
        # NOTE: The octets after the RSVP Length are another layer's.
        self.assertEqual(self.outcome(lambda: self.RSVP(good + b'\xde\xad\xbe\xef')), (self.Status.VALID, []))
        # NOTE: The last octet of the INTEGRITY's Keyed Message Digest, and of the POLICY_DATA's element.
        for name, offset in (('INTEGRITY', 8 + len(SESSION + HOP + INTEGRITY) - 1), ('POLICY_DATA', len(good) - 1)):
            with self.subTest(name):
                changed = good[:offset] + bytes((good[offset] ^ 0x01,)) + good[offset + 1:]
                expected = internet(changed[:2] + bytes(2) + changed[4:])
                self.assertEqual(self.outcome(lambda c=changed: self.RSVP(c)),
                                 (self.Status.INVALID, [f'RSVP: checksum {value:#06x} is wrong; {expected:#06x} '
                                                        'expected']))

    def test_an_rsvp_length_below_the_header_covers_the_header(self) -> None:
        from tests._support import mimic

        message = rsvp(length=4)
        self.assertEqual(message[2:4], internet(message[:2] + bytes(2) + message[4:]).to_bytes(2, 'big'))
        # NOTE: Wireshark reads such a Length as the header alone, which the unset mimic refuses.
        with mimic('wireshark'):
            self.assertEqual(self.outcome(lambda: self.RSVP(message)), (self.Status.VALID, []))
            self.assertEqual(self.made(True, total_length=4), message)

    def test_a_cut_is_truncated_at_every_octet(self) -> None:
        for checksum in ('good', 0):
            message = rsvp(*OBJECTS, checksum=checksum)
            # NOTE: The data ending anywhere past the header, on its own and behind each IP layer;
            # an all-zero field included, since the octets the checksum covers run short.
            for size in range(8, len(message)):
                for over, parse in (('own', lambda s=size: self.RSVP(message[:s])),
                                    ('ipv4', lambda s=size: self.IPv4(ipv4(message)[:20 + s])),
                                    ('ipv6', lambda s=size: self.IPv6(ipv6(message)[:40 + s]))):
                    with self.subTest(checksum=checksum, size=size, over=over):
                        self.assertEqual(self.outcome(parse), (self.Status.TRUNCATED, []))

    def test_a_checksum_left_out_is_computed(self) -> None:
        body = [{'class_num': item[2], 'c_type': item[3], 'contents': item[4:]} for item in OBJECTS]
        self.assertEqual(self.made(True, body=body), rsvp(*OBJECTS))
        self.assertEqual(self.made(False, body=body), rsvp(*OBJECTS, checksum=0))
        # NOTE: Over the message alone, not the payload after it.
        self.assertEqual(self.made(True, body=body, payload=b'\xde\xad\xbe\xef'), rsvp(*OBJECTS) + b'\xde\xad\xbe\xef')
        # NOTE: A sum of zero goes as all ones, as all zeros would say none was sent.
        self.assertEqual(internet(rsvp(b'\xb0\x90\x00\x00', type_=99, checksum=0)), 0)
        self.assertEqual(self.made(True, type=99, body=b'\xb0\x90\x00\x00')[2:4], b'\xff\xff')
        for compute in (True, False):
            with self.subTest(compute=compute):
                self.assertEqual(self.made(compute, body=body, checksum=b'\x12\x34'), rsvp(*OBJECTS, checksum=0x1234))

    def test_read_and_make_read_the_declaration(self) -> None:
        # NOTE: A declaration whose hooks give no verdict and compute nothing shows where it is read.
        stub = dataclasses.replace(vars(self.RSVP)['__checksum__'], read=lambda *args: self.Status.NO_PSEUDO_HEADER,
                                   make=lambda *args: None)
        with mock.patch.object(self.RSVP, '__checksum__', stub):
            self.assertEqual(self.outcome(lambda: self.RSVP(rsvp(*OBJECTS))), (self.Status.NO_PSEUDO_HEADER, []))
            self.assertEqual(self.made(True, body=b''), rsvp(checksum=0))


if __name__ == '__main__':
    unittest.main()
