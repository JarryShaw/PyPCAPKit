# -*- coding: utf-8 -*-
"""GitHub issue #2985: RSVP's INTEGRITY and CHALLENGE objects.

:class:`~pcapkit.protocols.application.rsvp.protocol.RSVP` decodes an INTEGRITY of C-Type 1 as its
Flags, with the Handshake Flag at the top bit, Reserved octet, Key Identifier, Sequence Number and
Keyed Message Digest (:rfc:`2747` section 2.1), the digest read rather than verified, and a CHALLENGE
of C-Type 1 as its Reserved field, Key Identifier and Challenge Cookie (:rfc:`2747` section 4.3).
Contents below an INTEGRITY's 16 fixed octets, or not a CHALLENGE's 16, keep their octets; a reserved
Flags bit, Reserved octet or Reserved field that is not zero is read on. Each warns on a parse and a
rebuild and is refused on a fresh construction, and each value of ``PCAPKIT_MIMIC`` follows its
engine as the page's *Mimic Mode* rows say, measured with tshark 5.0.1 and Scapy 2.8.0. A capture
cut at every octet rebuilds as captured. Every octet string here is built by hand.

"""

import itertools
import logging
import struct
import unittest
import warnings

from tests._support import (HAS_DPKT, HAS_SCAPY, VALUES, assert_no_logs, collect_protocol_warnings, mimic,
                            skip_unless_pinned)
from tests.protocols.application.test_rsvp_unit import HOP, SESSION, TIME_VALUES, ipv4, ipv6, obj, rsvp

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: An HMAC-MD5 digest's 16 octets (RFC 2747 section 2.1).
DIGEST = bytes(range(16))


def integrity(flags: int = 0x80, reserved: int = 0, key: int = 0x010203040506, sequence: int = 2 ** 64 - 1,
              digest: bytes = DIGEST) -> bytes:
    """INTEGRITY contents of C-Type 1."""
    return bytes((flags, reserved)) + key.to_bytes(6, 'big') + sequence.to_bytes(8, 'big') + digest


def challenge(reserved: int = 0, key: int = 0x010203040506, cookie: bytes = b'cookie!!') -> bytes:
    """CHALLENGE contents of C-Type 1."""
    return struct.pack('!H', reserved) + key.to_bytes(6, 'big') + cookie


INTEGRITY = obj(4, 1, integrity())
CHALLENGE = obj(64, 1, challenge())
MESSAGE = rsvp(1, SESSION, HOP, INTEGRITY, CHALLENGE)


class TestIntegrityObjects(unittest.TestCase):
    """The layouts, the rules, the mimics and the cuts."""

    @staticmethod
    def _parse(octets: bytes):  # type: ignore[no-untyped-def]
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        return RSVP(octets, len(octets))

    def _assert_warned(self, octets: bytes, *warnings_: str) -> None:
        """``octets`` warn of ``warnings_`` on a parse and a rebuild, and a construction refuses them at the first."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        with collect_protocol_warnings() as messages:
            layer = self._parse(octets)
        self.assertEqual(messages, [f'RSVP: {warning}' for warning in warnings_])
        with collect_protocol_warnings() as messages:
            self.assertEqual(RSVP.from_data(layer.info).data, octets)
        self.assertEqual(messages, [f'RSVP: {warning}' for warning in warnings_])
        escaped = warnings_[0].replace('[', r'\[').replace('(', r'\(').replace(')', r'\)')
        with self.assertRaisesRegex(ProtocolError, rf'^RSVP: {escaped}$'):
            RSVP.from_fields(type=1, body=octets[8:])

    def _verdict(self, octets: bytes) -> str:
        """How the mimic in force takes ``octets``: ``'refuse'``, ``'warn'`` or ``'accept'``."""
        from pcapkit.utilities.exceptions import ProtocolError

        with collect_protocol_warnings() as messages:
            try:
                self._parse(octets)
            except ProtocolError:
                return 'refuse'
        return 'warn' if messages else 'accept'

    def test_each_layout_reads_its_fields(self) -> None:
        """A parse gives the RFC's field values, and rebuilds and constructs byte-exactly."""
        from pcapkit.const.rsvp.integrity_c_type import IntegrityCType
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        with collect_protocol_warnings() as messages:
            layer = self._parse(MESSAGE)
        self.assertEqual(messages, [])
        signed, challenged = layer.info.body[2:]
        self.assertIs(signed.c_type, IntegrityCType.Type_1_Integrity_Value)
        self.assertEqual(dict(signed.contents), {
            'handshake': True, 'flags': 0, 'reserved': 0, 'key_identifier': 0x010203040506,
            'sequence_number': 2 ** 64 - 1, 'digest': DIGEST})
        self.assertEqual((challenged.c_type, dict(challenged.contents)),
                         (1, {'reserved': 0, 'key_identifier': 0x010203040506, 'cookie': b'cookie!!'}))
        self.assertEqual(RSVP.from_data(layer.info).data, MESSAGE)
        with collect_protocol_warnings() as messages:
            built = RSVP.from_fields(type=1, body=MESSAGE[8:])
        self.assertEqual((messages, built.data[8:]), ([], MESSAGE[8:]))
        # NOTE: No Handshake Flag, and a digest of 0 or 20 octets, each a multiple of 4.
        for contents in (integrity(flags=0), integrity(digest=b''), integrity(digest=bytes(20))):
            with self.subTest(contents=contents.hex()), collect_protocol_warnings() as messages:
                parsed = self._parse(rsvp(1, SESSION, HOP, obj(4, 1, contents))).info.body[2].contents
            self.assertEqual((messages, parsed.handshake, parsed.digest), ([], bool(contents[0]), contents[16:]))

    def test_a_cut_at_every_octet_rebuilds_as_captured(self) -> None:
        """At every octet past the header, the cut message rebuilds as captured under each mimic."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        short = rsvp(1, SESSION, HOP, obj(4, 1, integrity()[:12]), obj(64, 1, bytes(8)))
        for message, value in itertools.product((MESSAGE, short), VALUES):
            for size in range(8, len(message)):
                with self.subTest(message=message.hex(), mimic=value, size=size), mimic(value), \
                        collect_protocol_warnings():
                    try:
                        info = self._parse(message[:size]).info
                    except ProtocolError:
                        # NOTE: Only ``wireshark`` refuses, as tshark does the short INTEGRITY.
                        self.assertEqual((value, message), ('wireshark', short))
                        continue
                    self.assertEqual(RSVP.from_data(info).data, message[:size])
                    self.assertEqual(RSVP.from_data(info).info, info)

    def test_contents_breaking_the_size_are_kept_as_octets(self) -> None:
        """An INTEGRITY below 16 octets, or a CHALLENGE not of 16, warns and keeps its octets."""
        cases = (
            (obj(4, 1, integrity()[:12]), '[Class-Num 4] invalid length: 16'),
            (obj(4, 1), '[Class-Num 4] invalid length: 4'),
            (obj(64, 1, bytes(8)), '[Class-Num 64] invalid length: 12'),
            (obj(64, 1, bytes(20)), '[Class-Num 64] invalid length: 24'),
            (obj(64, 1), '[Class-Num 64] invalid length: 4'),
        )
        for item, warning in cases:
            octets = rsvp(1, SESSION, HOP, item)
            with self.subTest(item=item.hex()):
                self._assert_warned(octets, warning)
                with collect_protocol_warnings():
                    self.assertEqual(self._parse(octets).info.body[2].contents, item[4:])
        # NOTE: A digest not a multiple of 4 octets is one whose Length is not, warned of once.
        octets = rsvp(1, SESSION, HOP, obj(4, 1, integrity(digest=b'\x01')))
        with collect_protocol_warnings() as messages:
            contents = self._parse(octets).info.body[2].contents
        self.assertEqual((messages, contents.digest), (['RSVP: [Class-Num 4] invalid length: 21, not a multiple of 4'],
                                                       b'\x01'))
        # NOTE: A cut one is sized by its Length as a whole one is.
        for item, length in ((obj(4, 1, integrity()[:12]), 16), (obj(64, 1, bytes(8)), 12)):
            octets = rsvp(1, SESSION, HOP, item)
            with self.subTest(cut=item.hex()), collect_protocol_warnings() as messages:
                self._parse(octets[:-2])
            self.assertEqual(messages, [f'RSVP: [Class-Num {item[2]}] invalid length: {length}'])

    def test_reserved_fields_are_read_on(self) -> None:
        """A reserved Flags bit, Reserved octet or Reserved field not zero is read on and warned of, once each."""
        cases = (
            (obj(4, 1, integrity(flags=0x40)), ('[Class-Num 4] reserved Flags not zero: 0x40',),
             {'handshake': False, 'flags': 0x40}),
            (obj(4, 1, integrity(flags=0x01)), ('[Class-Num 4] reserved Flags not zero: 0x01',),
             {'handshake': False, 'flags': 0x01}),
            (obj(4, 1, integrity(reserved=0xFF)), ('[Class-Num 4] Reserved not zero: 0xff',),
             {'handshake': True, 'reserved': 0xFF}),
            (obj(4, 1, integrity(flags=0xFF, reserved=1)),
             ('[Class-Num 4] reserved Flags not zero: 0x7f', '[Class-Num 4] Reserved not zero: 0x01'),
             {'handshake': True, 'flags': 0x7F, 'reserved': 1}),
            (obj(64, 1, challenge(reserved=0x0102)), ('[Class-Num 64] Reserved not zero: 0x0102',),
             {'reserved': 0x0102}),
        )
        for item, warnings_, fields in cases:
            octets = rsvp(1, SESSION, HOP, item)
            with self.subTest(item=item.hex()):
                self._assert_warned(octets, *warnings_)
                with collect_protocol_warnings():
                    contents = self._parse(octets).info.body[2].contents
                self.assertEqual({key: contents[key] for key in fields}, fields)

    def test_other_c_types_stay_octets_under_each_mimic(self) -> None:
        """RFC 2747 gives C-Type 1 alone a format, so another one's contents are kept, silently."""
        for item, value in itertools.product((obj(4, 2, integrity()), obj(4, 2, bytes(4)), obj(64, 2, challenge()),
                                              obj(64, 3)), VALUES):
            octets = rsvp(1, SESSION, HOP, item)
            with self.subTest(item=item.hex(), mimic=value), mimic(value), collect_protocol_warnings() as messages:
                contents = self._parse(octets).info.body[2].contents
            self.assertEqual((messages, contents), ([], item[4:]))

    def test_each_mimic_follows_its_engine(self) -> None:
        """As tshark 5.0.1 and Scapy 2.8.0 read each, measured: unset, ``wireshark``, ``dpkt``, ``scapy``."""
        rules = ('warn', 'accept', 'warn', 'accept')
        malformed = ('warn', 'refuse', 'warn', 'accept')
        cases = (
            (obj(4, 1, integrity(flags=0x40)), b'', rules),
            (obj(4, 1, integrity(flags=0x01)), b'', rules),
            (obj(4, 1, integrity(reserved=1)), b'', rules),
            (obj(64, 1, challenge(reserved=1)), b'', rules),
            # ``dissect_rsvp_integrity`` reads the digest by the Length less 20, past the wire where negative.
            (obj(4, 1, integrity()[:12]), b'', malformed),
            (obj(4, 1, integrity()[:12]), TIME_VALUES, malformed),
            (obj(4, 1, integrity()[:12]), TIME_VALUES * 2, malformed),
            (obj(4, 1), TIME_VALUES * 4, malformed),
            (obj(4, 1), b'', malformed),
            # A Length of 19 reads its digest to the end of the octets captured, past the wire where they run out.
            (obj(4, 1, integrity()[:15]), TIME_VALUES, rules),
            (obj(4, 1, integrity()[:15]), b'', malformed),
            # ``dissect_rsvp_unknown`` reads a CHALLENGE as data, to the Length.
            (obj(64, 1, bytes(8)), b'', rules),
            (obj(64, 1, bytes(20)), b'', rules),
            (obj(64, 1), b'', rules),
        )
        for item, tail, verdicts in cases:
            octets = rsvp(1, SESSION, HOP, item, tail)
            for value, verdict in zip(VALUES, verdicts):
                with self.subTest(item=item.hex(), tail=len(tail), mimic=value), mimic(value):
                    self.assertEqual(self._verdict(octets), verdict)

    def test_a_cut_follows_each_engine(self) -> None:
        """A cut inside whole-size contents is a silent short read; inside short ones, as tshark 5.0.1 reads it."""
        for item, value in itertools.product((INTEGRITY, CHALLENGE), VALUES):
            octets = rsvp(1, SESSION, HOP, item)
            start = len(octets) - len(item) + 4
            for size in range(start, len(octets)):
                with self.subTest(item=item.hex(), mimic=value, size=size), mimic(value), \
                        collect_protocol_warnings() as messages:
                    contents = self._parse(octets[:size]).info.body[2].contents
                self.assertEqual((messages, contents), ([], octets[start:size]))
        # The cut, from the contents, and whether ``wireshark`` refuses it, as tshark reports it malformed.
        cases = (
            (obj(4, 1, integrity()[:12]), b'', 6, False),
            (obj(4, 1, integrity()[:12]), b'', 10, True),
            (obj(4, 1, integrity()[:12]), TIME_VALUES, 14, False),
            (obj(4, 1, integrity()[:15]), TIME_VALUES, 15, False),
            (obj(64, 1, bytes(8)), b'', 4, False),
        )
        for item, tail, cut, refused in cases:
            octets = rsvp(1, SESSION, HOP, item, tail)
            size = len(octets) - len(item + tail) + 4 + cut
            for value, verdict in zip(VALUES, ('warn', 'refuse' if refused else 'warn', 'warn', 'accept')):
                with self.subTest(item=item.hex(), cut=cut, mimic=value), mimic(value):
                    self.assertEqual(self._verdict(octets[:size]), verdict)

    def test_make_takes_each_form_and_refuses_the_rest(self) -> None:
        """Mappings, models, a C-Type member or its int build the layouts; a bad field, key or C-Type is refused."""
        from pcapkit.const.rsvp.integrity_c_type import IntegrityCType
        from pcapkit.protocols.application.rsvp.data import Challenge, Integrity
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError, UnexpectedKeyword

        fields = {'handshake': True, 'key_identifier': 0x010203040506, 'sequence_number': 2 ** 64 - 1,
                  'digest': DIGEST}
        model = Integrity(handshake=True, flags=0, reserved=0, key_identifier=0x010203040506,
                          sequence_number=2 ** 64 - 1, digest=DIGEST)
        cookie = {'key_identifier': 0x010203040506, 'cookie': b'cookie!!'}
        for c_type, contents, chosen in ((IntegrityCType.Type_1_Integrity_Value, fields, cookie),
                                         (1, model, Challenge(reserved=0, key_identifier=0x010203040506,
                                                              cookie=b'cookie!!'))):
            with self.subTest(c_type=c_type, contents=type(contents).__name__):
                built = RSVP.from_fields(type=1, body=[
                    {'class_num': 4, 'c_type': c_type, 'contents': contents},
                    {'class_num': 64, 'c_type': 1, 'contents': chosen},
                ])
                self.assertEqual(built.data[8:], INTEGRITY + CHALLENGE)
        # NOTE: The defaults: every field zero, and an HMAC-MD5 digest's 16 zero octets.
        built = RSVP.from_fields(type=1, body=[{'class_num': 4, 'contents': {}}, {'class_num': 64, 'contents': {}}])
        self.assertEqual(built.data[8:], obj(4, 1, bytes(32)) + obj(64, 1, bytes(16)))

        def make(class_num, contents, c_type=1):  # type: ignore[no-untyped-def]
            return RSVP.from_fields(type=1, body=[{'class_num': class_num, 'c_type': c_type, 'contents': contents}])

        bad = (
            (4, {'handshake': 2}, ProtocolError, r'handshake'),
            (4, {'flags': 0x80}, ProtocolError, r'flags'),
            (4, {'flags': 1}, ProtocolError, r'^RSVP: \[Class-Num 4\] reserved Flags not zero: 0x01$'),
            (4, {'reserved': 1}, ProtocolError, r'^RSVP: \[Class-Num 4\] Reserved not zero: 0x01$'),
            (4, {'reserved': 256}, ProtocolError, r'reserved'),
            (4, {'key_identifier': 2 ** 48}, ProtocolError, r'key_identifier'),
            (4, {'sequence_number': -1}, ProtocolError, r'sequence_number'),
            (4, {'digest': 'x'}, ProtocolError, r"^RSVP: \[Class-Num 4\] invalid digest: 'x'$"),
            (4, {'digest': bytes(3)}, ProtocolError, r'^RSVP: \[Class-Num 4\] invalid length: 23, not a multiple of 4$'),
            (4, {'x': 1}, UnexpectedKeyword, r'x'),
            (64, {'reserved': 1}, ProtocolError, r'^RSVP: \[Class-Num 64\] Reserved not zero: 0x0001$'),
            (64, {'reserved': 2 ** 16}, ProtocolError, r'reserved'),
            (64, {'key_identifier': -1}, ProtocolError, r'key_identifier'),
            (64, {'cookie': bytes(7)}, ProtocolError, r'cookie'),
            (64, {'cookie': 1}, ProtocolError, r'cookie'),
        )
        for class_num, contents, error, pattern in bad:
            with self.subTest(class_num=class_num, contents=contents), self.assertRaisesRegex(error, pattern):
                make(class_num, contents)
        for class_num, c_type in ((4, 2), (64, 2), (4, 'Type_1_Integrity_Value')):
            with self.subTest(class_num=class_num, c_type=c_type), self.assertRaises(ProtocolError):
                make(class_num, {}, c_type)


def scapy_layers(message: bytes) -> 'list[str]':
    """The names of the layers Scapy reads ``message`` over IPv4 as."""
    from scapy.layers.inet import IP

    layer, names = IP(ipv4(message)).payload, []
    while type(layer).__name__ != 'NoPayload':
        names.append(type(layer).__name__)
        layer = layer.payload
    return names


@unittest.skipUnless(HAS_SCAPY, 'Scapy is not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy 2.8.0 reads the two as the ``scapy`` rows have it, with no log."""

    def setUp(self) -> None:
        logger = logging.getLogger('scapy')
        self.addCleanup(logger.setLevel, logger.level)
        logger.setLevel(logging.ERROR)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')  # cryptography's deprecations, on Scapy's import
            from scapy import VERSION
            from scapy.contrib import rsvp as contrib  # pylint: disable=unused-import  # noqa: F401

        skip_unless_pinned(self, 'scapy', VERSION)

    def test_scapy_keeps_each_as_data(self) -> None:
        """``RSVP_Data`` reads its octets by the Length, whatever the C-Type, the size or the reserved fields."""
        from scapy.layers.inet import IP

        for raw in (INTEGRITY, obj(4, 1, integrity(flags=0x41, reserved=1)), obj(4, 1, integrity()[:12]), obj(4, 1),
                    obj(4, 2, integrity()), CHALLENGE, obj(64, 1, challenge(reserved=1)), obj(64, 1, bytes(8))):
            message = rsvp(1, HOP, raw, TIME_VALUES)
            with self.subTest(object=raw.hex()), assert_no_logs(self, 'scapy', logging.WARNING):
                self.assertEqual(scapy_layers(message), ['RSVP', 'RSVP_Object', 'RSVP_HOP', 'RSVP_Object',
                                                         'RSVP_Data', 'RSVP_Object', 'RSVP_Time'])
                self.assertEqual(IP(ipv4(message))['RSVP_Data'].Data, raw[4:])


@unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
class TheInstalledDPKTTests(unittest.TestCase):
    """DPKT keeps the payload of IP protocol 46 as octets, as the ``dpkt`` rows have it."""

    def test_dpkt_reads_no_rsvp(self) -> None:
        from dpkt.ip import IP
        from dpkt.ip6 import IP6

        for message in (MESSAGE, rsvp(1, SESSION, HOP, obj(4, 1, integrity(flags=0x41)))):
            with self.subTest(message=message.hex()):
                self.assertEqual((IP(ipv4(message)).data, IP6(ipv6(message)).data), (message, message))


if __name__ == '__main__':
    unittest.main()
