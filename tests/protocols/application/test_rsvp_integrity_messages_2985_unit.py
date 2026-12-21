# -*- coding: utf-8 -*-
"""GitHub issue #2985: RSVP's Integrity Challenge and Integrity Response messages.

:class:`~pcapkit.protocols.application.rsvp.protocol.RSVP` reads the body of an Integrity Challenge,
``<Common Header> <CHALLENGE>``, and of an Integrity Response, ``<Common Header> <INTEGRITY>
<CHALLENGE>`` (:rfc:`2747` section 4.3), as objects, under the Message Types 25 and 26 :rfc:`3097`
gives them, and resolves a CHALLENGE's C-Type by IANA's registry for Class-Num 64. Each value of
``PCAPKIT_MIMIC`` reads them so, as the page's *Mimic Mode* row says, measured with tshark 5.0.1,
Scapy 2.8.0 and dpkt 1.9.8. A capture cut at every octet rebuilds as captured. Every octet string
here is built by hand.

"""

import importlib.util
import itertools
import logging
import types
import unittest
import warnings

from tests._support import (HAS_DPKT, HAS_SCAPY, VALUES, assert_no_logs, collect_protocol_warnings, mimic,
                            skip_unless_pinned)
from tests._tiers import ROOT
from tests.protocols.application.test_rsvp_integrity_objects_2985_unit import (CHALLENGE, DIGEST, INTEGRITY,
                                                                             challenge, scapy_layers)
from tests.protocols.application.test_rsvp_unit import HOP, SESSION, TIME_VALUES, ipv4, ipv6, obj, rsvp

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: An Integrity Challenge, and the Integrity Response to it, which returns its CHALLENGE (RFC 2747
#: section 4.3).
CHALLENGE_MESSAGE = rsvp(25, CHALLENGE)
RESPONSE_MESSAGE = rsvp(26, INTEGRITY, CHALLENGE)

#: Bodies off the RFC's, read as any message's are: other objects, the two reversed, and none.
OTHER_BODIES = (rsvp(25, SESSION, HOP, TIME_VALUES), rsvp(26, CHALLENGE, INTEGRITY), rsvp(25))


class TestIntegrityMessages(unittest.TestCase):
    """The bodies, the CHALLENGE C-Types, the mimics and the cuts."""

    @staticmethod
    def _parse(octets: bytes):  # type: ignore[no-untyped-def]
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        return RSVP(octets, len(octets))

    def test_each_message_reads_its_objects(self) -> None:
        """Each body is its RFC objects, by the field values RFC 2747 lays out, and rebuilds byte-exactly."""
        from pcapkit.const.rsvp.class_num import ClassNum
        from pcapkit.const.rsvp.message_type import MessageType
        from pcapkit.protocols.application.rsvp.data import Challenge, Integrity
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        cookie = {'reserved': 0, 'key_identifier': 0x010203040506, 'cookie': b'cookie!!'}
        cases = (
            (CHALLENGE_MESSAGE, MessageType.Integrity_Challenge, (ClassNum.CHALLENGE,)),
            (RESPONSE_MESSAGE, MessageType.Integrity_Response, (ClassNum.INTEGRITY, ClassNum.CHALLENGE)),
        )
        for message, type_, classes in cases:
            with collect_protocol_warnings() as messages:
                layer = self._parse(message)
            with self.subTest(type=type_):
                self.assertEqual(messages, [])
                self.assertIs(layer.info.type, type_)
                self.assertEqual(tuple(item.class_num for item in layer.info.body), classes)
                challenged = layer.info.body[-1]
                self.assertIsInstance(challenged.contents, Challenge)
                self.assertEqual((challenged.length, dict(challenged.contents)), (20, cookie))
                self.assertEqual(RSVP.from_data(layer.info).data, message)
                for code in (type_, int(type_)):
                    self.assertEqual(RSVP.from_fields(type=code, body=message[8:]).data[8:], message[8:])
        signed = self._parse(RESPONSE_MESSAGE).info.body[0]
        self.assertIsInstance(signed.contents, Integrity)
        self.assertEqual((signed.length, signed.contents.handshake, signed.contents.key_identifier,
                          signed.contents.sequence_number, signed.contents.digest),
                         (36, True, 0x010203040506, 2 ** 64 - 1, DIGEST))
        # NOTE: The Response returns the Challenge's CHALLENGE (RFC 2747 section 4.3).
        self.assertEqual(self._parse(RESPONSE_MESSAGE).info.body[-1], self._parse(CHALLENGE_MESSAGE).info.body[0])
        built = RSVP.from_fields(type=26, body=[
            {'class_num': 4, 'contents': {'handshake': True, 'key_identifier': 0x010203040506,
                                          'sequence_number': 2 ** 64 - 1, 'digest': DIGEST}},
            {'class_num': 64, 'contents': {'key_identifier': 0x010203040506, 'cookie': b'cookie!!'}},
        ])
        self.assertEqual(built.data[8:], RESPONSE_MESSAGE[8:])

    def test_a_challenge_c_type_is_its_registry_member(self) -> None:
        """A parse resolves the C-Type by ``ChallengeCType``; a construction takes its member or int, not a name."""
        from pcapkit.const.rsvp.challenge_c_type import ChallengeCType
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        self.assertIs(self._parse(CHALLENGE_MESSAGE).info.body[0].c_type, ChallengeCType.Type_1_Challenge_Value)
        # NOTE: RFC 2747 gives C-Type 2 no format, so its contents are kept, silently.
        with collect_protocol_warnings() as messages:
            item = self._parse(rsvp(25, obj(64, 2, challenge()))).info.body[0]
        self.assertEqual(messages, [])
        self.assertIsInstance(item.c_type, ChallengeCType)
        self.assertEqual((item.c_type.name, int(item.c_type), item.contents), ('Unassigned', 2, challenge()))

        def make(c_type, contents):  # type: ignore[no-untyped-def]
            return RSVP.from_fields(type=25, body=[{'class_num': 64, 'c_type': c_type, 'contents': contents}])

        fields = {'key_identifier': 0x010203040506, 'cookie': b'cookie!!'}
        for c_type in (ChallengeCType.Type_1_Challenge_Value, 1):
            with self.subTest(c_type=c_type):
                built = make(c_type, fields)
                self.assertEqual(built.data[8:], CHALLENGE)
                self.assertIs(built.info.body[0].c_type, ChallengeCType.Type_1_Challenge_Value)
        unassigned = make(ChallengeCType.get(2), challenge()).info.body[0].c_type
        self.assertEqual((type(unassigned), unassigned.name, int(unassigned)), (ChallengeCType, 'Unassigned', 2))
        with self.assertRaisesRegex(ProtocolError, r"^RSVP: invalid \[Class-Num 64\] c_type: 'Type_1_Challenge_Value'$"):
            make('Type_1_Challenge_Value', fields)
        with self.assertRaisesRegex(ProtocolError, r'^RSVP: \[Class-Num 64\] no format for C-Type 2$'):
            make(2, fields)

    def test_each_mimic_reads_them_as_unset(self) -> None:
        """Every value reads the objects of any body silently, as tshark 5.0.1 and Scapy 2.8.0 do."""
        from pcapkit.protocols.application.rsvp.data import Object

        for message, value in itertools.product((CHALLENGE_MESSAGE, RESPONSE_MESSAGE) + OTHER_BODIES, VALUES):
            # NOTE: Each object's Length, Class-Num and C-Type, walked from its header.
            headers, offset = [], 8
            while offset < len(message):
                headers.append((int.from_bytes(message[offset:offset + 2], 'big'), message[offset + 2],
                                message[offset + 3]))
                offset += headers[-1][0]
            with self.subTest(message=message.hex(), mimic=value):
                with mimic(value), collect_protocol_warnings() as messages:
                    body = self._parse(message).info.body
                self.assertEqual(messages, [])
                self.assertTrue(isinstance(body, tuple) and all(isinstance(item, Object) for item in body))
                self.assertEqual([(item.length, item.class_num, item.c_type) for item in body], headers)

    def test_a_cut_at_every_octet_rebuilds_as_captured(self) -> None:
        """At every octet past the header, the cut message rebuilds as captured, silently, under each mimic."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        for message, value in itertools.product((CHALLENGE_MESSAGE, RESPONSE_MESSAGE), VALUES):
            for size in range(8, len(message) + 1):
                with self.subTest(message=message.hex(), mimic=value, size=size):
                    with mimic(value), collect_protocol_warnings() as messages:
                        info = self._parse(message[:size]).info
                        rebuilt = RSVP.from_data(info)
                    self.assertEqual((messages, rebuilt.data, rebuilt.info), ([], message[:size], info))

    def test_the_generator_builds_the_rfc_bodies(self) -> None:
        """The ``rsvp-message`` cases of 25 and 26 carry the objects RFC 2747 section 4.3 gives them."""
        path = ROOT / 'examples' / 'generators' / 'option_families' / 'rsvp.py'
        spec = importlib.util.spec_from_file_location('tests_rsvp_option_family_2985', path)
        module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
        module.generator = types.SimpleNamespace(Family=lambda *args, **kwargs: None)  # type: ignore[attr-defined]
        spec.loader.exec_module(module)  # type: ignore[union-attr]

        overrides = module._rsvp_message_overrides()  # pylint: disable=protected-access
        for code, message in ((25, CHALLENGE_MESSAGE), (26, RESPONSE_MESSAGE)):
            with self.subTest(code=code):
                (key,) = (key for key in overrides if int(key) == code)
                built = module._rsvp_message_build(key, overrides[key])  # pylint: disable=protected-access
                self.assertEqual(tuple(item.class_num for item in built.info.body),
                                 tuple(item.class_num for item in self._parse(message).info.body))
        self.assertEqual([item['class_num'] for item in overrides[next(iter(overrides))]['body']], [1, 3, 5])


@unittest.skipUnless(HAS_SCAPY, 'Scapy is not installed')
class TheInstalledScapyTests(unittest.TestCase):
    """Scapy 2.8.0 reads their objects as the ``scapy`` row has it, with no log."""

    def setUp(self) -> None:
        logger = logging.getLogger('scapy')
        self.addCleanup(logger.setLevel, logger.level)
        logger.setLevel(logging.ERROR)
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')  # cryptography's deprecations, on Scapy's import
            from scapy import VERSION
            from scapy.contrib import rsvp as contrib  # pylint: disable=unused-import  # noqa: F401

        skip_unless_pinned(self, 'scapy', VERSION)

    def test_scapy_reads_their_objects(self) -> None:
        """``RSVP_Object`` follows ``RSVP`` whatever its ``Class``, and ``RSVP_Data`` keeps each object's octets."""
        from scapy.layers.inet import IP

        cases = (
            (CHALLENGE_MESSAGE, (CHALLENGE,)),
            (RESPONSE_MESSAGE, (INTEGRITY, CHALLENGE)),
            (rsvp(26, CHALLENGE, INTEGRITY), (CHALLENGE, INTEGRITY)),
            (rsvp(25), ()),
        )
        for message, objects in cases:
            with self.subTest(message=message.hex()), assert_no_logs(self, 'scapy', logging.WARNING):
                self.assertEqual(scapy_layers(message), ['RSVP'] + ['RSVP_Object', 'RSVP_Data'] * len(objects))
                packet = IP(ipv4(message))
                self.assertEqual(packet['RSVP'].Class, message[1])
                self.assertEqual([bytes(layer.Data) for layer in packet.iterpayloads()
                                  if type(layer).__name__ == 'RSVP_Data'], [item[4:] for item in objects])


@unittest.skipUnless(HAS_DPKT, 'dpkt not installed')
class TheInstalledDPKTTests(unittest.TestCase):
    """DPKT keeps the payload of IP protocol 46 as octets, as the ``dpkt`` row has it."""

    def test_dpkt_reads_no_rsvp(self) -> None:
        from dpkt.ip import IP
        from dpkt.ip6 import IP6

        for message in (CHALLENGE_MESSAGE, RESPONSE_MESSAGE) + OTHER_BODIES:
            with self.subTest(message=message.hex()):
                self.assertEqual((IP(ipv4(message)).data, IP6(ipv6(message)).data), (message, message))


if __name__ == '__main__':
    unittest.main()
