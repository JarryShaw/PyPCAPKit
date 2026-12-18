# -*- coding: utf-8 -*-
"""The FMIPv4 messages of ICMPv4 type 41, by subtype. C.f. #3787.

RFC 4988 section 5 lays out subtypes 6 to 9, RtSolPr, PrRtAdv, HI and HAck, after the
subtype in the three octets RFC 4065 section 8 reserves, and assigns them to type 41
alone (section 8). Each defines the codes it is sent with, and options of section 6
follow. No engine reads their bodies, so the HI's S flag rule, the options a message
must carry and the option rules of section 6 are as unset under every
``PCAPKIT_MIMIC`` value, while all three read the code silently, and sum the message
as it is where the RFC's checksum takes the Reserved bits as 0.

"""
from __future__ import annotations

import io
import ipaddress
import json
import os
import pathlib
import re
import subprocess  # nosec B404
import sys
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests._support import collect_protocol_warnings, mimic, scale_timeout
from tests.foundation import _roundtrip as wire

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Each value of ``PCAPKIT_MIMIC``, unset first.
VALUES = (None, 'wireshark', 'dpkt', 'scapy')

#: A Link-Layer Address option of the New Access Point, its address and any padding five
#: octets (RFC 4988 section 6.1).
OPTIONS = bytes.fromhex('1401' '01' '0a0b0c0d0e')

#: The options each message must carry at code 0, by subtype (RFC 4988 sections 5.3 to
#: 5.5): of the New Access Point, of it, the NAR and the NAR's IP address, and of the MN
#: and its previous care-of address.
REQUIRED = {
    6: OPTIONS,
    7: OPTIONS + bytes.fromhex('1401' '03' '0a0b0c0d0f' '1501' '03' '00' '0a0000fe'),
    8: bytes.fromhex('1401' '02' '0a0b0c0d0e' '1501' '01' '00' '0a000001'),
    9: b'',
}

#: The octet after the subtype, by subtype: reserved bits set in each, and of the HI's
#: flags S alone, which its checksum keeps (RFC 4988 sections 5.3 to 5.6).
RESERVED = {6: 'a5', 7: '5a', 8: '95', 9: '3c'}

#: The data model of each message, by subtype.
NAMES = {6: 'RtSolPrMessage', 7: 'PrRtAdvMessage', 8: 'HIMessage', 9: 'HAckMessage'}

#: The checkout, whose :mod:`pcapkit` a child interpreter imports.
ROOT = pathlib.Path(__file__).resolve().parents[3]

#: Runs :func:`observe` in a fresh interpreter, on the tree at ``argv[1]``, over the
#: packets ``argv[2]`` lists.
CHILD = ('import json, sys\n'
         'import pcapkit\n'
         'assert pcapkit.__file__.startswith(sys.argv[1]), pcapkit.__file__\n'
         'from tests.protocols.internet.test_icmp_fmipv4_3787_unit import observe\n'
         'print(json.dumps(observe(json.loads(sys.argv[2]))))\n')


def message(subtype: int, fields: str, code: int = 0, options: bytes = b'', kind: int = 41) -> bytes:
    """A message of ICMP type ``kind``, ``code`` and a zero checksum, with the octets after ``subtype``."""
    return bytes([kind, code, 0, 0, subtype]) + bytes.fromhex(fields) + options


def parse(packet: bytes) -> 'Any':
    """``packet`` parsed on its own, as ICMPv4 or ICMPv6 by its type."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

    return (ICMPv4 if packet[0] == 41 else ICMPv6)(io.BytesIO(packet), len(packet))


def construct(layer: 'Any') -> 'Any':
    """A fresh construction from the data model ``layer`` parsed into."""
    return type(layer).from_fields(type=layer.info.type, code=layer.info.code, checksum=layer.info.checksum,
                                   body=layer.info)


def make(subtype: int, body: 'Any', code: int = 0, **fields: 'Any') -> bytes:
    """The octets a type 41 message of ``code``, ``subtype`` and ``body`` is made into."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

    return ICMPv4.from_fields(type=41, code=code, checksum=b'\x00\x00',
                              body={'subtype': subtype, 'body': body, **fields}).data


def checksummed(packet: bytes, *, rfc: bool) -> bytes:
    """``packet`` with its checksum as RFC 4988 sections 5.3 to 5.6 sum it, or over its octets as they are."""
    octets = packet[:2] + b'\x00\x00' + packet[4:]
    if rfc:
        octets = octets[:5] + bytes([octets[5] & (0xC0 if octets[4] == 8 else 0)]) + octets[6:]
    return packet[:2] + wire.checksum(octets).to_bytes(2, 'big') + packet[4:]


def observe(packets: 'list[str]') -> 'list[list[Any]]':
    """Each hex packet parsed as ICMPv4: its checksum status and warnings, its rebuild and a fresh construction."""
    from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
    from pcapkit.utilities.exceptions import ProtocolError
    from pcapkit.utilities.warnings import ChecksumWarning

    results = []  # type: list[list[Any]]
    for packet in map(bytes.fromhex, packets):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            info = ICMPv4(io.BytesIO(packet), len(packet)).info
            messages = [str(item.message) for item in caught if issubclass(item.category, ChecksumWarning)]
            rebuilt = ICMPv4.from_data(info).data.hex()
            try:
                made = ICMPv4.from_fields(type=info.type, code=info.code, body=info).data.hex()
            except ProtocolError as error:
                made = str(error)
        results.append([info.checksum_status.name, messages, rebuilt, made])
    return results


class FMIPv4Tests(unittest.TestCase):
    """The four messages of RFC 4988 section 5."""

    def test_each_message_reads_and_rebuilds(self) -> None:
        from pcapkit.protocols.internet.icmp import data
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        option = (data.FMIPv4LinkLayerAddressOption(type=20, length=1, code=1, lla=OPTIONS[3:]),)
        mn = (data.FMIPv4LinkLayerAddressOption(type=20, length=1, code=2, lla=OPTIONS[3:]),
              data.FMIPv4NewIPv4AddressOption(type=21, length=1, code=1, reserved=0,
                                              address=ipaddress.IPv4Address('10.0.0.1')))
        for case, packet, body in (
                ('RtSolPr', message(6, '00' '1234', options=OPTIONS),
                 data.RtSolPrMessage(reserved=0, id=0x1234, options=option)),
                # Of code 4, which needs no option of the NAR.
                ('PrRtAdv', message(7, '00' '0000', code=4, options=OPTIONS),
                 data.PrRtAdvMessage(reserved=0, id=0, options=option)),
                ('HI', message(8, 'c0' '0007', options=REQUIRED[8]),
                 data.HIMessage(s=True, u=True, reserved=0, id=7, options=mn)),
                # The U flag SHOULD be clear on code 1, which is not warned of.
                ('HI of code 1', message(8, '40' '0007', code=1, options=REQUIRED[8]),
                 data.HIMessage(s=False, u=True, reserved=0, id=7, options=mn)),
                ('HAck', message(9, '00' '0007', code=130, options=OPTIONS),
                 data.HAckMessage(reserved=0, id=7, options=option)),
        ):
            with self.subTest(case=case):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                    rebuilt = ICMPv4.from_data(layer.info)
                    made = construct(layer)
                self.assertEqual((layer.info.body, layer.info.reserved, layer.info.data, messages),
                                 (body, packet[5:8], b'', []))
                self.assertEqual((rebuilt.data.hex(), made.data.hex()), (packet.hex(), packet.hex()))

    def test_each_code_rule_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        for subtype, code, codes in ((6, 1, '0'), (7, 5, '0 to 4'), (8, 2, '0 or 1'),
                                     (9, 5, '0 to 4 or 128 to 130'), (9, 131, '0 to 4 or 128 to 130')):
            packet = message(subtype, '00' '0001', code=code, options=REQUIRED[subtype])
            text = f'ICMPv4: [TypeNo 41] [Subtype {subtype}] invalid code: {code}, not {codes}'
            for value in VALUES:
                with self.subTest(subtype=subtype, code=code, mimic=value), mimic(value):
                    # Wireshark, dpkt and Scapy 2.8.0 read it silently.
                    expected = [text] if value is None else []
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                    self.assertEqual((layer.info.body is None, messages), (False, expected))
                    with collect_protocol_warnings() as messages:
                        rebuilt = ICMPv4.from_data(layer.info)
                    self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), expected))
                    if value is None:
                        with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError,
                                                                                 f'^{re.escape(text)}$'):
                            construct(layer)
                    else:
                        self.assertEqual(construct(layer).data.hex(), packet.hex())

    def test_the_s_flag_on_code_1_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        packet = message(8, '80' '0007', code=1, options=REQUIRED[8])
        text = 'ICMPv4: [TypeNo 41] [Subtype 8] invalid flags: S set on code 1'
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                self.assertEqual((layer.info.body.s, messages), (True, [text]))
                with collect_protocol_warnings() as messages:
                    rebuilt = ICMPv4.from_data(layer.info)
                self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), [text]))
                with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(text)}$'):
                    make(8, {'s': True, 'id': 7}, code=1, data=REQUIRED[8])

    def test_a_message_cut_short_is_kept_as_captured(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        packet = message(6, '00')
        with collect_protocol_warnings() as messages:
            layer = parse(packet)
            rebuilt = ICMPv4.from_data(layer.info)
        self.assertEqual((layer.info.body, layer.info.reserved, layer.info.data, messages), (None, b'\x00', b'', []))
        self.assertEqual(rebuilt.data.hex(), packet.hex())

    def test_each_required_option_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.contextvars import frame_length
        from pcapkit.utilities.exceptions import ProtocolError

        nar, nar_ip, mn, pcoa = REQUIRED[7][8:16], REQUIRED[7][16:], REQUIRED[8][:8], REQUIRED[8][8:]
        for case, subtype, code, options, name in (
                ('a RtSolPr of none', 6, 0, b'', 'New Access Point Link-layer Address'),
                # The MN's address names no access point (RFC 4988 section 6.1).
                ("a RtSolPr of the MN's address", 6, 0, mn, 'New Access Point Link-layer Address'),
                ('a PrRtAdv of code 2 and no access point', 7, 2, b'', 'New Access Point Link-layer Address'),
                ("a PrRtAdv of code 0 and no NAR's address", 7, 0, OPTIONS + nar_ip, "New Router's Link-layer Address"),
                ("a PrRtAdv of code 1 and no NAR's IP address", 7, 1, OPTIONS + nar, "New Router's IP Address"),
                ("an HI of no MN's address", 8, 0, pcoa, 'Link-layer address of MN'),
                ('an HI of no previous care-of address', 8, 1, mn, 'Previous Care-of Address'),
        ):
            packet = message(subtype, '00' '0001', code=code, options=options)
            text = f'ICMPv4: [TypeNo 41] [Subtype {subtype}] missing required option: {name}'
            for value in VALUES:
                with self.subTest(case=case, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                    self.assertEqual(messages, [text])
                    with collect_protocol_warnings() as messages:
                        rebuilt = ICMPv4.from_data(layer.info)
                    self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), [text]))
                    with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(text)}$'):
                        construct(layer)
        # A message the capture cut is not decoded, so not checked: its options may lie past the cut.
        packet = message(6, '00' '0001')
        token = frame_length.set((len(packet), len(packet) + 8))
        try:
            with collect_protocol_warnings() as messages:
                layer = parse(packet)
                rebuilt = ICMPv4.from_data(layer.info)
        finally:
            frame_length.reset(token)
        self.assertEqual((layer.info.body, messages, rebuilt.data.hex()), (None, [], packet.hex()))

    def test_an_option_not_decoded_is_not_the_one_required(self) -> None:
        # The MN's address, and a previous care-of address one unit longer than its fields.
        options = REQUIRED[8][:8] + bytes.fromhex('1502' '01' '00' '0a000001' + '00' * 8)
        packet = message(8, '00' '0001', options=options)
        with collect_protocol_warnings() as messages:
            parse(packet)
        self.assertEqual(messages, [
            'ICMPv4: [TypeNo 41] [FMIPv4 21] invalid option length: 16 octet(s), past the fields of its type',
            'ICMPv4: [TypeNo 41] [Subtype 8] missing required option: Previous Care-of Address',
        ])

    def test_icmpv6_does_not_carry_them(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.utilities.exceptions import ProtocolError

        for subtype in (6, 7, 8, 9):
            # A code none of them defines, which ICMPv6 does not check.
            packet = message(subtype, '80' '0007', code=200, options=OPTIONS, kind=150)
            with self.subTest(subtype=subtype):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                    rebuilt = ICMPv6.from_data(layer.info)
                self.assertEqual((layer.info.body, layer.info.reserved, layer.info.data, messages),
                                 (None, packet[5:8], packet[8:], []))
                self.assertEqual(rebuilt.data.hex(), packet.hex())
                text = (f'ICMPv6: [TypeNo 150] [Subtype {subtype}] Experimental Mobility body not carried by this '
                        'message type by its specification')
                with self.assertRaisesRegex(ProtocolError, f'^{re.escape(text)}$'):
                    ICMPv6.from_fields(type=150, code=0, body={'subtype': subtype, 'body': {}})

    def test_a_construction_from_mappings(self) -> None:
        for case, subtype, body, fields, expected in (
                ('RtSolPr', 6, {'id': 0x1234}, {'data': OPTIONS}, message(6, '00' '1234', options=OPTIONS)),
                ('PrRtAdv', 7, {'id': 2}, {'data': REQUIRED[7]},
                 message(7, '00' '0002', options=REQUIRED[7])),
                ('HI', 8, {'s': True, 'id': 3}, {'data': REQUIRED[8]},
                 message(8, '80' '0003', options=REQUIRED[8])),
                ('HAck', 9, {}, {}, message(9, '00' '0000')),
                # Reserved octets that agree with the body's.
                ('HAck, its reserved octets given', 9, {'id': 4}, {'reserved': b'\x00\x00\x04'},
                 message(9, '00' '0004')),
        ):
            with self.subTest(case=case):
                self.assertEqual(make(subtype, body, **fields).hex(), expected.hex())

    def test_a_construction_refuses_what_it_cannot_make(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        for case, subtype, body, fields, text in (
                ('reserved octets other than the body lays out', 6, {'id': 2}, {'reserved': b'\x00\x00\x01'},
                 '[TypeNo 41] [Subtype 6] invalid reserved octets: 000001, not the 000002 the body lays out'),
                ('reserved octets not three', 6, {}, {'reserved': b'\x00'},
                 "invalid reserved octets: must be 3 octets, not b'\\x00'"),
                ('an identifier past its field', 7, {'id': 0x10000}, {}, 'invalid identifier: 65536'),
                ('reserved bits past their field', 9, {'reserved': 0x100}, {}, 'invalid reserved bits: 256'),
                ('HI reserved bits past their field', 8, {'reserved': 64}, {}, 'invalid reserved bits: 64'),
        ):
            with self.subTest(case=case), self.assertRaisesRegex(ProtocolError, f'^{re.escape(f"ICMPv4: {text}")}$'):
                make(subtype, body, **fields)

    def test_a_registered_pair_reads_and_makes_the_reserved_octets(self) -> None:
        """A pair registered for an FMIPv4 subtype reads the octets after the subtype, and makes them."""
        from pcapkit.const.icmp.mobility_subtype import MobilitySubtype
        from pcapkit.foundation.registry import register_icmp_mobility
        from pcapkit.protocols.internet.icmp.data import MobilityMessage
        from pcapkit.protocols.internet.icmp.protocol import ICMP
        from pcapkit.utilities.warnings import RegistryWarning

        class Body(MobilityMessage):
            octets: bytes

        def reader(data, *, message):  # pylint: disable=unused-argument
            return Body(octets=data), b''

        def maker(code, message=None, /, **kwargs):  # pylint: disable=unused-argument
            return message.octets if message is not None else bytes(kwargs.get('octets', b''))

        before = dict(ICMP.__mobility__)
        try:
            with self.assertWarns(RegistryWarning):
                register_icmp_mobility(MobilitySubtype.RtSolPr_for_IPv4, (reader, maker))
            packet = message(6, '01' '0203', options=b'body')
            with collect_protocol_warnings() as messages:
                layer = parse(packet)
            self.assertEqual((layer.info.body.octets, layer.info.data, messages), (packet[5:], b'', []))
            self.assertEqual(construct(layer).data.hex(), packet.hex())
            made = make(6, {'octets': b'\x01\x02\x03made'})
            self.assertEqual(made.hex(), message(6, '01' '0203', options=b'made').hex())
        finally:
            ICMP.__mobility__.clear()
            ICMP.__mobility__.update(before)


class FMIPv4ChecksumTests(unittest.TestCase):
    """For the checksum, "the Checksum and the Reserved fields are set to 0" (RFC 4988 sections 5.3 to 5.6)."""

    @staticmethod
    def packets() -> 'list[tuple[bool, bytes]]':
        """Each message, its checksum as the RFC sums it and as the octets are."""
        return [(rfc, checksummed(message(subtype, octet + '0001', options=REQUIRED[subtype]), rfc=rfc))
                for subtype, octet in RESERVED.items() for rfc in (True, False)]

    @staticmethod
    def expected(value: 'Optional[str]', packets: 'list[tuple[bool, bytes]]') -> 'list[list[Any]]':
        """What :func:`observe` gives under ``value``, whose sum is the RFC's when unset and as the octets are else."""
        results = []  # type: list[list[Any]]
        for rfc, packet in packets:
            right = checksummed(packet, rfc=value is None)
            warned = [] if right == packet else [
                f'ICMPv4: checksum 0x{packet[2:4].hex()} is wrong; 0x{right[2:4].hex()} expected']
            # A construction setting Reserved bits is refused but under scapy (#3886).
            bits = packet[5] & (0x3F if packet[4] == 8 else 0xFF)
            made = right.hex() if value == 'scapy' else (
                f'ICMPv4: [TypeNo 41] invalid {NAMES[packet[4]]} reserved: reserved bits {bits:#x}, not 0')
            results.append(['VALID' if right == packet else 'INVALID', warned, packet.hex(), made])
        return results

    def test_each_message_under_each_value(self) -> None:
        from pcapkit.utilities import config

        packets = self.packets()
        for rfc, packet in packets:
            self.assertNotEqual(checksummed(packet, rfc=not rfc), packet)
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value), mock.patch.object(config, 'CHECKSUM_VERIFY', True):
                self.assertEqual(observe([packet.hex() for _, packet in packets]), self.expected(value, packets))

    def test_each_value_in_a_fresh_interpreter(self) -> None:
        """As set in the environment, which :mod:`pcapkit.utilities.config` reads once, at import."""
        packets = self.packets()
        for value in VALUES:
            env = {key: item for key, item in os.environ.items() if key != 'PCAPKIT_MIMIC'}
            env.update(PCAPKIT_CHECKSUM_VERIFY='1', PYTHONSAFEPATH='1', PYTHONPATH=str(ROOT))
            if value is not None:
                env['PCAPKIT_MIMIC'] = value
            with self.subTest(mimic=value):
                proc = subprocess.run([sys.executable, '-c', CHILD, str(ROOT),  # nosec B603
                                       json.dumps([packet.hex() for _, packet in packets])],
                                      capture_output=True, text=True, env=env, timeout=scale_timeout(60), check=False)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(json.loads(proc.stdout), self.expected(value, packets))


class FMIPv4OptionTests(unittest.TestCase):
    """The options of RFC 4988 section 6, each read by its type, in an HAck, which needs none."""

    def test_each_option_reads_and_rebuilds(self) -> None:
        from pcapkit.protocols.internet.icmp import data
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4

        # The RFC's example: a 6-octet address of the MN, and a PadN option of 5 zeros (section 6.1).
        padded = bytes.fromhex('0200005e0001' '0105' '0000000000')
        lla = data.FMIPv4LinkLayerAddressOption(type=20, length=1, code=1, lla=OPTIONS[3:])
        for case, options, expected in (
                ('an address and its PadN option', bytes.fromhex('1402' '02') + padded,
                 (data.FMIPv4LinkLayerAddressOption(type=20, length=2, code=2, lla=padded),)),
                # Mobile IPv4's Challenge extension, a type without a row of RFC 4988.
                ('a type of no FMIPv4 option', bytes.fromhex('1301') + bytes(6),
                 (data.UnknownFMIPv4Option(type=19, length=1, data=bytes(6)),)),
                ('two options', OPTIONS + OPTIONS, (lla, lla)),
                ("the NAR's IP address", bytes.fromhex('1501' '03' '00' '0a0000fe'),
                 (data.FMIPv4NewIPv4AddressOption(type=21, length=1, code=3, reserved=0,
                                                  address=ipaddress.IPv4Address('10.0.0.254')),)),
                ("the NAR's prefix length", bytes.fromhex('1601' '00' '18' '00000000'),
                 (data.FMIPv4NewRouterPrefixInformationOption(type=22, length=1, code=0, prefix_length=24,
                                                              reserved=0),)),
        ):
            packet = message(9, '00' '0001', options=options)
            with self.subTest(case=case):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                    rebuilt = ICMPv4.from_data(layer.info)
                    made = construct(layer)
                self.assertEqual((layer.info.body.options, layer.info.data, messages), (expected, b'', []))
                self.assertEqual((rebuilt.data.hex(), made.data.hex()), (packet.hex(), packet.hex()))

    def test_an_option_code_past_7_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        packet = message(9, '00' '0001', options=bytes.fromhex('1401' '08' '0a0b0c0d0e'))
        text = 'ICMPv4: [TypeNo 41] [FMIPv4 20] invalid Option-Code: 8, not 0 to 7'
        for value in VALUES:
            with self.subTest(mimic=value), mimic(value):
                with collect_protocol_warnings() as messages:
                    layer = parse(packet)
                self.assertEqual((layer.info.body.options[0].code, messages), (8, [text]))
                with collect_protocol_warnings() as messages:
                    rebuilt = ICMPv4.from_data(layer.info)
                self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), [text]))
                with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(text)}$'):
                    make(9, {'id': 1, 'options': [{'type': 20, 'code': 8, 'lla': bytes(5)}]})

    def test_each_rule_of_options_21_and_22_under_each_value(self) -> None:
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        prefix = 'ICMPv4: [TypeNo 41] [FMIPv4'
        for case, option, text in (
                ('an address of Option-Code 0', '1501' '00' '00' '0a0000fe',
                 f'{prefix} 21] invalid Option-Code: 0, not 1 to 3'),
                ('an address of Option-Code 4', '1501' '04' '00' '0a0000fe',
                 f'{prefix} 21] invalid Option-Code: 4, not 1 to 3'),
                ('an address, its Reserved field set', '1501' '03' '80' '0a0000fe',
                 f'{prefix} 21] invalid Reserved field: 0x80, not zero'),
                ('a prefix length of Option-Code 1', '1601' '01' '18' '00000000',
                 f'{prefix} 22] invalid Option-Code: 1, not 0'),
                ('a prefix length past 32', '1601' '00' '21' '00000000',
                 f'{prefix} 22] invalid Prefix-Length: 33, not 0 to 32'),
                ('a prefix length, its Reserved field set', '1601' '00' '18' '00000001',
                 f'{prefix} 22] invalid Reserved field: 0x00000001, not zero'),
                # Read as not decoded, so it rebuilds as captured.
                ('an address past its fields', '1502' '03' '00' '0a0000fe' + '00' * 8,
                 f'{prefix} 21] invalid option length: 16 octet(s), past the fields of its type'),
        ):
            packet = message(9, '00' '0001', options=bytes.fromhex(option))
            for value in VALUES:
                with self.subTest(case=case, mimic=value), mimic(value):
                    with collect_protocol_warnings() as messages:
                        layer = parse(packet)
                    self.assertEqual(messages, [text])
                    with collect_protocol_warnings() as messages:
                        rebuilt = ICMPv4.from_data(layer.info)
                    self.assertEqual((rebuilt.data.hex(), messages), (packet.hex(), [text]))
                    with collect_protocol_warnings(), self.assertRaisesRegex(ProtocolError, f'^{re.escape(text)}$'):
                        construct(layer)

    def test_a_malformed_option_is_refused(self) -> None:
        from pcapkit.utilities.contextvars import frame_depth
        from pcapkit.utilities.exceptions import ProtocolError

        prefix = 'ICMPv4: [TypeNo 41] invalid format: FMIPv4 option of'
        # On its own the data ends inside the last two, a cut (#3958), so they are refused inside a frame.
        for case, options, text, depth in (
                ('of no length', bytes.fromhex('1400') + bytes(6),
                 f'{prefix} 0 octet(s), none or past the 8 octet(s) left', 0),
                ('past the message', bytes.fromhex('1402') + bytes(6),
                 f'{prefix} 16 octet(s), none or past the 8 octet(s) left', 1),
                ('a type alone', b'\x14', f'{prefix} 0 octet(s), none or past the 1 octet(s) left', 1),
        ):
            token = frame_depth.set(depth)
            try:
                with self.subTest(case=case), self.assertRaisesRegex(ProtocolError, f'^{re.escape(text)}$'):
                    parse(message(6, '00' '0001', options=options))
            finally:
                frame_depth.reset(token)

    def test_a_construction_pads_the_address(self) -> None:
        """An address short of whole 8-octet units takes a PadN option, of nine octets where one is short."""
        for lla, option in ((b'', '1401' '02' '0103000000'),
                            # The RFC's example (section 6.1).
                            (bytes(6), '1402' '02' '000000000000' '0105' '0000000000'),
                            (bytes(4), '1402' '02' '00000000' '0107' '00000000000000'),
                            (bytes(5), '1401' '02' '0000000000')):
            with self.subTest(length=len(lla)):
                self.assertEqual(make(9, {'options': [{'type': 20, 'code': 2, 'lla': lla}]}).hex(),
                                 message(9, '00' '0000', options=bytes.fromhex(option)).hex())

    def test_a_construction_of_options_21_and_22(self) -> None:
        for case, option, expected in (
                ("the NAR's IP address", {'type': 21, 'code': 3, 'address': '10.0.0.254'}, '1501' '03' '00' '0a0000fe'),
                ('an address by default', {'type': 21}, '1501' '01' '00' '00000000'),
                ("the NAR's prefix length", {'type': 22, 'prefix_length': 24}, '1601' '00' '18' '00000000'),
                ('a prefix length by default', {'type': 22}, '1601' '00' '20' '00000000'),
        ):
            with self.subTest(case=case):
                self.assertEqual(make(9, {'options': [option]}).hex(),
                                 message(9, '00' '0000', options=bytes.fromhex(expected)).hex())

    def test_a_construction_refuses_what_it_cannot_make(self) -> None:
        from pcapkit.utilities.exceptions import FieldValueError, ProtocolError

        with self.assertRaisesRegex(FieldValueError, re.escape('ICMPv4: [FMIPv4 21] address')):
            make(6, {'options': [{'type': 21, 'address': '::1'}]})
        for case, options, text in (
                ('a Reserved field past its octet', [{'type': 21, 'reserved': 0x100}], 'invalid Reserved field: 256'),
                ('a prefix length past its octet', [{'type': 22, 'prefix_length': 0x100}],
                 'invalid Prefix-Length: 256'),
                ('an option with no type', [{'code': 1}], 'FMIPv4 option has no type'),
                ('an option', [5], 'invalid FMIPv4 option: 5'),
                ('option data not whole units', [{'type': 19, 'data': b'\x01'}],
                 '[FMIPv4 19] invalid option data: 1 octet(s), not a whole number of 8-octet units with the type and '
                 'the length'),
        ):
            with self.subTest(case=case), self.assertRaisesRegex(ProtocolError, f'^{re.escape(f"ICMPv4: {text}")}$'):
                make(6, {'options': options})


if __name__ == '__main__':
    unittest.main()
