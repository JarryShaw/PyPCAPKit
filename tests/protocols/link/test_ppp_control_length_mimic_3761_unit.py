# -*- coding: utf-8 -*-
"""GitHub issue #3761: PPP's control-packet Length check under each ``PCAPKIT_MIMIC`` value.

A control packet's Length below its fixed fields (#3235) follows the engine named, as
the Mimic Mode rows of the PPP page have it. Where that engine reads such a Length
silently, a parse reads on and a rebuild gives the octets back, neither warning, and a
construction builds it. Anywhere else it is as unset: a parse and a rebuild warn, and a
construction is refused. A BAP Response short of its Response Code, and a VSNCP
packet short of its OUI, are refused under every value, the VSNCP packet with no
``packet length < 0``, which a fresh interpreter per value checks, as
``PCAPKIT_MIMIC`` is read at import. Under ``wireshark``, no field Wireshark reads
from the octets past the Length is read, as those octets are padding (RFC 1661
section 5), kept as ``Raw``.
Every octet string is built here.

"""
from __future__ import annotations

import functools
import json
import os
import pathlib
import struct
import subprocess  # nosec: B404
import sys
import unittest
from typing import TYPE_CHECKING

from tests._support import VALUES, collect_protocol_warnings, mimic, scale_timeout

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[3]

#: The control protocols each engine reads silently with a Length below 4, as the PPP
#: page's Mimic Mode rows have them: those Wireshark 5.0.0's ``dissect_cp``,
#: ``dissect_bap``, ``dissect_pap`` and ``dissect_vsncp`` read, and those Scapy 2.8.0
#: binds to ``PPP``.
SILENT = {
    'wireshark': {0x8021, 0x8023, 0x8031, 0x8057, 0x8059, 0x805B, 0x80FD, 0x8281, 0xC021, 0xC023, 0xC029,
                  0xC02B, 0xC02D},
    'scapy': {0x8021, 0x8053, 0xC021, 0xC023, 0xC223},
}

#: A Code 1 packet, or BAP's Call-Request, which has no Response Code, of Length 2.
PACKET = bytes.fromhex('01070002')
#: Octets after the control packet, which the frame keeps as ``Raw``.
TAIL = b'\xaa\xbb\xcc\xdd'
#: What a parse, a rebuild or a construction of :data:`PACKET` reports, as unset.
MESSAGE = 'PPP: invalid control packet length: 2'

#: BAP's Response datagrams by Type, each opening its data with a Response Code
#: (RFC 2125 section 5.5), which ``dissect_bap`` reads past a Length that leaves it out.
RESPONSES = {2: 'Call_Response', 4: 'Callback_Response', 6: 'Link_Drop_Query_Response', 8: 'Call_Status_Response'}

#: The Codes whose fields ``dissect_cp`` reads past a Length that leaves them out:
#: Vendor-Specific's Magic-Number, OUI and Kind, Protocol-Reject's Rejected-Protocol, the
#: Magic-Number of Echo-Request, Echo-Reply, Discard-Request, Identification and
#: Time-Remaining, and the last one's Seconds-Remaining.
CP_CODES = (0, 8, 9, 10, 11, 12, 13)
#: PAP's Authenticate-Request, -Ack and -Nak, whose fields ``dissect_pap`` reads after
#: the Length field, whatever the Length.
PAP_CODES = (1, 2, 3)
#: Octets past the Length, where Wireshark reads those fields.
PADDING = bytes.fromhex('1122334455667788')
#: VSNCP, whose packet opens its data with an OUI (RFC 3772 section 2.1), which
#: ``dissect_vsncp`` reads past a Length that leaves it out.
VSNCP = 0x805B
#: The Codes and Lengths of the VSNCP packets short of their OUI.
SHORT_OUI = [(code, length) for code in (1, 5) for length in range(7)]
#: The octets past such a Length: an OUI alone, and an OUI with more.
TAILS = (b'\x11\x22\x33', PADDING)

#: What each child runs, given this tree's root as its argument and the cases as JSON on
#: its standard input: a cold ``import pcapkit`` from this tree, then a parse of each frame
#: and a construction from each set of fields, reporting the refusal and every warning, of
#: any category.
CHILD = r'''
import json
import sys
import warnings

import pcapkit

assert pcapkit.__file__.startswith(sys.argv[1]), pcapkit.__file__

from pcapkit.protocols.link.ppp.protocol import PPP
from pcapkit.utilities import config
from pcapkit.utilities.exceptions import ProtocolError

cases = json.load(sys.stdin)
assert config.MIMIC == cases['mimic'], config.MIMIC


def report(call):
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        try:
            call()
            refused = None
        except ProtocolError as error:
            refused = str(error)
    return {'refused': refused, 'warned': [[item.category.__name__, str(item.message)] for item in caught]}


out = {'parse': {}, 'make': []}
for frame in cases['parse']:
    data = bytes.fromhex(frame)
    out['parse'][frame] = report(lambda: PPP(data, len(data)))
for fields in cases['make']:
    out['make'].append(report(lambda: PPP.from_fields(protocol=0x805B, control_packet=fields)))
print(json.dumps(out))
'''


def _vsncp(code: int, length: int, tail: bytes) -> bytes:
    """A VSNCP packet of Code ``code`` and Length ``length`` in HDLC-like framing, then ``tail``."""
    return b'\xff\x03\x80\x5b' + struct.pack('!BBH', code, 7, length) + tail


#: The cases each child runs: each of :data:`SHORT_OUI` as hexadecimal octets, before each
#: of :data:`TAILS`, and its fields, with an OUI.
CASES = {
    'parse': [_vsncp(code, length, tail).hex() for code, length in SHORT_OUI for tail in TAILS],
    'make': [{'code': code, 'identifier': 7, 'length': length, 'oui': 0x112233} for code, length in SHORT_OUI],
}


@functools.lru_cache(maxsize=None)
def _outcome(value: 'Optional[str]') -> 'dict[str, Any]':
    """What :data:`CHILD` reports of :data:`CASES` in a fresh interpreter whose ``PCAPKIT_MIMIC`` is ``value``."""
    environ = {key: item for key, item in os.environ.items() if not key.startswith('PCAPKIT_')}
    environ.pop('PYTHONSAFEPATH', None)
    if value is not None:
        environ['PCAPKIT_MIMIC'] = value
    environ['PYTHONPATH'] = os.pathsep.join(filter(None, [str(ROOT), environ.get('PYTHONPATH')]))
    result = subprocess.run([sys.executable, '-c', CHILD, str(ROOT)], cwd=str(ROOT), env=environ,  # nosec: B603
                            input=json.dumps({'mimic': value, **CASES}), capture_output=True, text=True,
                            timeout=scale_timeout(120), check=False)
    if result.returncode != 0:
        raise AssertionError(f'child under PCAPKIT_MIMIC={value!r} exited {result.returncode}:\n{result.stderr}')
    return json.loads(result.stdout.splitlines()[-1])


def _protocols() -> 'list[int]':
    """The protocol numbers whose control packet layout has a Length field."""
    from pcapkit.protocols.link.ppp.schema import ControlPacket

    return sorted(int(number) for number, layout in ControlPacket.registry.items() if layout.__fixed__ is None)


class TestPPPControlLengthMimic(unittest.TestCase):
    """A Length of 2 on each control protocol with a Length field, under each value."""

    def test_every_silent_protocol_has_a_length(self) -> None:
        protocols = set(_protocols())
        for engine, silent in SILENT.items():
            with self.subTest(engine=engine):
                self.assertLessEqual(silent, protocols)

    def test_each_value(self) -> None:
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError

        for protocol in sorted(set(_protocols()) - {VSNCP}):
            frame = b'\xff\x03' + struct.pack('!H', protocol) + PACKET
            fields = {'protocol': protocol,
                      'control_packet': {'type' if protocol == 0xC02D else 'code': 1, 'identifier': 7, 'length': 2}}
            for value in VALUES:
                silent = protocol in SILENT.get(value or '', set())
                expected = [] if silent else [MESSAGE]
                with self.subTest(protocol=hex(protocol), mimic=value), mimic(value):
                    with collect_protocol_warnings() as parsed:
                        ppp = PPP(frame + TAIL, len(frame) + len(TAIL))
                    self.assertEqual(parsed, expected)
                    self.assertEqual((ppp.info.control_packet.length, ppp.payload.data), (2, TAIL))

                    with collect_protocol_warnings() as rebuilt:
                        self.assertEqual(PPP.from_data(ppp.info).data, ppp.data)
                    self.assertEqual(rebuilt, expected)

                    if silent:
                        with collect_protocol_warnings() as made:
                            self.assertEqual(PPP.from_fields(**fields).data, frame)
                        self.assertEqual(made, [])
                    else:
                        with self.assertRaisesRegex(ProtocolError, f'^{MESSAGE}$'):
                            PPP.from_fields(**fields)

    def test_bap_response_short_of_its_response_code(self) -> None:
        """A BAP Response of Length 2 to 4 is refused under every value, on a parse and a construction.

        The parse first warns of a Length below 4, as for any packet, but not under
        ``wireshark``. The octet past the Length, which ``dissect_bap`` reads as the
        Response Code, is not read.

        """
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.utilities.exceptions import ProtocolError

        for type_, name in RESPONSES.items():
            for length in (2, 3, 4):
                frame = b'\xff\x03\xc0\x2d' + struct.pack('!BBH', type_, 7, length) + b'\x00'
                fields = {'protocol': 0xC02D, 'control_packet': {'type': type_, 'identifier': 7, 'length': length}}
                for value in VALUES:
                    warned = length < 4 and 0xC02D not in SILENT.get(value or '', set())
                    with self.subTest(type=name, length=length, mimic=value), mimic(value):
                        with collect_protocol_warnings() as parsed:
                            with self.assertRaisesRegex(
                                    ProtocolError, rf'^PPP: BAP {name} of {length} octet\(s\) has no Response Code$'):
                                PPP(frame, len(frame))
                        self.assertEqual(parsed, [f'PPP: invalid control packet length: {length}'] if warned else [])

                        with collect_protocol_warnings() as made:
                            with self.assertRaisesRegex(
                                    ProtocolError, rf'^PPP: control packet length {length} is not the 5 octet\(s\) '
                                    'of its fields$'):
                                PPP.from_fields(**fields)
                        self.assertEqual(made, [])

    def test_vsncp_short_of_its_oui(self) -> None:
        """A VSNCP packet of Length 0 to 6 is refused under every value, on a parse and a construction.

        Each value runs in a fresh interpreter. The parse warns of a Length below 4
        alone, as for any packet, but not under ``wireshark``: the octets past the
        Length, which ``dissect_vsncp`` reads as the OUI, are not read, so nothing warns
        ``packet length < 0``. The construction warns of nothing.

        """
        for value in VALUES:
            out = _outcome(value)
            for (code, length), made in zip(SHORT_OUI, out['make']):
                warned = length < 4 and VSNCP not in SILENT.get(value or '', set())
                for tail in TAILS:
                    parsed = out['parse'][_vsncp(code, length, tail).hex()]
                    with self.subTest(code=code, length=length, tail=tail.hex(), mimic=value):
                        self.assertEqual([item for item in parsed['warned'] if item[0] == 'SchemaWarning'], [])
                        self.assertEqual(parsed, {
                            'refused': f'PPP: VSNCP packet of {length} octet(s) has no OUI',
                            'warned': [['ProtocolWarning', f'PPP: invalid control packet length: {length}']]
                                      if warned else [],
                        })
                with self.subTest(code=code, length=length, mimic=value, made=True):
                    self.assertEqual(made, {
                        'refused': f'PPP: control packet length {length} is not the 7 octet(s) of its fields',
                        'warned': [],
                    })

    def test_wireshark_reads_no_field_past_the_length(self) -> None:
        """Under ``wireshark``, a packet of Length 2 or 4 reads none of the fields Wireshark reads past it.

        It has empty data and no other field, the octets past it stay ``Raw``, and it
        rebuilds byte-exactly, with no warning. That covers each protocol ``dissect_cp``
        reads, those Wireshark reads silently but PAP, BAP and VSNCP, at
        :data:`CP_CODES`, and PAP at :data:`PAP_CODES`. A BAP Response and a VSNCP
        packet are refused instead, as above.

        """
        from pcapkit.protocols.link.ppp.protocol import PPP

        cases = [(protocol, code) for protocol in sorted(SILENT['wireshark'] - {0xC023, 0xC02D, VSNCP})
                 for code in CP_CODES] + [(0xC023, code) for code in PAP_CODES]
        for protocol, code in cases:
            for length in (2, 4):
                frame = b'\xff\x03' + struct.pack('!HBBH', protocol, code, 7, length) + PADDING
                with self.subTest(protocol=hex(protocol), code=code, length=length), mimic('wireshark'):
                    with collect_protocol_warnings() as caught:
                        ppp = PPP(frame, len(frame))
                        rebuilt = PPP.from_data(ppp.info).data
                    self.assertEqual(caught, [])
                    packet = ppp.info.control_packet
                    self.assertLessEqual(set(packet), {'code', 'identifier', 'length', 'options', 'data'})
                    self.assertEqual((packet.length, packet.data, getattr(packet, 'options', None)),
                                     (length, b'', None))
                    self.assertEqual((ppp.payload.data, rebuilt), (PADDING, frame))


if __name__ == '__main__':
    unittest.main()
