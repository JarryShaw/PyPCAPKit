# -*- coding: utf-8 -*-
"""GitHub issue #3783: a BAP Response whose Length leaves out its Response Code.

A Response datagram's Response Code follows its Length field, and the octets past the
Length are padding (RFC 2125 section 5.5), so none is read as the Response Code. A
Response of Length 0 to 4 is refused under every ``PCAPKIT_MIMIC`` value, reporting its
refusal alone (#3945 item 1 option (a), #3954), and kept as ``Raw`` quietly behind
Ethernet. One of Length 5 parses and round-trips byte-exactly. As ``PCAPKIT_MIMIC`` is
read at import, each value is set before a fresh interpreter starts.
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

from tests._support import VALUES, collect_warnings, scale_timeout

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

ROOT = pathlib.Path(__file__).resolve().parents[3]

#: BAP's Response datagrams by Type (RFC 2125 section 5.5).
RESPONSES = {2: 'Call_Response', 4: 'Callback_Response', 6: 'Link_Drop_Query_Response', 8: 'Call_Status_Response'}
#: A Call-Request, which has no Response Code, for the Length check alone.
CALL_REQUEST = 1
#: Octets past the Length, which the frame keeps as ``Raw``.
PADDING = bytes.fromhex('01aabbcc')

#: What each child runs, given this tree's root as its argument and the cases as JSON on
#: its standard input: a cold ``import pcapkit`` from this tree, then each case.
CHILD = r'''
import json
import logging
import sys
import warnings

import pcapkit

assert pcapkit.__file__.startswith(sys.argv[1]), pcapkit.__file__

from pcapkit.const.ppp.bap_response_code import BAPResponseCode
from pcapkit.const.ppp.bap_type import BAPType
from pcapkit.protocols.link.ethernet.protocol import Ethernet
from pcapkit.protocols.link.ppp.protocol import PPP
from pcapkit.utilities import config
from pcapkit.utilities.exceptions import ProtocolError

cases = json.load(sys.stdin)
assert config.MIMIC == cases['mimic'], config.MIMIC

logged = []
handler = logging.Handler(logging.DEBUG)
handler.emit = lambda record: logged.append(record.getMessage())
logging.getLogger('pcapkit').addHandler(handler)
logging.getLogger('pcapkit').setLevel(logging.DEBUG)


def report(call):
    del logged[:]
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        try:
            value, refused = call(), None
        except ProtocolError as error:
            value, refused = None, str(error)
    return value, {'refused': refused, 'logged': list(logged),
                   'warned': [[item.category.__name__, str(item.message)] for item in caught]}


out = {'parse': {}, 'ethernet': {}, 'make': []}
for frame in cases['parse']:
    data = bytes.fromhex(frame)
    ppp, result = report(lambda: PPP(data, len(data)))
    if ppp is not None:
        packet = ppp.info.control_packet
        rebuilt, rebuild = report(lambda: PPP.from_data(ppp.info).data.hex())
        result.update(response_code=None if packet.response_code is None else int(packet.response_code),
                      options=len(packet.options), payload=ppp.payload.data.hex(),
                      rebuilt=rebuilt, rebuild=rebuild)
    out['parse'][frame] = result
for frame in cases['ethernet']:
    data = bytes(12) + b'\x88\x0b' + bytes.fromhex(frame)
    ethernet, result = report(lambda: Ethernet(data, len(data)))
    result.update(payload=type(ethernet.payload).__name__, data=ethernet.payload.data.hex())
    out['ethernet'][frame] = result
for case in cases['make']:
    fields = dict(case['fields'])
    if case['enum']:
        fields['type'] = BAPType(fields['type'])
        fields['response_code'] = BAPResponseCode(fields['response_code'])
    made, result = report(lambda: PPP.from_fields(protocol=0xC02D, control_packet=fields).data.hex())
    result['made'] = made
    out['make'].append(result)
print(json.dumps(out))
'''


def _frame(type_: int, length: int, tail: bytes = b'') -> bytes:
    """A BAP datagram of Type ``type_`` and Length ``length`` in HDLC-like framing, then ``tail``."""
    return b'\xff\x03\xc0\x2d' + struct.pack('!BBH', type_, 7, length) + tail


#: A Response of Length 5, Request-Nak, by Type.
FULL = {type_: _frame(type_, 5, b'\x01') for type_ in RESPONSES}

#: The cases each child runs, as hexadecimal octets, and the fields to construct from.
CASES = {
    'parse': [_frame(type_, length, tail).hex() for type_ in (CALL_REQUEST, *RESPONSES)
              for length in range(5) for tail in (b'', PADDING)]
             + [(FULL[type_] + tail).hex() for type_ in RESPONSES for tail in (b'', PADDING)],
    'ethernet': [_frame(type_, length, PADDING).hex() for type_ in RESPONSES for length in range(5)],
    'make': [{'fields': {'type': type_, 'identifier': 7, 'response_code': 1}, 'enum': enum}
             for type_ in RESPONSES for enum in (False, True)],
}


@functools.lru_cache(maxsize=None)
def outcome(value: 'Optional[str]') -> 'dict[str, Any]':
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


class TestBAPResponseShortOfItsResponseCode(unittest.TestCase):
    """Each Response Type, in a fresh interpreter per ``PCAPKIT_MIMIC`` value."""

    def test_refused_alone_where_a_call_request_warns(self) -> None:
        """At Lengths 0 to 4, the refusal alone, where a Call-Request is kept with the Length check's warning.

        Under unset, ``dpkt`` and ``scapy``, a Length below 4 warns. A refused Response
        drops the warnings it held (#3945 item 1 option (a), #3954).

        """
        for value in VALUES:
            parsed = outcome(value)['parse']
            for length in range(5):
                for tail in (b'', PADDING):
                    request = parsed[_frame(CALL_REQUEST, length, tail).hex()]
                    message = [['ProtocolWarning', f'PPP: invalid control packet length: {length}']]
                    with self.subTest(mimic=value, type='Call_Request', length=length, tail=tail.hex()):
                        self.assertIsNone(request['refused'])
                        self.assertIn(request['warned'], (message, []) if length < 4 else ([],))
                        if value != 'wireshark':
                            self.assertEqual(request['warned'], message if length < 4 else [])
                    for type_, name in RESPONSES.items():
                        response = parsed[_frame(type_, length, tail).hex()]
                        with self.subTest(mimic=value, type=name, length=length, tail=tail.hex()):
                            self.assertEqual(response['refused'],
                                             f'PPP: BAP {name} of {length} octet(s) has no Response Code')
                            self.assertEqual(response['warned'], [])

    def test_raw_quietly_behind_ethernet(self) -> None:
        for value in VALUES:
            framed = outcome(value)['ethernet']
            for type_, name in RESPONSES.items():
                for length in range(5):
                    frame = _frame(type_, length, PADDING)
                    with self.subTest(mimic=value, type=name, length=length):
                        result = framed[frame.hex()]
                        self.assertEqual((result['payload'], result['data'], result['refused']),
                                         ('Raw', frame.hex(), None))
                        self.assertEqual((result['warned'], result['logged']), ([], []))

    def test_length_5_round_trips(self) -> None:
        """It parses with its Response Code, and parse, rebuild and construction give its octets."""
        for value in VALUES:
            result = outcome(value)
            for type_, name in RESPONSES.items():
                for tail in (b'', PADDING):
                    with self.subTest(mimic=value, type=name, tail=tail.hex()):
                        parsed = result['parse'][(FULL[type_] + tail).hex()]
                        self.assertEqual((parsed['refused'], parsed['warned']), (None, []))
                        self.assertEqual((parsed['response_code'], parsed['options'], parsed['payload']),
                                         (1, 0, tail.hex()))
                        self.assertEqual(parsed['rebuilt'], (FULL[type_] + tail).hex())
                        self.assertEqual((parsed['rebuild']['refused'], parsed['rebuild']['warned']), (None, []))
            for case, made in zip(CASES['make'], result['make']):
                with self.subTest(mimic=value, type=case['fields']['type'], enum=case['enum']):
                    self.assertEqual((made['made'], made['refused'], made['warned']),
                                     (FULL[case['fields']['type']].hex(), None, []))


class TestBAPResponseCut(unittest.TestCase):
    """A Response of Length 5 a capture cuts, on its own."""

    def test_reads_a_response_code_only_where_its_length_holds_one(self) -> None:
        """No warning, and the octets as captured on a rebuild, wherever the cut falls."""
        from pcapkit.protocols.link.ppp.protocol import PPP

        for type_, name in RESPONSES.items():
            for size in range(5, len(FULL[type_])):
                cut = FULL[type_][:size]
                with self.subTest(type=name, size=size):
                    with collect_warnings() as caught:
                        ppp = PPP(cut, len(cut))
                        rebuilt = PPP.from_data(ppp.info)
                    self.assertEqual(caught, [])
                    packet = ppp.info.control_packet
                    self.assertEqual(packet.response_code is not None, packet.length >= 5)
                    self.assertEqual((rebuilt.data, rebuilt.info), (cut, ppp.info))


if __name__ == '__main__':
    unittest.main()
