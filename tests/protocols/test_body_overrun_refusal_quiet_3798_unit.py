# -*- coding: utf-8 -*-
"""GitHub issue #3798: a record or message body running past its frame is refused quietly.

Parsed on its own, a DTLS record, a Mobility Header message or an HTTP/2 frame whose body
ran past the octets its frame leaves it warned ``SchemaWarning: packet length < 0`` from
the body's :meth:`Schema.unpack <pcapkit.protocols.schema.Schema.unpack>` before the layer
refused it with a :exc:`~pcapkit.utilities.exceptions.ProtocolError`. A handled refusal is
its own signal (#2588): on its own a DTLS record ends with the data, as a header does
(#2880), and an MH message or HTTP/2 frame payload its layer refuses takes the warnings of
its read with it, as an option does (#3791). The refusals are unchanged.

A message that is kept still warns, as a field running past its length does (#2749).

Each site is parsed in a fresh interpreter per ``PCAPKIT_MIMIC`` value, since the value
is read at import; the rest import :mod:`pcapkit` inside each test.

"""

import json
import os
import pathlib
import subprocess
import sys
import textwrap
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import VALUES, scale_timeout

if TYPE_CHECKING:
    from typing import Any, Optional

#: Test tier (#1958): exercises the warning machinery, which free-threaded builds make
#: context-aware.
__tier__ = 'ALL'

ROOT = pathlib.Path(__file__).resolve().parents[2]

#: What an overrun warns before the fix.
NEGATIVE = 'packet length < 0'

#: A field's refusal of the negative length its frame's Length leaves it.
FIELD = "Field {field} resolved to a negative length; template='{length}s'"
#: DTLS 1.3's refusal of a record of ``size`` octets past the data.
RECORD = 'DTLS 1.3: invalid format: record of {size} octets runs past the end of the buffer'

#: A Home Agent Switch message (RFC 5142) counting 3 addresses in the 32 octets its
#: Header Len of 4 leaves them.
HAS = '3b040c00' '0000' '0300' + ('20010db8' + '00' * 11 + '01') + ('20010db8' + '00' * 11 + '02')

#: Each layer parsed on its own that warned before refusing a body running past its
#: frame: its module, its class, its octets, the connection ID length a DTLS record is
#: read with, and the refusal.
REFUSED = {
    'DTLS 1.3 record past the data': ('application.dtls', 'DTLS', '2c333e023109f293b2b1d2be', None,
                                      RECORD.format(size=566)),
    'DTLS 1.3 record cut in its sequence number': ('application.dtls', 'DTLS', '2c33', None, RECORD.format(size=5)),
    'DTLS 1.3 record cut in its Length': ('application.dtls', 'DTLS', '2c333e', None, RECORD.format(size=5)),
    'DTLS 1.3 record with a connection ID, past the data': (
        'application.dtls', 'DTLS', '3c' '07' '0001' '0100' 'aabb', 1, RECORD.format(size=262)),
    'DTLS 1.2 tls12_cid record past the data': (
        'application.dtls', 'DTLS', '19' 'fefd' '0001' '000000000001' '02' '0100' 'aabb', 1,
        'DTLS 1.2: invalid format: record length 256 runs past the end of the buffer'),
    'MH Home Agent Switch counting past the data': ('internet.mh', 'MH', '75120c7afb3193520a71abd0', None,
                                                    'MH: [Type 12] invalid format'),
    'MH Home Agent Switch counting past its Header Len': ('internet.mh', 'MH', HAS, None,
                                                          'MH: [Type 12] invalid header length: 4'),
    'MH Home Test Init of Header Len 0': ('internet.mh', 'MH', '3b000100' '0000' + '00' * 10, None,
                                          'MH: [Type 1] invalid header length: 0'),
    'HTTP/2 RST_STREAM past the data': ('application.httpv2', 'HTTPv2', '50894f03fb680464df0f664c', None,
                                        'HTTP/2: [Type 3] invalid format'),
    'HTTP/2 GOAWAY past the data': ('application.httpv2', 'HTTPv2', '000010' '07' '00' '00000000' '00000001',
                                    None, FIELD.format(field='debug', length=-4)),
    'HTTP/2 GOAWAY of Length 4': ('application.httpv2', 'HTTPv2', '000004' '07' '00' '00000000' '00000000', None,
                                  FIELD.format(field='debug', length=-4)),
    'HTTP/2 PUSH_PROMISE of Length 0': ('application.httpv2', 'HTTPv2', '000000' '05' '00' '00000001', None,
                                        FIELD.format(field='fragment', length=-4)),
    'HTTP/2 HEADERS of Length 2, PRIORITY set': (
        'application.httpv2', 'HTTPv2', '000002' '01' '20' '00000001' '0000', None,
        FIELD.format(field='fragment', length=-3)),
    'HTTP/2 DATA of Length 0, PADDED set': ('application.httpv2', 'HTTPv2', '000000' '00' '08' '00000001', None,
                                            FIELD.format(field='data', length=-1)),
}

#: Each layer parsed on its own that keeps a body running past its frame: its module,
#: its class, its octets, the connection ID length, the refusal if any, and the
#: ``SchemaWarning`` messages.
KEPT = {
    # The data ends inside a message whose fields run past its Header Len, which MH keeps (#2669).
    'MH Home Test Init of Header Len 0, cut': ('internet.mh', 'MH', '3b0001000000', None, None,
                                               [f'{NEGATIVE}: -8']),
}

CHILD = '''
import importlib, json, sys, warnings
import pcapkit
assert pcapkit.__file__.startswith({root!r}), pcapkit.__file__
from pcapkit.protocols.application.dtls.protocol import DTLSContext
from pcapkit.utilities import config
from pcapkit.utilities.warnings import SchemaWarning
results = {{}}
for label, (path, name, octets, cid) in json.loads(sys.argv[1]).items():
    cls = getattr(importlib.import_module('pcapkit.protocols.' + path), name)
    data = bytes.fromhex(octets)
    keywords = {{}} if cid is None else {{'context': DTLSContext(cid_length=cid)}}
    record = rebuilt = None
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter('always')
        try:
            layer = cls(data, len(data), **keywords)
            error = None
        except Exception as exc:
            error = str(exc)
    if error is None:
        record = layer.info.get('__short_read__')
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            rebuilt = [cls.from_data(layer.info).data == data, cls.from_data(layer.info.to_dict()).data == data]
    results[label] = [error, [str(item.message) for item in caught if issubclass(item.category, SchemaWarning)],
                      record, rebuilt]
print(json.dumps({{'mimic': config.MIMIC, 'results': results}}))
'''


def parse_under(value: 'Optional[str]', sites: 'dict[str, tuple[str, str, str, Optional[int]]]') -> 'dict[str, Any]':
    """Parse each of ``sites`` on its own in a fresh interpreter under ``PCAPKIT_MIMIC`` ``value``.

    Each result is the refusal, the ``SchemaWarning`` messages, and of a layer kept, its
    short read and whether it rebuilds as captured from its ``info`` and from a mapping.

    """
    environ = dict(os.environ)
    environ.pop('PYTHONSAFEPATH', None)
    environ.pop('PCAPKIT_MIMIC', None)
    if value is not None:
        environ['PCAPKIT_MIMIC'] = value
    environ['PYTHONPATH'] = os.pathsep.join(
        [str(ROOT), environ['PYTHONPATH']] if environ.get('PYTHONPATH') else [str(ROOT)])
    result = subprocess.run([sys.executable, '-c', textwrap.dedent(CHILD.format(root=str(ROOT))),  # nosec: B603
                             json.dumps(sites)], cwd=str(ROOT), env=environ, capture_output=True, text=True,
                            timeout=scale_timeout(300), check=False)
    if result.returncode != 0:
        raise AssertionError(f'child exited {result.returncode}:\n{result.stderr}')
    return json.loads(result.stdout.splitlines()[-1])


def parse(path: 'str', name: 'str', octets: 'str', cid: 'Optional[int]' = None,
          action: 'str' = 'always') -> 'tuple[Optional[str], list[str]]':
    """Parse ``octets`` on its own as ``name`` of ``path``, with its refusal and ``SchemaWarning`` messages."""
    import importlib

    from pcapkit.protocols.application.dtls.protocol import DTLSContext
    from pcapkit.utilities.exceptions import ProtocolError
    from pcapkit.utilities.warnings import SchemaWarning

    cls = getattr(importlib.import_module('pcapkit.protocols.' + path), name)
    data = bytes.fromhex(octets)
    keywords = {} if cid is None else {'context': DTLSContext(cid_length=cid)}
    error = None
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter(action)
        try:
            cls(data, len(data), **keywords)
        except ProtocolError as exc:
            error = str(exc)
    return error, [str(item.message) for item in caught if issubclass(item.category, SchemaWarning)]


class MimicProcessTests(unittest.TestCase):
    """Each site, parsed on its own under every ``PCAPKIT_MIMIC`` value."""

    @classmethod
    def setUpClass(cls) -> None:
        sites = {label: site[:4] for table in (REFUSED, KEPT) for label, site in table.items()}
        cls.runs = {value: parse_under(value, sites) for value in VALUES}

    def test_a_body_refused_warns_nothing(self) -> None:
        for value, run in self.runs.items():
            self.assertEqual(run['mimic'], value)
            for label, (*_, refusal) in REFUSED.items():
                with self.subTest(site=label, mimic=value):
                    self.assertEqual(run['results'][label][:2], [refusal, []])

    def test_a_body_kept_still_warns(self) -> None:
        for value, run in self.runs.items():
            self.assertEqual(run['mimic'], value)
            for label, (*_, refusal, warned) in KEPT.items():
                with self.subTest(site=label, mimic=value):
                    self.assertEqual(run['results'][label], [refusal, warned, ['data', 0], [True, True]])


class InProcessTests(unittest.TestCase):
    """The issue's sites here, and under a filter turning warnings into errors."""

    def test_the_issue_sites_warn_nothing(self) -> None:
        for label in ('DTLS 1.3 record past the data', 'MH Home Agent Switch counting past the data',
                      'HTTP/2 RST_STREAM past the data'):
            path, name, octets, cid, refusal = REFUSED[label]
            with self.subTest(site=label):
                self.assertEqual(parse(path, name, octets, cid), (refusal, []))

    def test_an_error_filter_raises_the_refusal(self) -> None:
        for label in ('DTLS 1.2 tls12_cid record past the data', 'MH Home Agent Switch counting past its Header Len',
                      'HTTP/2 GOAWAY of Length 4'):
            path, name, octets, cid, refusal = REFUSED[label]
            with self.subTest(site=label):
                self.assertEqual(parse(path, name, octets, cid, 'error'), (refusal, []))

    def test_a_body_refused_behind_a_frame_is_raw(self) -> None:
        """Behind IPv6 and TCP, a body its layer refuses is ``Raw`` with the refusal, and nothing warns."""
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.transport.tcp.protocol import TCP

        message = bytes.fromhex(REFUSED['MH Home Test Init of Header Len 0'][2])
        datagram = (bytes.fromhex('60000000') + len(message).to_bytes(2, 'big') + bytes([135, 64])
                    + bytes(15) + b'\x01' + bytes(15) + b'\x02' + message)
        segment = (bytes.fromhex('c350005000000001000000015010ffff00000000')
                   + bytes.fromhex(REFUSED['HTTP/2 GOAWAY of Length 4'][2]))
        for label, cls, data in (('MH Home Test Init of Header Len 0', IPv6, datagram),
                                 ('HTTP/2 GOAWAY of Length 4', TCP, segment)):
            with self.subTest(site=label):
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    parsed = cls(data, len(data))
                self.assertIs(type(parsed.payload), Raw)  # type: ignore[attr-defined]
                self.assertEqual(parsed.payload.info.error, REFUSED[label][4])  # type: ignore[attr-defined]
                self.assertEqual([str(item.message) for item in caught], [])


if __name__ == '__main__':
    unittest.main()
