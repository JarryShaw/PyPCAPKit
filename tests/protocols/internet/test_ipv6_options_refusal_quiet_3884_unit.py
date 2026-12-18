# -*- coding: utf-8 -*-
"""GitHub issue #3884: a HOPOPT or IPv6-Opts header refused raises its ``ProtocolError`` alone.

A refusal is its own signal (#2588, #3234), so each header holds the warnings of the
options its list keeps until it is kept, as HIP (#3828), TCP and IPv4 (#3868) do: a
header refused takes them with it, and one kept reports them, or hands them to an
enclosing :class:`~pcapkit.utilities.warnings.hold_warnings` block that holds. Behind
IPv6 a header refused is ``Raw``, its warnings dropped with it (#2516).

Every case builds its own octets, so this belongs to the unit tier.

"""
from __future__ import annotations

import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import VALUES, mimic

if TYPE_CHECKING:
    from typing import Optional, Type

    from pcapkit.protocols.protocol import Protocol

#: Test tier (#1958): exercises the warning machinery, which free-threaded builds make
#: context-aware.
__tier__ = 'ALL'

#: No Next Header, then a Router Alert of Length 1, short of the 2 its fields take
#: (RFC 2711 s2.1), which warns as it is read on (#3236, #3258).
HEADER = '3b00' '050100'
#: What that Router Alert warns.
DISAGREES = ('Field options has an option whose Length disagrees with its fields: <Option.Router_Alert: 5> '
             'at offset 0 of 6 declares 3 octet(s), fewer than its fields take')
#: The header refused, its PadN of Length 5 running past the options.
REFUSED = HEADER + '010500'
#: What that PadN is refused as.
RUNS_PAST = ('ProtocolError: Field options has an option that runs past the end of the data: <Option.PadN: 1> '
             'at offset 3 of 6, with only 3 octet(s) of it present')
#: What it is refused as where the Router Alert is framed by its fields, which take the PadN's
#: type octet, so that the PadN's Length reads as a Router Alert too (#3850).
FRAMED = ('ProtocolError: Field options has an option whose Length disagrees with its fields: '
          '<Option.Router_Alert: 5> at offset 4 of 6 declares 2 octet(s), fewer than its fields take')
#: The refusal under each ``PCAPKIT_MIMIC`` value, ``None`` where the header is kept: Scapy
#: frames the Router Alert by its fields too, and keeps it as the only option, the rest unread.
REFUSALS = {None: RUNS_PAST, 'wireshark': FRAMED, 'dpkt': RUNS_PAST, 'scapy': None}
#: The header kept, its PadN of Length 1.
KEPT = HEADER + '010100'


def headers() -> 'dict[int, Type[Protocol]]':
    """HOPOPT and IPv6-Opts, by their Next Header code."""
    from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
    from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts

    return {0: HOPOPT, 60: IPv6_Opts}


def parse(protocol: 'Type[Protocol]', octets: str, action: str = 'always') -> 'tuple[Optional[str], list[str]]':
    """Parse ``octets`` on its own as ``protocol``, with what it raises and the messages it warns."""
    data = bytes.fromhex(octets)
    error = None
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter(action)
        try:
            protocol(data, len(data))
        except Exception as exc:  # pylint: disable=broad-except
            error = f'{type(exc).__name__}: {exc}'
    return error, [str(item.message) for item in caught]


class RefusalTests(unittest.TestCase):
    """Each header on its own, inside a block that holds, and behind IPv6."""

    def test_only_a_refused_header_is_quiet(self) -> None:
        from pcapkit.protocols.internet.ipv6.protocol import IPv6
        from pcapkit.protocols.misc.no_payload.protocol import NoPayload
        from pcapkit.protocols.misc.raw.protocol import Raw

        for code, protocol in headers().items():
            for value in VALUES:
                with self.subTest(header=protocol.__name__, mimic=value), mimic(value):
                    self.assertEqual(parse(protocol, REFUSED), (REFUSALS[value], []))

            with mimic(None):
                self.assertEqual(parse(protocol, KEPT), (None, [DISAGREES]))
                # Behind IPv6 a header refused is ``Raw``, and one kept reports what it warns there too.
                for octets, layer, messages in ((REFUSED, Raw, []), (KEPT, NoPayload, [DISAGREES])):
                    with self.subTest(header=protocol.__name__, behind='IPv6', octets=octets):
                        data = bytes.fromhex(octets)
                        fixed = bytes.fromhex('60000000') + len(data).to_bytes(2, 'big') + bytes((code, 64))
                        with warnings.catch_warnings(record=True) as caught:
                            warnings.simplefilter('always')
                            payload = IPv6(fixed + bytes(15) + b'\x01' + bytes(15) + b'\x02' + data).payload
                        self.assertIs(type(payload), layer)
                        self.assertEqual([str(item.message) for item in caught], messages)

    def test_an_error_filter_raises_the_refusal(self) -> None:
        with mimic(None):
            for protocol in headers().values():
                with self.subTest(header=protocol.__name__):
                    self.assertEqual(parse(protocol, REFUSED, 'error'), (RUNS_PAST, []))

    def test_a_block_that_holds_is_handed_a_kept_headers_warnings(self) -> None:
        """A kept header's warnings are the enclosing block's to report or drop; a refused one's go with it."""
        from pcapkit.utilities.warnings import hold_warnings

        with mimic(None):
            for protocol in headers().values():
                for octets, error, discard, messages in ((KEPT, None, False, [DISAGREES]),
                                                         (KEPT, None, True, []),
                                                         (REFUSED, RUNS_PAST, False, [])):
                    with self.subTest(header=protocol.__name__, octets=octets, discard=discard):
                        with warnings.catch_warnings(record=True) as caught:
                            warnings.simplefilter('always')
                            with hold_warnings() as outer:
                                self.assertEqual(parse(protocol, octets), (error, []))
                                outer.discard = discard
                        self.assertEqual([str(item.message) for item in caught], messages)


if __name__ == '__main__':
    unittest.main()
