# -*- coding: utf-8 -*-
"""A raw ``make()`` item rejected by ``read`` raises the wrapped error.

This guards against GitHub issue #1394, where
:meth:`~pcapkit.protocols.protocol.ProtocolBase.unpack` wrapped only the schema
re-parse of a made header holding raw items. A raw item the schema accepts but
``read`` rejects -- an option whose length runs past the option area, or one cut
short of its own fields -- escaped as the reader's bare
:exc:`~pcapkit.utilities.exceptions.ProtocolError`. The read is covered too:
the error says ``malformed raw item given to make()``,
carries the reader's message, and chains it as ``__cause__``. An item whose
fields run past the octets given is refused by the schema instead (#1325), and
is wrapped the same way.

Every case builds its own packet in memory and reads no capture. Classes are
imported inside each test, after
:func:`~tests._support.reimport_once_per_class`, so they belong to the live
:mod:`pcapkit` import.

"""

import importlib
import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import reimport_once_per_class

if TYPE_CHECKING:
    from typing import Any


def _attr(path: 'str') -> 'Any':
    module, _, name = path.rpartition('.')
    return getattr(importlib.import_module(module), name)


#: One raw item per protocol that the schema parses and ``read`` rejects:
#: (protocol class, construction keywords, the reader's own message).
READ_REJECTED = {
    # an MPL option of no Seed-ID, whose Opt Data Len counts one octet past it
    'HOPOPT': ('pcapkit.protocols.internet.hopopt.protocol.HOPOPT',
               {'extension': True, 'options': [b'\x6d\x03\x00\x01\x00']},
               r'HOPOPT: \[OptNo 109\] invalid seed-id length'),
    # a Binding Identifier of a length naming no care-of address
    'MH': ('pcapkit.protocols.internet.mh.protocol.MH',
           {'data': {'options': [b'\x23\x05\x00\x05\x00\x00\x00']}},
           r'MH: \[Opt 35\] invalid format'),
}

#: Raw items whose fields run past the octets given (#1325), whose Length ends
#: inside their own header (#3236), or whose Length a construction is refused
#: (#3259). The schema refuses those itself before ``read`` sees them, and the
#: error is wrapped the same way: (protocol class, construction keywords, the
#: schema's own message).
SCHEMA_REJECTED = {
    # a lone RPL option type, whose Opt Data Len the header's padding gives as 1
    'HOPOPT': ('pcapkit.protocols.internet.hopopt.protocol.HOPOPT',
               {'extension': True, 'options': [b'\x23']},
               r'Length disagrees with its fields'),
    'MH': ('pcapkit.protocols.internet.mh.protocol.MH',
           {'data': {'options': [b'\x2b']}},
           r'Length disagrees with its fields'),
    # a lone kind octet, whose Length the header's padding gives as 1
    'IPv4 short': ('pcapkit.protocols.internet.ipv4.protocol.IPv4',
                   {'options': [b'\x0c'], 'protocol': 253},
                   r'Length ends inside its own header'),
    'TCP': ('pcapkit.protocols.transport.tcp.protocol.TCP',
            {'options': [b'\x03']},
            r'Length ends inside its own header'),
    # the lone ``0x02`` takes the next item's kind octet as its length, 148,
    # which runs past the 8-octet option area
    'IPv4 overrun': ('pcapkit.protocols.internet.ipv4.protocol.IPv4',
                     {'options': [b'\x02', b'\x94\x04\x00\x00'], 'protocol': 253},
                     r'runs past the end of the data'),
    # a lone Quick-Start option type, whose Opt Data Len the header's padding gives as 1:
    # read within it, rather than past the area (#3258)
    'IPv6_Opts': ('pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts',
                  {'extension': True, 'options': [b'\x26']},
                  r'Length disagrees with its fields'),
    'SCTP': ('pcapkit.protocols.transport.sctp.protocol.SCTP',
             {'chunks': [b'\x01']},
             r'runs past the end of the data'),
    # ESP_INFO needs a 12-octet body, and this one declares 8
    'HIP': ('pcapkit.protocols.internet.hip.protocol.HIP',
            {'extension': True, 'parameters': [b'\x00\x41\x00\x08' + bytes(8)]},
            r'Length disagrees with its fields'),
}


class TestRawItemRejectedByRead(unittest.TestCase):
    """A raw item ``read`` rejects raises the wrapped ``ProtocolError`` (#1394)."""

    def setUp(self) -> None:
        reimport_once_per_class(self)

    def test_read_rejection_is_wrapped(self) -> None:
        exc = _attr('pcapkit.utilities.exceptions.ProtocolError')
        for case, (klass, kwargs, message) in {**READ_REJECTED, **SCHEMA_REJECTED}.items():
            with self.subTest(case=case):
                cls = _attr(klass)
                with warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    with self.assertRaisesRegex(exc, r'malformed raw item given to make\(\)') as caught:
                        cls.from_fields(**kwargs)
                # the reader's own error is chained, and its message kept
                self.assertIsInstance(caught.exception.__cause__, exc)
                self.assertRegex(str(caught.exception.__cause__), message)
                self.assertRegex(str(caught.exception), message)

    def test_well_formed_raw_item_still_builds(self) -> None:
        # the wider ``try`` leaves a raw item that does parse alone
        ipv4 = _attr('pcapkit.protocols.internet.ipv4.protocol.IPv4')
        proto = ipv4.from_fields(options=[b'\x94\x04\x00\x00'], protocol=253)
        self.assertEqual(proto.data.hex(), '460000180000000000fda5e47f0000010000000094040000')


if __name__ == '__main__':
    unittest.main()
