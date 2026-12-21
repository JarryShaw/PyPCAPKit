# -*- coding: utf-8 -*-
"""A cut option whose maker does not write its captured octets back is refused. C.f. #4126.

HOPOPT and IPv6-Opts read an option the capture cut short with the zeros it lacks,
and keep it only where its maker writes the octets captured back (#2694); a whole
option is read without that check. No registered option's maker writes anything
else back, so each case registers a maker that drops the option's data, for an
RFC 3692-style experiment type (RFC 4727, section 5.1), which no registry update
reassigns, and restores the entry after.

Every case builds its own octets and reads no capture. Classes are imported inside
each test.

"""

import types
import unittest

from tests._support import collect_logs_and_warnings

#: Test tier (#1958): a protocol's own reading, the same on every interpreter.
__tier__ = 'LATEST'

#: The RFC 3692-style experiment option type whose action bits say skip.
EXPERIMENT = 0x1E

#: A header of eight octets holding an experiment option of four data octets.
WHOLE = bytes([59, 0, EXPERIMENT, 4]) + bytes.fromhex('aabbccdd')

#: The header cut inside the option's data, two of its four octets captured.
CUT = WHOLE[:6]


class CutOptionRebuildCheckTests(unittest.TestCase):
    """Pin the check of an option the capture cut short against what its maker writes."""

    def test_cut_option_its_maker_does_not_write_back_is_refused(self) -> None:
        from pcapkit.const.ipv6.option import Option
        from pcapkit.protocols.internet.hopopt import schema as hopopt
        from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
        from pcapkit.protocols.internet.ipv6_opts import schema as ipv6_opts
        from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts
        from pcapkit.utilities.exceptions import ProtocolError

        code = Option.get(EXPERIMENT)
        for cls, module in ((HOPOPT, hopopt), (IPv6_Opts, ipv6_opts)):
            def parse(schema: 'object', *, options: 'object') -> 'object':  # pylint: disable=unused-argument
                return types.SimpleNamespace(type=getattr(schema, 'type'), data=getattr(schema, 'data'))

            def make(kind: 'object', opt: 'object' = None, *, schema: 'object' = module) -> 'object':  # pylint: disable=unused-argument
                return getattr(schema, 'UnassignedOption')(type=kind, len=0, data=b'')

            registry = cls.__dict__['__option__']
            original = registry.get(code)
            cls.register_option(code, (parse, make))
            try:
                with self.subTest(header=cls.__name__):
                    with collect_logs_and_warnings(), \
                            self.assertRaisesRegex(ProtocolError, 'option cut short does not rebuild as captured'):
                        cls(CUT)
                    try:
                        with collect_logs_and_warnings() as messages:
                            layer = cls(WHOLE)
                    except ProtocolError as error:
                        self.fail(f'a whole option was checked against its maker: {error}')
                    self.assertEqual((layer.info.options[code].data, messages), (WHOLE[4:], []))
            finally:
                if original is None:
                    registry.pop(code, None)
                else:
                    registry[code] = original


if __name__ == '__main__':
    unittest.main()
