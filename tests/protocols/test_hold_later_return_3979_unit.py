# -*- coding: utf-8 -*-
"""GitHub issue #3979: a held warning an error filter raises surfaces as itself past a hold's later exits.

PyPy 3.11 runs an ``__exit__`` raised on a later ``return`` out of a ``with`` body under
that block's own handler (pypy/pypy#5815), which calls the return value as ``__exit__``,
so the warning became ``TypeError``. ICMPv6 parses an ND message again, as Scapy does,
once a trial parse of it is refused, and TLS offers a payload TLS rejects to SSLv2;
under a filter turning :exc:`~pcapkit.utilities.warnings.ProtocolWarning` into an
error, each raises the warning its parse gave.

"""

import unittest
import warnings
from typing import TYPE_CHECKING

from tests._support import mimic

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): pins how a hold leaves its block, which PyPy 3.11 compiles
#: differently from the other interpreters (pypy/pypy#5815).
__tier__ = 'ALL'

#: A Router Solicitation (RFC 4861, section 4.1), no options.
SOLICITATION = bytes((133, 0, 0, 0, 0, 0, 0, 0))


class _Layers:
    """Test-only TLS and ICMPv6 classes whose reads warn or refuse on cue."""

    built = None  # type: Any

    @classmethod
    def layers(cls) -> 'Any':
        """The ICMPv6 and TLS classes, made once for the module."""
        if cls.built is None:
            from pcapkit.protocols.application.tls import TLS
            from pcapkit.protocols.application.tls.data import TLS as Data_TLS
            from pcapkit.protocols.application.tls.schema import TLS as Schema_TLS
            from pcapkit.protocols.internet.icmpv6 import ICMPv6
            from pcapkit.protocols.internet.icmpv6.data import ICMPv6 as Data_ICMPv6
            from pcapkit.protocols.internet.icmpv6.schema import ICMPv6 as Schema_ICMPv6
            from pcapkit.utilities.exceptions import ProtocolError
            from pcapkit.utilities.warnings import ProtocolWarning, warn

            class LaterReturnICMPv6_3979(ICMPv6, schema=Schema_ICMPv6, data=Data_ICMPv6):
                """Refuses its first read, the Scapy trial's, then warns and reads on."""

                #: The reads made so far.
                reads = 0

                def read(self, length: 'Any' = None, **kwargs: 'Any') -> 'Any':
                    type(self).reads += 1
                    if type(self).reads == 1:
                        raise ProtocolError('later return 3979: trial refused')
                    warn('later return 3979: ICMPv6 parsed again', ProtocolWarning)
                    return super().read(length, **kwargs)

            class LaterReturnTLS_3979(TLS, schema=Schema_TLS, data=Data_TLS):
                """Rejects TLS, then warns from the SSLv2 fallback and keeps what it parsed."""

                def read(self, length: 'Any' = None, **kwargs: 'Any') -> 'Any':
                    raise ProtocolError('later return 3979: not TLS')

                def _read_sslv2_fallback(self, length: 'int', **kwargs: 'Any') -> 'Any':
                    warn('later return 3979: SSLv2 fallback', ProtocolWarning)
                    return object()

            cls.built = (LaterReturnICMPv6_3979, LaterReturnTLS_3979)
        return cls.built


class LaterReturnTests(unittest.TestCase):
    """Under an error filter, the warning a parse gave is raised as itself."""

    def raises(self, needle: 'str', klass: 'Any', *args: 'Any') -> 'None':
        """Assert that ``klass(*args)`` raises the warning holding ``needle`` under an error filter."""
        from pcapkit.utilities.warnings import ProtocolWarning

        with warnings.catch_warnings():
            warnings.simplefilter('error', ProtocolWarning)
            with self.assertRaisesRegex(ProtocolWarning, needle):
                klass(*args)

    def test_icmpv6_parsed_again_from_whole_octets(self) -> None:
        from pcapkit.utilities.contextvars import frame_depth

        klass = _Layers.layers()[0]
        klass.reads = 0
        token = frame_depth.set(1)
        try:
            with mimic('scapy'):
                self.raises('ICMPv6 parsed again', klass, SOLICITATION, len(SOLICITATION))
        finally:
            frame_depth.reset(token)
        self.assertEqual(klass.reads, 2)

    def test_icmpv6_parsed_again_from_its_first_octet(self) -> None:
        from pcapkit.utilities.contextvars import frame_depth

        klass = _Layers.layers()[0]
        klass.reads = 0
        token = frame_depth.set(1)
        try:
            with mimic('scapy'), warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter('always')
                layer = klass(SOLICITATION, len(SOLICITATION))
        finally:
            frame_depth.reset(token)
        reported = [str(item.message) for item in caught if 'later return 3979' in str(item.message)]
        self.assertEqual((int(layer.info.type), layer.info.code, klass.reads, reported),
                         (133, 0, 2, ['later return 3979: ICMPv6 parsed again']))

    def test_icmpv6_parsed_again_from_octets_cut_short(self) -> None:
        klass = _Layers.layers()[0]
        klass.reads = 0
        with mimic('scapy'):
            self.raises('ICMPv6 parsed again', klass, SOLICITATION, len(SOLICITATION) + 8)
        self.assertEqual(klass.reads, 2)

    def test_tls_sslv2_fallback(self) -> None:
        self.raises('SSLv2 fallback', _Layers.layers()[1], bytes(8), 8)


if __name__ == '__main__':
    unittest.main()
