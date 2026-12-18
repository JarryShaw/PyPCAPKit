# -*- coding: utf-8 -*-
"""GitHub issue #3945, item 1: every protocol holds a parse's warnings until it is kept.

``ProtocolBase.__hold_warnings__`` defaults to true, so a layer kept reports its warnings
as its parse ends, one refused drops them, and under a filter turning them into errors
the error is raised where the hold closes. A class opts out by setting it to false. A
block nested in a parse that keeps what it holds hands it to the enclosing one, so a
TLS record rebuilt behind TCP warns once, and a DHCPv4 Message option's warnings go
with the DHCPv6 layer holding it.

"""

import pathlib
import struct
import unittest
import warnings
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): exercises the warning machinery itself, which free-threaded builds
#: make context-aware.
__tier__ = 'ALL'

#: The repository root.
ROOT = pathlib.Path(__file__).resolve().parents[2]

#: The longest fragment of a TLS 1.2 record (RFC 5246, section 6.2.3).
LIMIT = 2 ** 14 + 2048
#: A TLS 1.2 record one octet past :data:`LIMIT`, which warns on a parse and reads on.
RECORD = bytes([23]) + b'\x03\x03' + struct.pack('!H', LIMIT + 1) + bytes(LIMIT + 1)
#: A TCP segment to port 443 carrying :data:`RECORD`.
SEGMENT = struct.pack('!HHIIBBHHH', 50000, 443, 1, 0, 5 << 4, 0x18, 65535, 0, 0) + RECORD


def nested_name() -> bytes:
    """A 66-octet Domain Search option body holding one 281-octet name, its pointers backward (#3349)."""
    data = bytearray(b'n' * 66)
    for index in range(5):
        data[2 * index] = 63 - 4 * index
    data[56] = 0
    for index in range(4):
        data[64 - 2 * index:66 - 2 * index] = struct.pack('!H', 0xC000 | (2 * index + 2))
    return bytes(data)


def dhcpv4_query() -> bytes:
    """A DHCPv4-QUERY (RFC 7341) whose DHCPv4 Message warns of a name over 255 octets."""
    chaddr = bytes.fromhex('000b8201fc42')
    name = nested_name()
    message = (struct.pack('!BBBBIHH', 1, 1, len(chaddr), 0, 0x3945, 0, 0) + bytes(16)
               + chaddr.ljust(16, b'\x00') + bytes(192) + bytes((99, 130, 83, 99))
               + b'\x35\x01\x01' + bytes((119, len(name))) + name + b'\xff')
    return bytes.fromhex('14' '800000') + struct.pack('!HH', 87, len(message)) + message


def messages(caught: 'list[warnings.WarningMessage]', needle: 'str') -> 'list[str]':
    """The messages of ``caught`` holding ``needle``."""
    return [str(item.message) for item in caught if needle in str(item.message)]


class _Layers:
    """A test-only application layer whose ``read`` warns, notes how much was reported, then refuses or not."""

    built = None  # type: Any

    @classmethod
    def layer(cls, hold: 'bool' = True) -> 'Any':
        """The class, holding or opting out, made once for the module."""
        if cls.built is None:
            from pcapkit.corekit.fields.strings import BytesField
            from pcapkit.corekit.infoclass import info_final
            from pcapkit.protocols.application.application import Application
            from pcapkit.protocols.data import Data
            from pcapkit.protocols.schema import Schema, schema_final
            from pcapkit.utilities.exceptions import ProtocolError
            from pcapkit.utilities.warnings import ProtocolWarning, warn

            @info_final
            class HoldData3945(Data):
                """Data of :class:`HoldApplication3945`."""

                value: 'int'

            @schema_final
            class HoldSchema3945(Schema):
                """Header of :class:`HoldApplication3945`."""

                head: 'bytes' = BytesField(length=1, default=b'')

            class HoldApplication3945(Application[HoldData3945, HoldSchema3945],
                                      schema=HoldSchema3945, data=HoldData3945):
                """Warns of its one octet, records the warnings reported so far, and refuses ``0xff``."""

                #: The warnings reported when :meth:`read` had warned, or ``None`` if it was not reached.
                seen = None  # type: Any
                #: The ``catch_warnings`` list :meth:`read` counts.
                caught = []  # type: list[Any]

                @property
                def name(self) -> 'str':
                    return 'Hold 3945'

                @property
                def length(self) -> 'int':
                    return 1

                def read(self, length: 'Any' = None, **kwargs: 'Any') -> 'HoldData3945':
                    octet = self.__header__.head[0]
                    warn(f'hold 3945: octet {octet}', ProtocolWarning)
                    type(self).seen = len(type(self).caught)
                    if octet == 0xFF:
                        raise ProtocolError('hold 3945: refused')
                    return HoldData3945(value=octet)

                def make(self, **kwargs: 'Any') -> 'HoldSchema3945':
                    return HoldSchema3945(head=b'\x00')

            class OptOutApplication3945(HoldApplication3945, schema=HoldSchema3945, data=HoldData3945):
                """The same layer, reporting its warnings as they are found."""

                __hold_warnings__ = False

            cls.built = (HoldApplication3945, OptOutApplication3945)
        return cls.built[0 if hold else 1]


class DefaultHoldTests(unittest.TestCase):
    """The default, and the behaviour it gives a protocol that declares nothing."""

    def parse(self, octet: 'int', hold: 'bool' = True) -> 'tuple[Any, list[str], Any]':
        """Parse one octet with the test layer, returning the layer or error, the warnings, and ``seen``."""
        klass = _Layers.layer(hold)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            klass.caught, klass.seen = caught, None
            try:
                result = klass(bytes([octet]), 1)
            except Exception as error:  # pylint: disable=broad-except
                result = error
        return result, messages(caught, 'hold 3945'), klass.seen

    def test_every_protocol_holds_and_none_declares_it(self) -> None:
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.protocols.internet.hip.protocol import HIP
        from pcapkit.protocols.internet.hopopt.protocol import HOPOPT
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.internet.ipv6_opts.protocol import IPv6_Opts
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.protocols.protocol import Protocol, ProtocolBase
        from pcapkit.protocols.transport.dccp.protocol import DCCP
        from pcapkit.protocols.transport.sctp.protocol import SCTP
        from pcapkit.protocols.transport.tcp.protocol import TCP
        from pcapkit.protocols.transport.udp.protocol import UDP

        for klass in (ProtocolBase, Protocol, HIP, IPv4, MH, DCCP, SCTP, TCP, HOPOPT, IPv6_Opts, UDP, DHCPv6):
            with self.subTest(klass=klass.__name__):
                self.assertIs(klass.__hold_warnings__, True)
        # NOTE: The default covers every holding class, so none restates it (#3945).
        declared = sorted(str(path.relative_to(ROOT)) for path in (ROOT / 'pcapkit' / 'protocols').rglob('*.py')
                          if '__hold_warnings__ = True' in path.read_text(encoding='utf-8'))
        self.assertEqual(declared, [])

    def test_a_kept_layer_reports_its_warnings_as_its_parse_ends(self) -> None:
        layer, reported, seen = self.parse(0x01)
        self.assertEqual((layer.info.value, reported, seen), (1, ['hold 3945: octet 1'], 0))

    def test_a_refused_layer_drops_its_warnings(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        error, reported, seen = self.parse(0xFF)
        self.assertIsInstance(error, ProtocolError)
        self.assertEqual((reported, seen), ([], 0))

    def test_under_an_error_filter_the_error_is_raised_where_the_hold_closes(self) -> None:
        from pcapkit.utilities.warnings import ProtocolWarning

        klass = _Layers.layer()
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('error', ProtocolWarning)
            klass.caught, klass.seen = caught, None
            with self.assertRaisesRegex(ProtocolWarning, 'hold 3945: octet 1'):
                klass(b'\x01', 1)
        # the parse ran on past the warning, to the end of its hold
        self.assertEqual(klass.seen, 0)

    def test_a_class_opts_out_with_false(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        layer, reported, seen = self.parse(0x01, hold=False)
        self.assertEqual((layer.info.value, reported, seen), (1, ['hold 3945: octet 1'], 1))
        error, reported, seen = self.parse(0xFF, hold=False)
        self.assertIsInstance(error, ProtocolError)
        self.assertEqual((reported, seen), (['hold 3945: octet 255'], 1))


class NestedHoldTests(unittest.TestCase):
    """A block nested in a parse hands what it keeps to the enclosing one."""

    def test_a_tls_record_rebuilt_behind_tcp_warns_once(self) -> None:
        from pcapkit.protocols.transport.tcp.protocol import TCP

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            tcp = TCP(SEGMENT, len(SEGMENT))
        self.assertEqual((str(tcp.protochain), len(messages(caught, 'exceeds 18432'))), ('TCP:TLS 1.2', 1))
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            rebuilt = TCP.from_data(tcp.info)
        # NOTE: The payload's own rebuild drops what TCP's parse of the same octets reports (#2711).
        self.assertEqual((rebuilt.data, len(messages(caught, 'exceeds 18432'))), (SEGMENT, 1))

    def test_a_dhcpv4_message_hands_its_warnings_to_the_dhcpv6_layer(self) -> None:
        from pcapkit.protocols.application.dhcpv6.protocol import DHCPv6
        from pcapkit.utilities.warnings import hold_warnings

        query = dhcpv4_query()
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            layer = DHCPv6(query, len(query))
        self.assertEqual(len(messages(caught, 'invalid domain name: 281 octets')), 1)
        self.assertEqual(type(layer.info.options[0].data).__name__, 'EncapsulatedDHCPv4')
        # a trial parse that drops the layer drops them too
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter('always')
            with hold_warnings() as trial:
                trial.discard = True
                DHCPv6(query, len(query))
        self.assertEqual(messages(caught, 'invalid domain name'), [])

    def test_pypcapfile_trial_holds_for_a_parser_that_opts_out(self) -> None:
        import unittest.mock

        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.toolkit.pypcapfile import _default_accepts
        from pcapkit.utilities.exceptions import ProtocolError
        from pcapkit.utilities.warnings import ProtocolWarning, warn

        read = IPv4.read
        header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20, 0, 0, 64, 6, 0, bytes([127, 0, 0, 1]), bytes([127, 0, 0, 2]))

        def warning_read(refuse: bool) -> 'Any':
            def patched(self: 'Any', *args: 'Any', **kwargs: 'Any') -> 'Any':
                warn('hold 3945: trial', ProtocolWarning)
                if refuse:
                    raise ProtocolError('hold 3945: refused')
                return read(self, *args, **kwargs)
            return patched

        # NOTE: Opted out, IPv4 holds nothing itself, so the trial's own hold is all that drops a
        # rejected header's warnings (#2526) and reports a kept one's.
        for refuse, answer, reported in ((True, False, []), (False, True, ['hold 3945: trial'])):
            with self.subTest(refuse=refuse), unittest.mock.patch.object(IPv4, '__hold_warnings__', False), \
                    unittest.mock.patch.object(IPv4, 'read', warning_read(refuse)):
                _default_accepts.cache_clear()
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter('always')
                    self.assertIs(_default_accepts('IPv4', header), answer)
                self.assertEqual(messages(caught, 'hold 3945'), reported)
        _default_accepts.cache_clear()


if __name__ == '__main__':
    unittest.main()
