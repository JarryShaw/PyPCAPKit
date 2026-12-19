# -*- coding: utf-8 -*-
"""GitHub issue #3546: NTCIP's Transportation Transport Protocol, T2, at PPP ``0x00C1``.

:class:`~pcapkit.protocols.transport.t2.protocol.T2` reads a T2 PDU by its
Application Identifier (NTCIP 2201 v01.15 section 2.2.4): an SNMP message opening
with its AID ``0x30`` at port 161, an SNMP trap after the AID ``0x31`` at port 162,
an STMP message opening with its AID ``0x81`` to ``0xFD`` at port 501, and the
upper layer PDU after the AID ``0x41`` and the Source and Destination Ports
(section 2.2.5) at the Destination Port. Any other AID is warned of on a parse and
a rebuild, and refused on a construction, but a PDU cut on its own reads quietly
(#2880). The PDUs are Annex C's examples or built by hand, and every one rebuilds
byte-exactly.

Each test imports :mod:`pcapkit` itself.

"""

import importlib.util
import unittest

from tests._support import collect_protocol_warnings

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Reading an SNMP message needs ``pycrate``.
HAS_PYCRATE = importlib.util.find_spec('pycrate_asn1dir') is not None

#: An SNMPv1 GetRequest-PDU of community ``public`` for sysDescr.0, opening with its
#: SEQUENCE tag ``0x30`` (RFC 1157, section 4.1).
GET = bytes.fromhex('3026' '020100' '0406' '7075626c6963' 'a019' '020101' '020100' '020100'
                    '300e' '300c' '0608' '2b06010201010100' '0500')
#: An SNMPv1 Trap-PDU of coldStart from 192.0.2.1, enterprise net-snmp.
TRAP = bytes.fromhex('3027' '020100' '0406' '7075626c6963' 'a41a' '0607' '2b06010401bf08'
                     '4004' 'c0000201' '020100' '020100' '430100' '3000')
#: Annex C, Figure C-2: an STMP SetRequest-NoReply of Dynamic Message 1.
STMP = bytes.fromhex('d1' '37319a28')
#: Annex C, Figure C-3: a TFTP Read Request, with the T2 header of AID ``0x41`` and
#: TFTP's port 69 as both ports before it.
TFTP = bytes.fromhex('0001') + b'Example.TXT\x00Octet\x00'
PORTED = bytes.fromhex('41' '0045' '0045') + TFTP
#: Application Identifiers NTCIP 2201 does not define, either side of each it does.
UNDEFINED = (0x00, 0x2F, 0x32, 0x40, 0x42, 0x80, 0xFE, 0xFF)


def _t2(data: bytes):  # type: ignore[no-untyped-def]
    from pcapkit.protocols.transport.t2.protocol import T2
    return T2(data, len(data))


class T2Tests(unittest.TestCase):
    """Each encapsulation of NTCIP 2201 section 2.2.4."""

    def _assert_rebuilds(self, layer) -> None:  # type: ignore[no-untyped-def]
        for data in (layer.info, layer.info.to_dict()):
            with self.subTest(data=type(data).__name__):
                self.assertEqual(type(layer).from_data(data).data.hex(), layer.data.hex())

    def test_the_stmp_message_keeps_its_aid(self) -> None:
        for aid in (0x81, 0xD1, 0xFD):
            with self.subTest(aid=aid):
                data = bytes((aid,)) + STMP[1:]
                with collect_protocol_warnings() as caught:
                    t2 = _t2(data)
                self.assertEqual(caught, [])
                self.assertEqual((t2.info.aid, t2.length, t2.src, t2.dst), (aid, 0, 501, 501))
                self.assertNotIn('srcport', t2.info)
                self.assertEqual(type(t2.payload).__name__, 'Raw')
                self.assertEqual(t2.payload.data, data)
                self._assert_rebuilds(t2)

    def test_the_ported_pdu_reads_its_ports(self) -> None:
        t2 = _t2(PORTED)
        self.assertEqual((t2.info.aid, t2.info.srcport, t2.info.dstport, t2.length), (0x41, 69, 69, 5))
        self.assertEqual((t2.src, t2.dst), (69, 69))
        self.assertEqual(t2.payload.data, TFTP)
        self._assert_rebuilds(t2)

    def test_an_undefined_aid_warns_and_keeps_the_rest(self) -> None:
        for aid in UNDEFINED:
            with self.subTest(aid=aid):
                data = bytes((aid,)) + b'xyz'
                with collect_protocol_warnings() as caught:
                    t2 = _t2(data)
                self.assertEqual(caught, [f'T2: Application Identifier {aid:#04x} is none NTCIP 2201 defines'])
                self.assertEqual((t2.length, t2.src, t2.dst), (1, None, None))
                self.assertEqual(t2.payload.data, b'xyz')
                with collect_protocol_warnings() as again:
                    self._assert_rebuilds(t2)
                self.assertEqual(len(again), 2)

    def test_a_cut_on_its_own_reads_quietly(self) -> None:
        # The AID of an empty PDU is a zero the cut left, not an undefined one (#2880).
        for data in (b'', PORTED[:1], PORTED[:3]):
            with self.subTest(data=data.hex()):
                with collect_protocol_warnings() as caught:
                    t2 = _t2(data)
                    self._assert_rebuilds(t2)
                self.assertEqual(caught, [])
                self.assertIsNotNone(t2.info.get('__short_read__'))

    def test_the_next_layer_is_looked_up_by_the_destination_port(self) -> None:
        from pcapkit.protocols.transport.t2.protocol import T2

        self.assertEqual(T2._next_layer_port((161, 40000)), 40000)
        self.assertEqual(T2._next_layer_port((40000, 162)), 162)
        t2 = _t2(bytes.fromhex('41' '00a1' '9c40') + GET)
        self.assertEqual(type(t2.payload).__name__, 'Raw')
        self.assertEqual(t2.payload.info.protocol, 40000)

    def test_ppp_carries_t2_as_ntcits_ipi(self) -> None:
        from pcapkit.const.ppp.protocol import Protocol
        from pcapkit.protocols.link.ppp.protocol import PPP
        from pcapkit.protocols.transport.t2.protocol import T2

        self.assertIs(PPP.__proto__[Protocol.NTCITS_IPI].klass, T2)
        frame = b'\xff\x03\x00\xc1' + PORTED
        ppp = PPP(frame, len(frame))
        self.assertIsInstance(ppp.payload, T2)
        self.assertEqual(ppp.payload.info.dstport, 69)
        self.assertEqual(PPP.from_data(ppp.info).data, frame)


@unittest.skipUnless(HAS_PYCRATE, 'pycrate not installed')
class T2SNMPTests(unittest.TestCase):
    """The SNMP encapsulations, read as SNMP."""

    def test_the_snmp_message_keeps_its_aid(self) -> None:
        t2 = _t2(GET)
        self.assertEqual((t2.info.aid, t2.length, t2.src, t2.dst), (0x30, 0, 161, 161))
        self.assertEqual(type(t2.payload).__name__, 'SNMPv1')
        self.assertEqual(t2.payload.data, GET)
        self.assertEqual(type(t2).from_data(t2.info).data, GET)

    def test_the_snmp_trap_follows_its_aid(self) -> None:
        t2 = _t2(b'\x31' + TRAP)
        self.assertEqual((t2.info.aid, t2.length, t2.src, t2.dst), (0x31, 1, 162, 162))
        self.assertEqual(type(t2.payload).__name__, 'SNMPv1')
        self.assertEqual(t2.payload.data, TRAP)
        self.assertEqual(type(t2).from_data(t2.info).data, b'\x31' + TRAP)

    def test_a_ported_snmp_message(self) -> None:
        for port in (161, 162):
            with self.subTest(port=port):
                t2 = _t2(bytes.fromhex('41' '9c40') + port.to_bytes(2, 'big') + GET)
                self.assertEqual(type(t2.payload).__name__, 'SNMPv1')


class T2MakeTests(unittest.TestCase):
    """:meth:`T2.make <pcapkit.protocols.transport.t2.protocol.T2.make>`."""

    def test_each_aid_builds_its_header(self) -> None:
        from pcapkit.protocols.transport.t2.protocol import T2

        self.assertEqual(T2.from_fields().data, bytes.fromhex('4100000000'))
        self.assertEqual(T2.from_fields(aid=0x41, srcport=69, dstport=69, payload=TFTP).data, PORTED)
        self.assertEqual(T2.from_fields(aid=0x31, payload=b'\x30\x00').data, b'\x31\x30\x00')
        self.assertEqual(T2.from_fields(aid=0xD1, payload=STMP).data, STMP)

    def test_refusals(self) -> None:
        from pcapkit.protocols.transport.t2.protocol import T2
        from pcapkit.utilities.exceptions import ProtocolError

        for aid in UNDEFINED:
            with self.subTest(aid=aid):
                with self.assertRaisesRegex(ProtocolError, 'is none NTCIP 2201 defines'):
                    T2.from_fields(aid=aid, payload=b'xyz')
        for fields in ({'aid': 0x30, 'payload': b'\x02'}, {'aid': 0x81, 'payload': b''}):
            with self.subTest(**fields):
                with self.assertRaisesRegex(ProtocolError, 'must open with it'):
                    T2.from_fields(**fields)
        for fields in ({'aid': 0x31, 'srcport': 1}, {'aid': 0x30, 'dstport': 0, 'payload': GET}):
            with self.subTest(**fields):
                with self.assertRaisesRegex(ProtocolError, 'ports are carried under'):
                    T2.from_fields(**fields)
        for fields in ({'aid': 256}, {'aid': True}, {'srcport': 1 << 16}, {'srcport': -1},
                       {'dstport': 1 << 16}, {'dstport': -1}):
            with self.subTest(**fields):
                with self.assertRaisesRegex(ProtocolError, 'invalid'):
                    T2.from_fields(**fields)


class RegisterT2Tests(unittest.TestCase):
    """:func:`~pcapkit.foundation.registry.protocols.transport.register_t2`."""

    def test_a_registered_port_is_read(self) -> None:
        from pcapkit.foundation.registry import register_t2
        from pcapkit.protocols.misc.raw.protocol import Raw
        from pcapkit.protocols.protocol import ProtocolBase
        from pcapkit.protocols.transport.t2.protocol import T2

        class TFTPish(Raw):
            """A stand-in for TFTP's port 69."""

        saved = dict(T2.__proto__), dict(ProtocolBase.__registry__)
        try:
            register_t2(69, TFTPish)
            self.assertIsInstance(_t2(PORTED).payload, TFTPish)
            # A frame of an undefined AID is discarded (NTCIP 2201 s2.2.4), so no port takes it.
            register_t2(0, TFTPish)
            with collect_protocol_warnings():
                self.assertIs(type(_t2(b'\x00xyz').payload), Raw)
        finally:
            T2.__proto__.clear()
            T2.__proto__.update(saved[0])
            ProtocolBase.__registry__.clear()
            ProtocolBase.__registry__.update(saved[1])


if __name__ == '__main__':
    unittest.main()
