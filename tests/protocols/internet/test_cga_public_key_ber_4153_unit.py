# -*- coding: utf-8 -*-
"""#4153: the Mobility Header reads a CGA Parameters public key as ICMPv6 reads it.

RFC 3972 section 3 has the public key a DER ``SubjectPublicKeyInfo``. A key of a BER length DER
bars, non-minimal or indefinite (ITU-T X.690 section 10.1), is read whole by both protocols
through ``pcapkit.corekit.schema.der``, warned of on a parse and on a rebuild, which builds it
back byte for byte, and refused on a fresh construction, each message led by the protocol's own
alias. Under ``wireshark`` ICMPv6 reads such a length silently, as tshark 5.0.1 does, but warns
that these keys are not shaped as a ``SubjectPublicKeyInfo``, as tshark flags them (#4156). The
Mobility Header reads them silently under ``wireshark`` and ``scapy``, whose
``dissect_mip6_opt_cgar`` and ``MIP6OptCGAParams`` read the parameters as octets. A key running
past its option stays refused (#2684), one of a single octet is refused on a construction, and one
a capture cuts is not reported.

"""

from __future__ import annotations

import unittest
from typing import TYPE_CHECKING

from tests._support import collect_protocol_warnings, mimic, spki_key

#: Test tier (#1958): per-protocol field tests and a process variable's switch at each
#: site, interpreter-independent pure Python.
__tier__ = 'LATEST'

if TYPE_CHECKING:
    from typing import Callable, Optional

#: The Modifier, Subnet Prefix and Collision Count before the key (RFC 3972 section 3).
FIXED = bytes(range(16)) + bytes.fromhex('20010db800000000') + b'\x00'
#: A SEQUENCE of a non-minimal one-octet long form, of a non-minimal three-octet one, and of
#: an indefinite length, each holding an empty OCTET STRING.
KEYS = (b'\x30\x81\x02\x04\x00', b'\x30\x83\x00\x00\x02\x04\x00', b'\x30\x80\x04\x00\x00\x00')
#: Each protocol's lead in its messages.
LEAD = {'ICMPv6': 'ICMPv6: [OptNo 11] invalid public key: ', 'MH': 'MH: [Opt 12] invalid public key: '}


def warning(name: str, value: 'Optional[str]') -> 'Optional[str]':
    """The warning ``name`` reads one of :data:`KEYS` with under Mimic Mode ``value``."""
    if name == 'MH' and value in ('wireshark', 'scapy'):
        return None
    return LEAD[name] + ('not a SubjectPublicKeyInfo' if name == 'ICMPv6' and value == 'wireshark'
                         else 'not one DER SEQUENCE')


def mh(key: bytes) -> bytes:
    """A Binding Refresh Request holding a CGA Parameters option of ``key``, padded to 8 octets."""
    from pcapkit.const.mh.option import Option
    from pcapkit.const.mh.packet import Packet

    params = FIXED + key
    body = b'\x00\x00' + bytes([int(Option.CGA_Parameters), len(params)]) + params
    pad = -(6 + len(body)) % 8
    body += b'\x00' if pad == 1 else (bytes([1, pad - 2]) + bytes(pad - 2) if pad else b'')
    return bytes([59, (6 + len(body)) // 8 - 1, int(Packet.Binding_Refresh_Request), 0, 0, 0]) + body


def icmpv6(key: bytes) -> bytes:
    """A Router Solicitation holding a CGA option of ``key``, padded to 8 octets."""
    params = FIXED + key
    pad = -(4 + len(params)) % 8
    return bytes.fromhex('8500000000000000') + bytes([11, (4 + len(params) + pad) // 8, pad, 0]) + params + bytes(pad)


def public_key(name: str, layer: 'object') -> bytes:
    """The public key ``layer`` read."""
    from pcapkit.const.mh.option import Option

    options = layer.info.options  # type: ignore[attr-defined]
    if name == 'MH':
        return options[Option.CGA_Parameters].parameters[0].public_key
    return next(iter(options.values())).parameters.public_key


def construct(name: str, key: bytes) -> 'object':
    """A fresh construction of the option of ``key``."""
    from pcapkit.const.icmpv6.type import Type
    from pcapkit.const.mh.option import Option
    from pcapkit.const.mh.packet import Packet
    from pcapkit.corekit.cga.data import CGAParameter
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
    from pcapkit.protocols.internet.mh.protocol import MH

    if name == 'MH':
        param = CGAParameter(modifier=int.from_bytes(FIXED[:16], 'big'), prefix=int.from_bytes(FIXED[16:24], 'big'),
                             collision_count=0, public_key=key, extensions=[])
        return MH.from_fields(type=Packet.Binding_Refresh_Request, next=59, checksum=b'\x00\x00',
                              data={'options': [(Option.CGA_Parameters, {'parameters': [param]})]})
    fields = {'modifier': FIXED[:16], 'subnet_prefix': FIXED[16:24], 'public_key': key}
    return ICMPv6.from_fields(type=Type.Router_Solicitation, code=0, checksum=b'\x00\x00',
                              body={'options': [(11, {'parameters': fields})]})


class KeyCases:
    """Each of ``keys``, in each protocol, under each Mimic Mode value, read with ``warning``."""

    keys = KEYS  # type: tuple[bytes, ...]
    warning = staticmethod(warning)  # type: Callable[[str, Optional[str]], Optional[str]]

    def test_each_key_is_read_whole_and_warned_of(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.mh.protocol import MH

        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            for name, cls, build in (('ICMPv6', ICMPv6, icmpv6), ('MH', MH, mh)):
                for key in self.keys:
                    raw = build(key)
                    message = self.warning(name, value)
                    expected = [] if message is None else [message]
                    with self.subTest(mimic=value, protocol=name, key=key.hex()), mimic(value):  # type: ignore[attr-defined]
                        with collect_protocol_warnings() as parsed:
                            layer = cls(raw, len(raw))
                        self.assertEqual(parsed, expected)  # type: ignore[attr-defined]
                        self.assertEqual(public_key(name, layer), key)  # type: ignore[attr-defined]
                        with collect_protocol_warnings() as rebuilt:
                            self.assertEqual(cls.from_data(layer.info).data, raw)  # type: ignore[attr-defined]
                        self.assertEqual(rebuilt, expected)  # type: ignore[attr-defined]

    def test_a_construction_refuses_each_key_unless_silent(self) -> None:
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.exceptions import ProtocolError

        for value in (None, 'wireshark', 'dpkt', 'scapy'):
            for name, cls in (('ICMPv6', ICMPv6), ('MH', MH)):
                for key in self.keys:
                    message = self.warning(name, value)
                    with self.subTest(mimic=value, protocol=name, key=key.hex()), mimic(value):  # type: ignore[attr-defined]
                        if message is not None:
                            with self.assertRaises(ProtocolError) as context:  # type: ignore[attr-defined]
                                construct(name, key)
                            self.assertEqual(str(context.exception), message)  # type: ignore[attr-defined]
                            continue
                        with collect_protocol_warnings() as made:
                            layer = construct(name, key)
                        self.assertEqual(made, [])  # type: ignore[attr-defined]
                        data = layer.data  # type: ignore[attr-defined]
                        again = cls(data, len(data))
                        self.assertEqual(public_key(name, again), key)  # type: ignore[attr-defined]
                        self.assertEqual(cls.from_data(again.info).data, data)  # type: ignore[attr-defined]


class PublicKeyTests(KeyCases, unittest.TestCase):
    """#4153's keys, and the keys a reader cannot size or a capture cuts."""

    def test_a_key_past_its_option_stays_refused(self) -> None:
        from pcapkit.const.mh.option import Option
        from pcapkit.const.mh.packet import Packet
        from pcapkit.protocols.internet.mh.protocol import MH
        from pcapkit.utilities.exceptions import ProtocolError

        # the option ends one octet short of the indefinite key's end-of-contents (#2684)
        params = FIXED + KEYS[2][:-1]
        body = b'\x00\x00' + bytes([int(Option.CGA_Parameters), len(params)]) + params
        raw = bytes([59, (6 + len(body)) // 8 - 1, int(Packet.Binding_Refresh_Request), 0, 0, 0]) + body
        with self.assertRaisesRegex(ProtocolError, 'CGA public key runs past the option'):
            MH(raw, len(raw))

    def test_a_cut_key_takes_its_declared_length(self) -> None:
        import io

        from pcapkit.const.mh.option import Option
        from pcapkit.protocols.internet.mh.protocol import MH

        # a capture cut after the key's length octets: zeros for the rest, as the short read reads them (#2727)
        raw = mh(KEYS[0])
        with collect_protocol_warnings() as parsed:
            layer = MH(io.BytesIO(raw[:-2]), len(raw))
        self.assertEqual(parsed, [])
        self.assertEqual(layer.info.options[Option.CGA_Parameters].parameters[0].public_key, KEYS[0][:3] + bytes(2))

    def test_a_one_octet_key_is_refused(self) -> None:
        from pcapkit.utilities.exceptions import ProtocolError

        with self.assertRaises(ProtocolError) as context:
            construct('MH', b'\x30')
        self.assertEqual(str(context.exception), LEAD['MH'] + 'not one DER SEQUENCE')


class UnreadPackTests(unittest.TestCase):
    """Parameters packed but never read have no octets ahead, and the key test sizes the key."""

    def test_the_key_test_sizes_the_key(self) -> None:
        from pcapkit.corekit.cga.schema import CGAParameter

        for test, key in (({'len': 0x14, 'long': 0}, spki_key()), ({'len': 0x81, 'long': 0x9030}, spki_key(0x90)),
                          ({'len': 0x82, 'long': 0x100}, spki_key(0x100, length=b'\x82\x01\x00'))):
            with self.subTest(hex(test['len'])):
                schema = CGAParameter(modifier=0, prefix=0, collision_count=0, public_key_test=test, public_key=key,
                                      extensions=[])
                raw = schema.pack({'length': 25 + len(key)})
                self.assertEqual(raw, bytes(25) + key)
                self.assertEqual(CGAParameter.unpack(raw, len(raw), {'length': len(raw)}).public_key, key)

    def test_a_length_the_key_test_cannot_give_is_refused(self) -> None:
        from pcapkit.corekit.cga.schema import CGAParameter
        from pcapkit.utilities.exceptions import ProtocolError

        for size in (0x80, 0x83):
            schema = CGAParameter(modifier=0, prefix=0, collision_count=0, public_key_test={'len': size, 'long': 0},
                                  public_key=b'', extensions=[])
            with self.subTest(hex(size)), self.assertRaises(ProtocolError) as context:
                schema.pack({'length': 25})
            self.assertEqual(str(context.exception), f'MH: [OptNo 12] invalid CGA public key length octet: {size:#04x}')


if __name__ == '__main__':
    unittest.main()
