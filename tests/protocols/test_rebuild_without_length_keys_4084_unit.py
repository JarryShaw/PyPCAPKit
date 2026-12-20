# -*- coding: utf-8 -*-
"""GitHub issue #4084: a layer or item rebuilds from its ``to_dict()`` without a length field keyed other than ``length``.

Each builder here read a length field straight off the data model, so a
:meth:`from_data` given a ``to_dict()`` without it raised :exc:`AttributeError`,
where :meth:`make` computes the field when given none. Without the key, each case
rebuilds to the octets :meth:`make` builds from the same fields, and with it to the
octets parsed, a declared length :meth:`make` would not compute included. The items
are cases :file:`examples/generators/options.py` builds. An
:class:`~pcapkit.protocols.misc.checksum.ip_pseudo.protocol.IP_Pseudo` without
``len`` meets the :exc:`~pcapkit.utilities.exceptions.ProtocolError` of
:meth:`make`, which requires it.

This module is unit tier: it constructs its own octets and reads no capture.

"""
from __future__ import annotations

import importlib
import io
import struct
import unittest
import warnings
from typing import TYPE_CHECKING

from tests.protocols import _model_items

if TYPE_CHECKING:
    from typing import Any

#: A DHCP Message Type option of DHCPDISCOVER, and End.
DHCP_OPTIONS = ({'code': 53, 'data': {'type': 1}}, {'code': 255})

#: By layer: its module, class, :meth:`make` fields, and the key stripped.
LAYERS = (
    ('pcapkit.protocols.link.arp.protocol', 'ARP',
     {'oper': 1, 'sha': '00:11:22:33:44:55', 'spa': '192.0.2.1', 'tpa': '192.0.2.2'}, 'hlen'),
    ('pcapkit.protocols.link.arp.protocol', 'ARP',
     {'oper': 1, 'sha': '00:11:22:33:44:55', 'spa': '192.0.2.1', 'tpa': '192.0.2.2'}, 'plen'),
    ('pcapkit.protocols.application.rarp.protocol', 'RARP',
     {'oper': 3, 'sha': '00:11:22:33:44:55', 'tha': '00:11:22:33:44:55'}, 'hlen'),
    ('pcapkit.protocols.link.l2tpv2.protocol', 'L2TPv2', {'payload': b'\xff\x03\x00\x21ab'}, 'len'),
    ('pcapkit.protocols.link.linux_sll1.protocol', 'LinuxSLL1',
     {'link_addr': bytes(range(8)), 'protocol_type': 0x0800}, 'link_addr_length'),
    ('pcapkit.protocols.link.linux_sll2.protocol', 'LinuxSLL2',
     {'link_addr': bytes(range(8)), 'protocol_type': 0x0800}, 'link_addr_length'),
    ('pcapkit.protocols.link.netlink.protocol', 'Netlink', {'nlmsg_type': 3, 'payload': b'abcd'}, 'nlmsg_len'),
    ('pcapkit.protocols.link.radiotap.protocol', 'Radiotap', {}, 'it_len'),
    ('pcapkit.protocols.internet.ipv4.protocol', 'IPv4',
     {'src': '192.0.2.1', 'dst': '192.0.2.2', 'protocol': 59, 'payload': b'abcd'}, 'len'),
    ('pcapkit.protocols.internet.ipx.protocol', 'IPX', {'payload': b'abcd'}, 'len'),
    ('pcapkit.protocols.internet.shim6.protocol', 'Shim6', {'next': 59}, 'len'),
    ('pcapkit.protocols.transport.udp.protocol', 'UDP', {'srcport': 1000, 'dstport': 2000, 'payload': b'abcd'},
     'len'),
    ('pcapkit.protocols.application.dhcpv4.protocol', 'DHCPv4', {'op': 1, 'options': DHCP_OPTIONS}, 'hlen'),
)

#: By item: the option generator's family and case, and the key stripped.
ITEMS = (
    ('hip-parameter', 'PUZZLE', 'rhash_len'),
    ('hip-parameter', 'SOLUTION', 'rhash_len'),
    ('hip-parameter', 'TRANSACTION_ID', 'id_len'),
    ('hip-parameter', 'OVERLAY_ID', 'id_len'),
    ('hip-parameter', 'DIFFIE_HELLMAN', 'pub_len'),
    ('hip-parameter', 'HOST_ID', 'hi_len'),
    ('hip-parameter', 'HOST_ID', 'di_len'),
    ('icmpv4-type', 'Destination_Unreachable', 'datagram_length'),
    ('icmpv4-type', 'Time_Exceeded', 'datagram_length'),
    ('icmpv4-type', 'Parameter_Problem', 'datagram_length'),
    ('icmpv6-type', 'Destination_Unreachable', 'datagram_length'),
    ('icmpv6-type', 'Time_Exceeded', 'datagram_length'),
    ('icmpv6-type', 'Version_2_Multicast_Listener_Report', 'aux_data_len'),
    ('icmpv6-type', 'Router_Renumbering', 'oplength'),
)


def strip(value: 'Any', key: str) -> 'Any':
    """``value`` without ``key``, in every mapping and data model it holds."""
    from pcapkit.corekit.infoclass import Info
    from pcapkit.corekit.multidict import MultiDict, OrderedMultiDict

    if isinstance(value, Info):
        return type(value).from_dict(strip(value.to_dict(), key))
    if isinstance(value, (MultiDict, OrderedMultiDict)):
        stripped = type(value)()
        for name, item in value.items(multi=True):
            if name != key:
                stripped.add(name, strip(item, key))
        return stripped
    if isinstance(value, dict):
        return type(value)((name, strip(item, key)) for name, item in value.items() if name != key)
    if isinstance(value, (list, tuple)):
        return type(value)(strip(item, key) for item in value)
    return value


def holds(value: 'Any', key: str) -> bool:
    """Whether ``value`` holds ``key`` in a mapping or data model."""
    return strip(value, key) != value


class LayerRebuildTests(unittest.TestCase):
    """Each layer of :data:`LAYERS`, rebuilt without and with its key."""

    def test_without_the_key_make_computes_the_field(self) -> None:
        for module, name, fields, key in LAYERS:
            klass = getattr(importlib.import_module(module), name)
            with self.subTest(layer=name, key=key), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                made = klass.from_fields(**fields).data
                data = klass(made, len(made)).info.to_dict()
                self.assertTrue(holds(data, key))
                self.assertEqual(klass.from_data(strip(data, key)).data.hex(), made.hex())
                self.assertEqual(klass.from_data(data).data.hex(), made.hex())

    def test_with_the_key_a_declared_length_rebuilds_as_parsed(self) -> None:
        """A cut UDP datagram, a six-octet Linux SLL address, and an L2TPv2 control message without ``L``."""
        from pcapkit.protocols.link.l2tpv2.protocol import L2TPv2
        from pcapkit.protocols.link.linux_sll1.protocol import LinuxSLL1
        from pcapkit.protocols.link.linux_sll2.protocol import LinuxSLL2
        from pcapkit.protocols.transport.udp.protocol import UDP

        datagram = UDP.from_fields(srcport=1000, dstport=2000, payload=b'abcd').data
        address = {'link_addr': bytes(range(6)), 'protocol_type': 0x0800}
        for klass, octets, key in (
                (UDP, datagram[:10], 'len'),
                (LinuxSLL1, LinuxSLL1.from_fields(**address).data, 'link_addr_length'),
                (LinuxSLL2, LinuxSLL2.from_fields(**address).data, 'link_addr_length'),
                (L2TPv2, L2TPv2.from_fields(type=1, length_flag=False, payload=b'\xff\x03\x00\x21ab').data, 'len'),
        ):
            with self.subTest(layer=klass.__name__), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                data = klass(octets, len(octets)).info.to_dict()
                self.assertEqual(klass.from_data(data).data.hex(), octets.hex())
                self.assertNotEqual(klass.from_data(strip(data, key)).data.hex(), octets.hex())

    def test_a_frame_without_its_lengths(self) -> None:
        from pcapkit.protocols.misc.pcap.frame.protocol import Frame
        from pcapkit.protocols.misc.pcap.header.protocol import Header

        header = Header.from_fields(snaplen=0xFFFF).info
        made = Frame.from_fields(num=1, header=header, ts_sec=1, ts_usec=2, packet=b'A' * 16).data
        data = Frame(io.BytesIO(made), num=1, header=header).info.to_dict()
        for key in ('incl_len', 'orig_len'):
            with self.subTest(key=key), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                self.assertTrue(holds(data, key))
                self.assertEqual(Frame.from_data(strip(data, key), num=1, header=header).data.hex(), made.hex())
        self.assertEqual(Frame.from_data(data, num=1, header=header).data.hex(), made.hex())

    def test_a_pseudo_header_without_len_meets_the_refusal_of_make(self) -> None:
        from pcapkit.protocols.internet.ipv4.protocol import IPv4
        from pcapkit.protocols.misc.checksum.ip_pseudo.protocol import IP_Pseudo
        from pcapkit.utilities.exceptions import ProtocolError

        made = IPv4.from_fields(src='192.0.2.1', dst='192.0.2.2', protocol=17, payload=b'12345678').data
        pseudo = IP_Pseudo.from_fields(ip=IPv4(made, len(made)))
        data = pseudo.info.to_dict()
        self.assertEqual(IP_Pseudo.from_data(data).data.hex(), pseudo.data.hex())
        with self.assertRaisesRegex(ProtocolError, 'upper_length are required without ip'):
            IP_Pseudo.from_data(strip(data, 'len'))


class PCAPNGRebuildTests(unittest.TestCase):
    """A PCAP-NG packet block and Decryption Secrets Block, rebuilt without and with their lengths."""

    def test_without_the_key_make_computes_the_field(self) -> None:
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from tests.protocols.misc._pcapng import make_context

        context = make_context()
        key_log = b'CLIENT_RANDOM ' + b'ab' * 32 + b' ' + b'cd' * 48 + b'\n'
        for kind, block, keys in (
                (2, {'packet_data': b'abcdefg'}, ('captured_len', 'original_len')),
                (3, {'packet_data': b'abcdefg'}, ('captured_len', 'original_len')),
                (6, {'packet_data': b'abcdefg'}, ('captured_len', 'original_len')),
                (10, {'secrets_type': 0x544C534B, 'secrets_data': key_log}, ('secrets_length',)),
        ):
            with warnings.catch_warnings():
                warnings.simplefilter('ignore')
                made = PCAPNG.from_fields(num=2, sct=1, ctx=context, type=kind, block=block).data
                data = PCAPNG(made, len(made), num=2, sct=1, ctx=context).info.to_dict()
            for key in keys:
                with self.subTest(type=kind, key=key), warnings.catch_warnings():
                    warnings.simplefilter('ignore')
                    self.assertTrue(holds(data, key))
                    rebuilt = PCAPNG.from_data(strip(data, key), num=2, sct=1, ctx=context)
                    self.assertEqual(rebuilt.data.hex(), made.hex())
                    self.assertEqual(PCAPNG.from_data(data, num=2, sct=1, ctx=context).data.hex(), made.hex())

    def test_with_the_key_an_original_length_rebuilds_as_parsed(self) -> None:
        """An Enhanced Packet Block whose Original Packet Length exceeds the octets it holds."""
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG
        from tests.protocols.misc._pcapng import make_context

        context = make_context()
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            made = PCAPNG.from_fields(num=2, sct=1, ctx=context, type=6,
                                      block={'packet_data': b'abcdefg', 'original_len': 1500}).data
            data = PCAPNG(made, len(made), num=2, sct=1, ctx=context).info.to_dict()
            self.assertEqual(PCAPNG.from_data(data, num=2, sct=1, ctx=context).data.hex(), made.hex())
            rebuilt = PCAPNG.from_data(strip(data, 'original_len'), num=2, sct=1, ctx=context).data
        self.assertNotEqual(rebuilt.hex(), made.hex())
        self.assertEqual(struct.unpack('<I', made[24:28])[0], 1500)


class ItemRebuildTests(unittest.TestCase):
    """Each item of :data:`ITEMS`, rebuilt in its carrier without and with its key."""

    generator = None  # type: Any

    @classmethod
    def setUpClass(cls) -> None:
        cls.generator = _model_items.generator()

    def test_without_the_key_make_computes_the_field(self) -> None:
        cases = {(case.family, case.name): case for case in self.generator.cases()}
        for label, name, key in ITEMS:
            case = cases[label, name]
            family = self.generator.FAMILY_MAP[label]
            with self.subTest(case=case.label, key=key), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                self.assertNotIn(key, case.kwargs)
                made = bytes(family.build(case.code, dict(case.kwargs)))
                parsed = family.parse(made)
                data = parsed.info.to_dict()
                self.assertTrue(holds(data, key))
                self.assertEqual(type(parsed).from_data(strip(data, key)).data.hex(), made.hex())
                self.assertEqual(type(parsed).from_data(data).data.hex(), made.hex())

    def test_an_extension_object_without_the_length_attribute(self) -> None:
        """Each ICMP extension object case whose carrier has a length attribute, on both of its carriers."""
        carriers = set()
        family = self.generator.FAMILY_MAP['icmp-extension-object']
        for case in self.generator.cases():
            if case.family != 'icmp-extension-object':
                continue
            with self.subTest(case=case.label), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                self.assertNotIn('datagram_length', case.kwargs)
                made = bytes(family.build(case.code, dict(case.kwargs)))
                parsed = family.parse(made)
                data = parsed.info.to_dict()
                # NOTE: An Extended Echo message has no length attribute before its objects.
                if not holds(data, 'datagram_length'):
                    continue
                carriers.add((type(parsed).__name__, int(data['type'])))
                self.assertEqual(type(parsed).from_data(strip(data, 'datagram_length')).data.hex(), made.hex())
                self.assertEqual(type(parsed).from_data(data).data.hex(), made.hex())
        # NOTE: ICMPv4 Time Exceeded, and the ICMPv6 Destination Unreachable of an Extended Information object.
        self.assertIn(('ICMPv4', 11), carriers)
        self.assertIn(('ICMPv6', 1), carriers)

    def test_an_extension_object_on_a_carrier_no_case_reaches(self) -> None:
        """An Interface Information object on ICMPv4 Parameter Problem and on ICMPv6 Time Exceeded."""
        from pcapkit.const.icmp.extension_class import ExtensionClass as Enum_ExtensionClass
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        icmp = self.generator.FAMILY_MODULES['icmp']
        # NOTE: The incoming interface by its index and MTU, after the extension structure RFC 4884
        # sections 4.3 and 4.5 give each message.
        extension = {'objects': [{'class_num': Enum_ExtensionClass.Interface_Information_Object,
                                  'role': 0, 'if_index': 7, 'mtu': 1500}]}
        carriers = set()
        for klass, kind, body in (
                (ICMPv4, 12, {'pointer': 0, 'data': icmp.ICMPV4_QUOTED}),
                (ICMPv6, 3, {'data': icmp.ICMPV6_QUOTED}),
        ):
            with self.subTest(layer=klass.__name__, type=kind), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                made = klass.from_fields(type=kind, code=0, body={**body, 'extension': extension}).data
                data = klass(made, len(made)).info.to_dict()
                self.assertIsNotNone(data['extension'])
                self.assertTrue(holds(data, 'datagram_length'))
                self.assertEqual(klass.from_data(strip(data, 'datagram_length')).data.hex(), made.hex())
                self.assertEqual(klass.from_data(data).data.hex(), made.hex())
                carriers.add((klass.__name__, kind))
        self.assertEqual(carriers, {('ICMPv4', 12), ('ICMPv6', 3)})

    def test_with_the_key_a_length_attribute_rebuilds_as_parsed(self) -> None:
        """A message whose length attribute counts its field, with no extension, which ``make`` leaves zero."""
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

        for klass, kind, body, offset, words in (
                (ICMPv4, 3, {}, 5, 32),
                (ICMPv4, 11, {}, 5, 32),
                (ICMPv4, 12, {'pointer': 0}, 5, 32),
                (ICMPv6, 3, {}, 4, 16),
        ):
            with self.subTest(layer=klass.__name__, type=kind), warnings.catch_warnings():
                warnings.simplefilter('ignore')
                made = klass.from_fields(type=kind, code=0, body={
                    **body, 'data': bytes(range(128)), 'datagram_length': words}).data
                data = klass(made, len(made)).info.to_dict()
                self.assertEqual(klass.from_data(data).data.hex(), made.hex())
                rebuilt = klass.from_data(strip(data, 'datagram_length')).data
                self.assertEqual((made[offset], rebuilt[offset]), (words, 0))

    def test_a_mapping_of_another_layout_is_still_refused(self) -> None:
        """A Source Quench's fields under Time Exceeded's type, lacking ``datagram_length`` as they do."""
        from pcapkit.const.icmp.type import Type as Enum_Type
        from pcapkit.protocols.internet.icmpv4.protocol import ICMPv4
        from pcapkit.utilities.exceptions import ProtocolError

        with warnings.catch_warnings():
            warnings.simplefilter('ignore')
            made = ICMPv4.from_fields(type=Enum_Type.Source_Quench, code=0, body={'data': bytes(range(28))}).data
            data = ICMPv4(made, len(made)).info.to_dict()
            self.assertEqual(ICMPv4.from_data(data).data.hex(), made.hex())
            self.assertFalse(holds(data, 'datagram_length'))
            data['type'] = Enum_Type.Time_Exceeded
            # NOTE: Refused for lacking ``unused_2`` and ``extension``, which the builder does not compute.
            with self.assertRaisesRegex(ProtocolError, r'\[TypeNo 11\] invalid data model of another layout: ICMPv4$'):
                ICMPv4.from_data(data)


if __name__ == '__main__':
    unittest.main()
