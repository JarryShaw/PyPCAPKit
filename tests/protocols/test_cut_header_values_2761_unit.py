# -*- coding: utf-8 -*-
"""A header the capture cut short rebuilds with the values its parse read.

GitHub issue #2761: a header cut short rebuilt to the octets captured, but
``from_data(info).info`` differed from ``info``. The rebuild was read from the header
``make()`` built, which holds what it filled in past the cut: the zeros
:meth:`Protocol._fill_short_read <pcapkit.protocols.protocol.Protocol._fill_short_read>`
gives a reserved field, a ``PadN`` padding an option area out, a nested schema at its
full width. The parse read the octets captured. The rebuild parses those octets
back, at the width its parse read them at, so a round trip reproduces the parsed values
as well as the octets, with no exception.

Every concrete protocol class, found by walking the protocol classes rather than listed,
is built from its ``make()`` defaults and cut at every octet of that header, and so are
the octets below, which carry the values its defaults leave out. The parse and its
rebuild from the data model and from the :obj:`dict` give the same octets and the same
data model.

The octets are built here; this module is unit-tier and reads no capture file.

"""
from __future__ import annotations

import importlib
import inspect
import pkgutil
import unittest
import warnings
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any, Iterator

#: Test tier (#1958): a sweep that cuts every protocol class at every offset.
__tier__ = 'LATEST'

#: ``make()`` keywords for a class whose defaults build nothing it reads back: a Query
#: with a Max Resp Time of zero is IGMPv1's (RFC 3376, section 7.1), HTTP builds
#: through the member its ``version`` names, an HTTP/2 ``DATA`` frame, the default
#: type, goes on a stream other than 0 (RFC 9113, section 6.1; #3273), a DHCP
#: message carries its Message Type, and an L2TPv3 data message a non-zero Session ID
#: (RFC 3931, section 4.1; #2976).
MAKE = {
    'pcapkit.protocols.application.dhcpv4.protocol.DHCPv4': {'options': ({'code': 53, 'data': {'type': 1}},)},
    'pcapkit.protocols.application.http.protocol.HTTP': {'version': 2, 'sid': 1},
    'pcapkit.protocols.application.httpv2.protocol.HTTPv2': {'sid': 1},
    'pcapkit.protocols.internet.igmpv2.protocol.IGMPv2': {'max_resp_time': 100},
    'pcapkit.protocols.link.l2tpv3.protocol.L2TPv3': {'session_id': 1},
}

#: Whole packets cut at every octet besides those ``make()`` builds, for a class whose
#: defaults build nothing, or leave empty the fields a cut reads short.
OCTETS = {
    # an ASAP_REGISTRATION of a Pool Handle and a Pool Element, and an ASAP_ENDPOINT_KEEP_ALIVE
    'pcapkit.protocols.application.asap.protocol.ASAP': (
        bytes.fromhex('010000440009000761626300000a00380000000100000000ffffffff000400100f170000'
                      '000100080a0000010008000800000001000400100f170001000100080a000001'),
        bytes.fromhex('0701000e123456780009000661620000'),),
    # an RDMA Write, a Send and a Terminate carrying the DDP header it terminates
    'pcapkit.protocols.application.ddp.protocol.DDP': (
        bytes.fromhex('0007c1400000123400000000000000107061796c6f6164'),
        bytes.fromhex('000841430000000000000000000000010000000068656c6c6f'),
        bytes.fromhex('000a414700000000000000020000000100000000001360000012414300000000000000000000'
                      '000100000000000102030405060708090a0b0c0d0e0f101112131415161718191a1b'),),
    # a Relay-forward carrying a Solicit, and a DHCPv4-query with its Unicast flag
    'pcapkit.protocols.application.dhcpv6.protocol.DHCPv6': (
        bytes.fromhex('0c01' '20010db8000000000000000000000001' 'fe800000000000000000000000000002'
                      '0009000a' '0100a1b2' '000800020000'),
        bytes.fromhex('14800000' '00570004' '01020304'),
        bytes.fromhex('18000001' '2a7b3c4d' '000800020000'),),
    # an ENRP_HANDLE_UPDATE of a Pool Element, and an ENRP_LIST_REQUEST
    'pcapkit.protocols.application.enrp.protocol.ENRP': (
        bytes.fromhex('040000500000000100000002000000000009000570000000000a00380000000100000000ffffffff'
                      '000400100f170000000100080a0000010008000800000001000400100f170001000100080a000001'),
        bytes.fromhex('0500000c0000000100000000'),),
    # a Config of an LFBselect-TLV carrying an OPER-TLV
    'pcapkit.protocols.application.forces.protocol.ForCES': (
        bytes.fromhex('1003000c40000001000000020000000000000007600000001000001800000001000000010001000a'
                      '6162636465660000'),),
    'pcapkit.protocols.application.ftp.protocol.FTP': (b'XYZW arg\r\n',),
    'pcapkit.protocols.application.httpv1.protocol.HTTPv1': (b'GET / HTTP/1.1\r\n\r\n',),
    # a command with a literal, server data with one then a status response, and a continuation
    # request, which a cut inside a literal leaves refused
    'pcapkit.protocols.application.imap.protocol.IMAP': (
        b'a1 LOGIN {3+}\r\nabc x\r\n', b'* 2 FETCH (BODY[] {3}\r\nabc)\r\na2 OK [ALERT] done\r\n', b'+ go\r\n'),
    # a CONNECT with a Will, a User Name and a Password, then a PUBLISH at QoS 1 and a
    # SUBSCRIBE, each followed by a PINGREQ, which a cut leaves raw
    'pcapkit.protocols.application.mqttv311.protocol.MQTTv311': (
        bytes.fromhex('101d00044d51545404ce00000001630003742f310002686900027573000170'),
        bytes.fromhex('3b06000161000778' 'c000'), bytes.fromhex('82080001000361' '2f2b01' 'c000')),
    # a CONNECT with properties and Will Properties, a PUBACK with a Reason String, a
    # DISCONNECT with a Reason Code alone, then an AUTH followed by a PINGREQ
    'pcapkit.protocols.application.mqttv5.protocol.MQTTv5': (
        bytes.fromhex('102200044d51545405ce0000051100000e10000163020101000174000000027573000170'),
        bytes.fromhex('400a000910061f0003776879'), bytes.fromhex('e00104'),
        bytes.fromhex('f00e180c150005534352414d16000101' 'c000')),
    # an NGSetupRequest in aligned PER, which no cut of leaves decodable
    'pcapkit.protocols.application.ngap.protocol.NGAP': (
        bytes.fromhex('00150036000004001b00080002f839100001020052400d0500706361706b69742d676e62')
        + bytes.fromhex('0066000d00000000010002f839000000080015400140'),),
    # a response, a command with its whitespace runs, TAKETHIS with its article, and a block
    'pcapkit.protocols.application.nntp.protocol.NNTP': (
        b'223 1 <a@b> ok\r\n', b'ARTICLE\t<a@b> \r\n', b'TAKETHIS <a@b>\r\n..x\r\n.\r\n', b'x\r\n.\r\n'),
    # a control message with data, padding and an authenticator
    'pcapkit.protocols.application.ntp_control.protocol.NTPControl': (
        bytes.fromhex('16020001' '00000000' '00000005') + b'hello' + bytes(3) + bytes.fromhex('00000001')
        + bytes(16),),
    # an NTPv4 message with an extension field and a MAC, and an NTPv3 message with
    # an authenticator
    'pcapkit.protocols.application.ntp_message.protocol.NTPMessage': (
        bytes.fromhex('24020aec' '00000100' '00000200' '0a000001') + bytes(32)
        + bytes.fromhex('01040010') + bytes(12) + bytes.fromhex('00000001') + bytes(16),
        bytes.fromhex('1c020aec' '00000100' '00000200' '0a000001') + bytes(32)
        + bytes.fromhex('00000001') + bytes(8)),
    # a response, a command and the end of a multi-line response
    'pcapkit.protocols.application.pop3.protocol.POP3': (b'+OK 1 2\r\n', b'TOP 1 0\r\n', b'x\r\n.\r\n'),
    # a SIMCO positive reply of every attribute format
    'pcapkit.protocols.application.simco.protocol.SIMCO': (
        bytes.fromhex('0211004edeadbeef0001000403000000000200046368616c00040008d1f500000000003c00050004'
                      '00000007000800066f776e6572210009000c0120110113c400020a000001000a000465110002000b'
                      '000403030000'),),
    # a command, a reply and mail data
    'pcapkit.protocols.application.smtp.protocol.SMTP': (b'EHLO a.example\r\n', b'250-a\r\n250 b\r\n',
                                                          b'x\r\n.\r\n'),
    # a GetRequest-PDU and a Trap-PDU in BER, which no cut of leaves decodable
    'pcapkit.protocols.application.snmpv1.protocol.SNMPv1': (
        bytes.fromhex('302602010004067075626c6963a019020101020100020100300e300c06082b060102010101000500'),
        bytes.fromhex('302702010004067075626c6963a41a06072b06010401bf084004c0000201020100020100430100'
                      '3000')),
    # a GetRequest-PDU and a GetBulkRequest-PDU in BER, which no cut of leaves decodable
    'pcapkit.protocols.application.snmpv2c.protocol.SNMPv2c': (
        bytes.fromhex('302602010104067075626c6963a019020101020100020100300e300c06082b060102010101000500'),
        bytes.fromhex('302602010104067075626c6963a51902010102010002010a300e300c06082b060102010101000500')),
    # a plaintext GetRequest-PDU and an encryptedPDU, of an empty USM, in BER, which no cut
    # of leaves decodable
    'pcapkit.protocols.application.snmpv3.protocol.SNMPv3': (
        bytes.fromhex('3045020103300d020101020201e40401040201030410300e0400020100020100040004000400301f'
                      '04000400a019020101020100020100300e300c06082b060102010101000500'),
        bytes.fromhex('302e020103300d020101020201e40401030201030410300e04000201000201000400040004000408'
                      '6465616462656566')),
    # a version exchange and a KEXINIT packet, each followed by a packet, which a cut leaves raw
    'pcapkit.protocols.application.ssh.protocol.SSH': (
        b'x\r\nSSH-2.0-a b\r\n' + bytes.fromhex('0000000c08146162') + bytes(8),
        (bytes.fromhex('0000000c08146162') + bytes(8)) * 2),
    # a TALI sccp message of version 1.0, and of version 2.0 an sccp message and an mgmt
    # message of a primitive and an operation
    'pcapkit.protocols.application.taliv1.protocol.TALIv1': (
        bytes.fromhex('54414c49736363700c00000102030405060708090a0b'),),
    'pcapkit.protocols.application.taliv2.protocol.TALIv2': (
        bytes.fromhex('54414c49736363700900000102030405060708'),
        bytes.fromhex('54414c496d676d740a0061626364070000007879'),),
    # Hop-by-Hop and Destination Options: Router Alert, then a PadN of eight
    'pcapkit.protocols.internet.hopopt.protocol.HOPOPT': (bytes([17, 1, 5, 2, 0, 0, 1, 8]) + bytes(8),),
    'pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts': (bytes([17, 1, 5, 2, 0, 0, 1, 8]) + bytes(8),),
    # a Type 2 Routing header with a non-zero Reserved field
    'pcapkit.protocols.internet.ipv6_route.protocol.IPv6_Route': (
        bytes([59, 2, 2, 1, 1, 2, 3, 4]) + bytes(15) + b'\x01',),
    # error messages and an Echo with non-zero fixed fields, cut inside them on their own (#2848)
    'pcapkit.protocols.internet.icmpv4.protocol.ICMPv4': (
        bytes.fromhex('0301abcda1a2a3a4') + b'quoted', bytes.fromhex('0c02abcd05a1a2a3') + b'quoted',
        bytes.fromhex('0800abcd12345678') + b'echoed'),
    'pcapkit.protocols.internet.icmpv6.protocol.ICMPv6': (
        bytes.fromhex('0103abcda1a2a3a4') + b'quoted', bytes.fromhex('0200abcd000005dc') + b'quoted',
        bytes.fromhex('0401abcd00000028') + b'quoted', bytes.fromhex('8000abcd12345678') + b'echoed'),
    # a Report of two group records
    'pcapkit.protocols.internet.igmpv3.protocol.IGMPv3': (
        bytes.fromhex('2200c7e100000002') + bytes.fromhex('01000002ef0101010a0000010a000002')
        + bytes.fromhex('02000003ef0202020a0000030a0000040a000005'),),
    # an L2TPv3 control message with Ns, Nr and an AVP, and a data message whose Reserved
    # field is not zero (RFC 3931, sections 3.2.1 and 4.1.2.1)
    # an L2F_CONF with its three sub-options, and a PPP packet with every optional field
    # and its checksum (RFC 2341, sections 4.2.2 and 4.4.2)
    'pcapkit.protocols.link.l2f.protocol.L2F': (
        bytes.fromhex('1001' '01' '00' '0000' '0000' '0019' '01' '02046e617331' '030163' '0400001234'),
        bytes.fromhex('f009' '02' '07' '0001' '0002' '001e' '0002' 'deadbeef' '0000'
                      'ff03c0210901000800000000' 'ff34')),
    'pcapkit.protocols.link.l2tpv3.protocol.L2TPv3': (
        bytes.fromhex('c8030014' '00000001' '00020003' '80080000' '00000001'),
        bytes.fromhex('00031234' '5678ff03') + b'payload'),
    # a Binding Refresh Request carrying a PadN
    'pcapkit.protocols.internet.mh.protocol.MH': (
        bytes([59, 1, 5, 0, 0, 0, 0, 1, 0x80, 0, 0, 0x10, 1, 2, 0, 0]),),
    # an initiating message of one IE of each other member of the AP family, in aligned
    # PER, as tests/protocols/application/test_ap_unit.py builds it (#3012)
    **{f'pcapkit.protocols.application.{name.lower()}.protocol.{name}': (bytes.fromhex(octets),)
       for name, octets in (
           ('S1AP', '00000009000001000000020007'), ('RUA', '000100080000010007000100'),
           ('HNBAP', '00030008000001000c400100'), ('NBAP', '0005200009000001007c00020007'),
           ('X2AP', '00000009000001000a00020007'), ('SABP', '000000080000010001400100'),
           ('RNA', '0002000a00000100070003123456'), ('M2AP', '00000009000001000000020007'),
           ('M3AP', '00000009000001000000020007'), ('XwAP', '0002000a00000100080003000006'),
           ('XnAP', '00000009000001004900020007'), ('F1AP', '00000009000001004e00020007'),
           ('E1AP', '00000009000001003900020007'), ('E2AP', '00080009000001000500020007'))},
}

#: Classes no octets are cut for, and why.
NOT_CUT = {
    'pcapkit.protocols.misc.checksum.ip_pseudo.protocol.IP_Pseudo':
        'is built from an IP layer, and is no header on the wire',
    'pcapkit.protocols.misc.pcap.frame.protocol.Frame':
        "reads its record by the global header of its savefile",
    'pcapkit.protocols.misc.pcapng.protocol.PCAPNG':
        'reads its block by the section and interfaces before it',
}


def _concrete() -> 'Iterator[tuple[str, type]]':
    """Every concrete protocol class, by qualified name."""
    import pcapkit.protocols as package
    from pcapkit.protocols.protocol import ProtocolBase

    for info in pkgutil.walk_packages(package.__path__, 'pcapkit.protocols.'):
        if 'NotImplemented' not in info.name:
            importlib.import_module(info.name)
    seen = set()  # type: set[type]
    pending = [ProtocolBase]  # type: list[type]
    found = {}  # type: dict[str, type]
    while pending:
        klass = pending.pop()
        if klass in seen:
            continue
        seen.add(klass)
        pending.extend(klass.__subclasses__())
        if klass.__module__.startswith('pcapkit.protocols.') and not inspect.isabstract(klass):
            found[f'{klass.__module__}.{klass.__qualname__}'] = klass
    for name in sorted(found):
        yield name, found[name]


def _differing(parsed: 'Any', rebuilt: 'Any') -> 'tuple[str, ...]':
    """The keys whose values ``parsed`` and ``rebuilt`` do not share, in order."""
    keys = list(dict.fromkeys([*parsed, *rebuilt]))
    return tuple(key for key in keys if key not in parsed or key not in rebuilt or parsed[key] != rebuilt[key])


class CutHeaderValuesTests(unittest.TestCase):
    """Every protocol class rebuilds the values its parse read, at every cut."""

    def setUp(self) -> None:
        # a cut header warns that its length runs past the data, which is the point
        catcher = warnings.catch_warnings()
        catcher.__enter__()  # pylint: disable=unnecessary-dunder-call
        self.addCleanup(catcher.__exit__, None, None, None)
        warnings.simplefilter('ignore')

    def packets(self, name: str, klass: type) -> 'Iterator[bytes]':
        """The whole packets of ``klass`` to cut: its ``make()`` header, if it builds, and its octets."""
        from pcapkit.utilities.exceptions import BaseError, CaughtByCaller, ProtocolError

        try:
            with CaughtByCaller(ProtocolError):
                yield klass.from_fields(**MAKE.get(name, {})).data
        except BaseError:
            pass  # its defaults build nothing, so its octets are below
        yield from OCTETS.get(name, ())

    def cuts(self) -> 'Iterator[tuple[str, bytes, Any]]':
        """Every class, the octets captured, and their parse, for each cut a class reads."""
        from pcapkit.utilities.exceptions import BaseError, CaughtByCaller, ProtocolError

        for name, klass in _concrete():
            if name in NOT_CUT:
                continue
            for whole in self.packets(name, klass):
                for count in range(1, len(whole)):
                    raw = whole[:count]
                    try:
                        with CaughtByCaller(ProtocolError):
                            layer = klass(raw, count)
                    except BaseError:
                        continue  # refused, as a cut header may be
                    yield name, raw, layer

    def test_every_class_is_cut(self) -> None:
        # a class with neither a header nor octets to cut is named, with its reason
        from pcapkit.utilities.exceptions import BaseError, CaughtByCaller, ProtocolError

        names = dict(_concrete())
        self.assertLessEqual(set(NOT_CUT) | set(MAKE) | set(OCTETS), set(names))
        for name, klass in names.items():
            with self.subTest(protocol=name):
                try:
                    with CaughtByCaller(ProtocolError):
                        built = klass.from_fields(**MAKE.get(name, {})) is not None
                except (BaseError, TypeError):
                    built = False
                self.assertEqual(name in NOT_CUT, not built and name not in OCTETS)

    def test_every_cut_rebuilds_its_values(self) -> None:
        # read at the width its parse read the header at, as __short_width__ records
        for name, raw, layer in self.cuts():
            for path, data in (('model', layer.info), ('dict', layer.info.to_dict())):
                with self.subTest(protocol=name, captured=raw.hex(), path=path):
                    rebuilt = type(layer).from_data(data)
                    self.assertEqual(rebuilt.data, raw)
                    self.assertEqual(_differing(layer.info, rebuilt.info), ())


if __name__ == '__main__':
    unittest.main()
