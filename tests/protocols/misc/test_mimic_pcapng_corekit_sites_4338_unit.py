# -*- coding: utf-8 -*-
"""GitHub issue #4338: PCAP-NG's engine choices, and those corekit took, read the ``mimic`` modules.

PCAP-NG's reading of a Block Total Length off a multiple of 4 is the
``'unaligned_padding'`` site, and its ``area_length_mimic``, which moved to its ``mimic``
module, is a site per area there (#4356). :func:`~pcapkit.corekit.checksum.spec.no_ipv6_pseudo` and
:func:`~pcapkit.corekit.schema.domain_name.read_compressed_name` read no engine and
take a verdict instead, which ICMPv6 and OSPFv3 ask of their ``'ipv4_pseudo'`` sites,
DNS of its ``'name_text'`` site, and DHCP of its ``'domain_name_text'`` one. Each
must give what the old code gave under every :envvar:`PCAPKIT_MIMIC` value. The
``old_*`` functions are the base's expressions, copied verbatim but for
``config.MIMIC``, which they take as ``engine``.

"""
import io
import types
import unittest

from tests._support import VALUES, mimic

#: Test tier (#1958): a process variable's switch at each site, interpreter-independent
#: pure Python.
__tier__ = 'LATEST'


def old_rounded(engine):
    """The base's ``PCAPNG.read`` and ``PCAPNG._read_block_unaligned`` choice of a padded read."""
    return engine in ('wireshark', 'scapy')


def old_read_padding(engine):
    """The base's ``PCAPNG._read_block_unaligned`` choice of the padding octets as read."""
    return engine == 'wireshark'


def old_read_block_unaligned(engine, self, packet):
    """The base's ``PCAPNG._read_block_unaligned``."""
    import io
    import sys
    from typing import cast

    from pcapkit.const.pcapng.block_type import BlockType as Enum_BlockType
    from pcapkit.corekit.const.capture import BLOCK_MINIMUM, BYTE_ORDER_MAGIC, GENERIC_BLOCK_MINIMUM
    from pcapkit.corekit.schema.byteorder import packet_byteorder
    from pcapkit.corekit.schema.padding import pad_length

    start = self._file.tell()
    head = self._file.read(8)
    order = packet_byteorder(packet)
    if head[:4] == Enum_BlockType.Section_Header_Block.to_bytes(4, 'big'):
        # NOTE: A section header's byte order is its Byte-Order Magic's, which follows the length.
        orders = {BYTE_ORDER_MAGIC.to_bytes(4, 'big'): 'big', BYTE_ORDER_MAGIC.to_bytes(4, 'little'): 'little'}
        order = cast("Literal['big', 'little']", orders.get(self._file.read(4), ''))
    self._file.seek(start, io.SEEK_SET)
    if not order or len(head) < 8:
        return None
    declared = int.from_bytes(head[4:8], order)
    if not declared % 4 or declared < GENERIC_BLOCK_MINIMUM:
        return None

    padded = declared + pad_length(declared, 4)
    rounded = engine in ('wireshark', 'scapy')
    kind = int.from_bytes(head[:4], order)
    if not rounded and (kind in self.SHORT_PACKET_TYPES and declared < BLOCK_MINIMUM[kind]
                        or declared < self.SHORT_HEADER_TYPES.get(kind, 0)):
        return None
    # NOTE: Bounded at ``sys.maxsize``, past which the read raises OverflowError rather than
    # coming back short, as a block the stream ends inside does (#1975).
    octets = self._file.read(min(padded if rounded else declared, sys.maxsize))
    self._file.seek(start, io.SEEK_SET)
    if len(octets) < (padded if rounded else declared):
        return None

    # NOTE: The trailing copy grows as a C ``uint32_t`` does, so it cannot outgrow its field.
    trailer = int.from_bytes(octets[-4:], order)
    if engine == 'wireshark':
        body, trailer = octets[8:-4], trailer + pad_length(trailer, 4)
    else:
        body, trailer = octets[8:declared - 4] + bytes(padded - declared), trailer + padded - declared
    octets = octets[:4] + padded.to_bytes(4, order) + body + (trailer & 0xFFFF_FFFF).to_bytes(4, order)
    return octets, declared


def unaligned_blocks():
    """Blocks off 32 bits, whose octets past their length, read as padding, are not zeros."""
    for order in ('little', 'big'):
        for kind, body, after in ((0x0BAD, b'abcde', b'XYZ'), (0x0BAD, b'a', b'\x01\x02\x03'),
                                  (6, bytes(23), b'\xff\xff'), (0x0A0D0D0A, b'\x1a\x2b\x3c\x4d' + bytes(17), b'Q'),
                                  (0x0BAD, b'abcde', b''), (6, bytes(8), b'XYZ')):
            declared = 12 + len(body)
            yield order, (kind.to_bytes(4, order) + declared.to_bytes(4, order) + body + declared.to_bytes(4, order)
                          + after)


def old_no_ipv6_pseudo(engine, context):
    """The base's ``no_ipv6_pseudo``."""
    return context.pseudo.version != 6 and engine != 'wireshark'


def old_read_compressed_name(engine, data, pos, model, *, alias='DNS'):
    """The base's ``read_compressed_name``."""
    from pcapkit.corekit.const.domain_name import NAME_LIMIT
    from pcapkit.corekit.schema.domain_name import name_length, name_to_text, read_name

    forward = []
    wireshark = engine == 'wireshark'

    def follow(offset, target):
        if target > offset:
            forward.append((offset, target))
        return not wireshark or target != offset + 4

    labels, literal, pointer, end = read_name(data, pos, follow=follow, alias=alias)
    if wireshark and (name_length(labels) > NAME_LIMIT or any(target == offset + 4 for offset, target in forward)):
        text = None
    else:
        text = name_to_text(labels)
    name = model(name=text, labels=labels, literal=literal, pointer=pointer)
    if forward:
        name.__update__([('__forward__', forward[0])])
    return name, end


def label(size, octet=b'a'):
    """A label of ``size`` octets."""
    return bytes([size]) + octet * size


#: Names to read, as ``(data, pos)``: plain, pointers to their own offset plus 4, a back
#: pointer, a forward one, a name over 255 octets, one of exactly 255, and a pointer loop.
NAMES = (
    (label(3) + label(3) + b'\x00', 0),
    (b'\xc0\x05' + b'\x00\x00\x00' + label(3) + b'\x00', 0),
    (b'\xc0\x04' + b'\x00\x00' + label(3) + b'\x00', 0),
    (b'\x00\x00' + b'\xc0\x06' + b'\x00\x00' + label(2) + b'\x00', 2),
    (label(3) + b'\x00' + label(2) + b'\xc0\x00', 5),
    (label(2) + b'\xc0\x07' + label(1) + b'\x00' + label(1) + b'\x00', 0),
    (b''.join(label(63) for _ in range(4)) + b'\x00', 0),
    (b''.join(label(63) for _ in range(3)) + label(61) + b'\x00', 0),
    (label(63) * 3 + b'\xc0\x00', 192),
)


class TestPCAPNG(unittest.TestCase):
    """The ``'unaligned_padding'`` site gives the base's layout, and the hook its old home's."""

    def test_site(self) -> 'None':
        from pcapkit.protocols.misc.pcapng.mimic import MIMIC_RULES
        from pcapkit.utilities.conformance import engine_verdict

        for value in VALUES:
            with self.subTest(value=value), mimic(value):
                layout = engine_verdict(MIMIC_RULES.unaligned_padding)
                self.assertEqual(layout is not None, old_rounded(value))
                self.assertEqual(layout == 'read', old_read_padding(value))

    def test_read(self) -> 'None':
        from pcapkit.protocols.misc.pcapng.protocol import PCAPNG

        seen = set()
        for value in VALUES:
            for order, octets in unaligned_blocks():
                with self.subTest(value=value, order=order, octets=octets.hex()), mimic(value):
                    got, old = (method(types.SimpleNamespace(
                        _file=io.BytesIO(octets), SHORT_PACKET_TYPES=PCAPNG.SHORT_PACKET_TYPES,
                        SHORT_HEADER_TYPES=PCAPNG.SHORT_HEADER_TYPES), {'byteorder': order})
                        for method in (PCAPNG._read_block_unaligned,
                                       lambda reader, packet: old_read_block_unaligned(value, reader, packet)))
                    self.assertEqual(got, old)
                    seen.add((value, got is None))
        # NOTE: Each engine reads a block, and the default leaves one out.
        self.assertLessEqual({(value, False) for value in VALUES}, seen)
        self.assertIn((None, True), seen)

    def test_hook_moved(self) -> 'None':
        from pcapkit.protocols.misc.pcapng import mimic, schema

        self.assertNotIn('area_length_mimic', schema.__all__)
        self.assertFalse(hasattr(mimic, 'area_length_mimic'))
        sites = {field.length_site.key for field in vars(schema).values()
                 if isinstance(field, type) and issubclass(field, schema.Schema)
                 for field in vars(field).values()
                 if isinstance(field, schema.OptionAreaField) and field.length_site is not None
                 and mimic.MIMIC_RULES[field.length_site.key] is field.length_site}
        self.assertEqual(sites, {f'{area}_length' for area in (
            'shb_option', 'idb_option', 'epb_option', 'pb_option', 'nrb_record', 'nrb_option', 'isb_option',
            'dsb_option')})


class TestPseudoHeader(unittest.TestCase):
    """``no_ipv6_pseudo`` takes its answer from the caller, as the base read it."""

    def test_sites(self) -> 'None':
        from pcapkit.corekit.checksum.spec import no_ipv6_pseudo
        from pcapkit.protocols.application.ospfv3.mimic import MIMIC_RULES as OSPFV3
        from pcapkit.protocols.internet.icmpv6.mimic import MIMIC_RULES as ICMPV6
        from pcapkit.utilities.conformance import engine_verdict

        for version in (4, 6):
            context = types.SimpleNamespace(pseudo=types.SimpleNamespace(version=version))
            for value in VALUES:
                with mimic(value):
                    for table in (ICMPV6, OSPFV3):
                        with self.subTest(version=version, value=value, table=table):
                            self.assertEqual(no_ipv6_pseudo(context, verdict=engine_verdict(table.ipv4_pseudo)),
                                             old_no_ipv6_pseudo(value, context))

    def test_verdict(self) -> 'None':
        from pcapkit.corekit.checksum.spec import no_ipv6_pseudo

        ipv4 = types.SimpleNamespace(pseudo=types.SimpleNamespace(version=4))
        ipv6 = types.SimpleNamespace(pseudo=types.SimpleNamespace(version=6))
        for value in VALUES:
            with self.subTest(value=value), mimic(value):
                self.assertTrue(no_ipv6_pseudo(ipv4))
                self.assertFalse(no_ipv6_pseudo(ipv4, verdict='accept'))
                self.assertTrue(no_ipv6_pseudo(ipv4, verdict='refuse'))
                self.assertFalse(no_ipv6_pseudo(ipv6))
                self.assertFalse(no_ipv6_pseudo(ipv6, verdict='accept'))


class TestNames(unittest.TestCase):
    """``read_compressed_name`` takes its answer from the caller, and reads as the base read."""

    def test_sites(self) -> 'None':
        from pcapkit.corekit.schema.domain_name import read_compressed_name
        from pcapkit.protocols.application.dhcp.data import DomainName as Data_DomainName
        from pcapkit.protocols.application.dhcp.mimic import MIMIC_RULES as DHCP
        from pcapkit.protocols.application.dns.data import Name as Data_Name
        from pcapkit.protocols.application.dns.mimic import MIMIC_RULES as DNS
        from pcapkit.utilities.conformance import engine_verdict
        from pcapkit.utilities.exceptions import ProtocolError

        cases = ((DNS.name_text, Data_Name), (DHCP.domain_name_text, Data_DomainName))
        for value in VALUES:
            with mimic(value):
                for (site, model), (data, pos) in ((case, name) for case in cases for name in NAMES):
                    with self.subTest(value=value, site=site.key, data=data, pos=pos):
                        try:
                            old = old_read_compressed_name(value, data, pos, model)
                        except ProtocolError as exc:
                            with self.assertRaisesRegex(ProtocolError, str(exc)):
                                read_compressed_name(data, pos, model, verdict=engine_verdict(site))
                            continue
                        new = read_compressed_name(data, pos, model, verdict=engine_verdict(site))
                        self.assertEqual((dict(new[0].__dict__), new[1]), (dict(old[0].__dict__), old[1]))

    def test_verdict(self) -> 'None':
        from pcapkit.corekit.schema.domain_name import read_compressed_name
        from pcapkit.protocols.application.dns.data import Name as Data_Name

        loop, _ = NAMES[3]
        long, _ = NAMES[6]
        for value in VALUES:
            with self.subTest(value=value), mimic(value):
                self.assertEqual(read_compressed_name(loop, 2, Data_Name)[0].name, 'aa.')
                self.assertIsNone(read_compressed_name(loop, 2, Data_Name, verdict='expand')[0].name)
                self.assertIsNotNone(read_compressed_name(long, 0, Data_Name)[0].name)
                self.assertIsNone(read_compressed_name(long, 0, Data_Name, verdict='expand')[0].name)


if __name__ == '__main__':
    unittest.main()
