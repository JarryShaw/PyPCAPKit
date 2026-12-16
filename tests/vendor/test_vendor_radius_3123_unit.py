# -*- coding: utf-8 -*-
"""GitHub issue #3123: the RADIUS crawlers, and the data types the dissector reads by.

The crawlers read IANA's ``radius-types`` registry. Each fixture is an excerpt of
its CSV, read on 2026-12-14, fed through the crawler's own ``request``, ``count``
and ``process`` with no network call. The Attribute Types CSV holds the standard
space and, as ``Type.Extended-Type`` rows, the extended spaces of :rfc:`6929`,
which two crawlers split between them. :class:`DataTypeTests` holds
:attr:`RADIUS.__attribute__ <pcapkit.protocols.application.radius.protocol.RADIUS.__attribute__>`
to the data type each committed member's comment gives.

The suite is unit-tier (see :mod:`tests._tiers`): it reads no capture and makes
no network call.

"""
from __future__ import annotations

import importlib.util
import pathlib
import re
import unittest
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): renders constant modules from recorded data, which the vendor
#: scripts regenerate on one interpreter.
__tier__ = 'LATEST'

#: Repository root, i.e. the grandparent of the directory holding this file.
ROOT = pathlib.Path(__file__).resolve().parents[2]

#: Every distribution importing :mod:`pcapkit.vendor` needs.
VENDOR_DEPS = ('requests', 'bs4', 'html5lib')

#: Whether the crawlers are importable at all.
HAS_VENDOR_DEPS = all(importlib.util.find_spec(name) is not None for name in VENDOR_DEPS)

#: An excerpt of ``radius-types-27.csv``, Packet Type Codes.
CODE = (
    'Decimal,Message,Reference\r\n'
    '1,Access-Request,[RFC 2865]\r\n'
    '6,Accounting-Status (now Interim Accounting),[RFC 3575]\r\n'
    '28,Reserved,\r\n'
    '35-39,Unassigned,\r\n'
    '40,Disconnect-Request,[RFC 3575]; [RFC 5176]\r\n'
    '53-249,Unassigned,\r\n'
)

#: An excerpt of ``radius-types-2.csv``, Attribute Types, of both spaces.
ATTRIBUTE = (
    'Value,Description,Data Type,Reference\r\n'
    '1,User-Name,text,[RFC 2865]\r\n'
    '17,Unassigned,,\r\n'
    '79,EAP-Message,concat,[RFC 2869]\r\n'
    '192-223,Experimental Use,,[RFC 3575]\r\n'
    '241,Extended-Attribute-1,extended,[RFC 6929]\r\n'
    '241.1,Frag-Status,integer,[RFC 7499]\r\n'
    '241.5,IP-Port-Limit-Info,tlv,"[RFC 8045, Section 3.1.1]"\r\n'
    '241.{13-25},Unassigned,,\r\n'
    '241.26,Extended-Vendor-Specific-1,evs,[RFC 6929]\r\n'
    '241.{241-255},Reserved,,[RFC 6929]\r\n'
    '245,Extended-Attribute-5,long-extended,[RFC 6929]\r\n'
    '245.1,SAML-Assertion,text,[RFC 7833]\r\n'
    '247-255,Reserved,,[RFC 3575]\r\n'
)

#: An excerpt of ``data-type.csv``, Data Types.
DATA_TYPE = (
    'Value,Description,Reference\r\n'
    '1,integer,[RFC 2865]; [RFC 8044]\r\n'
    '7,ifid,[RFC 3162]; [RFC 8044]\r\n'
    '16,long-extended,[RFC 6929]; [RFC 8044]\r\n'
)

#: An excerpt of ``radius-types-6.csv``, the values of Framed-Routing (#3706).
FRAMED_ROUTING = (
    'Value,Description,Reference\r\n'
    '0,None,\r\n'
    '1,Send routing packets,\r\n'
)

#: An excerpt of ``radius-types-10.csv``, the values of Acct-Status-Type.
ACCT_STATUS_TYPE = (
    'Value,Description,Reference\r\n'
    '1,Start,[RFC 2866]\r\n'
    '4,Reserved,\r\n'
    '5,Reserved,\r\n'
    '20-216,Unassigned,\r\n'
)

#: An excerpt of ``radius-types-19.csv``, the Namespace IDs of Operator-Name.
OPERATOR_NAMESPACE = (
    'Identifier,Token,Contact,Reference\r\n'
    '0x00-0x29,Reserved,,[RFC 5580]\r\n'
    '0x30,TADIG,TD.13 Coordinator,[RFC 5580]\r\n'
    '0xFF,Reserved,,[RFC 5580]\r\n'
)

#: The tail of each missing-value branch, the fallback resolving a value no range holds.
FALLBACK = "return cls._unregistered_member(value, 'Unassigned')"


def _members(enum: 'list[str]') -> 'list[str]':
    """The member line of each rendered entry."""
    return [entry.split('\n    ')[-1] for entry in enum]


@unittest.skipUnless(HAS_VENDOR_DEPS, f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class RADIUSCrawlerTests(unittest.TestCase):
    """The rendered RADIUS members and ranges, line by line."""

    @staticmethod
    def _process(cls: 'Any', text: 'str') -> 'tuple[list[str], list[str]]':
        """``process`` as ``__init__`` would run it, without the fetch and the write."""
        vendor = cls.__new__(cls)
        vendor.NAME = cls.__name__
        vendor.DOCS = cls.__doc__
        lines = vendor.request(text)
        vendor.record = vendor.count(lines)
        return vendor.process(lines)

    def test_packet_type_codes(self) -> None:
        from pcapkit.vendor.radius.code import Code

        enum, miss = self._process(Code, CODE)
        self.assertEqual(_members(enum), ['Access_Request = 1', 'Accounting_Status = 6', 'Reserved_28 = 28',
                                          'Disconnect_Request = 40'])
        self.assertEqual(enum[3].split('\n')[0], '#: Disconnect-Request [:rfc:`3575`][:rfc:`5176`]')
        self.assertEqual(miss[0::3], ['if 35 <= value <= 39:', 'if 53 <= value <= 249:', FALLBACK])

    def test_attribute_types_read_the_standard_space(self) -> None:
        """A dotted row is an extended space's, and the data type rides in the comment."""
        from pcapkit.vendor.radius.attribute import Attribute

        enum, miss = self._process(Attribute, ATTRIBUTE)
        self.assertEqual(_members(enum), ['User_Name = 1', 'Unassigned_17 = 17', 'EAP_Message = 79',
                                          'Extended_Attribute_1 = 241', 'Extended_Attribute_5 = 245'])
        self.assertEqual([entry.split('\n')[0] for entry in enum][2:5:2], [
            '#: EAP-Message (concat) [:rfc:`2869`]', '#: Extended-Attribute-5 (long-extended) [:rfc:`6929`]'])
        self.assertEqual(miss, [
            'if 192 <= value <= 223:', '    #: Experimental Use [:rfc:`3575`]',
            "    return cls._unregistered_member(value, 'Experimental_Use')",
            'if 247 <= value <= 255:', '    #: Reserved [:rfc:`3575`]',
            "    return cls._unregistered_member(value, 'Reserved')",
            FALLBACK,
        ])

    def test_extended_attribute_types_read_the_dotted_rows(self) -> None:
        """A ``Type.Extended-Type`` is the Type times 256 plus the Extended-Type, in hexadecimal."""
        from pcapkit.vendor.radius.extended_attribute import ExtendedAttribute

        enum, miss = self._process(ExtendedAttribute, ATTRIBUTE)
        self.assertEqual(_members(enum), ['Frag_Status = 0xF101', 'IP_Port_Limit_Info = 0xF105',
                                          'Extended_Vendor_Specific_1 = 0xF11A', 'SAML_Assertion = 0xF501'])
        self.assertEqual(enum[1].split('\n')[0], '#: IP-Port-Limit-Info (241.5, tlv) [:rfc:`8045#section-3.1.1`]')
        self.assertEqual(miss, [
            'if 0xF10D <= value <= 0xF119:', '    #: Unassigned (241.{13-25})',
            "    return cls._unregistered_member(value, 'Unassigned')",
            'if 0xF1F1 <= value <= 0xF1FF:', '    #: Reserved (241.{241-255}) [:rfc:`6929`]',
            "    return cls._unregistered_member(value, 'Reserved')",
            FALLBACK,
        ])

    def test_data_types(self) -> None:
        """Each name is the method name the dissector reads the type by, its hyphen an underscore."""
        from pcapkit.vendor.radius.data_type import DataType

        enum, miss = self._process(DataType, DATA_TYPE)
        self.assertEqual(_members(enum), ['integer = 1', 'ifid = 7', 'long_extended = 16'])
        self.assertEqual(miss, [FALLBACK])

    def test_attribute_values_read_each_value_registry(self) -> None:
        """Issue #3706: a reserved word takes a trailing underscore, and every registry the fallback."""
        from pcapkit.vendor.radius.acct_status_type import AcctStatusType
        from pcapkit.vendor.radius.framed_routing import FramedRouting
        from pcapkit.vendor.radius.operator_namespace import OperatorNamespace

        enum, miss = self._process(FramedRouting, FRAMED_ROUTING)
        self.assertEqual(_members(enum), ['None_ = 0', 'Send_routing_packets = 1'])
        self.assertEqual(miss, [FALLBACK])
        enum, miss = self._process(AcctStatusType, ACCT_STATUS_TYPE)
        self.assertEqual(_members(enum), ['Start = 1', 'Reserved_4 = 4', 'Reserved_5 = 5'])
        self.assertEqual(miss[0::3], ['if 20 <= value <= 216:', FALLBACK])
        # NOTE: The Contact column is dropped, and a Namespace ID is in decimal where it is one.
        enum, miss = self._process(OperatorNamespace, OPERATOR_NAMESPACE)
        self.assertEqual(_members(enum), ['TADIG = 48', 'Reserved_255 = 255'])
        self.assertEqual(enum[0].split('\n')[0], '#: TADIG [:rfc:`5580`]')
        self.assertEqual(miss[0::3], ['if 0x00 <= value <= 0x29:', FALLBACK])


class RegistryTests(unittest.TestCase):
    """The committed enumerations resolve every value in their spaces."""

    def test_every_code_and_attribute_type_resolves(self) -> None:
        from pcapkit.const.radius.attribute import Attribute
        from pcapkit.const.radius.code import Code

        for enum in (Code, Attribute):
            for value in range(0x100):
                with self.subTest(enum=enum.__name__, value=value):
                    self.assertEqual(int(enum.get(value)), value)
            with self.assertRaises(ValueError):
                enum.get(0x100)
        self.assertEqual((Attribute.get(17).name, Attribute.get(200).name, Attribute.get(250).name),
                         ('Unassigned_17', 'Experimental_Use', 'Reserved'))

    def test_extended_types_span_the_six_extended_spaces(self) -> None:
        from pcapkit.const.radius.extended_attribute import ExtendedAttribute

        self.assertEqual(ExtendedAttribute.SAML_Assertion, 0xF501)
        for value, name in ((0xF100, 'Unassigned'), (0xF10D, 'Unassigned'), (0xF1F1, 'Reserved'),
                            (0xF6FF, 'Reserved'), (0xF61A, 'Extended_Vendor_Specific_6')):
            with self.subTest(value=hex(value)):
                self.assertEqual(ExtendedAttribute.get(value).name, name)
        for value in (0xF0FF, 0xF700):
            with self.subTest(value=hex(value)), self.assertRaises(ValueError):
                ExtendedAttribute.get(value)


class DataTypeTests(unittest.TestCase):
    """``RADIUS.__attribute__`` reads each assigned code by the data type IANA gives it."""

    #: A committed member, its comment's name, data type in parentheses, and its line.
    MEMBER = re.compile(r'^    #: [^\n(]*\((?:\d+\.\d+, )?(?P<dtype>[a-z0-9-]+)\)[^\n]*\n    (?P<name>\w+) = ',
                        re.MULTILINE)

    def test_each_typed_member_is_registered_by_its_type(self) -> None:
        from pcapkit.const.radius.attribute import Attribute
        from pcapkit.const.radius.extended_attribute import ExtendedAttribute
        from pcapkit.protocols.application.radius.protocol import RADIUS

        expected = {}  # type: dict[Any, str]
        for enum, module in ((Attribute, 'attribute'), (ExtendedAttribute, 'extended_attribute')):
            source = (ROOT / 'pcapkit' / 'const' / 'radius' / f'{module}.py').read_text(encoding='utf-8')
            for match in self.MEMBER.finditer(source):
                expected[enum[match['name']]] = match['dtype'].replace('-', '_')
        self.assertGreater(len(expected), 0)
        self.assertEqual(dict(RADIUS.__attribute__), expected)


class ValueRegistryTests(unittest.TestCase):
    """Issue #3706: each ``enum`` attribute reads its values by the registry IANA titles with it."""

    #: The attribute a value registry's title names, as its generated class docstring repeats it.
    TITLE = re.compile(r'^    """\[(?P<name>\w+)\] [^"\n]*\bAttribute (?P<code>\d+)\b', re.MULTILINE)

    def test_each_enum_attribute_reads_the_registry_titled_with_it(self) -> None:
        import importlib

        from pcapkit.const.radius.attribute import Attribute
        from pcapkit.protocols.application.radius.protocol import _VALUES, RADIUS

        titled = {}  # type: dict[Any, Any]
        for path in sorted((ROOT / 'pcapkit' / 'const' / 'radius').glob('*.py')):
            match = self.TITLE.search(path.read_text(encoding='utf-8'))
            if match is not None:
                module = importlib.import_module(f'pcapkit.const.radius.{path.stem}')
                titled.setdefault(Attribute(int(match['code'])), []).append(getattr(module, match['name']))
        self.assertEqual(len(sum(titled.values(), [])), 23)
        expected = {code: registries[0] for code, registries in titled.items() if RADIUS.__attribute__[code] == 'enum'}
        self.assertEqual({code: registry.klass for code, registry in _VALUES.items()}, expected)
        self.assertEqual(len(expected), 19)
