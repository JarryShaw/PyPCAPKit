# -*- coding: utf-8 -*-
"""The ICMP extension object and experimental mobility crawlers render the committed modules (#3745).

The extension object classes (RFC 4884, section 10) and the sub-types of classes 1 to
4 and 6 are crawled from the CSVs of IANA's ``icmp-parameters`` registries, the type 41
subtypes from its Experimental Mobility Protocol Subtype Registry, and the CARD option
types from the rows of RFC 4065 in two more, the Mobile IP extensions of ICMP Router
Discovery messages and the IPv6 Neighbor Discovery options. Each fixture is its CSV,
whole but for the Neighbor Discovery options, fed through the crawler's own
``request``, ``count`` and ``context``. IANA keeps no registry of the CXTP message
types, so their crawler reads a ``DATA`` literal transcribed from RFC 4067, section
2.5. Nothing is fetched or written.

"""
from __future__ import annotations

import ast
import inspect
import pathlib
import runpy
import tempfile
import textwrap
import unittest
import warnings
from typing import TYPE_CHECKING
from unittest import mock

from tests.vendor._crawler import ROOT, import_from_checkout, make_crawler, normalize, render

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): the vendor extra is installed on latest alone, as for the
#: other crawler tests.
__tier__ = 'LATEST'


def _csv(*rows: 'str') -> 'str':
    """A CSV export, its rows joined at IANA's CRLF record separators."""
    return '\r\n'.join(rows) + '\r\n'


#: ``icmp-parameters-ext-classes.csv``, the ICMP Extension Object Classes.
EXTENSION_CLASS = _csv(
    'Class Value,Class Name,Reference',
    '1,MPLS Label Stack Class,[RFC 4950]',
    '2,Interface Information Object,[RFC 5837]',
    '3,Interface Identification Object,[RFC 8335]',
    '4,Extended Information,[RFC 8883]',
    '5,Node Identification Object,[draft-fenner-intarea-extended-icmp-hostid-01]',
    '6,Reflect All,[RFC-ietf-6man-icmpv6-reflection-19]',
    '7,Extended Interface Information Object,"[draft-mitchell-intarea-rfc5837bis-02, Section 5]"',
    '8-246,Unassigned,',
    '247-255,Reserved for Private Use,[RFC 4884]',
)

#: ``icmp-parameters-ext-class-1.csv``, the sub-types of the MPLS Label Stack Class.
MPLS_LABEL_STACK_SUBTYPE = _csv(
    'C-Type (Value),Description,Reference',
    '0,Reserved,[RFC 4950]',
    '1,Incoming MPLS Label Stack,[RFC 4950]',
    '2-246,Unassigned,',
    '247-255,Reserved for private use,[RFC 4950]',
)

#: ``icmp-parameters-ext-class-2.csv``, the bits of an Interface Information Object's C-Type.
INTERFACE_INFORMATION_SUBTYPE = _csv(
    'C-Type (Value),Description,Reference',
    '0-1,Interface Role field,[RFC 5837]',
    '2,Unallocated - allocatable with Standards Action,[RFC 5837]',
    '3,Unallocated - allocatable with Standards Action,[RFC 5837]',
    '4,ifIndex included,[RFC 5837]',
    '5,IP Address Sub-object included,[RFC 5837]',
    '6,Name Sub-object included,[RFC 5837]',
    '7,MTU included,[RFC 5837]',
)

#: ``icmp-parameters-ext-class-2-if-roles.csv``, the values of its Interface Role field.
INTERFACE_ROLE = _csv(
    'Value,Description,Reference',
    '0,Incoming IP Interface,[RFC 5837]',
    '1,Sub-IP Component of Incoming IP Interface,[RFC 5837]',
    '2,Outgoing IP Interface,[RFC 5837]',
    '3,IP Next-hop,[RFC 5837]',
)

#: ``icmp-parameters-ext-class-3.csv``, the sub-types of the Interface Identification Object.
INTERFACE_IDENTIFICATION_SUBTYPE = _csv(
    'Codes,Description,Reference',
    '0,Reserved,[RFC 8335]',
    '1,Identifies Interface By Name,[RFC 8335]',
    '2,Identifies Interface By Index,[RFC 8335]',
    '3,Identifies Interface By Address,[RFC 8335]',
    '4-255,Unassigned,',
)

#: ``icmp-parameters-ext-class-4.csv``, the sub-types of the Extended Information object.
EXTENDED_INFORMATION_SUBTYPE = _csv(
    'Value,Description,Reference',
    '0,Reserved,[RFC 8883]',
    '1,Pointer,[RFC 8883]',
)

#: ``icmp-parameters-ext-class-6.csv``, the sub-types of the Reflect All object.
REFLECT_ALL_SUBTYPE = _csv(
    'C-Type (Value),Description,Reference',
    '0,Request,[RFC-ietf-6man-icmpv6-reflection-19]',
    '1,Reply - No Error,[RFC-ietf-6man-icmpv6-reflection-19]',
    '2,Reply - Unsupported Object,[RFC-ietf-6man-icmpv6-reflection-19]',
    '3-255,Unassigned,',
)

#: ``ex-mobility-subtypes-1.csv``, the Experimental Mobility Protocol Subtype Registry,
#: which lists a subtype's protocol or message before its value.
MOBILITY_SUBTYPE = _csv(
    'Protocol/Message,Subtype,Reference',
    'CARD,0,[RFC 4066]',
    'CXTP,1,[RFC 4067]',
    'RtSolPr,2,[RFC 4068]',
    'PrRtAdv,3,[RFC 4068]',
    'HI,4,[RFC 4068]',
    'HAck,5,[RFC 4068]',
    'RtSolPr for IPv4,6,[RFC 4988]',
    'PrRtAdv for IPv4,7,[RFC 4988]',
    'HI for IPv4,8,[RFC 4988]',
    'HAck for IPv4,9,[RFC 4988]',
)

#: ``mobileip-numbers-3.csv``, the Mobile IP extensions of ICMP Router Discovery messages.
MOBILE_IP_EXTENSION = _csv(
    'Value,Name,Reference',
    '0,One-byte Padding (encoded with no Length nor Data field),[RFC 5944]',
    '1-15,Unassigned,',
    '16,Mobility Agent Advertisement,[RFC 5944]',
    '17-18,Unassigned,',
    '19,Prefix-Lengths,[RFC 5944]',
    '20,Link-Layer Address Option Format (LLA),[RFC 4988]',
    '21,New IPv4 Address,[RFC 4988]',
    '22,New Router Prefix Information,[RFC 4988]',
    '23,Unassigned,',
    '24,Challenge Extension,[RFC 4721]',
    '25-126,Unassigned,',
    '127,Non-skippable Adv. Extension for Experimental use,[RFC 4064]',
    '128-135,Unassigned,',
    '136,NAI Carrying Extension,[RFC 3846]',
    '137,CARD MN-AR signature option,[RFC 4065]',
    '138,CARD Request option,[RFC 4065]',
    '139,CARD Reply option,[RFC 4065]',
    '140,Generalized Link Layer Address Advertisement Extension,[RFC 4881]',
    '141-254,Unassigned,',
    '255,Skippable Adv. Extension for Experimental use,[RFC 4064]',
)

#: Rows of ``icmpv6-parameters-5.csv``, the IPv6 Neighbor Discovery options: SEND's RSA
#: Signature option, the row IANA wraps over two lines, and those about 138 and 139.
ND_OPTION = _csv(
    'Type,Description,Reference',
    '12,RSA Signature option,[RFC 3971]',
    '20,"Neighbor Advertisement Acknowledgment   \nOption",[RFC 5568]',
    '43-137,Unassigned,',
    '138,CARD Request option,[RFC 4065]',
    '139,CARD Reply option,[RFC 4065]',
    '140-143,Unassigned,',
    '144,Encrypted DNS Option,[RFC 9463]',
)

#: Each crawler of a CSV, as its module, its class, the CSV's name and the CSV.
LINK_CRAWLERS = (
    ('extension_class', 'ExtensionClass', 'ext-classes', EXTENSION_CLASS),
    ('mpls_label_stack_subtype', 'MPLSLabelStackSubtype', 'ext-class-1', MPLS_LABEL_STACK_SUBTYPE),
    ('interface_information_subtype', 'InterfaceInformationSubtype', 'ext-class-2', INTERFACE_INFORMATION_SUBTYPE),
    ('interface_role', 'InterfaceRole', 'ext-class-2-if-roles', INTERFACE_ROLE),
    ('interface_identification_subtype', 'InterfaceIdentificationSubtype', 'ext-class-3',
     INTERFACE_IDENTIFICATION_SUBTYPE),
    ('extended_information_subtype', 'ExtendedInformationSubtype', 'ext-class-4', EXTENDED_INFORMATION_SUBTYPE),
    ('reflect_all_subtype', 'ReflectAllSubtype', 'ext-class-6', REFLECT_ALL_SUBTYPE),
)

#: Each crawler of a ``DATA`` literal, as its module and its class.
DATA_CRAWLERS = (
    ('cxtp_message_type', 'CXTPMessageType'),
)

#: The crawler of the type 41 subtypes, as its module and its class.
MOBILITY_CRAWLER = ('mobility_subtype', 'MobilitySubtype')

#: The crawler of the CARD option types, as its module and its class.
CARD_CRAWLER = ('card_option_type', 'CARDOptionType')


def _committed(module: 'str') -> 'str':
    """The committed :mod:`pcapkit.const.icmp` module ``module``."""
    return (ROOT / 'pcapkit' / 'const' / 'icmp' / f'{module}.py').read_text(encoding='utf-8')


def _missing_ranges(enum: 'Any') -> 'dict[str, list[tuple[int, int]]]':
    """The ``lo <= value <= hi`` branches of ``enum._missing_``, by the name each returns."""
    func = ast.parse(textwrap.dedent(inspect.getsource(enum._missing_))).body[0]
    ranges = {}  # type: dict[str, list[tuple[int, int]]]
    for node in ast.walk(func):
        if not (isinstance(node, ast.If) and isinstance(node.test, ast.Compare) and len(node.test.ops) == 2):
            continue
        for call in (n for stmt in node.body for n in ast.walk(stmt)):
            if isinstance(call, ast.Call) and getattr(call.func, 'attr', None) == '_unregistered_member':
                bounds = (ast.literal_eval(node.test.left), ast.literal_eval(node.test.comparators[1]))
                ranges.setdefault(ast.literal_eval(call.args[1]), []).append(bounds)
    return ranges


class ICMPExtensionCrawlerTests(unittest.TestCase):
    """Each crawler against its committed module, and what it makes of its rows."""

    def test_csv_crawlers_reproduce_their_modules(self) -> None:
        for module, name, _, text in LINK_CRAWLERS:
            with self.subTest(crawler=name):
                (crawler,) = import_from_checkout(self, f'pcapkit.vendor.icmp.{module}')
                vendor, data = make_crawler(getattr(crawler, name), text)
                self.assertEqual(normalize(vendor.context(data)), _committed(module))

    def test_data_crawlers_reproduce_their_modules(self) -> None:
        for module, name in DATA_CRAWLERS:
            with self.subTest(crawler=name):
                (crawler,) = import_from_checkout(self, f'pcapkit.vendor.icmp.{module}')
                self.assertEqual(render(getattr(crawler, name)), _committed(module))

    def test_mobility_subtypes_reproduce_their_module(self) -> None:
        """IANA's rows, each value second, are the members, and a run writes the committed module."""
        from pcapkit.const.icmp.mobility_subtype import MobilitySubtype
        from pcapkit.vendor.default import Vendor

        self.assertEqual({int(member): name for name, member in MobilitySubtype.__members__.items()}, {
            0: 'CARD', 1: 'CXTP', 2: 'RtSolPr', 3: 'PrRtAdv', 4: 'HI', 5: 'HAck', 6: 'RtSolPr_for_IPv4',
            7: 'PrRtAdv_for_IPv4', 8: 'HI_for_IPv4', 9: 'HAck_for_IPv4',
        })
        module = f'pcapkit.vendor.icmp.{MOBILITY_CRAWLER[0]}'
        import_from_checkout(self, module)
        with tempfile.TemporaryDirectory(prefix='pcapkit-vendor-3745-') as tmp:
            dest = pathlib.Path(tmp, 'const.py')
            with mock.patch.object(Vendor, '_request', lambda vendor: vendor.request(MOBILITY_SUBTYPE)), \
                    mock.patch.object(Vendor, '_dest_path', return_value=str(dest)), warnings.catch_warnings():
                # As under ``python -m``, runpy warns that the package imported the module first.
                warnings.filterwarnings('ignore', r"'[\w.]+' found in sys\.modules after import of package",
                                        RuntimeWarning)
                runpy.run_module(module, run_name='__main__', alter_sys=True)
            self.assertEqual(dest.read_text(encoding='utf-8'), _committed(MOBILITY_CRAWLER[0]))

    def test_card_option_types_reproduce_their_module(self) -> None:
        """Both registries' rows of RFC 4065, a value both list once, render the committed module."""
        from pcapkit.vendor.default import Vendor

        (crawler,) = import_from_checkout(self, f'pcapkit.vendor.icmp.{CARD_CRAWLER[0]}')
        pages = {crawler.CARDOptionType.LINK: MOBILE_IP_EXTENSION, crawler.ND_LINK: ND_OPTION}
        with mock.patch.object(Vendor, '_request', lambda vendor: vendor.request(pages[vendor.LINK])):
            self.assertEqual(render(crawler.CARDOptionType), _committed(CARD_CRAWLER[0]))

    def test_data_is_the_rfc(self) -> None:
        """RFC 4067, section 2.5."""
        from pcapkit.vendor.icmp.cxtp_message_type import DATA as MESSAGES

        self.assertEqual({code: name for code, (name, _) in MESSAGES.items()},
                         {1: 'CTAR', 2: 'CTAA', 3: 'CTD', 4: 'PCTD', 5: 'CTDR', 6: 'CTC', 7: 'CTREQ'})

    def test_interface_information_subtype_masks_the_c_type(self) -> None:
        """RFC 5837, section 4.1, numbers the C-Type from its top bit."""
        from pcapkit.const.icmp.interface_information_subtype import \
            InterfaceInformationSubtype as Subtype
        from pcapkit.const.icmp.interface_role import InterfaceRole

        (crawler,) = import_from_checkout(self, 'pcapkit.vendor.icmp.interface_information_subtype')
        vendor, data = make_crawler(crawler.InterfaceInformationSubtype, INTERFACE_INFORMATION_SUBTYPE)
        self.assertEqual([entry.split('\n    ')[-1] for entry in vendor.process(data)], [
            'Interface_Role_field = 0b11 << 6', 'Unallocated_2 = 1 << 5', 'Unallocated_3 = 1 << 4',
            'ifIndex_included = 1 << 3', 'IP_Address_Sub_object_included = 1 << 2',
            'Name_Sub_object_included = 1 << 1', 'MTU_included = 1 << 0',
        ])
        # Each member by the bits it takes in the RFC's numbering, which they share out whole.
        self.assertEqual({name: [bit for bit in range(8) if int(member) >> (7 - bit) & 1]
                          for name, member in Subtype.__members__.items()},
                         {'Interface_Role_field': [0, 1], 'Unallocated_2': [2], 'Unallocated_3': [3],
                          'ifIndex_included': [4], 'IP_Address_Sub_object_included': [5],
                          'Name_Sub_object_included': [6], 'MTU_included': [7]})

        c_type = Subtype(0b10_00_1111)
        for bit in (Subtype.ifIndex_included, Subtype.IP_Address_Sub_object_included,
                    Subtype.Name_Sub_object_included, Subtype.MTU_included):
            with self.subTest(bit=bit.name):
                self.assertIn(bit, c_type)
        self.assertEqual(InterfaceRole((c_type & Subtype.Interface_Role_field) >> 6),
                         InterfaceRole.Outgoing_IP_Interface)
        with self.assertRaises(ValueError):
            Subtype(0x100)
        # A reference that is no RFC is kept as text, an underscore read as a space.
        rows = vendor.request(_csv('C-Type (Value),Description,Reference', '2,Unallocated,[Jon_Postel]'))
        self.assertEqual(vendor.process(rows), ['#: Unallocated [Jon Postel]\n    Unallocated = 1 << 5'])

    def test_ranges_and_bounds(self) -> None:
        """A range resolves unminted, and a value past its field raises.

        An unassigned probe is the lowest value ``_missing_`` names so, which a vendor
        refresh moves with the registry. The private-use bands are RFC 4884's, section 10,
        and RFC 4950's, which no registration takes, a type 41 subtype the registry does
        not list is unassigned, and the CXTP message types' rest is RFC 4067's.
        """
        from pcapkit.const.icmp.card_option_type import CARDOptionType
        from pcapkit.const.icmp.cxtp_message_type import CXTPMessageType
        from pcapkit.const.icmp.extended_information_subtype import ExtendedInformationSubtype
        from pcapkit.const.icmp.extension_class import ExtensionClass
        from pcapkit.const.icmp.interface_identification_subtype import \
            InterfaceIdentificationSubtype
        from pcapkit.const.icmp.interface_role import InterfaceRole
        from pcapkit.const.icmp.mobility_subtype import MobilitySubtype
        from pcapkit.const.icmp.mpls_label_stack_subtype import MPLSLabelStackSubtype
        from pcapkit.const.icmp.reflect_all_subtype import ReflectAllSubtype

        for enum in (ExtensionClass, MPLSLabelStackSubtype, InterfaceIdentificationSubtype, ReflectAllSubtype):
            with self.subTest(enum=enum.__name__):
                unassigned = _missing_ranges(enum).get('Unassigned', [])
                self.assertTrue(unassigned, f'{enum.__name__}._missing_ names no Unassigned range')
                member = enum.get(min(unassigned)[0])
                self.assertEqual((int(member), member.name), (min(unassigned)[0], 'Unassigned'))
        for enum, value, name in (
                (ExtensionClass, 0xF7, 'Reserved_for_Private_Use'), (ExtensionClass, 0xFF, 'Reserved_for_Private_Use'),
                (MPLSLabelStackSubtype, 0xF7, 'Reserved_for_private_use'), (MobilitySubtype, 10, 'Unassigned'),
                (MobilitySubtype, 0xFF, 'Unassigned'), (CXTPMessageType, 0, 'Unassigned'),
                (CXTPMessageType, 0x1F, 'Unassigned'),
        ):
            with self.subTest(enum=enum.__name__, value=value):
                member = enum.get(value)
                self.assertEqual((int(member), member.name), (value, name))
        for enum, value in ((ExtensionClass, 0x100), (MPLSLabelStackSubtype, 0x100), (InterfaceRole, 4),
                            (InterfaceIdentificationSubtype, 0x100), (ExtendedInformationSubtype, 0x100),
                            (ReflectAllSubtype, 0x100), (MobilitySubtype, 0x100), (CARDOptionType, 0x100),
                            (CXTPMessageType, 0x20)):
            with self.subTest(enum=enum.__name__, value=value), self.assertRaises(ValueError):
                enum(value)

    def test_a_value_without_a_card_row_raises(self) -> None:
        """A value the registries give another extension or option, or none, is no CARD option type."""
        from pcapkit.const.icmp.card_option_type import CARDOptionType

        self.assertEqual([int(member) for member in CARDOptionType], [137, 138, 139])
        # ND option 12 is SEND's RSA Signature option, and Mobile IPv4's 16, 136 and 140 are
        # other extensions.
        for value in (0, 12, 16, 136, 140, 141):
            with self.subTest(value=value), self.assertRaises(ValueError):
                CARDOptionType.get(value)

    def test_links(self) -> None:
        from pcapkit.vendor.icmpv6.nd_option import NDOption

        for module, name, csv, _ in LINK_CRAWLERS:
            with self.subTest(crawler=name):
                (crawler,) = import_from_checkout(self, f'pcapkit.vendor.icmp.{module}')
                self.assertEqual(getattr(crawler, name).LINK,
                                 f'https://www.iana.org/assignments/icmp-parameters/icmp-parameters-{csv}.csv')
        (crawler,) = import_from_checkout(self, f'pcapkit.vendor.icmp.{MOBILITY_CRAWLER[0]}')
        self.assertEqual(crawler.MobilitySubtype.LINK,
                         'https://www.iana.org/assignments/ex-mobility-subtypes/ex-mobility-subtypes-1.csv')
        (crawler,) = import_from_checkout(self, f'pcapkit.vendor.icmp.{CARD_CRAWLER[0]}')
        self.assertEqual(crawler.CARDOptionType.LINK,
                         'https://www.iana.org/assignments/mobileip-numbers/mobileip-numbers-3.csv')
        self.assertEqual(crawler.ND_LINK, NDOption.LINK)

    def test_exports(self) -> None:
        import pcapkit.const.icmp as const
        import pcapkit.vendor.icmp as vendor

        self.assertEqual(vendor.__all__, const.__all__)
        for crawler in LINK_CRAWLERS + DATA_CRAWLERS + (MOBILITY_CRAWLER, CARD_CRAWLER):
            with self.subTest(name=crawler[1]):
                self.assertIn(f'ICMP_{crawler[1]}', const.__all__)
        for name in vendor.__all__:
            with self.subTest(name=name):
                self.assertEqual(getattr(vendor, name).__name__, getattr(const, name).__name__)


if __name__ == '__main__':
    unittest.main()
