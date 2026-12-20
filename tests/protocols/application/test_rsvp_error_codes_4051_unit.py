# -*- coding: utf-8 -*-
"""GitHub issue #4051: RSVP's Error Codes and Error Values.

:class:`~pcapkit.protocols.application.rsvp.protocol.RSVP` reads an ERROR_SPEC's Error Code as a
member of :class:`~pcapkit.const.rsvp.error_code.ErrorCode`, and its Error Value as a member of
the registry of sub-codes IANA keeps for that code, or as an :class:`int` for a code it keeps
none for. A value the registry does not list reads as ``Unassigned``, and every message
rebuilds byte-exactly. A fresh construction takes the member or its :class:`int` for each, and
refuses a name. Each sub-code module is held to the Error Code IANA titles its registry with,
and each crawler of one to the fallback they share. Every octet string here is built by hand.

Each test imports :mod:`pcapkit` itself.

"""

import importlib
import importlib.util
import re
import struct
import unittest

from tests._support import collect_protocol_warnings
from tests._tiers import ROOT
from tests.protocols.application.test_rsvp_unit import HOP, SESSION, obj, rsvp
from tests.vendor._crawler import make_crawler

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: Every distribution importing :mod:`pcapkit.vendor` needs.
VENDOR_DEPS = ('requests', 'bs4', 'html5lib')

#: The tail of each sub-code crawler's missing-value branch, resolving a value no row holds.
FALLBACK = "return cls._unregistered_member(value, 'Unassigned')"


def error_spec(code: int, value: int) -> bytes:
    """An IPv4 ERROR_SPEC of Error Node 192.0.2.1, ``code`` and ``value`` (RFC 2205 appendix A.5)."""
    return obj(6, 1, bytes((192, 0, 2, 1, 0, code)) + struct.pack('!H', value))


class TestErrorSpecCodes(unittest.TestCase):
    """An ERROR_SPEC's Error Code and Error Value, keyed on a parse and taken by a build."""

    def _contents(self, code: int, value: int):  # type: ignore[no-untyped-def]
        """The contents of a ResvErr's ERROR_SPEC, once the message rebuilds byte-exactly."""
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        message = rsvp(3, SESSION, HOP, error_spec(code, value))
        with collect_protocol_warnings() as messages:
            packet = RSVP(message, len(message))
            for data in (packet.info, packet.info.to_dict()):
                rebuilt = RSVP.from_data(data)
                self.assertEqual(rebuilt.data.hex(), message.hex())
                self.assertEqual(rebuilt.info, packet.info)
        self.assertEqual(messages, [])
        return packet.info.body[-1].contents

    def test_a_code_and_its_value_read_as_members(self) -> None:
        from pcapkit.const.rsvp.error_code import ErrorCode
        from pcapkit.const.rsvp.reroute_sub_code import RerouteSubCode
        from pcapkit.const.rsvp.routing_problem_sub_code import RoutingProblemSubCode

        for code, value in ((ErrorCode.Routing_Problem, RoutingProblemSubCode.Bad_strict_node),
                            (ErrorCode.Reroute, RerouteSubCode.Reroute_Request_Soft_Preemption)):
            with self.subTest(code=code.name):
                contents = self._contents(code, value)
                self.assertIs(contents.code, code)
                self.assertIs(contents.value, value)

    def test_a_code_of_no_registry_keeps_its_value_an_int(self) -> None:
        """Codes IANA keeps no sub-codes for, and 12 and 31, whose registries list none."""
        from pcapkit.const.rsvp.error_code import ErrorCode

        for code, value in ((0, 0), (13, 0x0601), (12, 3), (31, 0x0102)):
            with self.subTest(code=code):
                contents = self._contents(code, value)
                self.assertIs(contents.code, ErrorCode(code))
                self.assertEqual((contents.value, type(contents.value)), (value, int))

    def test_a_value_its_registry_does_not_list_reads_as_unassigned(self) -> None:
        """The first value it leaves out, the first past one it lists, and the last."""
        from pcapkit.const.rsvp.error_code import ErrorCode
        from pcapkit.const.rsvp.routing_problem_sub_code import RoutingProblemSubCode

        listed = {int(member) for member in RoutingProblemSubCode}
        unlisted = [value for value in range(0x10000) if value not in listed]
        members = len(RoutingProblemSubCode.__members__)
        for value in (unlisted[0], next(value for value in unlisted if value > min(listed)), unlisted[-1]):
            with self.subTest(value=value):
                contents = self._contents(ErrorCode.Routing_Problem, value)
                self.assertIsInstance(contents.value, RoutingProblemSubCode)
                self.assertEqual((contents.value.name, int(contents.value)), ('Unassigned', value))
        self.assertEqual(len(RoutingProblemSubCode.__members__), members)

    def test_an_unassigned_code_keeps_its_value_an_int(self) -> None:
        from pcapkit.const.rsvp.error_code import ErrorCode

        code = next(value for value in range(0x100) if ErrorCode.get(value).name == 'Unassigned')
        contents = self._contents(code, 7)
        self.assertIsInstance(contents.code, ErrorCode)
        self.assertEqual((contents.code.name, int(contents.code)), ('Unassigned', code))
        self.assertEqual((contents.value, type(contents.value)), (7, int))

    def test_a_build_takes_each_as_a_member_or_an_int(self) -> None:
        from pcapkit.const.rsvp.error_code import ErrorCode
        from pcapkit.const.rsvp.routing_problem_sub_code import RoutingProblemSubCode
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        strict = RoutingProblemSubCode.Bad_strict_node
        for code, value, read in ((ErrorCode.Routing_Problem, strict, strict), (24, 2, strict),
                                  (ErrorCode.Unknown_object_class, 0x0601, 0x0601), (13, 0x0601, 0x0601)):
            with self.subTest(code=code, value=value), collect_protocol_warnings() as messages:
                made = RSVP.from_fields(type=3, checksum=bytes(2), body=[
                    {'class_num': 6, 'c_type': 1, 'contents': {'address': '192.0.2.1', 'code': code, 'value': value}},
                ])
                self.assertEqual(made.data.hex(), rsvp(3, error_spec(code, value)).hex())
                contents = made.info.body[-1].contents
                self.assertIs(contents.code, ErrorCode(code))
                self.assertEqual((contents.value, type(contents.value)), (read, type(read)))
            self.assertEqual(messages, [])

    def test_a_build_refuses_a_name(self) -> None:
        from pcapkit.protocols.application.rsvp.protocol import RSVP
        from pcapkit.utilities.exceptions import ProtocolError

        for contents in ({'code': 'Routing_Problem', 'value': 2}, {'code': 24, 'value': 'Bad_strict_node'},
                         {'code': 13, 'value': 'Bad_strict_node'}, {'code': 0x100}, {'code': 24, 'value': 0x10000}):
            with self.subTest(contents=contents), self.assertRaises(ProtocolError):
                RSVP.from_fields(type=3, checksum=bytes(2), body=[
                    {'class_num': 6, 'c_type': 1, 'contents': {'address': '192.0.2.1', **contents}},
                ])


class TestErrorValueRegistries(unittest.TestCase):
    """Each sub-code module holds the registry IANA titles with the Error Code it is named after."""

    #: The Error Code a sub-code registry's title names, as its generated class docstring repeats it.
    TITLE = re.compile(r'^    """\[(?P<name>\w+)\] RSVP Sub-Codes - (?P<code>\d+) (?P<title>[^"]+)"""$',
                       re.MULTILINE)

    def test_each_module_is_titled_with_its_code_and_read_for_it(self) -> None:
        from pcapkit.const.rsvp.error_code import ErrorCode
        from pcapkit.protocols.application.rsvp import protocol

        paths = sorted((ROOT / 'pcapkit' / 'const' / 'rsvp').glob('*_sub_code.py'))
        self.assertGreater(len(paths), 0)
        for path in paths:
            with self.subTest(module=path.stem):
                match = self.TITLE.search(path.read_text(encoding='utf-8'))
                if match is None:
                    self.fail(f'{path.name} carries no sub-code registry title')
                code = ErrorCode(int(match['code']))
                self.assertEqual(re.sub(r'\W', '_', match['title']), code.name)
                self.assertEqual(path.stem, f'{code.name.lower()}_sub_code')
                self.assertEqual(protocol._ERROR_VALUES.get(code), (f'pcapkit.const.rsvp.{path.stem}', match['name']))
        self.assertEqual(len(protocol._ERROR_VALUES), len(paths))

    def test_every_value_resolves(self) -> None:
        from pcapkit.const.rsvp.error_code import ErrorCode
        from pcapkit.protocols.application.rsvp import protocol

        for value in range(0x100):
            with self.subTest(enum='ErrorCode', value=value):
                self.assertEqual(int(ErrorCode.get(value)), value)
        with self.assertRaises(ValueError):
            ErrorCode.get(0x100)
        for code, descriptor in protocol._ERROR_VALUES.items():
            enum = descriptor.klass
            with self.subTest(code=code.name):
                for value in sorted({int(member) for member in enum} | {0, 0xFFFF}):
                    self.assertEqual(int(enum.get(value)), value)
                with self.assertRaises(ValueError):
                    enum.get(0x10000)


@unittest.skipUnless(all(importlib.util.find_spec(name) is not None for name in VENDOR_DEPS),
                     f'vendor extra not installed ({", ".join(VENDOR_DEPS)})')
class TestErrorValueCrawlers(unittest.TestCase):
    """Each sub-code crawler inherits Error Code 1's, and with it the fallback."""

    #: An excerpt of ``errorsubcode39.csv``, the sub-codes of VCAT Call Management.
    VCAT = (
        'Value,Description,Reference\r\n'
        '0,Unassigned,\r\n'
        '1,VCG signal type not supported,[RFC 6344]\r\n'
        '8-65535,Unassigned,\r\n'
    )

    def test_a_value_its_registry_does_not_list_is_unassigned(self) -> None:
        from pcapkit.vendor.rsvp.admission_control_failure_sub_code import AdmissionControlFailureSubCode
        from pcapkit.vendor.rsvp.vcat_call_management_sub_code import VCATCallManagementSubCode

        vendor, data = make_crawler(VCATCallManagementSubCode, self.VCAT)
        enum, miss = vendor.process(data)
        self.assertEqual([entry.split('\n    ')[-1] for entry in enum],
                         ['Unassigned_0 = 0', 'VCG_signal_type_not_supported = 1'])
        self.assertEqual(miss, ['if 8 <= value <= 65535:', '    #: Unassigned', f'    {FALLBACK}', FALLBACK])
        for path in sorted((ROOT / 'pcapkit' / 'vendor' / 'rsvp').glob('*_sub_code.py')):
            module = importlib.import_module(f'pcapkit.vendor.rsvp.{path.stem}')
            with self.subTest(crawler=path.stem):
                self.assertTrue(issubclass(getattr(module, module.__all__[0]), AdmissionControlFailureSubCode))


if __name__ == '__main__':
    unittest.main()
