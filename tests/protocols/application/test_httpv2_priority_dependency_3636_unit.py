# -*- coding: utf-8 -*-
"""GitHub issue #3636: an HTTP/2 PRIORITY or HEADERS frame keeps its stream dependency under its model's names.

A PRIORITY frame (RFC 9113 Section 6.3), and a HEADERS frame with the PRIORITY flag
(Section 6.2), carry an Exclusive bit, a 31-bit Stream Dependency and a Weight. Their
builders take the first two as ``excl_dep`` and ``sid_dep`` or under the data model's
names, ``excl_dependency`` and ``stream_dependency``, and the HEADERS builder takes the
flag as ``priority`` or as a ``flags`` mapping's ``PRIORITY``. Each case here is a
frame's octets, built from the RFC's layout rather than by pcapkit, and requires:

* the model's names to build those octets, as the builder's own keywords do;
* a rebuild from the parsed data model, from its ``to_dict()`` and from ``to_dict()``
  handed in as the frame's fields, to give the octets parsed;
* a HEADERS frame whose ``to_dict()`` holds no PRIORITY flag to rebuild without one,
  though its ``stream_dependency`` is 0;
* a value given under both names to be refused with
  :exc:`~pcapkit.utilities.exceptions.UnexpectedKeyword`.

"""
from __future__ import annotations

import unittest
from typing import TYPE_CHECKING, NamedTuple

from tests.protocols.application._http2 import http2_frame_bytes as frame

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): per-protocol field tests, interpreter-independent pure Python.
__tier__ = 'LATEST'

#: The stream every frame here is sent on, a client's first (RFC 9113 Section 5.1.1).
SID = 1


class Case(NamedTuple):
    """One frame, and the fields that build it under each name."""

    #: Frame Type code.
    type: 'int'
    #: The frame's octets, header included.
    octets: 'bytes'
    #: Fields under the data model's names.
    model: 'dict[str, Any]'
    #: The same fields under the builder's keywords.
    keyword: 'dict[str, Any]'


#: Each frame, by name. The Weight octet is the weight less one, and E the top bit
#: of the Stream Dependency word (RFC 9113 Sections 6.2 and 6.3).
CASES = {
    'PRIORITY': Case(
        0x2, frame(0x2, 0x00, SID, bytes.fromhex('80000003' '0e')),
        {'excl_dependency': True, 'stream_dependency': 3, 'weight': 15},
        {'excl_dep': True, 'sid_dep': 3, 'weight': 15},
    ),
    'PRIORITY on the root': Case(
        0x2, frame(0x2, 0x00, SID, bytes.fromhex('00000000' 'ff')),
        {'excl_dependency': False, 'stream_dependency': 0, 'weight': 256},
        {'excl_dep': False, 'sid_dep': 0, 'weight': 256},
    ),
    'HEADERS, PRIORITY and PADDED': Case(
        0x1, frame(0x1, 0x2C, SID, bytes.fromhex('03' '80000003' 'c7' '8286' '000000')),
        {'end_headers': True, 'pad_len': 3, 'excl_dependency': True, 'stream_dependency': 3,
         'weight': 200, 'fragment': b'\x82\x86'},
        {'end_headers': True, 'pad_len': 3, 'excl_dep': True, 'sid_dep': 3, 'weight': 200,
         'fragment': b'\x82\x86'},
    ),
    # NOTE: A dependency of 0 is the root, so only the PRIORITY flag says the fields are there.
    'HEADERS, PRIORITY on the root': Case(
        0x1, frame(0x1, 0x25, SID, bytes.fromhex('00000000' '0f' '82')),
        {'end_stream': True, 'end_headers': True, 'flags': {'PRIORITY': True}, 'weight': 16,
         'fragment': b'\x82'},
        {'end_stream': True, 'end_headers': True, 'priority': True, 'weight': 16, 'fragment': b'\x82'},
    ),
    'HEADERS without PRIORITY': Case(
        0x1, frame(0x1, 0x04, SID, b'\x82'),
        {'end_headers': True, 'flags': {'PRIORITY': False}, 'stream_dependency': 0, 'fragment': b'\x82'},
        {'end_headers': True, 'priority': False, 'sid_dep': 0, 'fragment': b'\x82'},
    ),
}  # type: dict[str, Case]


class HTTPv2PriorityDependencyTests(unittest.TestCase):
    """A PRIORITY or HEADERS frame keeps its stream dependency under its model's names (#3636)."""

    def build(self, type_: 'int', fields: 'dict[str, Any]', *, enum: 'bool' = True) -> 'bytes':
        """The octets of a frame of ``type_`` built from ``fields``, its Type as the member or the code."""
        from pcapkit.const.http.frame import Frame as Enum_Frame
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2

        return bytes(HTTPv2.from_fields(type=Enum_Frame(type_) if enum else type_, sid=SID, frame=dict(fields)))

    def test_the_model_names_build_the_octets(self) -> None:
        """The fields under the data model's names build the frame, the Type a member or a code."""
        for name, case in CASES.items():
            for enum in (True, False):
                with self.subTest(name, enum=enum):
                    self.assertEqual(self.build(case.type, case.model, enum=enum).hex(), case.octets.hex())

    def test_the_builder_keywords_build_the_octets(self) -> None:
        """The builder's own keywords build the same frame."""
        for name, case in CASES.items():
            with self.subTest(name):
                self.assertEqual(self.build(case.type, case.keyword).hex(), case.octets.hex())

    def test_a_parse_reads_the_fields_built(self) -> None:
        """A frame built from the model's names parses back to the values given."""
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2

        for name, case in CASES.items():
            with self.subTest(name):
                octets = self.build(case.type, case.model)
                info = HTTPv2(octets, len(octets)).info
                for key in ('excl_dependency', 'stream_dependency', 'weight'):
                    if key in case.model:
                        self.assertEqual(info[key], case.model[key], key)

    def test_a_rebuild_gives_the_octets_parsed(self) -> None:
        """A rebuild from the parsed model, its ``to_dict()``, or that as the frame's fields, is exact."""
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2

        for name, case in CASES.items():
            info = HTTPv2(case.octets, len(case.octets)).info
            with self.subTest(name, form='model'):
                self.assertEqual(bytes(HTTPv2.from_data(info)).hex(), case.octets.hex())
            with self.subTest(name, form='to_dict()'):
                self.assertEqual(bytes(HTTPv2.from_data(info.to_dict())).hex(), case.octets.hex())
            with self.subTest(name, form='frame=to_dict()'):
                # NOTE: The header's flags octet is passed on, as ``HTTPv2._make_data`` passes it.
                again = HTTPv2.from_fields(type=info.type, sid=info.sid, reserved=info.reserved,
                                           flags=info.flags.__value__, frame=info.to_dict())
                self.assertEqual(bytes(again).hex(), case.octets.hex())

    def test_a_value_under_both_names_is_refused(self) -> None:
        """A value under the builder's keyword and the model's name is refused, as given twice."""
        from pcapkit.utilities.exceptions import UnexpectedKeyword

        for type_ in (0x1, 0x2):
            for keyword, model, value in (('excl_dep', 'excl_dependency', True), ('sid_dep', 'stream_dependency', 3)):
                with self.subTest(type=type_, name=model):
                    with self.assertRaisesRegex(UnexpectedKeyword, 'two names of one argument'):
                        self.build(type_, {keyword: value, model: value})
        with self.subTest(type=0x1, name='flags.PRIORITY'):
            with self.assertRaisesRegex(UnexpectedKeyword, "'priority' and 'flags.PRIORITY'"):
                self.build(0x1, {'priority': True, 'flags': {'PRIORITY': True}})

    def test_the_model_names_are_recorded_aliases(self) -> None:
        """Each builder records the model's names, for a check of the keywords given it."""
        from pcapkit.protocols.application.httpv2.protocol import HTTPv2

        self.assertEqual(dict(HTTPv2._make_http_priority.__keyword_aliases__),  # pylint: disable=protected-access
                         {'excl_dependency': 'excl_dep', 'stream_dependency': 'sid_dep'})
        self.assertEqual(dict(HTTPv2._make_http_headers.__keyword_aliases__),  # pylint: disable=protected-access
                         {'excl_dependency': 'excl_dep', 'stream_dependency': 'sid_dep',
                          'flags': {'END_STREAM': 'end_stream', 'END_HEADERS': 'end_headers',
                                    'PADDED': 'padded', 'PRIORITY': 'priority'}})


if __name__ == '__main__':
    unittest.main()
