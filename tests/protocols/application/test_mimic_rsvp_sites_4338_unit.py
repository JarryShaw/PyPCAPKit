# -*- coding: utf-8 -*-
"""GitHub issue #4338: RSVP's reading of another Integrated Services version reads its ``mimic`` module.

``RSVP._read_obj_intserv`` kept contents of a message format version other than 0
as octets but where ``config.MIMIC`` named Wireshark, which reads them by version
0's layout. That choice is now the ``'intserv_layout'`` site. It must give what
the old code gave, for every first octet below and every :envvar:`PCAPKIT_MIMIC`
value: :func:`old_keeps_octets` is the base's expression, copied verbatim but for
``config.MIMIC``, which it takes as ``engine``.

"""
import unittest

from tests._support import VALUES, collect_protocol_warnings, mimic
from tests.protocols.application.test_rsvp_intserv_objects_2985_unit import fragment, intserv, tspec
from tests.protocols.application.test_rsvp_unit import HOP, SESSION, obj, rsvp

#: Test tier (#1958): a process variable's switch at one site, interpreter-independent
#: pure Python.
__tier__ = 'LATEST'

#: First octets of the contents: version 0 with and without the reserved bits set, then
#: versions 1 and 15.
FIRST = (0x00, 0x01, 0x0F, 0x10, 0x1F, 0xF0)


def old_keeps_octets(engine: 'object', data: 'bytes') -> 'bool':
    """The base's test of whether the contents are kept as octets."""
    from pcapkit.protocols.application.rsvp.const import RSVP_INTSERV_VERSION

    return data[0] >> 4 != RSVP_INTSERV_VERSION and engine != 'wireshark'


class TestSite(unittest.TestCase):
    """The ``'intserv_layout'`` site gives what the base's expression gave, under every value."""

    def test_site(self) -> 'None':
        from pcapkit.protocols.application.rsvp.const import RSVP_INTSERV_VERSION
        from pcapkit.protocols.application.rsvp.mimic import MIMIC_RULES
        from pcapkit.utilities.conformance import engine_verdict

        seen = set()
        for value in VALUES:
            for first in FIRST:
                data = bytes((first,)) + bytes(3)
                with self.subTest(value=value, first=first), mimic(value):
                    kept = data[0] >> 4 != RSVP_INTSERV_VERSION and engine_verdict(MIMIC_RULES.intserv_layout) != 'read'
                    self.assertEqual(kept, old_keeps_octets(value, data))
                    seen.add(kept)
        self.assertEqual(seen, {False, True})

    def test_read(self) -> 'None':
        from pcapkit.protocols.application.rsvp.data import IntServ
        from pcapkit.protocols.application.rsvp.protocol import RSVP

        contents = intserv(fragment(5, tspec()))
        for value in VALUES:
            for first in FIRST:
                item = obj(9, 2, bytes((first,)) + contents[1:])
                with self.subTest(value=value, first=first), mimic(value), collect_protocol_warnings():
                    octets = rsvp(1, SESSION, HOP, item)
                    read = RSVP(octets, len(octets)).info.body[2].contents
                    if old_keeps_octets(value, item[4:]):
                        self.assertEqual(read, item[4:])
                    else:
                        self.assertIsInstance(read, IntServ)
                        self.assertEqual(read.version, first >> 4)


if __name__ == '__main__':
    unittest.main()
