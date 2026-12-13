# -*- coding: utf-8 -*-
"""Only the canonical ``NO_VALUE`` means "no file" to IP's guards. C.f. #3663.

The owner ruled on #3663 that a sentinel is matched by identity alone. So a second
``NoValueType`` instance, such as an old protocol 0 or 1 pickle loads through
``copyreg._reconstructor``, is a file to both of
:class:`~pcapkit.protocols.internet.ip.protocol.IP`'s ``file`` guards -- the
dispatcher's ``__new__`` and the ``__init__`` its members inherit -- and the parse
fails on reading it. Without #3663 both match ``isinstance(file, NoValueType)``,
take it as no file, and build a default packet.

"""

import copyreg
import unittest

from pcapkit.corekit.sentinels import NO_VALUE, NoValueType
from pcapkit.protocols.internet.ip.protocol import IP
from pcapkit.protocols.internet.ipv4.protocol import IPv4

#: Test tier (#1958): exercises pickling and copying, whose protocols differ by
#: interpreter.
__tier__ = 'ALL'


class NoValueIdentityTests(unittest.TestCase):
    """``NO_VALUE`` constructs; a second ``NoValueType`` instance is parsed."""

    def setUp(self) -> 'None':
        self.second = copyreg._reconstructor(NoValueType, object, None)

    def test_the_second_instance_is_of_the_type_but_not_the_sentinel(self) -> 'None':
        self.assertIsInstance(self.second, NoValueType)
        self.assertIsNot(self.second, NO_VALUE)

    def test_no_value_constructs_the_default_packet(self) -> 'None':
        default = IPv4().data
        self.assertEqual(IP(NO_VALUE, version=4).data, default)
        self.assertEqual(IPv4(NO_VALUE).data, default)

    def test_the_dispatcher_parses_a_second_instance(self) -> 'None':
        with self.assertRaisesRegex(AttributeError, "'read'"):
            IP(self.second, version=4)

    def test_a_member_parses_a_second_instance(self) -> 'None':
        with self.assertRaisesRegex(AttributeError, "'read'"):
            IPv4(self.second)


if __name__ == '__main__':
    unittest.main()
