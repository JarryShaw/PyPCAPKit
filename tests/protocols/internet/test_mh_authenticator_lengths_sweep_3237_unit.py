# -*- coding: utf-8 -*-
"""Mobility options 5 and 9 read and build at every Length their field holds (#3237).

The sweep of :mod:`tests.protocols.internet.test_mh_authenticator_lengths_3237_unit`,
whose docstring gives the issue and the checks: each option takes every Length its
one-octet field holds, but for an authentication option with no room for its subtype
and SPI, rather than the hand-picked ones, and must parse alone and inside IPv6,
rebuild, and build with ``make()`` byte for byte.

The options are built there; this module is unit-tier and reads no capture.

"""

import unittest

from tests.protocols.internet.test_mh_authenticator_lengths_3237_unit import MHAuthenticatorLengthsMixin

#: Test tier (#1958): a sweep over every Length of each option, which the tier rule
#: puts on ``latest`` alone (#1732, #1958).
__tier__ = 'LATEST'


class TestEveryMHAuthenticatorLength(MHAuthenticatorLengthsMixin, unittest.TestCase):
    """Options 5 and 9 at every Length, parsed, rebuilt and built byte for byte."""

    sweep = True


if __name__ == '__main__':
    unittest.main()
