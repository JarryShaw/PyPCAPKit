# -*- coding: utf-8 -*-
"""Every SCTP chunk type with fixed fields, each Length short of them, its padding present (#3384).

The sweep of :mod:`tests.protocols.transport.test_sctp_padded_short_chunk_3384_unit`,
whose docstring gives the issue and the checks: every chunk type of its ``FIXED``
table takes each Length short of its fields rather than the hand-picked ones,
wherever it sits in its packet and under each ``PCAPKIT_MIMIC`` value, parsed and
constructed, and must be warned of only as its Length disagrees with its fields.

The chunks are built there; this module is unit-tier and reads no capture.

"""

import unittest

from tests.protocols.transport.test_sctp_padded_short_chunk_3384_unit import PaddedShortChunkMixin

#: Test tier (#1958): a sweep over every Length short of each chunk type's fields,
#: which the tier rule puts on ``latest`` alone (#1732, #1958).
__tier__ = 'LATEST'


class EveryPaddedShortChunkTests(PaddedShortChunkMixin, unittest.TestCase):
    """Every chunk type with fixed fields, at each Length short of them, its padding present."""

    sweep = True


if __name__ == '__main__':
    unittest.main()
