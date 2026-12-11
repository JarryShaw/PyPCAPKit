# -*- coding: utf-8 -*-
"""Every last SCTP chunk whose Length ends inside its fields, its padding cut (#3369).

The sweep of :mod:`tests.protocols.transport.test_sctp_short_chunk_cut_padding_3369_unit`,
whose docstring gives the issue and the checks: every chunk type there is cut at
each Length of its ``LENGTHS`` rather than the hand-picked ones, under each
``PCAPKIT_MIMIC`` value, and must read as with its padding present and rebuild as
captured.

The chunks are built there; this module is unit-tier and reads no capture.

"""

import unittest

from tests.protocols.transport.test_sctp_short_chunk_cut_padding_3369_unit import ShortChunkCutMixin

#: Test tier (#1958): a sweep over every chunk type the registry holds, which the tier
#: rule puts on ``latest`` alone (#1732, #1958).
__tier__ = 'LATEST'


class EveryShortChunkCutPaddingTests(ShortChunkCutMixin, unittest.TestCase):
    """Every chunk type, at each Length ending inside its fields, cut inside its padding."""

    sweep = True


if __name__ == '__main__':
    unittest.main()
