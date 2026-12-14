# -*- coding: utf-8 -*-
"""IPv4 interface fields keep the mask octets of every mask they read (#1294).

The sweep of :mod:`tests.corekit.test_ipv4interface_mask_unit`, whose docstring
gives the issue and the checks: the :func:`str` of every netmask, every hostmask
and a seeded random sample of masks, rather than the hand-picked ones, packs back
to the octets it was read from.

Every case builds its own octets in memory and reads no capture. Classes are
imported inside each test, as there.

"""

import random
import unittest

#: Test tier (#1958): a sweep over every netmask and hostmask and a random sample of
#: masks, which the tier rule puts on ``latest`` alone (#1732, #1958).
__tier__ = 'LATEST'


class TestEveryIPv4InterfaceMask(unittest.TestCase):
    """The string form of every swept mask packs to the octets it was read from."""

    def test_string_form_of_every_mask_packs_to_the_same_octets(self) -> None:
        from pcapkit.corekit.fields.ipaddress import IPv4InterfaceField

        field = IPv4InterfaceField()
        netmasks = [(0xFFFFFFFF << (32 - n)) & 0xFFFFFFFF for n in range(33)]
        hostmasks = [(1 << n) - 1 for n in range(33)]
        rng = random.Random(1294)
        masks = sorted(set(netmasks + hostmasks + [rng.getrandbits(32) for _ in range(100_000)]))
        self.assertGreater(len(masks), 100_000)

        failures = []
        for mask in masks:
            raw = bytes.fromhex('0a000001') + mask.to_bytes(4, 'big')
            text = str(field.unpack(raw, {}))
            if field.pack(text, {}) != raw:
                failures.append((raw.hex(), text))
        self.assertEqual(failures, [])


if __name__ == '__main__':
    unittest.main()
