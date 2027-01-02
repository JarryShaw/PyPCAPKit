# -*- coding: utf-8 -*-
"""constants for SIMCO protocol

.. versionadded:: 1.12.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Optional

__all__ = [
    'SIMCO_HEADER_LENGTH', 'SIMCO_TLV_LENGTH', 'SIMCO_SUBTYPES', 'SIMCO_ATTRIBUTES',
    'SIMCO_INTEGER', 'SIMCO_OCTETS', 'SIMCO_FIXED', 'SIMCO_ADDRESS_LENGTHS', 'SIMCO_FIELDS',
    'SIMCO_NAT', 'SIMCO_TRANSLATION', 'SIMCO_COMPOSITION', 'SIMCO_EITHER', 'SIMCO_LOCATIONS',
]

#: The octets of the SIMCO header (:rfc:`4540#section-4.2`).
SIMCO_HEADER_LENGTH = 8

#: The octets of an attribute's type and length (:rfc:`4540#section-4.3`).
SIMCO_TLV_LENGTH = 4

#: The Sub-Types each Basic Type defines, by Basic Type, being those of a request
#: and of a positive reply, but PRD, PES and PDS of a positive reply alone and PEA
#: of a request alone (:rfc:`4540#section-4.2.2`), and those of a negative reply
#: (:rfc:`4540#section-4.2.3`) and of a notification (:rfc:`4540#section-4.2.4`);
#: another Basic Type has no format.
SIMCO_SUBTYPES = {
    0x01: (0x01, 0x02, 0x03, 0x11, 0x12, 0x13, 0x14, 0x15, 0x21, 0x22),
    0x02: (0x01, 0x02, 0x03, 0x11, 0x12, 0x14, 0x15, 0x16, 0x21, 0x22, 0x23, 0x24),
    0x03: (0x10, 0x11, 0x12, 0x13, *range(0x20, 0x27), *range(0x40, 0x59)),
    0x04: (0x01, 0x02, 0x03),
}

#: The attribute types :rfc:`4540#section-4.3` defines.
SIMCO_ATTRIBUTES = range(0x0001, 0x000C)

#: The attributes whose value is one 32-bit unsigned integer, the policy rule
#: identifier, the group identifier and the policy rule lifetime
#: (:rfc:`4540#section-4.3.4` to :rfc:`4540#section-4.3.6`).
SIMCO_INTEGER = (0x0005, 0x0006, 0x0007)

#: The attributes whose value is octets, with the most each takes, being the
#: authentication challenge and token (:rfc:`4540#section-4.3.2`) and the policy
#: rule owner (:rfc:`4540#section-4.3.7`).
SIMCO_OCTETS = {
    0x0002: 4096,
    0x0003: 4096,
    0x0008: 255,
}

#: The octets of each fixed-size attribute's value, by type (:rfc:`4540#section-4.3`).
SIMCO_FIXED = {
    0x0001: 4,
    0x0004: 8,
    0x0005: 4,
    0x0006: 4,
    0x0007: 4,
    0x000A: 4,
    0x000B: 4,
}

#: The octets of an address tuple attribute's value, by its first field and its IP
#: version: protocols only, then full IPv4 and IPv6 addresses
#: (:rfc:`4540#section-4.3.8`); another pair has no format.
SIMCO_ADDRESS_LENGTHS = {
    (0x1, 0x1): 4,
    (0x1, 0x2): 4,
    (0x0, 0x1): 12,
    (0x0, 0x2): 24,
}  # type: dict[tuple[int, int], int]

#: The values each enumerated attribute field defines, by attribute type and field
#: name: an address tuple's location (:rfc:`4540#section-4.3.8`), a PRR parameter
#: set's NAT mode, port parity and IP versions (:rfc:`4540#section-4.3.9`), a PER
#: parameter set's port parity and direction (:rfc:`4540#section-4.3.10`), and the
#: middlebox capabilities' IP versions (:rfc:`4540#section-4.3.3`).
SIMCO_FIELDS = {
    0x0004: {'internal_version': (1, 2, 3), 'external_version': (1, 2, 3)},
    0x0009: {'location': (0, 1, 2, 3)},
    0x000A: {'nat_mode': (1, 2), 'parity': (0, 1, 2), 'inside_version': (0, 1, 2),
             'outside_version': (0, 1, 2)},
    0x000B: {'parity': (0, 3), 'direction': (1, 2, 3)},
}  # type: dict[int, dict[str, tuple[int, ...]]]

#: The MB type bit of a network address translator (:rfc:`4540#section-4.3.3`).
SIMCO_NAT = 0x40

#: The MB type bits of port, protocol and twice NAT translation, each of which
#: requires :data:`SIMCO_NAT` (:rfc:`4540#section-4.3.3`).
SIMCO_TRANSLATION = 0x07

#: The attributes a message of each type holds (:rfc:`4540#section-5`), by Basic
#: Type and Sub-Type: each attribute type with the fewest and the most of it,
#: :obj:`None` for no most, and none of another type :rfc:`4540#section-4.3`
#: defines. A Sub-Type :data:`SIMCO_SUBTYPES` does not list, and the negative reply
#: of Sub-Type 0x13, whose format section 5 does not give, have no entry. A PER
#: positive reply holds one address tuple or two, as a traditional NAT omits the
#: inside one of Figure 31 (:rfc:`4540#section-8.3.3`), and a PES positive reply
#: three or four, as its inside one is the PER reply's (:rfc:`4540#section-8.6`).
SIMCO_COMPOSITION = {
    # SE, SA and ST requests (sections 5.2.1, 5.2.4 and 5.2.5).
    (0x01, 0x01): {0x0001: (1, 1), 0x0002: (0, 1)},
    (0x01, 0x02): {0x0003: (0, 1)},
    (0x01, 0x03): {},
    # PRR, PER, PEA, PDR, PLC, PRS and PRL requests (sections 5.3.2 to 5.3.8).
    (0x01, 0x11): {0x000A: (1, 1), 0x0007: (1, 1), 0x0006: (0, 1)},
    (0x01, 0x12): {0x000B: (1, 1), 0x0009: (2, 2), 0x0007: (1, 1), 0x0006: (0, 1)},
    (0x01, 0x13): {0x000B: (1, 1), 0x0009: (2, 2), 0x0007: (1, 1), 0x0005: (1, 1)},
    (0x01, 0x14): {0x0009: (2, 2), 0x0007: (1, 1)},
    (0x01, 0x15): {0x0005: (1, 1), 0x0007: (1, 1)},
    (0x01, 0x21): {0x0005: (1, 1)},
    (0x01, 0x22): {},
    # SE, SA and ST positive replies (sections 5.2.2, 5.2.3 and 5.2.5).
    (0x02, 0x01): {0x0004: (1, 1)},
    (0x02, 0x02): {0x0002: (0, 1), 0x0003: (0, 1)},
    (0x02, 0x03): {},
    # PRR, PER, PDR, PLC, PRD, PRS, PRL, PES and PDS positive replies (sections
    # 5.3.9 to 5.3.17); a PER reply, which answers a PEA request too, omits its
    # inside tuple on a traditional NAT (section 8.3.3), and so does a PES reply,
    # whose inside tuple is the PER reply's (section 8.6).
    (0x02, 0x11): {0x0005: (1, 1), 0x0006: (1, 1), 0x0007: (1, 1), 0x0009: (1, 2)},
    (0x02, 0x12): {0x0005: (1, 1), 0x0006: (1, 1), 0x0007: (1, 1), 0x0009: (1, 2)},
    (0x02, 0x14): {0x0005: (1, 1), 0x0007: (1, 1)},
    (0x02, 0x15): {0x0007: (1, 1)},
    (0x02, 0x16): {},
    (0x02, 0x21): {0x0005: (1, 1), 0x0006: (1, 1), 0x0007: (1, 1), 0x0009: (1, 2), 0x0008: (1, 1)},
    (0x02, 0x22): {0x0005: (0, None)},
    (0x02, 0x23): {0x0005: (1, 1), 0x0006: (1, 1), 0x000B: (1, 1), 0x0009: (3, 4), 0x0007: (1, 1),
                   0x0008: (1, 1)},
    (0x02, 0x24): {0x0005: (1, 1), 0x0009: (2, 2), 0x0007: (1, 1), 0x0008: (1, 1)},
    # Negative replies, of no attributes but the protocol version mismatch's
    # version (sections 5.1.2, 5.2.6 and 5.3.18).
    **{(0x03, code): {} for code in (0x10, 0x11, 0x12, 0x20, 0x21, *range(0x23, 0x27), *range(0x40, 0x59))},
    (0x03, 0x22): {0x0001: (1, 1)},
    # BFM, AST and ARE notifications (sections 5.1.1, 5.2.7 and 5.3.19).
    (0x04, 0x01): {},
    (0x04, 0x02): {},
    (0x04, 0x03): {0x0005: (1, 1), 0x0007: (1, 1)},
}  # type: dict[tuple[int, int], dict[int, tuple[int, Optional[int]]]]

#: The attribute types of which a message of each type holds one at least, by
#: Basic Type and Sub-Type: an SA positive reply's authentication challenge and
#: token (:rfc:`4540#section-5.2.3`).
SIMCO_EITHER = {
    (0x02, 0x02): (0x0002, 0x0003),
}

#: The locations of the address tuples of a PER, a PEA and a PDR request, in their
#: order, by Basic Type and Sub-Type: internal (0x00), then external (0x03)
#: (:rfc:`4540#section-8.3.1`, :rfc:`4540#section-8.4.1`, :rfc:`4540#section-8.8.2`).
#: :class:`~pcapkit.protocols.application.simco.protocol.SIMCO` says why replies
#: have no entry.
SIMCO_LOCATIONS = {
    (0x01, 0x12): (0x00, 0x03),
    (0x01, 0x13): (0x00, 0x03),
    (0x01, 0x14): (0x00, 0x03),
}  # type: dict[tuple[int, int], tuple[int, ...]]
