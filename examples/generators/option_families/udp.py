# -*- coding: utf-8 -*-
"""The ``udp-option`` family: UDP options (RFC 9868).

A family module of :file:`examples/generators/options.py`, which loads it by
path and binds ``generator`` to itself before this body runs (#2615).

"""
# Deferring these is the design, as in options.py -- see its module docstring.
# pylint: disable=import-outside-toplevel

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any

#: :file:`examples/generators/options.py`, which its loader binds here
#: before this body runs.
generator = globals()['generator']  # type: Any

#: Header fields shared by every constructed UDP datagram. The user data is
#: empty, as a FRAG option needs it (RFC 9868 section 11.4), and ``checksum``
#: is pinned, so a mismatch points at the option under test.
UDP_BASE = {
    'srcport': 50000, 'dstport': 5001, 'checksum': b'\x00\x00', 'payload': b'',
}


def _udp_registry() -> 'Any':
    from pcapkit.protocols.transport.udp.protocol import UDP
    return UDP.__option__


def _udp_overrides() -> 'dict[Any, dict[str, Any]]':
    from pcapkit.const.udp.option import Option as Enum_Option

    # The default is a zero field; this gives it a value.
    return {
        Enum_Option.Maximum_Datagram_Size: {'size': 1400},
    }


def _udp_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    from pcapkit.const.udp.option import Option as Enum_Option
    from pcapkit.protocols.transport.udp.const import UNSAFE_KIND_MIN
    from pcapkit.protocols.transport.udp.protocol import UDP

    # An UNSAFE option needs a FRAG beside it (RFC 9868 section 12), so one goes first (#4438).
    options = [(code, kwargs)]
    if code >= UNSAFE_KIND_MIN:
        options.insert(0, (Enum_Option.Fragmentation, {}))
    return UDP.from_fields(options=options, **UDP_BASE)


def _udp_parse(octets: 'bytes') -> 'Any':
    from pcapkit.protocols.transport.udp.protocol import UDP
    return UDP(octets, len(octets))


def _udp_extract(parsed: 'Any') -> 'Any':
    return parsed.info.options


def _udp_rebuild(options: 'Any') -> 'Any':
    from pcapkit.protocols.transport.udp.protocol import UDP
    return UDP.from_fields(options=options, **UDP_BASE)


#: The families this module adds.
FAMILIES = (
    generator.Family('udp-option', _udp_registry, _udp_overrides,
                     _udp_build, _udp_parse, _udp_extract, _udp_rebuild,
                     capture=None, envelope=None),
)
