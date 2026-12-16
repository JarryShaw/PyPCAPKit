# -*- coding: utf-8 -*-
"""The ``radius-attribute`` family: the values RADIUS decodes by data type (#3123).

Each case is one Type, or one ``Type.Extended-Type`` of an extended space, of
``RADIUS.__attribute__``, built as an Access-Request carrying one attribute of
it, then rebuilt from the attributes its parse read. An extended space's own
Type carries an unassigned Extended-Type, whose Ext-Data is kept as raw octets.
No capture is written, since no envelope carries a UDP datagram.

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

#: An EAP Response of an Identity, which an EAP-Message attribute carries.
_EAP_IDENTITY = bytes.fromhex('0201000a01') + b'user1'

#: The value each attribute is built with, by the data type
#: ``RADIUS.__attribute__`` maps its code to.
_VALUES = {
    'text': {'text': 'example'},
    'string': b'\x01\x02\x03\x04',
    'ipv4addr': {'address': '192.0.2.1'},
    'integer': {'value': 1},
    'enum': {'value': 1},
    'vsa': {'vendor_id': 9, 'data': b'\x01\x07cisco'},
    'time': {'timestamp': 1700000000},
    'concat': _EAP_IDENTITY,
    'ipv6addr': {'address': '2001:db8::1'},
    'ifid': bytes.fromhex('02005efffe005301'),
    'ipv6prefix': {'prefix': '2001:db8::/32'},
    'integer64': {'value': 1 << 40},
    'ipv4prefix': {'prefix': '192.0.2.0/24'},
    'tlv': {'tlvs': ({'type': 1, 'data': b'\x00\x01'},)},
    'evs': {'vendor_id': 9, 'vendor_type': 1, 'data': b'\x01'},
}  # type: dict[str, Any]

#: An Extended-Type no extended space assigns, for the case of the space's own Type.
_UNASSIGNED_EXTENDED_TYPE = 200


def _radius_attribute_registry() -> 'Any':
    from pcapkit.protocols.application.radius.protocol import RADIUS
    return RADIUS.__attribute__


def _radius_attribute_overrides() -> 'dict[Any, dict[str, Any]]':
    from pcapkit.protocols.application.radius.protocol import RADIUS

    out = {}  # type: dict[Any, dict[str, Any]]
    for code, dtype in RADIUS.__attribute__.items():
        if dtype in ('extended', 'long_extended'):
            value = {'extended_type': int(code) << 8 | _UNASSIGNED_EXTENDED_TYPE, 'data': b'\x00'}
        else:
            value = _VALUES[dtype]
        if int(code) > 0xFF:
            value = {'extended_type': code, 'data': value}
        out[code] = {'value': value}
    return out


def _radius_attribute_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    return _radius_message(({'type': int(code) >> 8 or code, **kwargs},))


def _radius_message(attributes: 'Any') -> 'Any':
    """An Access-Request carrying ``attributes``."""
    from pcapkit.protocols.application.radius.protocol import RADIUS
    return RADIUS.from_fields(identifier=1, authenticator=bytes(range(16)), attributes=attributes)


def _radius_parse(octets: 'bytes') -> 'Any':
    from pcapkit.protocols.application.radius.protocol import RADIUS
    return RADIUS(octets, len(octets))


def _radius_attribute_extract(parsed: 'Any') -> 'Any':
    return parsed.info.attributes


#: The families this module adds.
FAMILIES = (
    # No capture -- see the module docstring.
    generator.Family('radius-attribute', _radius_attribute_registry, _radius_attribute_overrides,
                     _radius_attribute_build, _radius_parse, _radius_attribute_extract,
                     _radius_message, capture=None, envelope=None),
)
