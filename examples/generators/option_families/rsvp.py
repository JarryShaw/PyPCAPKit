# -*- coding: utf-8 -*-
"""The ``rsvp-message`` and ``rsvp-object`` families: RSVP messages and objects (#2985).

Each ``rsvp-message`` case is one message of its Message Type, carrying the
SESSION, RSVP_HOP and TIME_VALUES objects a Path message opens with (RFC 2205,
section 3.1.3), or for an Integrity Challenge or Response the objects RFC 2747
section 4.3 gives it; each ``rsvp-object`` case is one object of its Class-Num, of
C-Type 1 or the one :data:`_C_TYPES` gives, in a Path message. A code with no
format is built with no arguments,
as a message or an object of no octets past its header. No capture is written:
the dispatch harness's ``internet`` family carries an RSVP message in an IPv4
datagram of protocol 46 already.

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

#: The Token Bucket TSpec of the FLOWSPEC and SENDER_TSPEC cases (RFC 2210,
#: section 3.1).
_TSPEC = {'rate': 1000.0, 'bucket_size': 2000.0, 'peak_rate': float('inf'), 'min_policed_unit': 64,
          'max_packet_size': 1500}  # type: dict[str, Any]

#: The C-Type of a case not of C-Type 1, by Class-Num value: the Integrated
#: Services format of a FLOWSPEC, a SENDER_TSPEC and an ADSPEC (RFC 2210,
#: section 3).
_C_TYPES = {9: 2, 12: 2, 13: 2}  # type: dict[int, int]

#: The contents each ``rsvp-object`` case is built with, by Class-Num value.
_CONTENTS = {
    1: {'address': '192.0.2.1', 'protocol': 17, 'police': True, 'port': 5004},
    3: {'address': '192.0.2.2', 'lih': 1},
    4: {'handshake': True, 'key_identifier': 1, 'sequence_number': 2, 'digest': bytes(range(16))},
    5: {'refresh_period': 30000},
    6: {'address': '192.0.2.5', 'in_place': True, 'code': 1, 'value': 2},
    7: {'addresses': ('192.0.2.6', '192.0.2.7')},
    8: {'sharing': 1, 'selection': 2},
    9: {'fragments': ({'service': 2, 'parameters': (dict(number=127, **_TSPEC),
                                                    {'number': 130, 'rate': 1500.0, 'slack': 10})},)},
    10: {'address': '192.0.2.3', 'port': 4000},
    11: {'address': '192.0.2.4', 'port': 4000},
    12: {'fragments': ({'service': 1, 'parameters': (dict(number=127, **_TSPEC),)},)},
    13: {'fragments': ({'service': 1, 'parameters': ({'number': 4, 'value': 1}, {'number': 6, 'value': 125000.0},
                                                     {'number': 8, 'value': 100}, {'number': 10, 'value': 1500})},
                       {'service': 2, 'parameters': tuple({'number': number, 'value': 0}
                                                          for number in (133, 134, 135, 136))},
                       {'service': 5})},
    14: {'options': ({'class_num': 3, 'contents': {'address': '192.0.2.11', 'lih': 2}},),
         'elements': ({'p_type': 1, 'information': bytes(8)}, {'p_type': 2, 'information': b'user'})},
    15: {'address': '192.0.2.8'},
    16: {'label': 16},
    19: {'l3pid': 0x0800},
    20: {'subobjects': ({'type': 1, 'address': '192.0.2.9', 'prefix_length': 32},)},
    21: {'subobjects': ({'type': 1, 'address': '192.0.2.10'},)},
    22: {'src_instance': 1, 'dst_instance': 0},
    64: {'key_identifier': 1, 'cookie': bytes(range(8))},
    207: {'setup_priority': 7, 'holding_priority': 7, 'name': b'lsp'},
}  # type: dict[int, dict[str, Any]]


def _rsvp_parse(octets: 'bytes') -> 'Any':
    from pcapkit.protocols.application.rsvp.protocol import RSVP
    return RSVP(octets, len(octets))


def _rsvp_message_registry() -> 'Any':
    from pcapkit.protocols.application.rsvp.protocol import RSVP
    return RSVP.__message__


def _rsvp_message_overrides() -> 'dict[Any, dict[str, Any]]':
    # NOTE: The SESSION, RSVP_HOP and TIME_VALUES a Path message opens with -- see the module docstring --
    # but the objects RFC 2747 section 4.3 gives an Integrity Challenge (25) and Response (26).
    classes = {25: (64,), 26: (4, 64)}
    return {code: {'body': tuple({'class_num': klass, 'contents': dict(_CONTENTS[klass])}
                                 for klass in classes.get(int(code), (1, 3, 5)))}
            for code in _rsvp_message_registry()}


def _rsvp_message_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    from pcapkit.protocols.application.rsvp.protocol import RSVP
    return RSVP.from_fields(type=code, **kwargs)


def _rsvp_message_extract(parsed: 'Any') -> 'Any':
    return parsed.info.type, parsed.info.body


def _rsvp_message_rebuild(message: 'Any') -> 'Any':
    from pcapkit.protocols.application.rsvp.protocol import RSVP
    type_, body = message
    return RSVP.from_fields(type=type_, body=body)


def _rsvp_object_registry() -> 'Any':
    from pcapkit.protocols.application.rsvp.protocol import RSVP
    return RSVP.__object__


def _rsvp_object_overrides() -> 'dict[Any, dict[str, Any]]':
    return {code: dict(_CONTENTS[int(code)]) for code in _rsvp_object_registry()}


def _rsvp_object_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    return _rsvp_path(({'class_num': code, 'c_type': _C_TYPES.get(int(code), 1),
                        'contents': dict(kwargs) if kwargs else b''},))


def _rsvp_path(objects: 'Any') -> 'Any':
    """A Path message carrying ``objects``."""
    from pcapkit.protocols.application.rsvp.protocol import RSVP
    return RSVP.from_fields(type=1, body=objects)


def _rsvp_object_extract(parsed: 'Any') -> 'Any':
    return parsed.info.body


#: The families this module adds.
FAMILIES = (
    # No capture -- see the module docstring.
    generator.Family('rsvp-message', _rsvp_message_registry, _rsvp_message_overrides,
                     _rsvp_message_build, _rsvp_parse, _rsvp_message_extract,
                     _rsvp_message_rebuild, capture=None, envelope=None),
    generator.Family('rsvp-object', _rsvp_object_registry, _rsvp_object_overrides,
                     _rsvp_object_build, _rsvp_parse, _rsvp_object_extract,
                     _rsvp_path, capture=None, envelope=None),
)
