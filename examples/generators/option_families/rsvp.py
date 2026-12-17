# -*- coding: utf-8 -*-
"""The ``rsvp-message`` family: RSVP messages (#2985).

Each case is one message of its Message Type, carrying the SESSION, RSVP_HOP
and TIME_VALUES objects a Path message opens with (RFC 2205, section 3.1.3),
their contents as octets. A code with no format is built with no arguments, as
a message of no octets past its header. No capture is written: the dispatch
harness's ``internet`` family carries an RSVP message in an IPv4 datagram of
protocol 46 already.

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

#: The contents each case's objects carry, by Class-Num value.
_CONTENTS = {
    1: bytes((192, 0, 2, 1, 17, 0x01)) + (5004).to_bytes(2, 'big'),
    3: bytes((192, 0, 2, 2)) + (1).to_bytes(4, 'big'),
    5: (30000).to_bytes(4, 'big'),
}  # type: dict[int, bytes]


def _rsvp_parse(octets: 'bytes') -> 'Any':
    from pcapkit.protocols.application.rsvp.protocol import RSVP
    return RSVP(octets, len(octets))


def _rsvp_message_registry() -> 'Any':
    from pcapkit.protocols.application.rsvp.protocol import RSVP
    return RSVP.__message__


def _rsvp_message_overrides() -> 'dict[Any, dict[str, Any]]':
    objects = tuple({'class_num': code, 'contents': contents} for code, contents in _CONTENTS.items())
    return {code: {'body': objects} for code in _rsvp_message_registry()}


def _rsvp_message_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    from pcapkit.protocols.application.rsvp.protocol import RSVP
    return RSVP.from_fields(type=code, **kwargs)


def _rsvp_message_extract(parsed: 'Any') -> 'Any':
    return parsed.info.type, parsed.info.body


def _rsvp_message_rebuild(message: 'Any') -> 'Any':
    from pcapkit.protocols.application.rsvp.protocol import RSVP
    type_, body = message
    return RSVP.from_fields(type=type_, body=body)


#: The families this module adds.
FAMILIES = (
    # No capture -- see the module docstring.
    generator.Family('rsvp-message', _rsvp_message_registry, _rsvp_message_overrides,
                     _rsvp_message_build, _rsvp_parse, _rsvp_message_extract,
                     _rsvp_message_rebuild, capture=None, envelope=None),
)
