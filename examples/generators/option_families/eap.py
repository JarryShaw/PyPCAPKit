# -*- coding: utf-8 -*-
"""The ``eap-type`` family: the Type-Data EAP decodes by Type (#2974).

Each case is one Type of ``EAP.__type__``, built as an EAP packet carrying a
Type-Data of that Type, then rebuilt from the data model its parse read. No
capture is written: the Ethernet captures of EAPOL already carry EAP.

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


def _eap_type_registry() -> 'Any':
    from pcapkit.protocols.link.eap.protocol import EAP
    return EAP.__type__


def _eap_type_overrides() -> 'dict[Any, dict[str, Any]]':
    from pcapkit.const.eap.method_type import MethodType as Enum_MethodType

    # Each Type-Data in a Code RFC 3748 section 5 sends it in: a Response for an
    # Identity and a Nak, a Request for the rest.
    return {
        Enum_MethodType.Identity: {'code': 2, 'data': {'text': 'user'}},
        Enum_MethodType.Notification: {'code': 1, 'data': {'text': 'Welcome'}},
        Enum_MethodType.Legacy_Nak: {'code': 2, 'data': {'types': [Enum_MethodType.MD5_Challenge]}},
        Enum_MethodType.MD5_Challenge: {'code': 1, 'data': {'value': bytes(range(16)), 'name': b'server'}},
        Enum_MethodType.One_Time_Password: {'code': 1, 'data': {'text': 'otp-md5 499 ke1234'}},
        Enum_MethodType.Generic_Token_Card: {'code': 1, 'data': {'text': 'Password:'}},
        Enum_MethodType.Reserved_for_the_Expanded_Type: {'code': 1, 'data': {
            'vendor_id': 0x00137F, 'vendor_type': 1, 'vendor_data': b'\x01\x02',
        }},
    }


def _eap_type_build(code: 'Any', kwargs: 'dict[str, Any]') -> 'Any':
    from pcapkit.protocols.link.eap.protocol import EAP
    return EAP.from_fields(identifier=1, type=code, **kwargs)


def _eap_parse(octets: 'bytes') -> 'Any':
    from pcapkit.protocols.link.eap.protocol import EAP
    return EAP(octets, len(octets))


def _eap_type_extract(parsed: 'Any') -> 'Any':
    return parsed.info


def _eap_type_rebuild(info: 'Any') -> 'Any':
    from pcapkit.protocols.link.eap.protocol import EAP
    return EAP.from_fields(code=info.code, identifier=info.identifier, type=info.type, data=info.data)


#: The families this module adds.
FAMILIES = (
    # No capture -- see the module docstring.
    generator.Family('eap-type', _eap_type_registry, _eap_type_overrides,
                     _eap_type_build, _eap_parse, _eap_type_extract,
                     _eap_type_rebuild, capture=None, envelope=None),
)
