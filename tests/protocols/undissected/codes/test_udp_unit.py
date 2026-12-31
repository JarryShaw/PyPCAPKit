# -*- coding: utf-8 -*-
"""The UDP options with no per-entry handler (#4332).

The ``udp-option`` family of :file:`examples/generators/option_families/udp.py`. Each
SAFE code reaches the generic reader, :meth:`UDP._read_opt_unassigned
<pcapkit.protocols.transport.udp.protocol.UDP._read_opt_unassigned>`; each UNSAFE one
drops every option, as FRAG does until it has a layout, and the surplus area is kept
whole as the trailer.

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from tests.protocols.undissected import _ledger

if TYPE_CHECKING:
    from typing import Any

#: Test tier (#1958): a sweep over every code of these families with no per-entry handler.
__tier__ = 'LATEST'


class UDPCodesTests(_ledger.CodesLedger):
    """UDP option kinds."""

    FAMILY_MODULE = 'udp'

    UNDISSECTED = {
        'udp-option': (
            'Additional_Payload_Checksum',
            'Fragmentation',
            'Maximum_Reassembled_Datagram_Size',
            'Request',
            'Response',
            'Timestamp',
            'RFC_3692_style_experiments',
            'RFC_3692_style_UNSAFE_experiments',
        ),
    }
    FORMATLESS = {
        'udp-option': {
            'RESERVED_for_Authentication': 'RFC 9868 section 11.9: reserved for the AUTH option',
            'Reserved_for_UNSAFE_Compression': 'RFC 9868 section 12.1: reserved for the UCMP option',
            'Reserved_for_UNSAFE_Encryption': 'RFC 9868 section 12.2: reserved for the UENC option',
            'Reserved_UNSAFE': 'IANA UDP Option Kind Numbers: Reserved',
        },
    }

    def round_trip(self, label: 'str', name: 'str', code: 'Any') -> 'str':
        """A SAFE code reads at its kind's least Length; an UNSAFE one or FRAG drops every option (RFC 9868 section 10).

        So the latter is refused on construction. Either way the datagram rebuilds byte for byte.
        """
        from pcapkit.const.udp.option import Option as Enum_Option
        from pcapkit.protocols.transport.udp.const import EXID_KINDS, OPTION_LENGTHS, UNSAFE_KIND_MIN
        from pcapkit.protocols.transport.udp.data import UnassignedOption
        from pcapkit.protocols.transport.udp.protocol import UDP
        from pcapkit.utilities.exceptions import ProtocolError

        size = min(OPTION_LENGTHS.get(code, (4 if code in EXID_KINDS else 2,))) - 2
        fields = {'srcport': 50000, 'dstport': 5001, 'checksum': b'\x00\x00'}  # type: dict[str, Any]
        if code >= UNSAFE_KIND_MIN or code == Enum_Option.Fragmentation:
            try:
                UDP.from_fields(options=[(code, {'data': bytes(size)})], **fields)
            except ProtocolError:
                pass
            else:
                return 'an area the reader drops is built'
            octets = b'\xc3\x50\x13\x89\x00\x08\x00\x00\x00\x00' + bytes([code, size + 2]) + bytes(size)
            if 'options' in UDP(octets, len(octets)).info:
                return 'the options are read'
        else:
            octets = UDP.from_fields(options=[(code, {'data': bytes(size)})], **fields).data
            options = UDP(octets, len(octets)).info.get('options')
            if options is None or not isinstance(options.get(code), UnassignedOption):
                return 'the generic reader does not read it'
        again = UDP.from_data(UDP(octets, len(octets)).info).data
        return '' if again == octets else f'{octets.hex()} != {again.hex()}'
