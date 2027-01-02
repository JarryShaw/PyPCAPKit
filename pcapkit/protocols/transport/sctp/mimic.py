# -*- coding: utf-8 -*-
"""Mimic Mode Tables for SCTP
================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for SCTP, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING, cast

from pcapkit.const.sctp.chunk import Chunk as Enum_Chunk
from pcapkit.const.sctp.parameter import Parameter as Enum_Parameter
from pcapkit.corekit.schema.padding import pad_length
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

if TYPE_CHECKING:
    from pcapkit.corekit.fields.collections import LengthMismatch
    from pcapkit.protocols.schema import Schema

__all__ = ['MIMIC_RULES']

#: The parameters Scapy 2.8.0's ``ChunkParamField`` picks a class of fixed fields for, whose
#: ``extract_padding`` hands the rest on.
_SCAPY_FIXED_PARAMETERS = (Enum_Parameter.IPv4_Address, Enum_Parameter.IPv6_Address,
                           Enum_Parameter.Cookie_Preservative, Enum_Parameter.Forward_TSN_supported)


def _overruns(item: Schema, mismatch: LengthMismatch, bound: int) -> bool:
    """Whether Wireshark reads an item's fields, its padding aside, past the octets it hands the item.

    Args:
        item: Chunk, parameter or error cause unpacked schema, by its fields.
        mismatch: How its Length disagrees with them.
        bound: Octets Wireshark hands the item to read it within.

    Returns:
        Whether the fields, less the padding the item's Length gives it, run
        past ``bound``, so that reading them throws (:issue:`3296`).

    """
    return mismatch.fields - pad_length(cast('int', item['length']), 4) > bound


def _wireshark_chunk_overrun(chunk: Schema, mismatch: LengthMismatch) -> bool:
    """Whether Wireshark reads a chunk's fields past its Length, or past what is left of the chunks.

    ``dissect_sack_chunk`` reads the blocks and TSNs its counts give, and
    ``dissect_shutdown_chunk`` its TSN, with no check of the Length first; a
    last chunk the capture cuts inside its padding is read within the octets
    left (:issue:`3296`, :issue:`3369`).

    """
    if chunk['type'] == Enum_Chunk.Selective_Acknowledgement:
        wanted = 16 + 4 * (cast('int', chunk['num_gap_blocks'] or 0) + cast('int', chunk['num_dup_tsn'] or 0))
    elif chunk['type'] == Enum_Chunk.Shutdown:
        wanted = 8
    else:
        return False
    return wanted > min(mismatch.declared, mismatch.left)


def _wireshark_last_padded(param: Schema, mismatch: LengthMismatch) -> bool:
    """Whether Wireshark flags the padding of an INIT or INIT ACK chunk's last parameter.

    ``dissect_parameters`` hands each its padded Length, the last what is left
    of the chunk's Length, and ``dissect_parameter`` flags the last one's
    padding with ``ei_sctp_parameter_padding`` (:issue:`3296`).

    """
    bound = min(mismatch.declared, mismatch.left)
    return bound == mismatch.left and bound > cast('int', param['length'])


#: The engines' rules for SCTP. Each reads a chunk's, chunk entry's or error cause's
#: reserved bits set silently (``'reserved'``): Wireshark's ``dissect_sctp_chunk``,
#: ``dissect_data_chunk``, ``dissect_i_forward_tsn_chunk`` and
#: ``dissect_invalid_stream_identifier_cause`` show them with no expert info, DPKT's
#: ``Chunk`` keeps them as octets, and Scapy 2.8.0's chunks read them as fields or
#: causes and entries as octets or parameters (:issue:`4323`). The other sites frame a
#: chunk (``'chunk_length'``), an INIT or INIT ACK parameter (``'parameter_length'``), a
#: HEARTBEAT or HEARTBEAT ACK parameter (``'heartbeat_parameter_length'``) and an error
#: cause (``'cause_length'``) whose Length disagrees with its fields, as ``OptionField``
#: asks of it (:ref:`mimic-mode-sctp`).
MIMIC_RULES = RuleSet(
    Rule('reserved', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    # Each reads a chunk silently, but Wireshark refuses a SACK or SHUTDOWN whose fields it reads past.
    Rule('chunk_length', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('chunk_length', MimicEngine.WIRESHARK, Verdict.REFUSE, when=_wireshark_chunk_overrun),
    Rule('chunk_length', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # Wireshark reads a parameter silently, but flags the padding of the last and refuses one whose fields
    # it reads past what it hands the parameter; Scapy frames one its classes fix the fields of by them,
    # but where they run past the list, which leaves it the rest as ``Raw``; DPKT reads no parameter.
    Rule('parameter_length', MimicEngine.WIRESHARK, Verdict.REFUSE,
         when=lambda param, mismatch: _overruns(param, mismatch, min(mismatch.declared, mismatch.left))),
    Rule('parameter_length', MimicEngine.WIRESHARK, None, when=_wireshark_last_padded),
    Rule('parameter_length', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('parameter_length', MimicEngine.SCAPY, Verdict.FIELDS,
         when=lambda param, mismatch: mismatch.fields <= mismatch.left and param['type'] in _SCAPY_FIXED_PARAMETERS),
    Rule('parameter_length', MimicEngine.SCAPY, Verdict.ACCEPT),
    # As for an INIT parameter, but that Wireshark reads the first parameter alone, within the chunk's
    # value, as ``dissect_heartbeat_chunk`` hands ``dissect_parameter`` the value as its last parameter: it
    # refuses one whose fields run past the value, flags one its value outlasts, and leaves those after
    # it as unset.
    Rule('heartbeat_parameter_length', MimicEngine.WIRESHARK, None, when=lambda param, mismatch: mismatch.offset != 0),
    Rule('heartbeat_parameter_length', MimicEngine.WIRESHARK, Verdict.REFUSE,
         when=lambda param, mismatch: _overruns(param, mismatch, mismatch.left)),
    Rule('heartbeat_parameter_length', MimicEngine.WIRESHARK, None,
         when=lambda param, mismatch: cast('int', param['length']) < mismatch.left),
    Rule('heartbeat_parameter_length', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('heartbeat_parameter_length', MimicEngine.SCAPY, Verdict.FIELDS,
         when=lambda param, mismatch: mismatch.fields <= mismatch.left and param['type'] in _SCAPY_FIXED_PARAMETERS),
    Rule('heartbeat_parameter_length', MimicEngine.SCAPY, Verdict.ACCEPT),
    # Wireshark reads an error cause silently but refuses one its fields overrun, as ``dissect_error_cause``
    # flags none; neither DPKT nor Scapy reads a cause.
    Rule('cause_length', MimicEngine.WIRESHARK, Verdict.REFUSE,
         when=lambda cause, mismatch: _overruns(cause, mismatch, min(mismatch.declared, mismatch.left))),
    Rule('cause_length', MimicEngine.WIRESHARK, Verdict.ACCEPT),
)
