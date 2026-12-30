# -*- coding: utf-8 -*-
"""Mimic Mode Tables for SCTP
================================

:envvar:`PCAPKIT_MIMIC`'s hooks for SCTP, which
:meth:`OptionField._mimic_length
<pcapkit.corekit.fields.collections.OptionField._mimic_length>` asks of a
chunk, parameter or error cause whose Length disagrees with its fields.

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING, cast

from pcapkit.const.sctp.chunk import Chunk as Enum_Chunk
from pcapkit.const.sctp.parameter import Parameter as Enum_Parameter
from pcapkit.corekit.schema.padding import pad_length
from pcapkit.utilities.conformance import Rule, RuleSet

if TYPE_CHECKING:
    from typing import Literal, Optional

    from pcapkit.corekit.fields.collections import LengthMismatch
    from pcapkit.protocols.schema import Schema

__all__ = ['MIMIC_RULES',
           'chunk_length_mimic', 'parameter_length_mimic', 'heartbeat_parameter_length_mimic', 'cause_length_mimic']

#: The engines' rules for SCTP. Each reads a chunk's, chunk entry's or error cause's
#: reserved bits set silently (``'reserved'``): Wireshark's ``dissect_sctp_chunk``,
#: ``dissect_data_chunk``, ``dissect_i_forward_tsn_chunk`` and
#: ``dissect_invalid_stream_identifier_cause`` show them with no expert info, DPKT's
#: ``Chunk`` keeps them as octets, and Scapy 2.8.0's chunks read them as fields or
#: causes and entries as octets or parameters (:issue:`4323`).
MIMIC_RULES = RuleSet(
    Rule('reserved', ('wireshark', 'dpkt', 'scapy'), 'accept'),
)


def _overruns(item: 'Schema', mismatch: 'LengthMismatch', bound: 'int') -> 'bool':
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


def chunk_length_mimic(engine: 'str', chunk: 'Schema', mismatch: 'LengthMismatch',
                       ) -> 'Optional[Literal["accept", "fields", "refuse"]]':
    """Return what an engine does with a chunk whose Length disagrees with its fields.

    Args:
        engine: The engine :data:`~pcapkit.utilities.config.MIMIC` names.
        chunk: Chunk unpacked schema, by its fields.
        mismatch: How its Length disagrees with them.

    Returns:
        How :meth:`OptionField._mimic_length
        <pcapkit.corekit.fields.collections.OptionField._mimic_length>` frames
        and reports it, as :ref:`mimic-mode-sctp` lists for each engine: each reads
        it silently, but Wireshark refuses a SACK or SHUTDOWN whose fields it
        reads past its Length (:issue:`3296`), or past the octets left of a last
        chunk the capture cuts inside its padding (:issue:`3369`).

    .. versionadded:: 1.10.0

    .. versionchanged:: 1.13.0

       Moved here from :mod:`pcapkit.protocols.transport.sctp.schema` (:issue:`4338`).

    """
    if engine != 'wireshark':
        return 'accept'

    # NOTE: ``dissect_sack_chunk`` reads the blocks and TSNs its counts give, and
    # ``dissect_shutdown_chunk`` its TSN, with no check of the Length first.
    if chunk['type'] == Enum_Chunk.Selective_Acknowledgement:
        wanted = 16 + 4 * (cast('int', chunk['num_gap_blocks'] or 0) + cast('int', chunk['num_dup_tsn'] or 0))
    elif chunk['type'] == Enum_Chunk.Shutdown:
        wanted = 8
    else:
        return 'accept'
    return 'refuse' if wanted > min(mismatch.declared, mismatch.left) else 'accept'


def parameter_length_mimic(engine: 'str', param: 'Schema', mismatch: 'LengthMismatch',
                           ) -> 'Optional[Literal["accept", "fields", "refuse"]]':
    """Return what an engine does with an INIT or INIT ACK parameter whose Length disagrees with its fields.

    Args:
        engine: The engine :data:`~pcapkit.utilities.config.MIMIC` names.
        param: Parameter unpacked schema, by its fields.
        mismatch: How its Length disagrees with them.

    Returns:
        How :meth:`OptionField._mimic_length
        <pcapkit.corekit.fields.collections.OptionField._mimic_length>` frames
        and reports it, as :ref:`mimic-mode-sctp` lists for each engine: Wireshark
        reads it silently, but flags the padding of the last and refuses one
        whose fields it reads past what it hands the parameter, Scapy frames one
        its classes fix the fields of by them, and DPKT reads no parameter
        (:issue:`3296`).

    .. versionadded:: 1.10.0

    .. versionchanged:: 1.13.0

       Moved here from :mod:`pcapkit.protocols.transport.sctp.schema` (:issue:`4338`).

    """
    if engine == 'wireshark':
        # NOTE: ``dissect_parameters`` hands each its padded Length, the last what is left of the chunk's
        # Length, and ``dissect_parameter`` flags the last one's padding with ``ei_sctp_parameter_padding``.
        bound = min(mismatch.declared, mismatch.left)
        if _overruns(param, mismatch, bound):
            return 'refuse'
        return None if bound == mismatch.left and bound > cast('int', param['length']) else 'accept'
    return _scapy_parameter(engine, param, mismatch)


def heartbeat_parameter_length_mimic(engine: 'str', param: 'Schema', mismatch: 'LengthMismatch',
                                     ) -> 'Optional[Literal["accept", "fields", "refuse"]]':
    """Return what an engine does with a HEARTBEAT or HEARTBEAT ACK parameter whose Length disagrees with its fields.

    Args:
        engine: The engine :data:`~pcapkit.utilities.config.MIMIC` names.
        param: Parameter unpacked schema, by its fields.
        mismatch: How its Length disagrees with them.

    Returns:
        As :func:`parameter_length_mimic` returns, but that Wireshark reads the
        first parameter alone, within the chunk's value, as
        ``dissect_heartbeat_chunk`` hands ``dissect_parameter`` the value as its
        last parameter: it refuses one whose fields run past the value, flags
        one its value outlasts, and leaves those after it as unset
        (:issue:`3296`).

    .. versionadded:: 1.10.0

    .. versionchanged:: 1.13.0

       Moved here from :mod:`pcapkit.protocols.transport.sctp.schema` (:issue:`4338`).

    """
    if engine == 'wireshark':
        if mismatch.offset:
            return None
        if _overruns(param, mismatch, mismatch.left):
            return 'refuse'
        return None if cast('int', param['length']) < mismatch.left else 'accept'
    return _scapy_parameter(engine, param, mismatch)


def _scapy_parameter(engine: 'str', param: 'Schema', mismatch: 'LengthMismatch',
                     ) -> 'Optional[Literal["accept", "fields", "refuse"]]':
    """Return what DPKT or Scapy does with a parameter whose Length disagrees with its fields.

    Args:
        engine: The engine named, other than Wireshark.
        param: Parameter unpacked schema, by its fields.
        mismatch: How its Length disagrees with them.

    Returns:
        :data:`None` for DPKT, which reads no parameter; for Scapy,
        ``'fields'`` where ``ChunkParamField`` picks a class of fixed fields,
        whose ``extract_padding`` hands the rest on, otherwise ``'accept'``, as
        where those fields run past the list, which leaves Scapy the rest as
        ``Raw`` (:issue:`3296`).

    """
    if engine != 'scapy':
        return None
    if mismatch.fields <= mismatch.left and param['type'] in (
            Enum_Parameter.IPv4_Address, Enum_Parameter.IPv6_Address,
            Enum_Parameter.Cookie_Preservative, Enum_Parameter.Forward_TSN_supported):
        return 'fields'
    return 'accept'


def cause_length_mimic(engine: 'str', cause: 'Schema', mismatch: 'LengthMismatch',
                       ) -> 'Optional[Literal["accept", "fields", "refuse"]]':
    """Return what an engine does with an error cause whose Length disagrees with its fields.

    Args:
        engine: The engine :data:`~pcapkit.utilities.config.MIMIC` names.
        cause: Error cause unpacked schema, by its fields.
        mismatch: How its Length disagrees with them.

    Returns:
        How :meth:`OptionField._mimic_length
        <pcapkit.corekit.fields.collections.OptionField._mimic_length>` frames
        and reports it, as :ref:`mimic-mode-sctp` lists for each engine: Wireshark
        reads it silently but refuses one its fields overrun, as
        ``dissect_error_cause`` flags none; neither DPKT nor Scapy reads a cause
        (:issue:`3296`).

    .. versionadded:: 1.10.0

    .. versionchanged:: 1.13.0

       Moved here from :mod:`pcapkit.protocols.transport.sctp.schema` (:issue:`4338`).

    """
    if engine == 'wireshark':
        return 'refuse' if _overruns(cause, mismatch, min(mismatch.declared, mismatch.left)) else 'accept'
    return None
