# -*- coding: utf-8 -*-
"""Mimic Mode Tables for ICMPv6
==================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for ICMPv6, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
import operator
from contextvars import ContextVar
from typing import TYPE_CHECKING, cast

from pcapkit.const.icmpv6.nd_option import NDOption as Enum_NDOption
from pcapkit.corekit.fields.collections import OptionField
from pcapkit.corekit.schema.der import der_size
from pcapkit.corekit.schema.short_read import cut_at
from pcapkit.utilities.compat import scoped_set
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict, engine_verdict
from pcapkit.utilities.contextvars import (scapy_nd_cut_list, scapy_nd_list_end,
                                           scapy_nd_option_reader, scapy_reads_captured)
from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError
from pcapkit.utilities.warnings import hold_warnings

if TYPE_CHECKING:
    from typing import Any, Callable, Optional, Type

    from pcapkit.corekit.fields.collections import LengthMismatch
    from pcapkit.protocols.internet.icmpv6.data import ICMPv6 as Data_ICMPv6
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6
    from pcapkit.protocols.internet.icmpv6.schema import \
        AddressRegistrationOption as Schema_AddressRegistrationOption
    from pcapkit.protocols.internet.icmpv6.schema import MLDv2Report as Schema_MLDv2Report
    from pcapkit.protocols.internet.icmpv6.schema import NDOption, NDOptionField

__all__ = ['MIMIC_RULES']


#: Wireshark's ``MAX_DNAME_LEN``, the octets ``expand_dns_name``
#: (:file:`epan/dissectors/packet-dns.c`) writes a name into, its NUL included,
#: and the compression pointers it follows in one name before taking them as looping.
_WIRESHARK_MAX_DNAME_LEN = 255


def _wireshark_additional_data(data: 'bytes', count: 'int') -> 'int':
    """Octets of an MLDv2 Report's Additional Data that Wireshark reads a record past the end of.

    Args:
        data: Octets of a Report the data holds whole, past the 8 ahead of
            its records: the records and the Additional Data
            (:rfc:`9777#section-5.2.12`).
        count: Number of Records.

    Returns:
        The octets past the ``count`` records ``dissect_mldrv2`` reads, as it
        reads records on to the end of the message whatever Number of Records
        counts, where a field of one past them runs past ``data``, ending the
        frame "Malformed Packet"; otherwise ``-1`` (:issue:`3434`).

    """
    offset, length, index, start = 0, len(data), 0, -1
    while offset < length:
        if index == count:
            start = offset
        # NOTE: The 20 octets ahead of a record's sources (RFC 9777 section 5.2).
        end = offset + 20
        if end <= length:
            end += 16 * int.from_bytes(data[offset + 2:offset + 4], 'big') + 4 * data[offset + 1]
        if end > length:
            return length - start if index >= count else -1
        offset, index = end, index + 1
    return -1


def _wireshark_additional_data_short(schema: 'Schema_MLDv2Report') -> 'bool':
    """Whether Wireshark ends an MLDv2 Report "Malformed Packet" over its Additional Data.

    Args:
        schema: The Report, which its data holds whole.

    Returns:
        :data:`True` where ``dissect_mldrv2`` reads a record past the end of the
        message, as ``_wireshark_additional_data`` counts it (:issue:`3434`).

    """
    return _wireshark_additional_data(schema.__buffer__['records'] + schema.data, schema.num_records) >= 0


def _wireshark_record_overrun(start: 'int', end: 'int', length: 'int') -> 'bool':
    """Whether Wireshark refuses an MLDv2 Report whose Number of Records or Aux Data Len runs past it.

    Args:
        start: The octet the record starts at, past the 8 ahead of the records.
        end: The octet past the field the message ends inside, counted alike.
        length: The message's length.

    Returns:
        :data:`True` where the message ends past the record's start and inside
        that field, where ``dissect_mldrv2`` throws; :data:`False` otherwise
        (:issue:`3444`).

    """
    return 8 + start < length < 8 + end


def _wireshark_cga_parameters(field: 'bytes') -> 'bool':
    """Whether Wireshark refuses CGA Parameters that hold no whole fields.

    Args:
        field: The option's CGA Parameters and Padding.

    Returns:
        :data:`True` where they end before the public key's DER length, or hold
        no DER encoding there; :data:`False` otherwise, as unset.

    """
    return len(field) < 27 or der_size(field[25:])[0] is None


def _wireshark_public_key(tag: 'int') -> 'bool':
    """Whether Wireshark accepts a CGA public key that is not one DER SEQUENCE.

    Args:
        tag: The key's first octet.

    Returns:
        :data:`True` for a SEQUENCE's tag, whose length DER bars; :data:`False`
        for any other, as unset.

    """
    return tag == 0x30


def _wireshark_domain_name(name: 'bytes') -> 'bool':
    """Whether Wireshark flags a Trust Anchor Name of Name Type 2.

    Args:
        name: The Name.

    Returns:
        :data:`True` for one with a nonzero octet past its first zero, as ASCII,
        each octet over 0x7F read as U+FFFD's 3 octets, up to the Name's length,
        which tshark flags (:file:`proto.c`), so it is as unset (:issue:`3316`);
        :data:`False` otherwise.

    """
    text = name.decode('ascii', 'replace').encode()
    zero = text.find(b'\0')
    return zero >= 0 and any(text[zero:len(name)])


def _wireshark_aro_length(layer: 'ICMPv6', schema: 'Schema_AddressRegistrationOption') -> 'bool':
    """Whether Wireshark refuses an ARO whose Length is not 2.

    Args:
        layer: The ICMPv6 layer reading the option.
        schema: The option's schema.

    Returns:
        :data:`True` for a Length of 1 whose EUI-64 runs past the option, as
        :meth:`ICMPv6._aro_eui64_short` tells; :data:`False` otherwise, as unset.

    """
    if schema.length == 1 and layer._aro_eui64_short(schema):  # pylint: disable=protected-access
        return True
    return False


def _wireshark_capability_bits(length: 'int') -> 'bool':
    """Whether Wireshark accepts a 6CIO's unassigned bits set.

    Args:
        length: The option's Length.

    Returns:
        :data:`True` for a Length of 1; :data:`False` for a longer one, as unset.

    """
    return length <= 1


def _scapy_octets_left(pkt: 'dict[str, Any]', name: 'str') -> 'int':
    """Octets an MLDv2 or ND message has left under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``.

    Args:
        pkt: Packet data of the schema a list is read in, whose
            ``__packet__`` is the schema reading it in the field ``name``.
        name: That field: a Query's ``ext``, a Report's ``records``, or, for
            an ND option, the ICMPv6 header's ``data``.

    Returns:
        The octets the message has left, ``__length__``, at least none. Where
        the capture cuts ``name`` short of the message its frame declares, past
        the fields ahead of the list, those of them the data holds, as Scapy
        2.8.0 reads the octets captured as the whole message: a list or
        Auxiliary Data the capture cuts reads as one the message ends inside,
        silently (:issue:`3436`, :issue:`3450`). A cut ahead of the list stays
        the short read's.

    """
    return _scapy_octets_held(cast('dict[str, Any]', pkt.get('__packet__') or {}), name,
                              cast('int', pkt['__length__']))


def _scapy_octets_held(packet: 'dict[str, Any]', name: 'str', left: 'int') -> 'int':
    """Octets of ``left`` that the data holds under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``.

    Args:
        packet: Packet data of the schema whose field ``name`` is being read.
        name: That field, which reads the ``__length__`` octets ``packet`` had
            left.
        left: Octets of ``name`` left to read, to the message's end.

    Returns:
        ``left``, at least none. Where the capture cuts ``name`` short of the
        message its frame declares, past the octets of it read so far, those
        of them the data holds, as Scapy 2.8.0's ``IPv6.extract_padding``
        gives it the octets captured as the whole message (:issue:`3436`,
        :issue:`3471`).

    """
    record = cut_at(packet)
    if record is not None and record[0] == name:
        # NOTE: ``name`` is the ``__length__`` octets ``packet`` had left, ``record[1]`` of them held (#3436).
        held = left - (cast('int', packet['__length__']) - record[1])
        if held >= 0:
            return held
    return max(left, 0)


def _capture_cut(pkt: 'dict[str, Any]') -> 'bool':
    """Whether the capture cuts short the ICMPv6 message an ND option is read in.

    Args:
        pkt: Option unpacked so far.

    Returns:
        Whether the ICMPv6 header recorded a short read of its message body,
        the data ending before the length its frame declares (:issue:`3417`).

    """
    return cut_at(pkt.get('__packet__') or {}) is not None


def _scapy_capture_cut(pkt: 'dict[str, Any]') -> 'bool':
    """Whether an ND option reads a message the capture cuts as Scapy 2.8.0 reads the octets captured.

    Args:
        pkt: Option unpacked so far, or the packet data it is unpacked with.

    Returns:
        Whether :data:`~pcapkit.utilities.config.MIMIC` is ``'scapy'`` and the
        capture cuts the message, as :func:`_capture_cut` tells, while
        :data:`~pcapkit.utilities.contextvars.scapy_reads_captured` holds:
        ``IPv6.extract_padding`` gives Scapy those octets alone as the message
        (:issue:`3450`).

    """
    return engine_verdict(MIMIC_RULES.nd_captured) == Verdict.CAPTURED and _capture_cut(pkt) \
        and scapy_reads_captured.get()


def _scapy_address_length(pkt: 'dict[str, Any]', length: 'int') -> 'int':
    """Length of an ND option's address list under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'``.

    Args:
        pkt: Option unpacked so far: an RDNSS, Source Address List or Target
            Address List option.
        length: Octets of the addresses its Length declares.

    Returns:
        ``length``, at most the whole addresses of the octets
        :func:`_scapy_octets_left` gives: those the message has left or, where
        the capture cuts it inside or past the list, those captured, the rest
        read as the next option, as Scapy 2.8.0 reads the octets captured
        (:issue:`3450`); a cut in the option's fixed fields leaves the list no
        octet captured, so its short read holds the addresses the Length
        declares as zeros. ``length``, as unset, where ``ICMPv6.unpack`` reads
        the message again since pcapkit refuses the octets past the whole
        addresses captured, and where the option list reads a list whose
        Length runs past the message to that Length (:issue:`3499`).

    """
    if _scapy_nd_to_length.get() or _capture_cut(pkt) and not scapy_reads_captured.get():
        return length
    return min(length, _scapy_octets_left(pkt, 'data') // 16 * 16)


def _scapy_half_address(option: 'NDOption', fields: 'int', left: 'int') -> 'bool':
    """Whether an ND option leaves the eight octets of half an address past its whole addresses.

    Args:
        option: Option unpacked, by its fields.
        fields: Octets its fields read.
        left: Octets of the option list from where it begins.

    Returns:
        Whether it is an RDNSS, Source Address List or Target Address List
        option of an even Length, which counts the eight octets of half an
        address past its whole ones (:rfc:`8106#section-5.1`,
        :rfc:`3122#section-3.1`), whose fields read every whole address and
        whose Length runs no further than the list (:issue:`3498`).

    """
    return (option.type in (Enum_NDOption.Recursive_DNS_Server_Option, Enum_NDOption.Source_Address_List,
                            Enum_NDOption.Target_Address_List)
            and not option.length % 2 and 0 < option.length * 8 == fields + 8 and option.length * 8 <= left)


def _scapy_list_past(option: 'NDOption', left: 'int') -> 'bool':
    """Whether an ND option is an address list whose Length runs past the option list.

    Args:
        option: Option unpacked, by its fields.
        left: Octets of the option list from where it begins.

    Returns:
        Whether it is an RDNSS, Source Address List or Target Address List
        option (:rfc:`8106#section-5.1`, :rfc:`3122#section-3.1`) whose
        Length declares more than ``left`` octets, which Scapy 2.8.0's
        ``IP6ListField.getfield`` reads as the whole addresses the message
        holds, the octets past them read as the next options (:issue:`3499`).

    """
    return (option.type in (Enum_NDOption.Recursive_DNS_Server_Option, Enum_NDOption.Source_Address_List,
                            Enum_NDOption.Target_Address_List)
            and option.length * 8 > left)


def _scapy_carries_cut(packet: 'dict[str, Any]', listed: 'bool', refusals: 'Optional[dict[int, bool]]') -> 'bool':
    """Whether an ND option of a message a frame holds reads as cut where the data ends, as Scapy 2.8.0 reads it.

    Args:
        packet: Option unpacked so far.
        listed: Whether it is an RDNSS or Address List option.
        refusals: What ``_scapy_refusals`` records.

    Returns:
        Whether it is read through
        :func:`~pcapkit.corekit.schema.short_read.carry_cut`, for
        :meth:`NDOption.pre_unpack
        <pcapkit.protocols.internet.icmpv6.schema.NDOption.pre_unpack>`: in a
        message the capture cuts read as the octets captured (:issue:`3450`),
        past the whole addresses of an address list while a trial reads them
        (:issue:`3498`), or as an address list read again to its Length
        (:issue:`3527`).

    """
    held = scapy_nd_option_reader.get() is not None and refusals is not None
    again = not scapy_reads_captured.get() and _capture_cut(packet) and listed
    return bool(scapy_nd_cut_list.get() or held or again)


def _unpack_like_scapy(layer: 'ICMPv6', unpack: 'Callable[..., Data_ICMPv6]', length: 'Optional[int]',
                       whole: 'bool', **kwargs: 'Any') -> 'Data_ICMPv6':
    """Parse an ND message as Scapy 2.8.0 does, for :meth:`ICMPv6.unpack
    <pcapkit.protocols.internet.icmpv6.protocol.ICMPv6.unpack>`.

    A trial parse reads the options as Scapy does where the octets are whole. A trial
    kept hands its warnings on, as ``unpack`` does, so a rebuild reports them once
    (:issue:`2711`). A trial refused drops them, and the message is parsed again from its
    first octet, reading only the octets captured where they fall short of ``length``.

    Args:
        layer: The ICMPv6 layer parsing.
        unpack: Its parent class's ``unpack``, bound to it.
        length: Length of packet data.
        whole: Whether the octets captured hold ``length`` of them.
        **kwargs: As ``unpack`` takes them.

    Returns:
        Parsed packet data.

    """
    header = layer.__header__
    with hold_warnings(hand_on=True) as trial:
        with scoped_set(scapy_nd_option_reader,
                        (lambda option: layer._read_nd_options([option])) if whole else None):  # pylint: disable=protected-access
            try:
                with CaughtByCaller(ProtocolError):
                    return unpack(length, **dict(kwargs, __packet__=dict(kwargs.get('__packet__') or {})))
            except ProtocolError:
                trial.discard = True
    layer.__header__ = header
    layer._file.seek(0)  # pylint: disable=protected-access
    if whole:
        return unpack(length, **kwargs)
    with scoped_set(scapy_reads_captured, False):
        return unpack(length, **kwargs)


#: contextvars.ContextVar[bool]: Whether the option
#: :meth:`NDOptionField._read_by_length
#: <pcapkit.protocols.internet.icmpv6.schema.NDOptionField._read_by_length>` reads
#: under :data:`~pcapkit.utilities.config.MIMIC` ``'scapy'`` is read to its Length
#: (:issue:`3498`), its addresses those its Length declares where it runs past
#: the message (:issue:`3499`). Only this module uses it, so it stays here
#: (:issue:`2616`).
_scapy_nd_to_length = ContextVar(
    'pcapkit.protocols.internet.icmpv6.mimic._scapy_nd_to_length', default=False,
)  # type: ContextVar[bool]

#: contextvars.ContextVar[list[int] | None]: The stream positions the options
#: ``_scapy_refused_past`` reads begin at, :data:`None` outside it
#: (:issue:`3498`).
_scapy_probed = ContextVar(
    'pcapkit.protocols.internet.icmpv6.mimic._scapy_probed', default=None,
)  # type: ContextVar[Optional[list[int]]]


class _ScapyListAhead(Exception):
    """Raised to end ``_scapy_refused_past`` where what follows is known.

    Args:
        refused: Whether pcapkit refuses an option read on from there.

    """

    def __init__(self, refused: 'bool') -> 'None':
        super().__init__(refused)
        #: Whether pcapkit refuses an option read on from there.
        self.refused = refused


def _scapy_read_by_length(field: 'NDOptionField', file: 'Any', option: 'NDOption', schema: 'Type[NDOption]',
                          packet: 'dict[str, Any]', offset: 'int', length: 'int', where: 'str',
                          reader: 'Callable[[Any], object]', refusals: 'dict[int, bool]') -> 'NDOption':
    """Take the octets an ND option's Length declares while Scapy 2.8.0's option reader is held.

    Args:
        field: The option list reading it.
        file: Stream the option was read from, just past its fields.
        option: Option just unpacked.
        schema: Schema it was unpacked with.
        packet: Packet data.
        offset: Stream position the option begins at.
        length: Octets of the area left from there.
        where: The option's code and offset, for a message.
        reader: The reader :data:`~pcapkit.utilities.contextvars.scapy_nd_option_reader` holds.
        refusals: What ``_scapy_refusals`` records.

    Returns:
        ``option``, as :meth:`NDOptionField._read_by_length
        <pcapkit.protocols.internet.icmpv6.schema.NDOptionField._read_by_length>`
        reads it while the reader is held (:issue:`3498`, :issue:`3499`,
        :issue:`3517`).

    """
    probed, end = _scapy_probed.get(), scapy_nd_list_end.get()
    if end is not None:
        # NOTE: Past a list running past the message, the area runs to its end, as where the capture cuts
        # the message there, and ``__length__`` with it, which counts the fields off it (#3499).
        grown, left = end - offset - length, cast('int', packet['__length__'])
        packet['__length__'] = left + grown
        try:
            option = OptionField._read_by_length(field, file, option, schema, packet, offset, length + grown, where)
        finally:
            packet['__length__'] = left
        if probed is not None:
            reader(option)
        return option
    fields = sum(map(len, option.__buffer__.values()))
    whole = not file.short and cut_at(option) is None
    half = _scapy_half_address(option, fields, length) and whole
    if probed is not None:
        if offset in refusals:
            raise _ScapyListAhead(refusals[offset])
        probed.append(offset)
        if half:
            raise _ScapyListAhead(False)
        option = OptionField._read_by_length(field, file, option, schema, packet, offset, length, where)
        reader(option)
        return option
    past = _scapy_list_past(option, length)
    if not half and not past:
        # NOTE: Scapy reads the octets the message holds whichever ends them, so an option running past
        # it is read as where the capture cuts it there (#3517).
        if not whole or option.length * 8 > length:
            scapy_nd_cut_list.set(True)
        return OptionField._read_by_length(field, file, option, schema, packet, offset, length, where)
    # NOTE: Each list's options are read on from it once, and a position read so is not read again, so the
    # reads grow with the octets however the lists' halves chain (#3498).
    if past:
        scapy_nd_list_end.set(offset + option.length * 8)
    refused = not whole or _scapy_refused_past(field, file, packet, length - fields, refusals)
    if past and refused:
        return _scapy_read_to_length(field, file, schema, packet, offset, length, where)
    with scoped_set(_scapy_nd_to_length, refused):
        option = OptionField._read_by_length(field, file, option, schema, packet, offset, length, where)
    if not refused:
        scapy_nd_cut_list.set(True)
    return option


def _scapy_refused_past(field: 'NDOptionField', file: 'Any', packet: 'dict[str, Any]', length: 'int',
                        refusals: 'dict[int, bool]') -> 'bool':
    """Whether pcapkit refuses an option Scapy 2.8.0 reads past an address list's whole addresses.

    Args:
        field: The option list reading it.
        file: Stream just past the whole addresses of an RDNSS or Address
            List option of an even Length, or of one whose Length runs
            past the message (:issue:`3499`).
        packet: Packet data.
        length: Octets of the area left from there.
        refusals: What ``_scapy_refusals`` records.

    Returns:
        Whether, reading the options from there as cut at the end of the
        message, :class:`OptionField
        <pcapkit.corekit.fields.collections.OptionField>` or the reader
        :data:`~pcapkit.utilities.contextvars.scapy_nd_option_reader` holds
        refuses one ahead of the next such list. Each stream position read
        is recorded in ``refusals``, and a read reaching one ends there, so
        that the options of a message are read so once each; the
        stream is left where it was, and the warnings are dropped
        (:issue:`3498`).

    .. versionadded:: 1.10.0

    """
    start, short = file.tell(), file.short
    if start in refusals:
        return refusals[start]
    probed = []  # type: list[int]
    refused = False
    with scoped_set(_scapy_probed, probed), scoped_set(scapy_nd_cut_list, True):
        try:
            with hold_warnings() as held, CaughtByCaller(ProtocolError):
                held.discard = True
                area = dict(packet, __length__=length)
                OptionField.unpack(field(area), file, area)
        except _ScapyListAhead as ahead:
            refused = ahead.refused
        except ProtocolError:
            refused = True
        finally:
            file.seek(start)
            file.short = short
    refusals.update(dict.fromkeys(probed, refused))
    return refused


def _scapy_read_to_length(field: 'NDOptionField', file: 'Any', schema: 'Type[NDOption]', packet: 'dict[str, Any]',
                          offset: 'int', length: 'int', where: 'str') -> 'NDOption':
    """Read an address list whose Length runs past the message to that Length, cut at the message's end.

    Args:
        field: The option list reading it.
        file: Stream the option was read from.
        schema: Schema it was unpacked with.
        packet: Packet data.
        offset: Stream position the option begins at.
        length: Octets of the area left from there.
        where: The option's code and offset, for a message.

    Returns:
        The RDNSS, Source Address List or Target Address List option read
        again from ``offset`` with the addresses its Length declares, the
        end of the message a cut, as unset reads a list the capture cuts,
        silently (:issue:`3450`); the rest of the list reads past the end
        of the data as cut there (:issue:`3499`). In a message the capture
        cuts, the end of the message is the capture's (:issue:`3527`).

    Raises:
        ProtocolError: If the message ends inside the octets its Length
            declares past its fields, as :class:`OptionField
            <pcapkit.corekit.fields.collections.OptionField>` refuses: at
            an even Length, inside the eight past the last whole address.

    .. versionadded:: 1.10.0

    """
    file.seek(offset)
    file.short = False
    scapy_nd_cut_list.set(True)
    with scoped_set(_scapy_nd_to_length, True):
        option = schema.unpack(file, length, packet)  # type: ignore[call-arg,misc,var-annotated]
        return OptionField._read_by_length(field, file, option, schema, packet, offset, length, where)


#: The ND options Scapy 2.8.0's classes fix the fields of, a Source or Target Link-Layer Address
#: option's among them, as ``link_layer_address_length`` reads it (:issue:`3415`).
_SCAPY_FIXED_OPTIONS = (
    Enum_NDOption.Source_Link_layer_Address, Enum_NDOption.Target_Link_layer_Address,
    Enum_NDOption.Prefix_Information, Enum_NDOption.MTU, Enum_NDOption.Advertisement_Interval_Option,
    Enum_NDOption.Home_Agent_Information_Option, Enum_NDOption.PREF64_option,
)


def _address_list_long(option: 'NDOption', mismatch: 'LengthMismatch') -> 'bool':
    """Whether an ND option is an RDNSS or Address List option whose Length declares more than its fields.

    An even Length's leaves eight octets past its whole addresses
    (:issue:`3407`, :issue:`3416`, :issue:`3417`).

    """
    return mismatch.declared > mismatch.fields and option.type in (
        Enum_NDOption.Recursive_DNS_Server_Option, Enum_NDOption.Source_Address_List,
        Enum_NDOption.Target_Address_List,
    )


#: Each site's verdicts, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them, by
#: :ref:`mimic-mode-icmpv6` (:issue:`4198`).
MIMIC_RULES = RuleSet(
    # A message the data ends inside the fixed part of, or a Node Information message short of its
    # Flags, structural refusals; and one its frame declares short of its fixed part.
    Rule('fixed_part_short', MimicEngine.SCAPY, Verdict.REFUSE),
    Rule('node_information_short', MimicEngine.SCAPY, Verdict.REFUSE),
    Rule('fixed_part_declared', MimicEngine.WIRESHARK, Verdict.FLAG),
    # A Node Information message its frame declares short of its Nonce's end, which Scapy 2.8.0
    # reads short, so its fields past the message read as cut (#3753).
    Rule('nonce_declared', MimicEngine.SCAPY, Verdict.CUT),
    # A Neighbor Discovery or Inverse ND message's code, and an Inverse ND message missing a
    # required option.
    Rule('nd_code', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('ind_options', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    # A Router Renumbering Prefix Control Operation.
    Rule('prefix_control', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # A Router Renumbering Command whose Use-Prefix Parts end inside one, a structural refusal.
    Rule('use_prefix_part', MimicEngine.WIRESHARK, Verdict.REFUSE),
    # A Node Information TTL, octets past a Reply's whole addresses, and a Subject or reply name.
    Rule('node_information_ttl', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('node_addresses', MimicEngine.WIRESHARK, Verdict.REFUSE),
    Rule('node_addresses', MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule('subject_pointer', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('node_name_limit', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    # A Node Information Query's Qtype and a Reply's Code, outside those Scapy dissects.
    Rule('node_information_qtype', MimicEngine.SCAPY, Verdict.REFUSE),
    Rule('node_information_code', MimicEngine.SCAPY, Verdict.REFUSE),
    # A Subject Address, given the octets held, and a TTL the Data holds no whole one of, structural
    # refusals.
    Rule('subject_short', MimicEngine.WIRESHARK, Verdict.ACCEPT, when=operator.not_),
    Rule('ttl_short', MimicEngine.SCAPY, Verdict.ACCEPT),
    # Octets past a Home Agent Address Discovery Reply's whole addresses.
    Rule('haad_addresses', MimicEngine.WIRESHARK, Verdict.REFUSE),
    Rule('haad_addresses', MimicEngine.SCAPY, Verdict.ACCEPT),
    # A Certification Path Solicitation or Advertisement's code, and a Solicitation's Identifier.
    Rule('cp_code', (MimicEngine.WIRESHARK, MimicEngine.DPKT), Verdict.ACCEPT),
    Rule('cps_identifier', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # A Multicast Router Advertisement's interval.
    Rule('mra_interval', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    # A deprecated FMIPv6 subtype.
    Rule('fmipv6_subtype', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # An ILNPv6 Locator Update with no locator.
    Rule('ilnp_locators', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # A Duplicate Address Request or Confirmation breaking a rule.
    Rule('duplicate_address', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # A Duplicate Address Request's first octet, which ``dissect_icmpv6`` reads as a Status, so no
    # message is an EDAR, and the options of either message, which it reads none of.
    Rule('edar', MimicEngine.WIRESHARK, Verdict.STATUS),
    Rule('duplicate_address_options', MimicEngine.WIRESHARK, Verdict.ABSENT),
    # A Mobile Prefix Solicitation's options, which neither engine reads.
    Rule('mps_options', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ABSENT),
    # An MPL Control Message's code but 0.
    Rule('mpl_code', MimicEngine.WIRESHARK, Verdict.FLAG),
    # An ND option of a message the capture cuts, which Scapy 2.8.0 reads from the octets captured as
    # the whole message (#3450).
    Rule('nd_captured', MimicEngine.SCAPY, Verdict.CAPTURED),
    # A Source or Target Link-Layer Address, which Scapy 2.8.0's ``SourceMACField`` reads as six
    # octets whatever the Length (#3415), and an Address List or RDNSS option's addresses, which its
    # ``IP6ListField.getfield`` reads by the whole addresses the message holds (#3417, #3450).
    Rule('link_layer_address', MimicEngine.SCAPY, Verdict.FIXED),
    Rule('nd_address_list', MimicEngine.SCAPY, Verdict.WHOLE),
    # An RSA Signature or Proxy Signature option of a Length short of its fields, which Scapy 2.8.0
    # reads by that Length as ``ICMPv6NDOptUnknown`` (#3545).
    Rule('nd_signature_short', MimicEngine.SCAPY, Verdict.UNKNOWN),
    # A DNS Search List option the message its frame declares ends inside the names and padding of,
    # which tshark 5.0.1 reads as cut there (#3524).
    Rule('dnssl_names', MimicEngine.WIRESHARK, Verdict.CUT),
    # A Home Agent Address Discovery Reply's addresses, which Scapy 2.8.0's ``IP6ListField`` reads
    # from the octets captured as the whole message.
    Rule('haad_address_list', MimicEngine.SCAPY, Verdict.CAPTURED),
    # An Address List or RDNSS option length, a Trust Anchor pad length, and a DNSSL domain name
    # over its limit.
    Rule('address_list_length', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('trust_anchor_pad', MimicEngine.WIRESHARK, Verdict.REFUSE),
    Rule('rdnss_length', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('dnssl_name_length', MimicEngine.SCAPY, Verdict.ACCEPT),
    # An MLD Query the capture cuts short of MLDv2's 28 octets, which Scapy 2.8.0's
    # ``_IPv6GuessPayload`` reads as MLDv1's by the octets captured (#3471).
    Rule('mld_query_version', MimicEngine.SCAPY, Verdict.CAPTURED),
    # MLDv2 source lists, which Scapy 2.8.0's ``IP6ListField.getfield`` reads by their whole
    # addresses, of the octets captured where the capture cuts the message (#3407, #3414, #3436).
    Rule('mld_sources', MimicEngine.SCAPY, Verdict.WHOLE),
    # An MLDv2 record's Aux Data Len, which Scapy 2.8.0's ``StrLenField`` counts in octets (#3435),
    # leaving the octets of a source the list ends inside to the next layer (#3414).
    Rule('mld_aux_data', MimicEngine.SCAPY, Verdict.OCTETS),
    # MLDv2 records, which Scapy 2.8.0 reads as the data holds them, the octets past them a ``Raw``,
    # so records counted past the data are no cut (#3434, #3471).
    Rule('mld_records', MimicEngine.SCAPY, Verdict.RAW),
    # MLDv2 sources past the message.
    Rule('mld_num_sources', MimicEngine.WIRESHARK, Verdict.REFUSE),
    Rule('mld_num_sources', MimicEngine.SCAPY, Verdict.ACCEPT),
    Rule('mld_record_overrun', MimicEngine.WIRESHARK, Verdict.REFUSE, when=_wireshark_record_overrun),
    Rule('mld_record_overrun', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # MLDv2 records counted past the octets built, given where the first starts and their size, which
    # Wireshark builds from their end on.
    Rule('mld_records_built', MimicEngine.WIRESHARK, Verdict.ACCEPT, when=operator.eq),
    # MLDv2 Additional Data that holds no whole records.
    Rule('mld_additional_data', MimicEngine.WIRESHARK, Verdict.FLAG, when=_wireshark_additional_data_short),
    # A CGA option's Pad Length, Extension Fields, CGA Parameters, collision count and public key.
    Rule('cga_pad', MimicEngine.WIRESHARK, Verdict.REFUSE),
    Rule('cga_extensions', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('cga_parameters', MimicEngine.WIRESHARK, Verdict.REFUSE, when=_wireshark_cga_parameters),
    Rule('cga_collision_count', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('cga_public_key', MimicEngine.WIRESHARK, Verdict.ACCEPT, when=_wireshark_public_key),
    # A Trust Anchor option's Name of each Name Type.
    Rule('trust_anchor_der', MimicEngine.WIRESHARK, Verdict.REFUSE),
    Rule('trust_anchor_sequence', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('trust_anchor_domain_name', MimicEngine.WIRESHARK, Verdict.FLAG, when=_wireshark_domain_name),
    Rule('trust_anchor_domain_name', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('trust_anchor_ski', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('trust_anchor_name_type', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # A Certificate option's X.509 certificate.
    Rule('certificate_der', MimicEngine.WIRESHARK, Verdict.REFUSE),
    Rule('certificate_length', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # An ARO's prefix length, status, I field and Length.
    Rule('aro_prefix_length', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('aro_status', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('aro_i_field', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('aro_length', MimicEngine.WIRESHARK, Verdict.REFUSE, when=_wireshark_aro_length),
    # A 6LoWPAN Context option's Context Length and Length, and a 6CIO's bits and Length.
    Rule('context_length', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('context_option_length', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('capability_bits', MimicEngine.WIRESHARK, Verdict.ACCEPT, when=_wireshark_capability_bits),
    Rule('capability_length', MimicEngine.WIRESHARK, Verdict.FLAG),
    # A Neighbor Discovery message, which Scapy 2.8.0 reads as ``ICMPv6.unpack`` does by a trial parse
    # of its options (#3498).
    Rule('nd_trial_parse', MimicEngine.SCAPY, Verdict.TRIAL),
    # A Router Renumbering message's body, which tshark 5.0.1 lays out as ``dissect_rrenum`` does.
    Rule('rr_layout', MimicEngine.WIRESHARK, Verdict.TSHARK),
    # A Prefix Control Operation's OpLength, which ``dissect_rrenum`` does not delimit by.
    Rule('rr_oplength', MimicEngine.WIRESHARK, Verdict.UNCHECKED),
    # A Node Information message's Data, which Scapy 2.8.0 keeps as its octets, a zero octet where a
    # name would start, which ``dissect_nodeinfo`` takes for padding, and a name, which it reads as
    # tshark 5.0.1 does.
    Rule('ni_data', MimicEngine.SCAPY, Verdict.OCTETS),
    Rule('ni_name_padding', MimicEngine.WIRESHARK, Verdict.PADDING),
    Rule('ni_name', MimicEngine.WIRESHARK, Verdict.TSHARK),
    # An MLDv2 Report's records past its Number of Records, which Scapy 2.8.0 reads as a ``Raw`` and
    # ``dissect_mldrv2`` reads as records to the message's end (#3433, #3434, #3444).
    Rule('mld_report_extra', MimicEngine.SCAPY, Verdict.RAW),
    Rule('mld_report_extra', MimicEngine.WIRESHARK, Verdict.RECORDS),
    # An MLDv2 record's Auxiliary Data, which Scapy 2.8.0 packs as given, with no zeros past it (#3433).
    Rule('mld_aux_fill', MimicEngine.SCAPY, Verdict.GIVEN),
    # An MPL Control Message of a Code but 0, whose entries ``dissect_mpl_control`` reads none of.
    Rule('mpl_entries', MimicEngine.WIRESHARK, Verdict.UNREAD),
    # A CGA option's Public Key, a Certificate option's certificate and an Address Registration
    # option's fields, which tshark 5.0.1 reads as ``dissect_icmpv6_nd_opt`` does.
    Rule('cga_read', MimicEngine.WIRESHARK, Verdict.TSHARK),
    Rule('certificate_read', MimicEngine.WIRESHARK, Verdict.TSHARK),
    Rule('aro_layout', MimicEngine.WIRESHARK, Verdict.TSHARK),
    # A DNS Search List option's names, which tshark 5.0.1 reads as ``dissect_icmpv6_nd_opt`` does,
    # and Scapy 2.8.0's ``DomainNameListField.m2i`` reads from its octets (#3382).
    Rule('dnssl_read', MimicEngine.WIRESHARK, Verdict.TSHARK),
    Rule('dnssl_read', MimicEngine.SCAPY, Verdict.OCTETS),
    # The engine a Mobile Prefix Solicitation built with options is refused under, by name.
    Rule('mps_engine', MimicEngine.WIRESHARK, Verdict.WIRESHARK),
    Rule('mps_engine', MimicEngine.SCAPY, Verdict.SCAPY),
    # Each engine's verdict on a bit of :data:`RESERVED_BITS` or
    # :data:`SPARE_BITS` set, at the site ``'reserved'``, for the name of the data
    # model holding it, as :func:`~pcapkit.utilities.conformance.engine_verdict`
    # reads it: Wireshark reads the field silently in all but the Crypto-ID
    # Parameters and NDP Signature options, which ``dissect_icmpv6_nd_opt`` leaves
    # undecoded (:file:`dissectors/packet-icmpv6.c`), dpkt in the errors
    # ``ICMP6.Error`` reads (:file:`dpkt/icmp6.py`), and Scapy 2.8.0 in all but the
    # messages it reads none of and the CGA, RSA Signature, Timestamp, Trust Anchor,
    # Certificate, Proxy Signature, Address Registration, 6LoWPAN Context,
    # Crypto-ID Parameters and NDP Signature options, which it reads as
    # ``ICMPv6NDOptUnknown`` (:file:`scapy/layers/inet6.py`).
    Rule('reserved', MimicEngine.WIRESHARK, Verdict.ACCEPT,
         when=lambda name: name not in {'CryptoIDParametersOption', 'NDPSignatureOption'}),
    Rule('reserved', MimicEngine.DPKT, Verdict.ACCEPT,
         when=lambda name: name in {'DestinationUnreachable', 'TimeExceeded'}),
    Rule('reserved', MimicEngine.SCAPY, Verdict.ACCEPT, when=lambda name: name not in {
        'RouterRenumbering', 'PrefixControlOperation', 'UsePrefixPart', 'MatchReport',
        'CertificationPathAdvertisement', 'ExperimentalMobility', 'FMIPv6Message', 'FMIPv6', 'ILNPv6LocatorUpdate',
        'DuplicateAddressRequest', 'DuplicateAddressConfirmation', 'ExtendedEchoRequest', 'ExtendedEchoReply',
        'CGAOption', 'SignatureOption', 'TimestampOption', 'TrustAnchorOption', 'CertificateOption',
        'AddressRegistrationOption', 'SixLoWPANContextOption', 'CryptoIDParametersOption', 'NDPSignatureOption',
    }),
    # A checksum over IPv4's pseudo-header, where IPv6's alone defines it, as Wireshark's
    # dissectors sum the IPv4 addresses in its place (#4160, #4175).
    Rule('ipv4_pseudo', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # An ND option whose Length disagrees with its fields, as ``OptionField`` asks of it (#3296). Scapy 2.8.0
    # reads an RDNSS or Address List option of an even Length to its Length silently, the eight octets past
    # its whole addresses kept in it, where ``NDOptionField._read_by_length`` reads it so (#3498).
    Rule('nd_option_length', MimicEngine.SCAPY, Verdict.ACCEPT,
         when=lambda option, mismatch: _scapy_nd_to_length.get()),
    # Wireshark flags octets a long one leaves, but reads an even Length's RDNSS (#3417) or Source or Target
    # Address List option (#3416) on to the end of the address it ends inside, as ``dissect_icmpv6_nd_opt``
    # reads 16 octets from the last 8 it holds, and an RSA Signature or Proxy Signature option's Reserved
    # and Key Hash whatever its Length (#3545), each refused past the message.
    Rule('nd_option_length', MimicEngine.WIRESHARK, Verdict.REFUSE, when=lambda option, mismatch: mismatch.past),
    Rule('nd_option_length', MimicEngine.WIRESHARK, Verdict.REFUSE, when=lambda option, mismatch: (
        _address_list_long(option, mismatch) and mismatch.declared + 8 > mismatch.left)),
    Rule('nd_option_length', MimicEngine.WIRESHARK, Verdict.ACCEPT, when=_address_list_long),
    Rule('nd_option_length', MimicEngine.WIRESHARK, Verdict.ACCEPT,
         when=lambda option, mismatch: mismatch.fields > mismatch.declared),
    # Scapy frames an option its classes fix the fields of by them, whether or not they run past the message
    # (#3517), and an RDNSS (#3407) or Address List option (#3416) of an even Length by its whole addresses,
    # as ``IP6ListField`` reads them and leaves the rest to the next option, where the area holds them; any
    # other by its Length, silently. An RSA Signature or Proxy Signature option of a Length short of its
    # fields reaches it as the ``UnknownOption`` that ``NDOptionField._read_by_length`` reads it as (#3545).
    Rule('nd_option_length', MimicEngine.SCAPY, Verdict.FIELDS,
         when=lambda option, mismatch: option.type in _SCAPY_FIXED_OPTIONS or (
        _address_list_long(option, mismatch) and mismatch.fields <= mismatch.left)),
    Rule('nd_option_length', MimicEngine.SCAPY, Verdict.ACCEPT),
)
