# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for generically-parsed IPv6 extension headers

:mod:`pcapkit.protocols.internet.ipv6_ext.schema` holds the field callbacks
that size and select the IPv6 options [:rfc:`8200#section-4.2`] carried by
both the Hop-by-Hop Options header
(:mod:`~pcapkit.protocols.internet.hopopt.schema`) and the Destination Options
header (:mod:`~pcapkit.protocols.internet.ipv6_opts.schema`).

Each of those modules declares its own option schemas, so the helpers take
what differs between them as parameters: ``prefix`` is the name of the header,
which leads each error message (``HOPOPT`` or ``IPv6-Opts``), and the selectors
take the option schemas they choose from. Each module binds the parameters in
a function of the same name, which is what its fields use.

"""

from typing import TYPE_CHECKING, cast

from pcapkit.const.ipv6.option import Option as Enum_Option
from pcapkit.const.ipv6.qs_function import QSFunction as Enum_QSFunction
from pcapkit.const.ipv6.smf_dpd_mode import SMFDPDMode as Enum_SMFDPDMode
from pcapkit.const.ipv6.tagger_id import TaggerID as Enum_TaggerID
from pcapkit.const.reg.transtype import TransType as Enum_TransType
from pcapkit.corekit.fields.ipaddress import IPv4AddressField, IPv6AddressField
from pcapkit.corekit.fields.misc import NoValueField, PayloadField, SchemaField
from pcapkit.corekit.fields.numbers import EnumField, UInt8Field
from pcapkit.corekit.fields.strings import BytesField
from pcapkit.corekit.schema.short_read import carry_cut, cut_at
from pcapkit.protocols.schema import Schema, schema_final
from pcapkit.utilities.exceptions import FieldValueError

__all__ = [
    'IPv6_Ext', 'rpl_opt_sub_tlv_len', 'mpl_opt_seed_id_len', 'smf_i_dpd_id_len',
    'smf_dpd_data_selector', 'smf_i_dpd_tid_selector', 'quick_start_data_selector',
    'pad_opt_data_len', 'option_length', 'calipso_pad_len', 'mpl_opt_pad_len'
]

if TYPE_CHECKING:
    from typing import Any, Optional, Type

    from typing_extensions import Literal

    from pcapkit.corekit.fields.collections import LengthMismatch
    from pcapkit.corekit.fields.field import FieldBase as Field
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import EnumMeta


@schema_final
class IPv6_Ext(Schema):
    """Header schema for a generically-parsed IPv6 extension header.

    Only the two octets :rfc:`6564#section-4` guarantees are parsed at this
    layer -- ``next`` and the raw ``Hdr Ext Len`` octet. Combining them into
    an actual skip distance is per protocol (a constant for ``IPv6-Frag``,
    4-octet units for ``AH``, 8-octet units for the rest), so that part is
    done in :meth:`pcapkit.protocols.internet.ipv6_ext.protocol.IPv6_Ext.read`,
    which knows which protocol this instance stands in for; this schema does
    not.

    """

    #: Next header.
    next: 'Enum_TransType' = EnumField(length=1, namespace=Enum_TransType)
    #: Raw ``Hdr Ext Len`` octet -- see the class docstring for why its
    #: interpretation is not fixed here.
    len: 'int' = UInt8Field()
    #: Everything after the two fixed octets; opaque at this layer.
    payload: 'bytes' = PayloadField()

    if TYPE_CHECKING:
        def __init__(self, next: 'Enum_TransType | int', len: 'int',
                     payload: 'bytes | ProtocolBase | Schema') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


def rpl_opt_sub_tlv_len(pkt: 'dict[str, Any]') -> 'int':
    """Return RPL option sub-TLV length.

    Args:
        pkt: RPL option unpacked schema.

    Returns:
        RPL option sub-TLV length, i.e. ``Opt Data Len`` less the four octets
        of the fixed fields. An ``Opt Data Len`` below ``4`` gives ``0``, the
        fixed fields then running past it.

    """
    return max(pkt['len'] - 4, 0)


def mpl_opt_seed_id_len(pkt: 'dict[str, Any]', *, prefix: 'str') -> 'int':
    """Return MPL Seed-ID length.

    Args:
        pkt: MPL option unpacked schema.
        prefix: Name of the extension header, leading the error message.

    Returns:
        MPL Seed-ID length.

    Raises:
        FieldValueError: If ``flags.type`` is not a defined Seed-ID type.

    """
    s_type = pkt['flags']['type']
    if s_type == 0:
        return 0
    if s_type == 1:
        return 2
    if s_type == 2:
        return 8
    if s_type == 3:
        return 16
    raise FieldValueError(f'{prefix}: invalid MPL Seed-ID type: {s_type}')


def smf_i_dpd_id_len(pkt: 'dict[str, Any]', *, prefix: 'str') -> 'int':  # pylint: disable=unused-argument
    """Return SMF I-DPD identifier length.

    Args:
        pkt: SMF identification-based DPD option unpacked schema.
        prefix: Name of the extension header, as the other SMF helpers here
            take it; nothing is raised for it to lead.

    Returns:
        SMF I-DPD identifier length, or zero where ``Opt Data Len`` is too
        short to hold the TaggerID it declares, which then runs past it.

    .. versionchanged:: 1.6.0

       A length the data ends before is left to the short read, and one too
       short raises :exc:`~pcapkit.utilities.exceptions.ProtocolError` rather
       than :exc:`~pcapkit.utilities.exceptions.FieldValueError`
       (:issue:`2727`).

    .. versionchanged:: 1.12.1

       A length too short gives zero, where it raised, so that
       :class:`~pcapkit.corekit.fields.collections.OptionField` compares it
       with the fields (:issue:`3911`).

    """
    return max(pkt['len'] - (1 if pkt['info']['type'] == 0 else (pkt['info']['len'] + 2)), 0)


def smf_dpd_data_selector(pkt: 'dict[str, Any]', *, prefix: 'str',
                          base: 'EnumMeta') -> 'Field':
    """Selector function for the ``data`` field of an ``SMF_DPD`` option.

    Args:
        pkt: Packet data.
        prefix: Name of the extension header, leading the error message.
        base: The header's ``SMFDPDOption`` schema, whose registry maps the
            DPD mode to the schema that reads the option.

    Returns:
        The field for the option data, chosen by the DPD mode.

        * If ``mode`` is ``0``, returns a :class:`~pcapkit.corekit.fields.misc.SchemaField`
          wrapped ``SMFIdentificationBasedDPDOption`` instance.
        * If ``mode`` is ``1``, returns a :class:`~pcapkit.corekit.fields.misc.SchemaField`
          wrapped ``SMFHashBasedDPDOption`` instance.

    Raises:
        FieldValueError: If no schema is registered for the DPD mode.

    Note:
        The field is sized ``Opt Data Len + 2`` rather than ``Opt Data Len``.
        ``Opt Data Len`` counts only what follows the option header
        [:rfc:`8200#section-4.2`], while both schemas this may return inherit
        the option's ``type`` and ``len`` fields and so parse those two octets
        themselves. Sizing the field at ``Opt Data Len`` would hand them an area two
        octets short of the option they read, which
        :class:`~pcapkit.corekit.fields.collections.OptionField` would then
        mis-count against the option area. The field takes at least the octet
        of the mode bit, and an I-DPD option's its TaggerID, which a shorter
        ``Opt Data Len`` leaves to run past it, for
        :class:`~pcapkit.corekit.fields.collections.OptionField` to compare
        with the fields.

        Where the data ends before ``Opt Data Len``, the forward match reads
        it as zero, and the option is the short read of the schema chosen by
        the mode bit, likewise zero, read as ending with the data: its fields
        past the cut are the short read, not an overrun of that zero.

    .. versionchanged:: 1.6.0

       A length the data ends before is left to the short read, and a zero
       on the wire raises :exc:`~pcapkit.utilities.exceptions.ProtocolError`
       rather than :exc:`~pcapkit.utilities.exceptions.FieldValueError`
       (:issue:`2727`).

    .. versionchanged:: 1.12.1

       A schema chosen by a length the data ends before is read as ending with
       the data, where its fields past the cut warned ``packet length < 0``
       (:issue:`3829`). An option's mode bit, and an I-DPD one's TaggerID, run
       past an ``Opt Data Len`` too short for them, a zero included, where
       they were cut there or raised (:issue:`3911`).

    """
    # NOTE: With ``Opt Data Len`` 0 the forward-matched mode bit belongs to what follows the
    # option, unless the data ends before ``Opt Data Len``, which then reads as zero (#2727).
    record = cut_at(pkt)
    cut = record is not None and record[0] == 'test' and record[1] < 2
    test = pkt['test']
    mode = Enum_SMFDPDMode.get(test['mode'])

    schema: 'Optional[Type[Schema]]' = base.registry[mode]
    if schema is None:
        raise FieldValueError(f'{prefix}: invalid SMF DPD mode: {mode}')
    # NOTE: A length the cut left as zero bounds nothing: the option ends with the data, and its
    # fields past the cut are the short read rather than an overrun (#3829).
    length = test['len'] + 2
    if not cut:
        # NOTE: Its mode octet, and an I-DPD option's TaggerID, may run past a short Length, for ``OptionField``
        # to compare (#3911); a ``test`` built without the TaggerID bits reads as a NULL one.
        tid = test.get('tid_len', 0) + 1 if mode == Enum_SMFDPDMode.I_DPD and test.get('tid_type') else 0
        length = max(length, 3 + tid)
    return SchemaField(length=length, schema=schema, packet=carry_cut({}) if cut else {})


def smf_i_dpd_tid_selector(pkt: 'dict[str, Any]', *, prefix: 'str') -> 'Field':  # pylint: disable=unused-argument
    """Selector function for the ``tid`` field of an SMF I-DPD option.

    Args:
        pkt: Packet data.
        prefix: Name of the extension header, as the other SMF helpers here
            take it; nothing is raised for it to lead.

    Returns:
        The field for the TaggerId, chosen by its type.

        * If ``tid_type`` is ``0`` (``NULL``), returns a
          :class:`~pcapkit.corekit.fields.misc.NoValueField` instance.
        * If ``tid_type`` is ``2`` (``IPv4``) and ``tid_len`` ``3``, returns an
          :class:`~pcapkit.corekit.fields.ipaddress.IPv4AddressField` instance.
        * If ``tid_type`` is ``3`` (``IPv6``) and ``tid_len`` ``15``, returns an
          :class:`~pcapkit.corekit.fields.ipaddress.IPv6AddressField` instance.
        * Otherwise, returns a :class:`~pcapkit.corekit.fields.strings.BytesField`
          instance of ``tid_len + 1`` octets, the length :rfc:`6621#section-6.1.1`
          gives the TaggerId of every type but ``NULL``.

    .. versionchanged:: 1.10.0

       An ``IPv4`` or ``IPv6`` TaggerId of another ``tid_len`` is read as its
       octets, where it raised
       :exc:`~pcapkit.utilities.exceptions.FieldValueError`; the option's reader
       warns of it (:issue:`3238`).

    """
    tid_type = Enum_TaggerID.get(pkt['info']['type'])
    tid_len = pkt['info']['len']

    # update type
    pkt['info']['type'] = tid_type

    if tid_type == Enum_TaggerID.NULL:
        return NoValueField()
    if tid_type == Enum_TaggerID.IPv4 and tid_len == 3:
        return IPv4AddressField()
    if tid_type == Enum_TaggerID.IPv6 and tid_len == 15:
        return IPv6AddressField()
    return BytesField(length=tid_len + 1)


def quick_start_data_selector(pkt: 'dict[str, Any]', *, base: 'EnumMeta',
                              unassigned: 'Type[Schema]') -> 'Field':
    """Selector function for the ``data`` field of a ``Quick_Start`` option.

    Args:
        pkt: Packet data.
        base: The header's ``QuickStartOption`` schema, whose registry maps
            the QS function to the schema that reads the option.
        unassigned: The header's ``UnassignedOption`` schema.

    Returns:
        The field for the option data, chosen by the QS function.

        * If ``func`` is ``0``, returns a :class:`~pcapkit.corekit.fields.misc.SchemaField`
          wrapped ``QuickStartRequestOption`` instance.
        * If ``func`` is ``8``, returns a :class:`~pcapkit.corekit.fields.misc.SchemaField`
          wrapped ``QuickStartReportOption`` instance.
        * Otherwise, returns a :class:`~pcapkit.corekit.fields.misc.SchemaField`
          wrapped ``unassigned`` instance, sized by the option's own
          ``Opt Data Len``.

    """
    func = Enum_QSFunction.get(pkt['flags']['func'])
    pkt['flags']['func'] = func

    schema: 'Optional[Type[Schema]]' = base.registry[func]
    if schema is None:
        # An unassigned function has no defined layout, so the option is kept
        # as raw data, sized by its own ``Opt Data Len``.
        return SchemaField(length=pkt['flags']['len'] + 2, schema=unassigned)

    # NOTE: The suboption schemas carry the option's ``type`` and ``len`` octets, so this is the
    # whole option: two header octets plus the six data octets of :rfc:`4782#section-3.2`.
    return SchemaField(length=8, schema=schema)


def pad_opt_data_len(pkt: 'dict[str, Any]') -> 'int':
    """Return the length of the padding data of a padding option.

    Args:
        pkt: Padding option unpacked schema.

    Returns:
        Number of padding octets carried after the option header, i.e. the
        value of the ``Opt Data Len`` field of a ``PadN`` option, and zero for
        a ``Pad1`` option, which carries no such field.

    Note:
        A ``Pad1`` option is a single octet with neither an ``Opt Data Len``
        field nor any option data (see :rfc:`8200#section-4.2`), which is why
        the option's ``len`` field is declared as a
        :class:`~pcapkit.corekit.fields.misc.ConditionalField` and is skipped
        for it. A skipped conditional field is *recorded* in the packet data as
        :data:`~pcapkit.corekit.sentinels.NO_VALUE`, rather than being left out
        of it, so the test this function makes has to be on the **value** and
        not on the presence of the key: ``pkt.get('len', 0)`` on its own hands
        that :obj:`~pcapkit.corekit.sentinels.NoValueType` straight to
        :class:`~pcapkit.corekit.fields.strings.PaddingField`, where it becomes
        an unusable :mod:`struct` template and surfaces much later as an opaque
        :exc:`struct.error`, which is how a ``Pad1`` option would fail to
        parse.

    """
    length = pkt.get('len', 0)
    if not isinstance(length, int):  # ``NO_VALUE`` (skipped) or :obj:`None` (unset)
        return 0
    return length


def option_length(option: 'Schema') -> 'int':
    """Return the octets an option takes, as its ``Opt Data Len`` declares them.

    Args:
        option: Option unpacked schema.

    Returns:
        ``Opt Data Len`` and the two octets of ``Option Type`` and itself, or one
        octet for a ``Pad1`` option, which has neither length nor data
        [:rfc:`8200#section-4.2`]; the
        :class:`~pcapkit.corekit.fields.collections.OptionField` of the option
        list ends each option there (:issue:`3236`).

    .. versionadded:: 1.10.0

    """
    if option['type'] == Enum_Option.Pad1:
        return 1
    return cast('int', option['len']) + 2


def option_length_mimic(engine: 'str', option: 'Schema', mismatch: 'LengthMismatch',
                        ) -> 'Optional[Literal["accept", "fields", "fields-flagged", "refuse"]]':
    """Return what an engine does with an option whose ``Opt Data Len`` disagrees with its fields.

    Args:
        engine: The engine :data:`~pcapkit.utilities.config.MIMIC` names.
        option: Option unpacked schema, by its fields.
        mismatch: How its Length disagrees with them.

    Returns:
        How :meth:`OptionField._mimic_length
        <pcapkit.corekit.fields.collections.OptionField._mimic_length>` frames
        and reports an option of HOPOPT or IPv6-Opts, as :ref:`mimic-mode-ipv6-option`
        lists for each engine: Wireshark flags it, framing a short one by its
        fields within the header and refusing one whose fields it reads past
        the data, and Scapy frames an option it has a class for by its fields
        (:issue:`3296`, :issue:`3850`).

    .. versionadded:: 1.10.0

    .. versionchanged:: 1.12.1

       Under Wireshark, a short option is framed by its fields within the
       header, as ``dissect_opts`` goes on where they end, and a Line
       Identification option of no data is as unset where its fields would run
       past the data, not refused (:issue:`3850`). A short MPL or SMF I-DPD
       option is so framed silently, as is a CALIPSO option of an ``Opt Data
       Len`` of at least 8, and an SMF H-DPD option of an ``Opt Data Len`` of
       0 ends at it silently (:issue:`3911`).

    """
    if engine == 'wireshark':
        # NOTE: ``dissect_opt_lio`` clamps the Line ID to the Length silently, and reads nothing of an
        # Opt Data Len of 0, which it flags.
        if option['type'] == Enum_Option.Line_Identification_Option and mismatch.fields > mismatch.declared:
            return 'accept' if mismatch.declared > 2 else None
        if mismatch.past:
            return 'refuse'
        # NOTE: ``dissect_opt_smf_dpd`` reads an H-bit past an Opt Data Len of 0, and no HAV (#3911).
        if option['type'] == Enum_Option.SMF_DPD and getattr(option, 'mode', None) == Enum_SMFDPDMode.H_DPD:
            return 'accept'
        # NOTE: Fields past the header would take octets of the next one, which reads them again,
        # so the option ends at its Length there.
        if not mismatch.declared < mismatch.fields <= mismatch.left:
            return None
        # NOTE: ``dissect_opt_mpl`` and ``dissect_opt_smf_dpd`` check no Length, and
        # ``dissect_opt_calipso`` flags one below 8 alone (#3911).
        if option['type'] in (Enum_Option.MPL_Option, Enum_Option.SMF_DPD) or (
                option['type'] == Enum_Option.CALIPSO and mismatch.declared >= 10):
            return 'fields'
        return 'fields-flagged'
    # NOTE: Fields running past the list leave Scapy the rest of ``_OptionsField`` as ``Raw``.
    if engine == 'scapy' and mismatch.fields <= mismatch.left and option['type'] in (
            Enum_Option.Router_Alert, Enum_Option.RPL_Option_0x63, Enum_Option.Jumbo_Payload,
            Enum_Option.Home_Address):
        return 'fields'
    return 'accept'


def calipso_pad_len(pkt: 'dict[str, Any]', *, prefix: 'str') -> 'int':  # pylint: disable=unused-argument
    """Return CALIPSO option padding length.

    Args:
        pkt: CALIPSO option unpacked schema.
        prefix: Name of the extension header, as the other helpers here take
            it; nothing is raised for it to lead.

    Returns:
        CALIPSO option padding length, or zero where ``Opt Data Len`` is too
        short to hold the fixed fields and the compartment bitmap declared by
        ``cmpt_len``, which then run past it.

    .. versionchanged:: 1.6.0

       A length the data ends before is left to the short read, and one too
       short raises :exc:`~pcapkit.utilities.exceptions.ProtocolError` rather
       than :exc:`~pcapkit.utilities.exceptions.FieldValueError`
       (:issue:`2727`).

    .. versionchanged:: 1.12.1

       A length too short gives zero, where it raised, so that
       :class:`~pcapkit.corekit.fields.collections.OptionField` compares it
       with the fields (:issue:`3911`).

    """
    return max(pkt['len'] - 8 - pkt['cmpt_len'] * 4, 0)


def mpl_opt_pad_len(pkt: 'dict[str, Any]', *, prefix: 'str') -> 'int':
    """Return MPL option padding length.

    Args:
        pkt: MPL option unpacked schema.
        prefix: Name of the extension header, leading the error message.

    Returns:
        MPL option padding length, or zero where ``Opt Data Len`` is too
        short to hold the fixed fields and the Seed-ID declared by
        ``flags.type``, which then run past it.

    .. versionchanged:: 1.6.0

       A length the data ends before is left to the short read, and one too
       short raises :exc:`~pcapkit.utilities.exceptions.ProtocolError` rather
       than :exc:`~pcapkit.utilities.exceptions.FieldValueError`
       (:issue:`2727`).

    .. versionchanged:: 1.12.1

       A length too short gives zero, where it raised, so that
       :class:`~pcapkit.corekit.fields.collections.OptionField` compares it
       with the fields (:issue:`3911`).

    """
    return max(pkt['len'] - 2 - (0 if pkt['flags']['type'] == 0
                                 else mpl_opt_seed_id_len(pkt, prefix=prefix)), 0)
