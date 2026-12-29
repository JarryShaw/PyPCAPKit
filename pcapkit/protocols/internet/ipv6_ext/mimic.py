# -*- coding: utf-8 -*-
"""Mimic Mode Tables for IPv6-Ext
====================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for IPv6-Ext, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from typing import TYPE_CHECKING

from pcapkit.const.ipv6.option import Option as Enum_Option
from pcapkit.const.ipv6.smf_dpd_mode import SMFDPDMode as Enum_SMFDPDMode
from pcapkit.utilities.conformance import Rule, RuleSet

if TYPE_CHECKING:
    from typing import Literal, Optional

    from pcapkit.corekit.fields.collections import LengthMismatch
    from pcapkit.protocols.schema import Schema

__all__ = ['MIMIC_RULES', 'option_length_mimic']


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

    .. versionchanged:: 1.13.0

       Moved here from :mod:`pcapkit.protocols.internet.ipv6_ext.schema` (:issue:`4338`).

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


#: Each site's verdicts, by engine, for the IPv6 extension headers
#: (:ref:`mimic-mode-ipv6-option`, :ref:`mimic-mode-mh`).
MIMIC_RULES = RuleSet(
    # A ``PadN`` whose padding is not zeros: HOPOPT's and IPv6-Opts' ``options``, MH's
    # ``mh``, and MH's Flow Identification sub-options, ``fid``, which no engine decodes.
    Rule('options', ('wireshark', 'dpkt', 'scapy'), 'accept'),
    Rule('mh', ('wireshark', 'scapy'), 'accept'),
    # An option HOPOPT and IPv6-Opts read on: a TaggerID whose TidLen its type rules
    # out (``'tid_len'``), as Wireshark's ``dissect_opt_smf_dpd`` reads it as octets,
    # and an MPL seed of S 0 behind IPv4 (``'seed'``), whose comment Wireshark adds
    # over any carrier.
    Rule('tid_len', 'wireshark', 'accept'),
    Rule('seed', 'wireshark', 'accept'),
    # An IPv6 extension header read behind a version other than 6, as IPv4, which
    # Wireshark alone reads (#3968).
    Rule('ipv6_ext', 'wireshark', 'accept'),
    empty=('fid',),
)
