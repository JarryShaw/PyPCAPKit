# -*- coding: utf-8 -*-
"""Mimic Mode Tables for IPv6-Ext
====================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for IPv6-Ext, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
from __future__ import annotations

from typing import TYPE_CHECKING

from pcapkit.const.ipv6.option import Option as Enum_Option
from pcapkit.const.ipv6.smf_dpd_mode import SMFDPDMode as Enum_SMFDPDMode
from pcapkit.utilities.config import MimicEngine
from pcapkit.utilities.conformance import Rule, RuleSet, Verdict

if TYPE_CHECKING:
    from pcapkit.corekit.fields.collections import LengthMismatch
    from pcapkit.protocols.schema import Schema

__all__ = ['MIMIC_RULES']

#: The options Scapy 2.8.0 has a class of fixed fields for.
_SCAPY_FIXED_OPTIONS = (Enum_Option.Router_Alert, Enum_Option.RPL_Option_0x63, Enum_Option.Jumbo_Payload,
                        Enum_Option.Home_Address)


def _lio_short(option: Schema, mismatch: LengthMismatch) -> bool:
    """Whether an option is a Line Identification option whose fields run past its Length.

    Wireshark's ``dissect_opt_lio`` clamps its Line ID to the Length silently,
    but reads nothing of an ``Opt Data Len`` of 0, which it flags.

    """
    return option['type'] == Enum_Option.Line_Identification_Option and mismatch.fields > mismatch.declared


def _wireshark_framed(option: Schema,  # pylint: disable=unused-argument
                      mismatch: LengthMismatch) -> bool:
    """Whether Wireshark frames an option shorter than its fields by them, within the header.

    Fields past the header would take octets of the next one, which reads them
    again, so the option ends at its Length there.

    """
    return mismatch.declared < mismatch.fields <= mismatch.left


#: Each site's verdicts, by engine, for the IPv6 extension headers
#: (:ref:`mimic-mode-ipv6-option`, :ref:`mimic-mode-mh`).
MIMIC_RULES = RuleSet(
    # A ``PadN`` whose padding is not zeros: HOPOPT's and IPv6-Opts' ``options``, MH's
    # ``mh``, and MH's Flow Identification sub-options, ``fid``, which no engine decodes.
    Rule('options', (MimicEngine.WIRESHARK, MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    Rule('mh', (MimicEngine.WIRESHARK, MimicEngine.SCAPY), Verdict.ACCEPT),
    # An option HOPOPT and IPv6-Opts read on: a TaggerID whose TidLen its type rules
    # out (``'tid_len'``), as Wireshark's ``dissect_opt_smf_dpd`` reads it as octets,
    # and an MPL seed of S 0 behind IPv4 (``'seed'``), whose comment Wireshark adds
    # over any carrier.
    Rule('tid_len', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    Rule('seed', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # An IPv6 extension header read behind a version other than 6, as IPv4, which
    # Wireshark alone reads (#3968).
    Rule('ipv6_ext', MimicEngine.WIRESHARK, Verdict.ACCEPT),
    # An option of HOPOPT or IPv6-Opts whose Opt Data Len disagrees with its fields, as ``OptionField`` asks
    # of it: Wireshark flags it, framing a short one by its fields within the header and refusing one whose
    # fields it reads past the data, and Scapy frames one it has a class for by its fields, but where they
    # run past the list, which leaves it the rest of ``_OptionsField`` as ``Raw`` (#3296, #3850).
    Rule('option_length', MimicEngine.WIRESHARK, Verdict.ACCEPT,
         when=lambda option, mismatch: _lio_short(option, mismatch) and mismatch.declared > 2),
    Rule('option_length', MimicEngine.WIRESHARK, None, when=_lio_short),
    Rule('option_length', MimicEngine.WIRESHARK, Verdict.REFUSE, when=lambda option, mismatch: mismatch.past),
    # ``dissect_opt_smf_dpd`` reads an H-bit past an Opt Data Len of 0, and no HAV (#3911).
    Rule('option_length', MimicEngine.WIRESHARK, Verdict.ACCEPT, when=lambda option, mismatch: (
        option['type'] == Enum_Option.SMF_DPD and getattr(option, 'mode', None) == Enum_SMFDPDMode.H_DPD)),
    # ``dissect_opt_mpl`` and ``dissect_opt_smf_dpd`` check no Length, and ``dissect_opt_calipso`` flags one
    # below 8 alone (#3911).
    Rule('option_length', MimicEngine.WIRESHARK, Verdict.FIELDS,
         when=lambda option, mismatch: _wireshark_framed(option, mismatch) and (
        option['type'] in (Enum_Option.MPL_Option, Enum_Option.SMF_DPD)
        or option['type'] == Enum_Option.CALIPSO and mismatch.declared >= 10)),
    Rule('option_length', MimicEngine.WIRESHARK, Verdict.FIELDS_FLAGGED, when=_wireshark_framed),
    Rule('option_length', MimicEngine.SCAPY, Verdict.FIELDS,
         when=lambda option, mismatch: mismatch.fields <= mismatch.left and option['type'] in _SCAPY_FIXED_OPTIONS),
    Rule('option_length', (MimicEngine.DPKT, MimicEngine.SCAPY), Verdict.ACCEPT),
    empty=('fid',),
)
