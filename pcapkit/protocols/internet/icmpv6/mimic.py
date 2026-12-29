# -*- coding: utf-8 -*-
"""Mimic Mode Tables for ICMPv6
==================================

:envvar:`PCAPKIT_MIMIC`'s :class:`~pcapkit.utilities.conformance.RuleSet`
tables for ICMPv6, which :func:`~pcapkit.utilities.conformance.engine_verdict` reads.

.. versionadded:: 1.13.0

"""
import operator
from typing import TYPE_CHECKING

from pcapkit.corekit.schema.der import der_size
from pcapkit.protocols.internet.icmpv6.schema import \
    AddressRegistrationOption as Schema_AddressRegistrationOption
from pcapkit.protocols.internet.icmpv6.schema import MLDv2Report as Schema_MLDv2Report
from pcapkit.protocols.internet.icmpv6.schema import _wireshark_additional_data
from pcapkit.utilities.conformance import Rule, RuleSet

if TYPE_CHECKING:
    from pcapkit.protocols.internet.icmpv6.protocol import ICMPv6

__all__ = ['MIMIC_RULES']


def _wireshark_additional_data_short(schema: 'Schema_MLDv2Report') -> 'bool':
    """Whether Wireshark ends an MLDv2 Report "Malformed Packet" over its Additional Data.

    Args:
        schema: The Report, which its data holds whole.

    Returns:
        :data:`True` where ``dissect_mldrv2`` reads a record past the end of the
        message, as :func:`~pcapkit.protocols.internet.icmpv6.schema._wireshark_additional_data`
        counts it (:issue:`3434`).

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


#: Each site's verdicts, as
#: :func:`~pcapkit.utilities.conformance.engine_verdict` reads them, by
#: :ref:`mimic-mode-icmpv6` (:issue:`4198`).
MIMIC_RULES = RuleSet(
    # A message the data ends inside the fixed part of, or a Node Information message short of its
    # Flags, structural refusals; and one its frame declares short of its fixed part.
    Rule('fixed_part_short', 'scapy', 'refuse'),
    Rule('node_information_short', 'scapy', 'refuse'),
    Rule('fixed_part_declared', 'wireshark', 'flag'),
    # A Neighbor Discovery or Inverse ND message's code, and an Inverse ND message missing a
    # required option.
    Rule('nd_code', ('wireshark', 'scapy'), 'accept'),
    Rule('ind_options', ('wireshark', 'scapy'), 'accept'),
    # A Router Renumbering Prefix Control Operation.
    Rule('prefix_control', 'wireshark', 'accept'),
    # A Router Renumbering Command whose Use-Prefix Parts end inside one, a structural refusal.
    Rule('use_prefix_part', 'wireshark', 'refuse'),
    # A Node Information TTL, octets past a Reply's whole addresses, and a Subject or reply name.
    Rule('node_information_ttl', ('wireshark', 'scapy'), 'accept'),
    Rule('node_addresses', 'wireshark', 'refuse'),
    Rule('node_addresses', 'scapy', 'accept'),
    Rule('subject_pointer', ('wireshark', 'scapy'), 'accept'),
    Rule('node_name_limit', ('wireshark', 'scapy'), 'accept'),
    # A Node Information Query's Qtype and a Reply's Code, outside those Scapy dissects.
    Rule('node_information_qtype', 'scapy', 'refuse'),
    Rule('node_information_code', 'scapy', 'refuse'),
    # A Subject Address, given the octets held, and a TTL the Data holds no whole one of, structural
    # refusals.
    Rule('subject_short', 'wireshark', 'accept', when=operator.not_),
    Rule('ttl_short', 'scapy', 'accept'),
    # Octets past a Home Agent Address Discovery Reply's whole addresses.
    Rule('haad_addresses', 'wireshark', 'refuse'),
    Rule('haad_addresses', 'scapy', 'accept'),
    # A Certification Path Solicitation or Advertisement's code, and a Solicitation's Identifier.
    Rule('cp_code', ('wireshark', 'dpkt'), 'accept'),
    Rule('cps_identifier', 'wireshark', 'accept'),
    # A Multicast Router Advertisement's interval.
    Rule('mra_interval', ('wireshark', 'scapy'), 'accept'),
    # A deprecated FMIPv6 subtype.
    Rule('fmipv6_subtype', 'wireshark', 'accept'),
    # An ILNPv6 Locator Update with no locator.
    Rule('ilnp_locators', 'wireshark', 'accept'),
    # A Duplicate Address Request or Confirmation breaking a rule.
    Rule('duplicate_address', 'wireshark', 'accept'),
    # An MPL Control Message's code but 0.
    Rule('mpl_code', 'wireshark', 'flag'),
    # An Address List or RDNSS option length, a Trust Anchor pad length, and a DNSSL domain name
    # over its limit.
    Rule('address_list_length', ('wireshark', 'scapy'), 'accept'),
    Rule('trust_anchor_pad', 'wireshark', 'refuse'),
    Rule('rdnss_length', ('wireshark', 'scapy'), 'accept'),
    Rule('dnssl_name_length', 'scapy', 'accept'),
    # MLDv2 sources past the message.
    Rule('mld_num_sources', 'wireshark', 'refuse'),
    Rule('mld_num_sources', 'scapy', 'accept'),
    Rule('mld_record_overrun', 'wireshark', 'refuse', when=_wireshark_record_overrun),
    Rule('mld_record_overrun', 'wireshark', 'accept'),
    # MLDv2 records counted past the octets built, given where the first starts and their size, which
    # Wireshark builds from their end on.
    Rule('mld_records_built', 'wireshark', 'accept', when=operator.eq),
    # MLDv2 Additional Data that holds no whole records.
    Rule('mld_additional_data', 'wireshark', 'flag', when=_wireshark_additional_data_short),
    # A CGA option's Pad Length, Extension Fields, CGA Parameters, collision count and public key.
    Rule('cga_pad', 'wireshark', 'refuse'),
    Rule('cga_extensions', 'wireshark', 'accept'),
    Rule('cga_parameters', 'wireshark', 'refuse', when=_wireshark_cga_parameters),
    Rule('cga_collision_count', 'wireshark', 'accept'),
    Rule('cga_public_key', 'wireshark', 'accept', when=_wireshark_public_key),
    # A Trust Anchor option's Name of each Name Type.
    Rule('trust_anchor_der', 'wireshark', 'refuse'),
    Rule('trust_anchor_sequence', 'wireshark', 'accept'),
    Rule('trust_anchor_domain_name', 'wireshark', 'flag', when=_wireshark_domain_name),
    Rule('trust_anchor_domain_name', 'wireshark', 'accept'),
    Rule('trust_anchor_ski', 'wireshark', 'accept'),
    Rule('trust_anchor_name_type', 'wireshark', 'accept'),
    # A Certificate option's X.509 certificate.
    Rule('certificate_der', 'wireshark', 'refuse'),
    Rule('certificate_length', 'wireshark', 'accept'),
    # An ARO's prefix length, status, I field and Length.
    Rule('aro_prefix_length', 'wireshark', 'accept'),
    Rule('aro_status', 'wireshark', 'accept'),
    Rule('aro_i_field', 'wireshark', 'accept'),
    Rule('aro_length', 'wireshark', 'refuse', when=_wireshark_aro_length),
    # A 6LoWPAN Context option's Context Length and Length, and a 6CIO's bits and Length.
    Rule('context_length', 'wireshark', 'accept'),
    Rule('context_option_length', 'wireshark', 'accept'),
    Rule('capability_bits', 'wireshark', 'accept', when=_wireshark_capability_bits),
    Rule('capability_length', 'wireshark', 'flag'),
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
    Rule('reserved', 'wireshark', 'accept',
         when=lambda name: name not in {'CryptoIDParametersOption', 'NDPSignatureOption'}),
    Rule('reserved', 'dpkt', 'accept', when=lambda name: name in {'DestinationUnreachable', 'TimeExceeded'}),
    Rule('reserved', 'scapy', 'accept', when=lambda name: name not in {
        'RouterRenumbering', 'PrefixControlOperation', 'UsePrefixPart', 'MatchReport',
        'CertificationPathAdvertisement', 'ExperimentalMobility', 'FMIPv6Message', 'FMIPv6', 'ILNPv6LocatorUpdate',
        'DuplicateAddressRequest', 'DuplicateAddressConfirmation', 'ExtendedEchoRequest', 'ExtendedEchoReply',
        'CGAOption', 'SignatureOption', 'TimestampOption', 'TrustAnchorOption', 'CertificateOption',
        'AddressRegistrationOption', 'SixLoWPANContextOption', 'CryptoIDParametersOption', 'NDPSignatureOption',
    }),
)
