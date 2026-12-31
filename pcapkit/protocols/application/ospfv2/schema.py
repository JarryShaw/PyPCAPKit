# -*- coding: utf-8 -*-
# mypy: disable-error-code=assignment
"""header schema for OSPFv2 protocol"""

from typing import TYPE_CHECKING

from pcapkit.const.ospf.authentication import Authentication as Enum_Authentication
from pcapkit.const.ospf.instance_id import InstanceID as Enum_InstanceID
from pcapkit.const.ospf.packet import Packet as Enum_Packet
from pcapkit.corekit.fields.extent import Covers, Extent, TrailerBlock
from pcapkit.corekit.fields.ipaddress import IPv4AddressField
from pcapkit.corekit.fields.misc import ConditionalField, PayloadField, SchemaField, SwitchField
from pcapkit.corekit.fields.numbers import EnumField, UInt8Field, UInt16Field, UInt32Field
from pcapkit.corekit.fields.strings import BytesField, PaddingField
from pcapkit.corekit.schema.value_rules import must_be_zero
from pcapkit.protocols.application.ospfv2.const import OSPFV2_LLS_BIT, OSPFV2_OPTIONS_OFFSET
from pcapkit.protocols.application.ospfv2.mimic import MIMIC_RULES
from pcapkit.protocols.schema import Schema, schema_final
from pcapkit.utilities.conformance import Verdict, engine_verdict

__all__ = ['OSPFv2', 'CryptographicAuthentication', 'ExtendedCryptographicAuthentication']

if TYPE_CHECKING:
    from ipaddress import IPv4Address
    from typing import Any

    from pcapkit.corekit.fields.field import FieldBase as Field
    from pcapkit.protocols.protocol import ProtocolBase


def _ospfv2_instance_id(pkt: 'dict[str, Any]') -> 'bool':  # pylint: disable=unused-argument
    """Whether the octet before the AuType is the Instance ID (:rfc:`6549#section-2`),
    but where :ref:`mimic-mode-ospfv2` reads it as the high octet of a 16-bit AuType."""
    return engine_verdict(MIMIC_RULES.instance_id) != Verdict.AUTYPE


def _ospfv2_auth_type(pkt: 'dict[str, Any]') -> 'Field':
    """The AuType, 8 bits after the Instance ID (:rfc:`6549#section-2`), but 16 bits
    (:rfc:`2328#appendix-A.3.1`) where :ref:`mimic-mode-ospfv2` reads no Instance ID."""
    return EnumField(length=1 if _ospfv2_instance_id(pkt) else 2, namespace=Enum_Authentication)


def ospf_auth_data_selector(pkt: 'dict[str, Any]') -> 'Field':
    """Selector function for :attr:`OSPFv2.auth_data` field.

    Args:
        pkt: Packet data.

    Returns:
        A :class:`~pcapkit.corekit.fields.misc.SchemaField` wrapped
        :class:`~pcapkit.protocols.application.ospfv2.schema.CryptographicAuthentication`
        instance if :attr:`OSPFv2.auth_type` is 2, one wrapped
        :class:`~pcapkit.protocols.application.ospfv2.schema.ExtendedCryptographicAuthentication`
        if it is 3, but where :ref:`mimic-mode-ospfv2` reads either as octets, and a
        :class:`~pcapkit.corekit.fields.strings.BytesField` instance otherwise.

    .. versionchanged:: 1.8.1

       Moved here from ``pcapkit.protocols.application.ospf.schema`` (:issue:`3105`).

    .. versionchanged:: 1.13.0

       Reads AuType 3 as :rfc:`7474#section-3` lays it out (:issue:`4357`), and AuType 2
       as octets where :ref:`mimic-mode-ospfv2` does (:issue:`4422`). Reads the 8-bit
       AuType after the Instance ID (:rfc:`6549#section-2`, :issue:`4430`).

    """
    if pkt['auth_type'] == Enum_Authentication.Cryptographic_authentication \
            and engine_verdict(MIMIC_RULES.authentication) != Verdict.OCTETS:
        return SchemaField(length=8, schema=CryptographicAuthentication)
    if pkt['auth_type'] == Enum_Authentication.Cryptographic_Authentication_with_Extended_Sequence_Numbers \
            and engine_verdict(MIMIC_RULES.extended_authentication) != Verdict.OCTETS:
        return SchemaField(length=8, schema=ExtendedCryptographicAuthentication)
    return BytesField(length=8)


@schema_final
class CryptographicAuthentication(Schema):
    """Header schema for OSPFv2 cryptographic authentication.

    .. versionadded:: 1.5.0

       Renamed from ``CrytographicAuthentication``, which
       :mod:`pcapkit.protocols.schema` exported as
       ``OSPF_CrytographicAuthentication`` (:issue:`1090`).

    .. versionremoved:: 1.5.0

       ``CrytographicAuthentication`` and ``OSPF_CrytographicAuthentication``,
       with no alias (:issue:`1090`).

    .. versionchanged:: 1.8.1

       Moved here from ``pcapkit.protocols.application.ospf.schema`` (:issue:`3105`).

    .. versionchanged:: 1.13.0

       Declares its reserved octets zero, as :func:`~pcapkit.corekit.schema.value_rules.must_be_zero`
       checks them (:issue:`4421`).

    """

    #: Reserved bytes, zero (:rfc:`2328#appendix-D.3`).
    reserved: 'bytes' = PaddingField(length=2, rule=must_be_zero())
    #: Key ID.
    key_id: 'int' = UInt8Field()
    #: Length.
    len: 'int' = UInt8Field()
    #: Sequence number.
    seq: 'int' = UInt32Field()

    if TYPE_CHECKING:
        def __init__(self, reserved: 'bytes', key_id: 'int', len: 'int', seq: 'int') -> 'None': ...


@schema_final
class ExtendedCryptographicAuthentication(Schema):
    """Header schema for OSPFv2 cryptographic authentication with extended sequence
    numbers (:rfc:`7474#section-3`), whose 64-bit sequence number follows the packet.

    .. versionadded:: 1.13.0

    """

    #: Reserved bytes, zero (:rfc:`7474#section-3`).
    reserved: 'bytes' = PaddingField(length=3, rule=must_be_zero())
    #: Length.
    len: 'int' = UInt8Field()
    #: Key ID.
    key_id: 'int' = UInt32Field()

    if TYPE_CHECKING:
        def __init__(self, reserved: 'bytes', len: 'int', key_id: 'int') -> 'None': ...


def _ospfv2_digest(pkt: 'OSPFv2') -> 'bool':
    """Whether cryptographic authentication appends its digest (:rfc:`2328#appendix-D.4.3`),
    with the sequence number before it under AuType 3 (:rfc:`7474#section-2`), but where
    :ref:`mimic-mode-ospfv2` places none."""
    return pkt.auth_type in (Enum_Authentication.Cryptographic_authentication,
                             Enum_Authentication.Cryptographic_Authentication_with_Extended_Sequence_Numbers) \
        and engine_verdict(MIMIC_RULES.digest) != Verdict.UNPLACED


def _ospfv2_lls(pkt: 'OSPFv2') -> 'bool':
    """Whether a Hello or DD packet sets the L-bit of its Options (:rfc:`5613#section-2.1`)."""
    # NOTE: A rebuild holds the body as its next layer, a parse as octets.
    body, offset = bytes(pkt.payload), OSPFV2_OPTIONS_OFFSET.get(pkt.type)
    return offset is not None and len(body) > offset and bool(body[offset] & OSPFV2_LLS_BIT)


def _lls_size(pkt: 'OSPFv2', block: 'bytes') -> 'int':  # pylint: disable=unused-argument
    """Octets of an LLS data block, whose LLS Data Length counts 32-bit words (:rfc:`5613#section-2.2`)."""
    return int.from_bytes(block[2:4], 'big') * 4 if len(block) >= 4 else len(block)


#: The message digest of cryptographic authentication, Auth Data Len octets
#: (:rfc:`2328#appendix-D.4.3`), the sequence number's 8 among them under
#: AuType 3 (:rfc:`7474#section-2`).
DIGEST = TrailerBlock('digest', _ospfv2_digest, lambda pkt, block: getattr(pkt.auth_data, 'len', 0))
#: The LLS data block after it (:rfc:`5613#section-2.2`).
LLS = TrailerBlock('lls', _ospfv2_lls, _lls_size)


@schema_final
class OSPFv2(Schema):
    """Header schema for OSPFv2 packet: the 24-octet header of
    :rfc:`2328#appendix-A.3.1`, its AuType split into an Instance ID and an 8-bit
    AuType (:rfc:`6549#section-2`).

    .. versionadded:: 1.8.1

       Renamed from ``OSPF`` in ``pcapkit.protocols.application.ospf.schema``
       (:issue:`3105`).

    .. versionchanged:: 1.13.0

       Reads the Instance ID and an 8-bit AuType in place of the 16-bit AuType, but
       where :ref:`mimic-mode-ospfv2` reads that (:issue:`4430`), the Instance ID as an
       :class:`~pcapkit.const.ospf.instance_id.InstanceID` member (:issue:`4440`).

    """

    #: Version.
    version: 'int' = UInt8Field()
    #: Type.
    type: 'Enum_Packet' = EnumField(length=1, namespace=Enum_Packet)
    #: Length.
    length: 'int' = UInt16Field()
    #: Router ID.
    router_id: 'IPv4Address' = IPv4AddressField()
    #: Area ID.
    area_id: 'IPv4Address' = IPv4AddressField()
    #: Checksum.
    checksum: 'bytes' = BytesField(length=2)
    #: Instance ID (:rfc:`6549#section-2`), absent where :ref:`mimic-mode-ospfv2` reads
    #: a 16-bit AuType.
    instance_id: 'Enum_InstanceID' = ConditionalField(
        EnumField(length=1, default=Enum_InstanceID.Base_IPv4_Unicast_Instance, namespace=Enum_InstanceID),
        _ospfv2_instance_id,
    )
    #: Authentication type.
    auth_type: 'Enum_Authentication' = SwitchField(selector=_ospfv2_auth_type)
    #: Authentication data.
    auth_data: 'bytes | CryptographicAuthentication | ExtendedCryptographicAuthentication' = SwitchField(
        selector=ospf_auth_data_selector,
    )
    #: Payload.
    payload: 'bytes' = PayloadField(length=lambda pkt: pkt['length'] - 24)
    #: Octets captured past the Packet Length, such as the message digest
    #: that cryptographic authentication appends (:rfc:`2328#appendix-D.4.3`),
    #: after AuType 3's sequence number (:rfc:`7474#section-2`);
    #: compare :attr:`IPv4.trailer <pcapkit.protocols.internet.ipv4.schema.IPv4.trailer>`.
    trailer: 'bytes' = Extent('length', Covers.PACKET, 24, trailing=(DIGEST, LLS))

    if TYPE_CHECKING:
        def __init__(self, version: 'int', type: 'Enum_Packet', length: 'int',
                     router_id: 'IPv4Address | bytes | str | int',
                     area_id: 'IPv4Address | bytes | str | int',
                     checksum: 'bytes', instance_id: 'Enum_InstanceID', auth_type: 'Enum_Authentication',
                     auth_data: 'bytes | CryptographicAuthentication | ExtendedCryptographicAuthentication',
                     payload: 'bytes | ProtocolBase | Schema',
                     trailer: 'bytes' = b'') -> 'None': ...
