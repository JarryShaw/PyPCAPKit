# -*- coding: utf-8 -*-
"""data models for Extensible Authentication Protocol

Each :class:`TypeData` subclass is the structure the Type-Data of one or more
Types carries (:rfc:`3748#section-5`), its fields named as the RFC names them.

.. versionadded:: 1.12.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from typing import Optional, Union

    from pcapkit.const.eap.code import Code as Enum_Code
    from pcapkit.const.eap.method_type import MethodType as Enum_MethodType

__all__ = [
    'EAP', 'TypeData', 'Text', 'Nak', 'MD5Challenge', 'Expanded', 'ExpandedType', 'ExpandedNak',
]


class TypeData(Data):
    """Data model for the decoded Type-Data of a Request or a Response."""


@info_final
class EAP(Protocol):
    """Data model for EAP packets.

    :attr:`data` holds the decoded Type-Data where the parser
    :attr:`EAP.__type__ <pcapkit.protocols.link.eap.protocol.EAP.__type__>`
    registers for :attr:`type` reads it exactly, and the raw octets otherwise.

    """

    #: Code.
    code: 'Enum_Code'
    #: Identifier.
    identifier: 'int'
    #: Length of the packet, the header included.
    length: 'int'
    #: Type of a Request or a Response; :data:`None` for any other packet.
    type: 'Optional[Enum_MethodType]'
    #: Type-Data of a Request or a Response, decoded or as raw octets; the Data
    #: of any other packet, as raw octets.
    data: 'Union[TypeData, bytes]'

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_Code', identifier: 'int', length: 'int',  # pylint: disable=redefined-builtin
                     type: 'Optional[Enum_MethodType]', data: 'Union[TypeData, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Text(TypeData):
    """Data model for the displayable text of the Identity, Notification, OTP and
    GTC Types (:rfc:`3748#section-5.1`, :rfc:`3748#section-5.2`,
    :rfc:`3748#section-5.5`, :rfc:`3748#section-5.6`)."""

    #: Text, UTF-8 encoded on the wire.
    text: 'str'

    if TYPE_CHECKING:
        def __init__(self, text: 'str') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Nak(TypeData):
    """Data model for the Legacy Nak Type (:rfc:`3748#section-5.3.1`)."""

    #: Authentication Types desired, one octet each; zero for none.
    types: 'tuple[Enum_MethodType, ...]'

    if TYPE_CHECKING:
        def __init__(self, types: 'tuple[Enum_MethodType, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class MD5Challenge(TypeData):
    """Data model for the MD5-Challenge Type (:rfc:`3748#section-5.4`)."""

    #: Length of :attr:`value`.
    value_size: 'int'
    #: Challenge in a Request, or response value in a Response.
    value: 'bytes'
    #: Name identifying the system sending the packet.
    name: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, value_size: 'int', value: 'bytes', name: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Expanded(TypeData):
    """Data model for the Expanded Type (:rfc:`3748#section-5.7`)."""

    #: SMI Network Management Private Enterprise Code of the vendor; zero for
    #: the IETF.
    vendor_id: 'int'
    #: Vendor-specific method Type; an IETF Method Type where
    #: :attr:`vendor_id` is zero.
    vendor_type: 'Union[Enum_MethodType, int]'
    #: Vendor-specific data.
    vendor_data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, vendor_id: 'int', vendor_type: 'Union[Enum_MethodType, int]',
                     vendor_data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ExpandedType(Data):
    """Data model for an authentication Type an Expanded Nak desires, in expanded format."""

    #: SMI Network Management Private Enterprise Code of the vendor; zero for
    #: the IETF.
    vendor_id: 'int'
    #: Vendor-specific method Type; an IETF Method Type where
    #: :attr:`vendor_id` is zero.
    vendor_type: 'Union[Enum_MethodType, int]'

    if TYPE_CHECKING:
        def __init__(self, vendor_id: 'int', vendor_type: 'Union[Enum_MethodType, int]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ExpandedNak(TypeData):
    """Data model for the Expanded Nak, the Expanded Type of Vendor-Id zero and
    Vendor-Type 3 (:rfc:`3748#section-5.3.2`)."""

    #: Authentication Types desired; a Vendor-Id and a Vendor-Type of zero for
    #: none.
    types: 'tuple[ExpandedType, ...]'

    if TYPE_CHECKING:
        def __init__(self, types: 'tuple[ExpandedType, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
