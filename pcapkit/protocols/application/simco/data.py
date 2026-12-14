# -*- coding: utf-8 -*-
"""data models for SIMCO protocol

.. versionadded:: 1.12.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import Union

    from pcapkit.const.reg.transtype import TransType as Enum_TransType

    IPAddress = Union[IPv4Address, IPv6Address]

__all__ = [
    'SIMCO',

    'Attribute', 'VersionAttribute', 'OctetsAttribute', 'CapabilitiesAttribute', 'IntegerAttribute',
    'AddressTupleAttribute', 'PRRParameterSetAttribute', 'PERParameterSetAttribute', 'UnknownAttribute',
]


@info_final
class SIMCO(Protocol):
    """Data model for a SIMCO message (:rfc:`4540#section-4`).

    .. versionadded:: 1.12.0

    """

    #: Basic Type.
    type: 'int'
    #: Sub-Type.
    subtype: 'int'
    #: Message Length, of the message without its header.
    length: 'int'
    #: Transaction Identifier (TID).
    tid: 'int'
    #: Attributes, in order.
    attributes: 'tuple[Attribute, ...]'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', subtype: 'int', length: 'int', tid: 'int', attributes: 'tuple[Attribute, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


class Attribute(Data):
    """Data model for a SIMCO attribute (:rfc:`4540#section-4.3`).

    .. versionadded:: 1.12.0

    """

    #: Attribute type.
    type: 'int'
    #: Attribute length, of its value.
    length: 'int'


@info_final
class VersionAttribute(Attribute):
    """Data model for a SIMCO protocol version attribute (:rfc:`4540#section-4.3.1`).

    .. versionadded:: 1.12.0

    """

    #: Major version number.
    major: 'int'
    #: Minor version number.
    minor: 'int'
    #: Reserved.
    reserved: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', length: 'int', major: 'int', minor: 'int', reserved: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class OctetsAttribute(Attribute):
    """Data model for an authentication challenge, an authentication token and a
    policy rule owner attribute (:rfc:`4540#section-4.3.2`, :rfc:`4540#section-4.3.7`).

    .. versionadded:: 1.12.0

    """

    #: Challenge, authentication token or owner.
    value: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', length: 'int', value: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class CapabilitiesAttribute(Attribute):
    """Data model for a middlebox capabilities attribute (:rfc:`4540#section-4.3.3`).

    .. versionadded:: 1.12.0

    """

    #: MB type, its bits as captured.
    mb_type: 'int'
    #: I, internal IP address wildcard support.
    internal_wildcard: 'bool'
    #: E, external IP address wildcard support.
    external_wildcard: 'bool'
    #: P, port wildcard support.
    port_wildcard: 'bool'
    #: S, persistent storage of policy rules.
    persistent: 'bool'
    #: IIV, internal IP version.
    internal_version: 'int'
    #: EIV, external IP version.
    external_version: 'int'
    #: Reserved.
    reserved: 'int'
    #: Max policy rule lifetime.
    lifetime: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', length: 'int', mb_type: 'int', internal_wildcard: 'bool', external_wildcard: 'bool', port_wildcard: 'bool', persistent: 'bool', internal_version: 'int', external_version: 'int', reserved: 'int', lifetime: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class IntegerAttribute(Attribute):
    """Data model for a policy rule identifier, a group identifier and a policy rule
    lifetime attribute (:rfc:`4540#section-4.3.4` to :rfc:`4540#section-4.3.6`).

    .. versionadded:: 1.12.0

    """

    #: Policy rule identifier (PID), group identifier (GID) or policy rule lifetime.
    value: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', length: 'int', value: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class AddressTupleAttribute(Attribute):
    """Data model for an address tuple attribute (:rfc:`4540#section-4.3.8`).

    .. versionadded:: 1.12.0

    """

    #: The first field, ``0`` for full addresses and ``1`` for protocols only.
    kind: 'int'
    #: IP version, ``1`` for IPv4 and ``2`` for IPv6.
    version: 'int'
    #: Prefix length.
    prefix: 'int'
    #: Transport protocol.
    protocol: 'Enum_TransType'
    #: Location.
    location: 'int'

    if TYPE_CHECKING:
        #: Port number, of full addresses.
        port: 'int'
        #: Port range, of full addresses.
        port_range: 'int'
        #: IPv4 or IPv6 address, of full addresses.
        address: 'IPAddress'

        def __init__(self, type: 'int', length: 'int', kind: 'int', version: 'int', prefix: 'int', protocol: 'Enum_TransType', location: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class PRRParameterSetAttribute(Attribute):
    """Data model for a PRR parameter set attribute (:rfc:`4540#section-4.3.9`).

    .. versionadded:: 1.12.0

    """

    #: NM, NAT mode.
    nat_mode: 'int'
    #: PP, port parity.
    parity: 'int'
    #: IPi, inside IP version.
    inside_version: 'int'
    #: IPo, outside IP version.
    outside_version: 'int'
    #: Transport protocol.
    protocol: 'Enum_TransType'
    #: Port range.
    port_range: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', length: 'int', nat_mode: 'int', parity: 'int', inside_version: 'int', outside_version: 'int', protocol: 'Enum_TransType', port_range: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class PERParameterSetAttribute(Attribute):
    """Data model for a PER parameter set attribute (:rfc:`4540#section-4.3.10`).

    .. versionadded:: 1.12.0

    """

    #: Port parity.
    parity: 'int'
    #: Direction.
    direction: 'int'
    #: Reserved.
    reserved: 'int'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', length: 'int', parity: 'int', direction: 'int', reserved: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class UnknownAttribute(Attribute):
    """Data model for an attribute of a type :rfc:`4540#section-4.3` does not define.

    .. versionadded:: 1.12.0

    """

    #: Value, as captured.
    value: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'int', length: 'int', value: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin
