# -*- coding: utf-8 -*-
"""data models for BGP protocol family

The messages BGP-2 (:rfc:`1163`) and BGP-3 (:rfc:`1267`) lay out alike, all but
the OPEN; fields are named as their section 4 names them.

.. versionadded:: 1.13.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data

if TYPE_CHECKING:
    from ipaddress import IPv4Address
    from typing import Union

    from pcapkit.const.bgp.origin import Origin as Enum_Origin
    from pcapkit.const.bgpv2.error_code import ErrorCode as Enum_ErrorCode
    from pcapkit.const.bgpv2.path_attribute import PathAttribute as Enum_PathAttribute

__all__ = [
    'Message', 'Update', 'PathAttribute', 'AttributeValue', 'Origin', 'ASPath', 'Address', 'Integer',
    'Notification',
]


class Message(Data):
    """Data model for the message past a BGP-2 or BGP-3 header."""


@info_final
class Update(Message):
    """Data model for an UPDATE message (:rfc:`1163#section-4.3`)."""

    #: Total Path Attributes Length.
    total_path_attribute_length: 'int'
    #: Path Attributes, in the order of the message.
    path_attributes: 'tuple[PathAttribute, ...]'
    #: Networks, as IPv4 addresses; raw octets where they are not of four octets each.
    networks: 'Union[tuple[IPv4Address, ...], bytes]'

    if TYPE_CHECKING:
        def __init__(self, total_path_attribute_length: 'int', path_attributes: 'tuple[PathAttribute, ...]',
                     networks: 'Union[tuple[IPv4Address, ...], bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class PathAttribute(Data):
    """Data model for a path attribute (:rfc:`1163#section-4.3`)."""

    #: Optional bit of the Attribute Flags.
    optional: 'bool'
    #: Transitive bit.
    transitive: 'bool'
    #: Partial bit.
    partial: 'bool'
    #: Extended Length bit.
    extended_length: 'bool'
    #: The unused lower-order four bits.
    unused: 'int'
    #: Attribute Type Code.
    type: 'Enum_PathAttribute'
    #: Attribute Length.
    length: 'int'
    #: Attribute Value, decoded by :attr:`type`; raw octets for a code no RFC
    #: defines and a value breaking its format, and empty for an UNREACHABLE.
    value: 'Union[AttributeValue, bytes]'

    if TYPE_CHECKING:
        def __init__(self, optional: 'bool', transitive: 'bool', partial: 'bool', extended_length: 'bool',
                     unused: 'int', type: 'Enum_PathAttribute', length: 'int',  # pylint: disable=redefined-builtin
                     value: 'Union[AttributeValue, bytes]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


class AttributeValue(Data):
    """Data model for the decoded value of a path attribute."""


@info_final
class Origin(AttributeValue):
    """Data model for an ORIGIN attribute (:rfc:`1163#section-5`)."""

    #: Origin.
    origin: 'Enum_Origin'

    if TYPE_CHECKING:
        def __init__(self, origin: 'Enum_Origin') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class ASPath(AttributeValue):
    """Data model for an AS_PATH attribute (:rfc:`1163#section-5`)."""

    #: AS numbers, in the order of the path.
    asns: 'tuple[int, ...]'

    if TYPE_CHECKING:
        def __init__(self, asns: 'tuple[int, ...]') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Address(AttributeValue):
    """Data model for a NEXT_HOP attribute (:rfc:`1163#section-5`)."""

    #: IP address.
    address: 'IPv4Address'

    if TYPE_CHECKING:
        def __init__(self, address: 'IPv4Address') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Integer(AttributeValue):
    """Data model for an INTER-AS METRIC attribute (:rfc:`1163#section-5`)."""

    #: Unsigned integer.
    value: 'int'

    if TYPE_CHECKING:
        def __init__(self, value: 'int') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements


@info_final
class Notification(Message):
    """Data model for a NOTIFICATION message (:rfc:`1163#section-4.5`)."""

    #: Error code.
    code: 'Enum_ErrorCode'
    #: Error subcode, the member of the table of :attr:`code`'s subcodes where the
    #: RFC gives one, else an integer.
    subcode: 'int'
    #: Data.
    data: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_ErrorCode', subcode: 'int', data: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements
