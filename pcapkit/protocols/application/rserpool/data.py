# -*- coding: utf-8 -*-
"""data models shared by the RSerPool family

The parameters and error causes are encoded alike in an ASAP and an ENRP message
(:rfc:`5354`), so :class:`~pcapkit.protocols.application.asap.protocol.ASAP` and
:class:`~pcapkit.protocols.application.enrp.protocol.ENRP` share them.

.. versionadded:: 1.12.0

"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data

if TYPE_CHECKING:
    from ipaddress import IPv4Address, IPv6Address
    from typing import Union

    from pcapkit.const.rserpool.error_cause import ErrorCause as Enum_ErrorCause
    from pcapkit.const.rserpool.parameter_type import ParameterType
    from pcapkit.const.rserpool.policy_type import PolicyType

    IPAddress = Union[IPv4Address, IPv6Address]

__all__ = [
    'Parameter',
    'AddressParameter', 'DCCPTransportParameter', 'SCTPTransportParameter', 'TransportParameter',
    'PolicyParameter', 'PoolHandleParameter', 'PoolElementParameter', 'ServerInformationParameter',
    'OperationErrorParameter', 'CookieParameter', 'PEIdentifierParameter', 'PEChecksumParameter',
    'OpaqueTransportParameter', 'UnknownParameter',

    'ErrorCause',
]


class Parameter(Data):
    """Data model for an ASAP and ENRP parameter (:rfc:`5354#section-2`).

    .. versionadded:: 1.12.0

    """

    #: Parameter Type.
    type: 'ParameterType'
    #: Parameter Length, of the parameter without its padding.
    length: 'int'


@info_final
class AddressParameter(Parameter):
    """Data model for an IPv4 Address and an IPv6 Address parameter
    (:rfc:`5354#section-3.1`, :rfc:`5354#section-3.2`).

    .. versionadded:: 1.12.0

    """

    #: IPv4 Address or IPv6 Address.
    address: 'IPAddress'

    #: Padding, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', address: 'IPAddress', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class DCCPTransportParameter(Parameter):
    """Data model for a DCCP Transport parameter (:rfc:`5354#section-3.3`).

    .. versionadded:: 1.12.0

    """

    #: DCCP Port.
    port: 'int'
    #: Reserved.
    reserved: 'int'
    #: DCCP Service Code.
    service_code: 'int'
    #: The address parameters.
    parameters: 'tuple[Parameter, ...]'

    #: Padding, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', port: 'int', reserved: 'int', service_code: 'int', parameters: 'tuple[Parameter, ...]', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class SCTPTransportParameter(Parameter):
    """Data model for an SCTP Transport parameter (:rfc:`5354#section-3.4`).

    .. versionadded:: 1.12.0

    """

    #: SCTP Port.
    port: 'int'
    #: Transport Use, ``0x0000`` for DATA ONLY and ``0x0001`` for DATA plus CONTROL.
    transport_use: 'int'
    #: The address parameters.
    parameters: 'tuple[Parameter, ...]'

    #: Padding, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', port: 'int', transport_use: 'int', parameters: 'tuple[Parameter, ...]', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class TransportParameter(Parameter):
    """Data model for a TCP, UDP and UDP-Lite Transport parameter
    (:rfc:`5354#section-3.5` to :rfc:`5354#section-3.7`).

    .. versionadded:: 1.12.0

    """

    #: TCP, UDP or UDP-Lite Port.
    port: 'int'
    #: Reserved.
    reserved: 'int'
    #: The address parameter.
    parameters: 'tuple[Parameter, ...]'

    #: Padding, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', port: 'int', reserved: 'int', parameters: 'tuple[Parameter, ...]', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class PolicyParameter(Parameter):
    """Data model for a Pool Member Selection Policy parameter (:rfc:`5354#section-3.8`).

    A Policy Type :rfc:`5356` defines has its Policy-specific Data as the fields
    :data:`~pcapkit.protocols.application.rserpool.const.RSERPOOL_POLICY_FIELDS`
    names, each present only with it; any other's is :attr:`data`.

    .. versionadded:: 1.12.0

    """

    #: Policy Type.
    policy: 'PolicyType'
    #: Policy-specific Data no field holds, empty where the fields hold it all.
    data: 'bytes'

    #: Padding, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        #: Weight, of the Weighted Round Robin and Weighted Random policies.
        weight: 'int'
        #: Priority, of the Priority policy.
        priority: 'int'
        #: Load, of the Least Used policies.
        load: 'int'
        #: Load Degradation, of the Least Used with Degradation and Priority
        #: Least Used policies.
        load_degradation: 'int'

        def __init__(self, type: 'ParameterType', length: 'int', policy: 'PolicyType', data: 'bytes', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class PoolHandleParameter(Parameter):
    """Data model for a Pool Handle parameter (:rfc:`5354#section-3.9`).

    .. versionadded:: 1.12.0

    """

    #: Pool Handle.
    handle: 'bytes'

    #: Padding, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', handle: 'bytes', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class PoolElementParameter(Parameter):
    """Data model for a Pool Element parameter (:rfc:`5354#section-3.10`).

    .. versionadded:: 1.12.0

    """

    #: PE Identifier.
    identifier: 'int'
    #: Home ENRP Server Identifier.
    home_server: 'int'
    #: Registration Life, in seconds; ``-1`` for an infinite lifetime.
    lifetime: 'int'
    #: The User Transport, Member Selection Policy and ASAP Transport parameters.
    parameters: 'tuple[Parameter, ...]'

    #: Padding, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', identifier: 'int', home_server: 'int', lifetime: 'int', parameters: 'tuple[Parameter, ...]', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class ServerInformationParameter(Parameter):
    """Data model for a Server Information parameter (:rfc:`5354#section-3.11`).

    .. versionadded:: 1.12.0

    """

    #: Server ID.
    server_id: 'int'
    #: The Server Transport, an SCTP Transport parameter.
    parameters: 'tuple[Parameter, ...]'

    #: Padding, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', server_id: 'int', parameters: 'tuple[Parameter, ...]', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class OperationErrorParameter(Parameter):
    """Data model for an Operation Error parameter (:rfc:`5354#section-3.12`).

    .. versionadded:: 1.12.0

    """

    #: Error causes.
    causes: 'tuple[ErrorCause, ...]'

    #: Padding, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', causes: 'tuple[ErrorCause, ...]', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class CookieParameter(Parameter):
    """Data model for a Cookie parameter (:rfc:`5354#section-3.13`).

    .. versionadded:: 1.12.0

    """

    #: Cookie.
    cookie: 'bytes'

    #: Padding, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', cookie: 'bytes', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class PEIdentifierParameter(Parameter):
    """Data model for a PE Identifier parameter (:rfc:`5354#section-3.14`).

    .. versionadded:: 1.12.0

    """

    #: PE Identifier.
    identifier: 'int'

    #: Padding, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', identifier: 'int', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class PEChecksumParameter(Parameter):
    """Data model for a PE Checksum parameter (:rfc:`5354#section-3.15`).

    .. versionadded:: 1.12.0

    """

    #: PE Checksum.
    checksum: 'int'

    #: Padding, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', checksum: 'int', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class OpaqueTransportParameter(Parameter):
    """Data model for an Opaque Transport parameter (:rfc:`5354#section-3.16`).

    .. versionadded:: 1.12.0

    """

    #: Opaque Transport Data.
    data: 'bytes'

    #: Padding, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', data: 'bytes', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class UnknownParameter(Parameter):
    """Data model for a parameter of a Parameter Type :rfc:`5354` does not define.

    .. versionadded:: 1.12.0

    """

    #: Parameter Value.
    data: 'bytes'

    #: Padding, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, type: 'ParameterType', length: 'int', data: 'bytes', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin


@info_final
class ErrorCause(Data):
    """Data model for an error cause of an Operation Error parameter
    (:rfc:`5354#section-3.12`).

    .. versionadded:: 1.12.0

    """

    #: Cause Code.
    code: 'Enum_ErrorCause'
    #: Cause Length, of the cause without its padding.
    length: 'int'
    #: Cause-Specific Information.
    info: 'bytes'
    #: Padding, as captured.
    padding: 'bytes'

    if TYPE_CHECKING:
        def __init__(self, code: 'Enum_ErrorCause', length: 'int', info: 'bytes', padding: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,line-too-long,redefined-builtin
