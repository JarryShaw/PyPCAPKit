# -*- coding: utf-8 -*-
"""data model for UDP protocol"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from pcapkit.const.reg.apptype import AppType
    from pcapkit.const.udp.option import Option as OptionKind
    from pcapkit.corekit.checksum.internet import ChecksumStatus
    from pcapkit.corekit.infoclass import OrderedMultiInfo

__all__ = [
    'UDP',

    'Option',
    'UnassignedOption', 'EndOfOptionList', 'NoOperation', 'MaximumDatagramSize',
]


@info_final
class UDP(Protocol):
    """Data model for UDP protocol."""

    #: Source port.
    srcport: 'AppType'
    #: Destination port.
    dstport: 'AppType'
    #: Length, header included.
    len: 'int'
    #: Checksum.
    checksum: 'bytes'

    if TYPE_CHECKING:
        #: Octets captured past the Length field, present only when there are
        #: any: the zeros after the EOL option where :attr:`options` is present,
        #: and the whole surplus area otherwise.
        trailer: 'bytes'
        #: Option Checksum (OCS) of the surplus area, present only with
        #: :attr:`options` (:rfc:`9868#section-9`).
        ocs: 'bytes'
        #: UDP options, present only when the surplus area reads as them
        #: (:rfc:`9868#section-8`).
        options: 'OrderedMultiInfo[OptionKind, Option]'
        #: Outcome of verifying :attr:`checksum`, present only when the
        #: enclosing IP layer verified it under
        #: :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`.
        checksum_status: 'ChecksumStatus'

        def __init__(self, srcport: 'AppType', dstport: 'AppType', len: 'int', checksum: 'bytes') -> 'None': ...  # pylint: disable=unused-argument,super-init-not-called,multiple-statements,redefined-builtin


class Option(Data):
    """Data model for UDP options.

    .. versionadded:: 1.13.0

    """

    #: Option kind.
    kind: 'OptionKind'
    #: Option length, its Length or Extended Length, ``1`` for EOL and NOP.
    length: 'int'


@info_final
class UnassignedOption(Option):
    """Data model for UDP options read by no layout, unknown or malformed ones.

    .. versionadded:: 1.13.0

    """

    #: Option data.
    data: 'bytes'

    if TYPE_CHECKING:
        #: Extended Length, held only by an option in the extended format,
        #: whose ``length`` is 255.
        ext_length: 'int'

        # pylint: disable-next=unused-argument,super-init-not-called
        def __init__(self, kind: 'OptionKind', length: 'int', data: 'bytes') -> 'None': ...


@info_final
class EndOfOptionList(Option):
    """Data model for UDP End of Options List (EOL) option.

    .. versionadded:: 1.13.0

    """

    if TYPE_CHECKING:
        # pylint: disable-next=unused-argument,super-init-not-called
        def __init__(self, kind: 'OptionKind', length: 'int') -> 'None': ...


@info_final
class NoOperation(Option):
    """Data model for UDP No Operation (NOP) option.

    .. versionadded:: 1.13.0

    """

    if TYPE_CHECKING:
        # pylint: disable-next=unused-argument,super-init-not-called
        def __init__(self, kind: 'OptionKind', length: 'int') -> 'None': ...


@info_final
class MaximumDatagramSize(Option):
    """Data model for UDP Maximum Datagram Size (MDS) option.

    .. versionadded:: 1.13.0

    """

    #: MDS size.
    size: 'int'

    if TYPE_CHECKING:
        # pylint: disable-next=unused-argument,super-init-not-called
        def __init__(self, kind: 'OptionKind', length: 'int', size: 'int') -> 'None': ...

