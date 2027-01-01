# -*- coding: utf-8 -*-
"""data model for UDP protocol"""

from typing import TYPE_CHECKING

from pcapkit.corekit.infoclass import info_final
from pcapkit.protocols.data import Data, Protocol

if TYPE_CHECKING:
    from pcapkit.const.reg.apptype import AppType
    from pcapkit.const.udp.exid import ExID
    from pcapkit.const.udp.option import Option as OptionKind
    from pcapkit.corekit.checksum.internet import ChecksumStatus
    from pcapkit.corekit.infoclass import OrderedMultiInfo

__all__ = [
    'UDP',

    'Option',
    'UnassignedOption', 'EndOfOptionList', 'NoOperation', 'AdditionalPayloadChecksum', 'Fragmentation',
    'MaximumDatagramSize', 'MaximumReassembledDatagramSize', 'Echo', 'Timestamp', 'Authentication', 'Experimental',
    'Compression', 'Encryption',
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
        #: :attr:`~pcapkit.corekit.checksum.internet.ChecksumStatus.INVALID`,
        #: held only by an APC of a Length :rfc:`9868#section-11.3` does not
        #: give, under :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`.
        checksum_status: 'ChecksumStatus'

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
class AdditionalPayloadChecksum(Option):
    """Data model for UDP Additional Payload Checksum (APC) option.

    .. versionadded:: 1.13.0

    """

    #: CRC32c of the UDP user data, in network byte order.
    checksum: 'bytes'

    if TYPE_CHECKING:
        #: Outcome of verifying :attr:`checksum` over the user data, present
        #: only under :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`.
        checksum_status: 'ChecksumStatus'

        # pylint: disable-next=unused-argument,super-init-not-called
        def __init__(self, kind: 'OptionKind', length: 'int', checksum: 'bytes') -> 'None': ...


@info_final
class Fragmentation(Option):
    """Data model for UDP Fragmentation (FRAG) option.

    .. versionadded:: 1.13.0

    """

    #: Frag. Start, where the fragment data begins, from the start of the UDP
    #: header.
    start: 'int'
    #: Identification.
    id: 'int'
    #: Frag. Offset, where the fragment data goes in the original datagram.
    offset: 'int'
    #: Fragment data, from the Frag. Start to the end of the datagram, which
    #: :rfc:`9868#section-11.4` has the option contain.
    data: 'bytes'

    if TYPE_CHECKING:
        #: Reassembled Datagram Option Start (RDOS), held only by a terminal
        #: fragment's option, whose ``length`` is 12.
        rdos: 'int'

        # pylint: disable-next=unused-argument,super-init-not-called,redefined-builtin
        def __init__(self, kind: 'OptionKind', length: 'int', start: 'int', id: 'int', offset: 'int',
                     data: 'bytes') -> 'None': ...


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


@info_final
class MaximumReassembledDatagramSize(Option):
    """Data model for UDP Maximum Reassembled Datagram Size (MRDS) option.

    .. versionadded:: 1.13.0

    """

    #: MRDS size, of the largest reassembled datagram the sender takes.
    size: 'int'
    #: MRDS segs, the fragments it reassembles.
    segs: 'int'

    if TYPE_CHECKING:
        # pylint: disable-next=unused-argument,super-init-not-called
        def __init__(self, kind: 'OptionKind', length: 'int', size: 'int', segs: 'int') -> 'None': ...


@info_final
class Echo(Option):
    """Data model for UDP Request (REQ) and Response (RES) options.

    .. versionadded:: 1.13.0

    """

    #: Token, of no internal structure.
    token: 'bytes'

    if TYPE_CHECKING:
        # pylint: disable-next=unused-argument,super-init-not-called
        def __init__(self, kind: 'OptionKind', length: 'int', token: 'bytes') -> 'None': ...


@info_final
class Timestamp(Option):
    """Data model for UDP Timestamp (TIME) option.

    .. versionadded:: 1.13.0

    """

    #: TS Value (TSval).
    tsval: 'int'
    #: TS Echo Reply (TSecr).
    tsecr: 'int'

    if TYPE_CHECKING:
        # pylint: disable-next=unused-argument,super-init-not-called
        def __init__(self, kind: 'OptionKind', length: 'int', tsval: 'int', tsecr: 'int') -> 'None': ...


@info_final
class Authentication(Option):
    """Data model for UDP Authentication (AUTH) option, reserved, defining no format.

    .. versionadded:: 1.13.0

    """

    #: Option contents.
    data: 'bytes'

    if TYPE_CHECKING:
        #: Extended Length, held only by an option in the extended format,
        #: whose ``length`` is 255.
        ext_length: 'int'

        # pylint: disable-next=unused-argument,super-init-not-called
        def __init__(self, kind: 'OptionKind', length: 'int', data: 'bytes') -> 'None': ...


@info_final
class Experimental(Option):
    """Data model for UDP Experimental (EXP) and UNSAFE Experimental (UEXP) options.

    .. versionadded:: 1.13.0

    """

    #: UDP ExID, a member of :class:`~pcapkit.const.udp.exid.ExID`, or the
    #: code where it records none.
    exid: 'ExID | int'
    #: Option contents, after the ExID.
    data: 'bytes'

    if TYPE_CHECKING:
        #: Extended Length, held only by an option in the extended format,
        #: whose ``length`` is 255.
        ext_length: 'int'

        # pylint: disable-next=unused-argument,super-init-not-called
        def __init__(self, kind: 'OptionKind', length: 'int', exid: 'ExID | int', data: 'bytes') -> 'None': ...


@info_final
class Compression(Option):
    """Data model for UDP UNSAFE Compression (UCMP) option, reserved, defining no format.

    .. versionadded:: 1.13.0

    """

    #: Option contents.
    data: 'bytes'

    if TYPE_CHECKING:
        #: Extended Length, held only by an option in the extended format,
        #: whose ``length`` is 255.
        ext_length: 'int'

        # pylint: disable-next=unused-argument,super-init-not-called
        def __init__(self, kind: 'OptionKind', length: 'int', data: 'bytes') -> 'None': ...


@info_final
class Encryption(Option):
    """Data model for UDP UNSAFE Encryption (UENC) option, reserved, defining no format.

    .. versionadded:: 1.13.0

    """

    #: Option contents.
    data: 'bytes'

    if TYPE_CHECKING:
        #: Extended Length, held only by an option in the extended format,
        #: whose ``length`` is 255.
        ext_length: 'int'

        # pylint: disable-next=unused-argument,super-init-not-called
        def __init__(self, kind: 'OptionKind', length: 'int', data: 'bytes') -> 'None': ...
