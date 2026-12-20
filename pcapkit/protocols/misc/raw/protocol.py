# -*- coding: utf-8 -*-
"""Raw Packet Data
=====================

.. module:: pcapkit.protocols.misc.raw.protocol

:mod:`pcapkit.protocols.misc.raw.protocol` contains
:class:`~pcapkit.protocols.misc.raw.protocol.Raw` only, which implements
an extractor for unknown protocols, and constructs a
:class:`~pcapkit.protocols.protocol.Protocol` like object.

"""
import io
from typing import TYPE_CHECKING, overload

from pcapkit.corekit.protochain import ProtoChain
from pcapkit.protocols.misc.no_payload.protocol import NoPayload
from pcapkit.protocols.misc.raw.data import Raw as Data_Raw
from pcapkit.protocols.misc.raw.schema import Raw as Schema_Raw
from pcapkit.protocols.protocol import ProtocolBase
from pcapkit.utilities.exceptions import UnsupportedCall

if TYPE_CHECKING:
    from typing import IO, Any, NoReturn, Optional

    from typing_extensions import Literal

__all__ = ['Raw']


class Raw(ProtocolBase[Data_Raw, Schema_Raw],
          schema=Schema_Raw, data=Data_Raw):
    """This class implements universal unknown protocol."""

    ##########################################################################
    # Properties.
    ##########################################################################

    # name of current protocol
    @property
    def name(self) -> 'Literal["Unknown"]':
        """Name of current protocol."""
        return 'Unknown'

    # header length of current protocol
    @property
    def length(self) -> 'Literal[0]':
        """Header length of current protocol."""
        return 0

    # name of next layer protocol
    @property
    def protocol(self) -> 'NoReturn':
        """Name of next layer protocol.

        Raises:
            UnsupportedCall: This protocol doesn't support :attr:`protocol`.

        """
        raise UnsupportedCall(f"{self.__class__.__name__!r} object has no attribute 'protocol'")

    ##########################################################################
    # Methods.
    ##########################################################################

    def read(self, length: 'Optional[int]' = None, *, error: 'Optional[str]' = None,  # pylint: disable=arguments-differ
             alias: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_Raw':  # pylint: disable=unused-argument
        """Read raw packet data.

        Args:
            length: Length of packet data.
            error: Message saying why the data is kept raw, if any.
            alias: Original enumeration of the unknown protocol, a member or
                an :obj:`int`, kept as given.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            The parsed packet data.

        """
        raw = Data_Raw(
            protocol=alias,
            error=error,
        )

        return raw

    def make(self, *,
             packet: 'bytes' = b'',
             **kwargs: 'Any') -> 'Schema_Raw':
        """Make raw packet data.

        Args:
            packet: Raw packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet schema.

        """
        return Schema_Raw(
            packet=packet
        )

    @classmethod
    def index_member(cls) -> 'NoReturn':
        """Registry member of the protocol.

        Raises:
            UnsupportedCall: This protocol has no registry entry.

        """
        raise UnsupportedCall(f'{cls.__name__!r} object cannot be interpreted as an integer')

    ##########################################################################
    # Data models.
    ##########################################################################

    @overload
    def __post_init__(self, file: 'IO[bytes] | bytes', length: 'Optional[int]' = ..., **kwargs: 'Any') -> 'None': ...
    @overload
    def __post_init__(self, **kwargs: 'Any') -> 'None': ...  # pylint: disable=arguments-differ

    def __post_init__(self, file: 'Optional[IO[bytes] | bytes]' = None,
                      length: 'Optional[int]' = None, **kwargs: 'Any') -> 'None':
        """Post initialisation hook.

        When :mod:`pcapkit` meets a malformed packet, or a layer past a
        dissection limit, the message saying so is given as ``error``.

        Args:
            file: Source packet stream.
            length: Length of packet data.
            error: Message saying why the data is kept raw, if any, a
                :obj:`str` or :obj:`None`.
            alias: Original enumeration of the unknown protocol, a member or
                an :obj:`int` kept as given, or :obj:`None`.
            **kwargs: Arbitrary keyword arguments.

        See Also:
            For construction arguments, please refer to :meth:`make`.

        .. versionchanged:: 1.13.0

           :obj:`bytes` are kept to ``length``, as a stream holding them is,
           rather than whole (:issue:`4076`).

        """
        if file is None:
            _data = self.pack(**kwargs)
        else:
            _data = self._read_file(file, length)

        #: bytes: Raw packet data.
        self._data = _data
        #: io.BytesIO: Source packet stream.
        self._file = io.BytesIO(self._data)

        # NOTE: Declared, not left to ``prepare``, which reads a derived zero as the end
        # of the stream; an empty raw payload is a payload all the same (#1285).
        if length is None:
            length = len(self._data)

        #: pcapkit.protocols.misc.raw.data.Raw: Parsed packet data.
        self._info = self.unpack(length, **kwargs)

        if self._info.protocol is not None and hasattr(self._info.protocol, 'name'):
            alias = self._info.protocol.name
        else:
            alias = self.alias

        #: pcapkit.protocols.misc.no_payload.protocol.NoPayload: Next layer (no payload).
        self._next = NoPayload.from_fields()
        #: pcapkit.corekit.protochain.ProtoChain: Protocol chain from current layer.
        self._protos = ProtoChain(self.__class__, alias)

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_Raw') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        ``protocol`` is passed on, as given, as the ``alias`` :meth:`read` takes.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        .. versionchanged:: 1.7.0

           ``error`` and ``protocol`` are passed on, which :meth:`from_data`
           dropped (:issue:`2863`).

        """
        # NOTE: ``get``, as a hand-written dict may carry neither (#2863).
        return {
            'packet': data.packet,
            'error': data.get('error'),
            'alias': data.get('protocol'),
        }
