# -*- coding: utf-8 -*-
"""Base Protocol
===================

.. module:: pcapkit.protocols.application.application

:mod:`pcapkit.protocols.application.application` holds
:class:`~pcapkit.protocols.application.application.Application`, the base class
of the application layer protocols.

.. versionchanged:: 1.5.0

   :meth:`~pcapkit.protocols.application.application.Application._decode_next_layer`
   and
   :meth:`~pcapkit.protocols.application.application.Application._import_next_layer`
   accept the ``-1`` sentinel, which carries the rest of the packet undissected
   as the payload, where every call raised
   :exc:`~pcapkit.utilities.exceptions.UnsupportedCall` (:issue:`719`).

"""
from typing import TYPE_CHECKING, Generic, overload

from pcapkit.corekit.protochain import ProtoChain
from pcapkit.corekit.schema.short_read import keep_short_read, replay_short_read
from pcapkit.protocols.misc.no_payload.protocol import NoPayload
from pcapkit.protocols.protocol import _PT, _ST, Layer, ProtocolBase
from pcapkit.utilities.exceptions import IntError, UnsupportedCall

if TYPE_CHECKING:
    from typing import IO, Any, NoReturn, Optional, Self

__all__ = ['Application']


class Application(ProtocolBase[_PT, _ST], Generic[_PT, _ST]):  # pylint: disable=abstract-method
    """Abstract base class for application layer protocol family.

    An application layer protocol has no protocol layer above it, so
    :meth:`_decode_next_layer` and :meth:`_import_next_layer` refuse a protocol
    number. They accept only the ``-1`` sentinel, which resolves the rest of the
    packet to :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, or to
    :class:`~pcapkit.protocols.misc.no_payload.protocol.NoPayload` when nothing
    remains. A subclass may dissect the rest instead, as
    :class:`~pcapkit.protocols.application.tls.protocol.TLS`,
    :class:`~pcapkit.protocols.application.sslv2.protocol.SSLv2` and
    :class:`~pcapkit.protocols.application.dtls.protocol.DTLS` do for a further
    record and :class:`~pcapkit.protocols.application.httpv2.protocol.HTTPv2` for a
    further frame.

    """

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: Layer of protocol.
    __layer__ = Layer.APPLICATION

    ##########################################################################
    # Properties.
    ##########################################################################

    # protocol layer
    @property
    def layer(self) -> 'Layer':
        """Protocol layer.

        .. versionchanged:: 1.13.0

           A :class:`~pcapkit.protocols.protocol.Layer` member, which equals the
           :class:`str` it was (:issue:`4456`).

        """
        return self.__layer__

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def from_data(cls, data: '_PT | dict[str, Any]', /, **kwargs: 'Any') -> 'Self':
        """Create protocol instance from data.

        Args:
            data: Protocol data.
            **kwargs: Construction keywords, as for :meth:`Protocol.from_data
                <pcapkit.protocols.protocol.Protocol.from_data>`.

        Returns:
            Protocol instance, cut back to what was captured when the header
            it was parsed from was cut short (:issue:`1458`).

        """
        return replay_short_read(super().from_data(data, **kwargs), data)

    @classmethod
    def index_member(cls) -> 'NoReturn':
        """Registry member of the protocol.

        Raises:
            IntError: This protocol has no registry entry.

        """
        raise IntError(f'{cls.__name__!r} object cannot be interpreted as an integer')

    ##########################################################################
    # Data models.
    ##########################################################################

    @overload
    def __post_init__(self, file: 'IO[bytes] | bytes', length: 'Optional[int]' = ..., **kwargs: 'Any') -> 'None': ...
    @overload
    def __post_init__(self, **kwargs: 'Any') -> 'None': ...

    def __post_init__(self, file: 'Optional[IO[bytes] | bytes]' = None,
                      length: 'Optional[int]' = None, **kwargs: 'Any') -> 'None':
        """Post initialisation hook.

        Args:
            file: Source packet stream.
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        See Also:
            :meth:`self.make <pcapkit.protocols.protocol.Protocol.make>` for the
            construction arguments.

        """
        # call super post-init
        super().__post_init__(file, length, **kwargs)  # type: ignore[arg-type]

        # NOTE: A header the data ends inside keeps that in its ``info``, so
        # that :meth:`from_data` rebuilds only what was captured (#1458).
        keep_short_read(self, length)

        # ``read`` may already have set the payload and chain through
        # ``_decode_next_layer``; otherwise default to an empty payload
        if getattr(self, '_next', None) is None:
            #: pcapkit.protocols.misc.no_payload.protocol.NoPayload: Payload of current instance.
            self._next = NoPayload.from_fields()
            #: pcapkit.corekit.protochain.ProtoChain: Protocol chain of current instance.
            self._protos = ProtoChain(self.__class__, self.alias)

    ##########################################################################
    # Utilities.
    ##########################################################################

    def _decode_next_layer(self, dict_: '_PT', proto: 'Optional[int]' = None, length: 'Optional[int]' = None, *,
                           packet: 'Optional[dict[str, Any]]' = None) -> '_PT':
        r"""Decode next layer protocol.

        Arguments:
            dict\_: info buffer
            proto: next layer protocol index; only the ``-1`` sentinel
                (the rest, undissected) is accepted
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack <pcapkit.protocols.protocol.Protocol.unpack>`)

        Returns:
            Current protocol with the undissected remainder as payload.

        Raises:
            UnsupportedCall: If ``proto`` is anything but ``-1``, i.e. a real
                protocol dispatch, which this protocol doesn't support.

        """
        if proto != -1:
            raise UnsupportedCall(f"'{self.__class__.__name__}' object cannot dispatch protocol {proto!r}; "
                                  "only the undissected remainder (-1) is supported")
        return super()._decode_next_layer(dict_, -1, length, packet=packet)

    def _import_next_layer(self, proto: 'int', length: 'Optional[int]' = None, *,  # type: ignore[override]
                           packet: 'Optional[dict[str, Any]]' = None) -> 'ProtocolBase':
        """Import next layer extractor.

        Arguments:
            proto: next layer protocol index; only the ``-1`` sentinel
                (the rest, undissected) is accepted
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack <pcapkit.protocols.protocol.Protocol.unpack>`)

        Returns:
            Instance of :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, or of
            :class:`~pcapkit.protocols.misc.no_payload.protocol.NoPayload` when nothing remains.

        Raises:
            UnsupportedCall: If ``proto`` is anything but ``-1``, i.e. a real
                protocol dispatch, which this protocol doesn't support.

        """
        if proto != -1:
            raise UnsupportedCall(f"'{self.__class__.__name__}' object cannot dispatch protocol {proto!r}; "
                                  "only the undissected remainder (-1) is supported")
        return super()._import_next_layer(-1, length, packet=packet)  # type: ignore[call-arg,misc]
