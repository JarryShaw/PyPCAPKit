# -*- coding: utf-8 -*-
"""Base Class
================

.. module:: pcapkit.foundation.reassembly.reassembly

:mod:`pcapkit.foundation.reassembly.reassembly` contains
:class:`~pcapkit.foundation.reassembly.reassembly.Reassembly`,
which is an abstract base class for all reassembly classes,
based on algorithms described in :rfc:`791` and :rfc:`815`,
that implement datagram reassembly of IP packets, TCP segments, DTLS
handshake messages, SCTP user messages and TLS records, and
:class:`~pcapkit.foundation.reassembly.reassembly.ReassemblyName`, naming them.

"""
import abc
import math
from typing import TYPE_CHECKING, Generic, Type, TypeVar, cast

from pcapkit.corekit.registry import RegistryName
from pcapkit.foundation.reassembly.mimic import MIMIC_RULES
from pcapkit.protocols.misc.raw.protocol import Raw
from pcapkit.protocols.protocol import ProtocolBase
from pcapkit.utilities.callbacks import run_callbacks
from pcapkit.utilities.conformance import Verdict, engine_verdict
from pcapkit.utilities.exceptions import FieldValueError, UnsupportedCall
from pcapkit.utilities.logging import get_logger
from pcapkit.utilities.pickle import ReduceAsProtocol2

# NB: declared above the ``TYPE_CHECKING`` block, not below it, so that
# ``CallbackFn`` can name ``_DT`` outright. As a quoted forward reference it would
# resolve only from this module's namespace, and every module that spells
# ``CallbackFn`` in an annotation -- ``pcapkit.foundation.registry.foundation``
# does -- has to evaluate the alias in its own.
# packet
_PT = TypeVar('_PT', bound='Info')
# datagram
_DT = TypeVar('_DT', bound='Info')
# buffer ID
_IT = TypeVar('_IT', bound='tuple')
# buffer
_BT = TypeVar('_BT', bound='Info')

if TYPE_CHECKING:
    from typing import Any, Callable, List, Optional, Self, Type

    from pcapkit.corekit.infoclass import Info
    from pcapkit.corekit.module import ModuleDescriptor

    CallbackFn = Callable[[List[_DT]], None]

__all__ = ['Reassembly', 'ReassemblyName']

#: logging.Logger: Module-level logger, a child of the package-wide
#: :data:`pcapkit.utilities.logging.logger`.
logger = get_logger(__name__)


class ReassemblyName(RegistryName):
    """A reassembler's name, as :attr:`Extractor.__reassembly__
    <pcapkit.foundation.extraction.Extractor.__reassembly__>` keys it, lower-cased.

    A member is that :class:`str`, as :attr:`IPV4` is ``'ipv4'``, and a :class:`str` given
    where a member is taken is read as the member it names in any case, as a reassembler
    is looked up; one no member names stays a :class:`str`. Registering a reassembler
    under a new name adds a member for it (:issue:`4464`).

    .. versionadded:: 1.13.0

    """

    #: IPv4, by :class:`~pcapkit.foundation.reassembly.ipv4.reassembly.IPv4`.
    IPV4 = 'ipv4'
    #: IPv6, by :class:`~pcapkit.foundation.reassembly.ipv6.reassembly.IPv6`.
    IPV6 = 'ipv6'
    #: TCP, by :class:`~pcapkit.foundation.reassembly.tcp.reassembly.TCP`.
    TCP = 'tcp'
    #: DTLS, by :class:`~pcapkit.foundation.reassembly.dtls.reassembly.DTLS`.
    DTLS = 'dtls'
    #: SCTP, by :class:`~pcapkit.foundation.reassembly.sctp.reassembly.SCTP`.
    SCTP = 'sctp'
    #: TLS, by :class:`~pcapkit.foundation.reassembly.tls.reassembly.TLS`.
    TLS = 'tls'
    #: UDP FRAG, by :class:`~pcapkit.foundation.reassembly.udp.reassembly.UDP`.
    UDP = 'udp'

    @classmethod
    def _fold(cls, name: 'str') -> 'str':
        """``name`` lower-cased, as the registry is keyed."""
        return name.lower()


class ReassemblyMeta(abc.ABCMeta):
    """Meta class to add dynamic support to :class:`Reassembly`.

    It provides :attr:`Reassembly.name`, :attr:`Reassembly.protocol` and
    :attr:`Reassembly.registry` as class properties, the first two read from
    ``__protocol_name__`` and ``__protocol_type__`` where a subclass sets them.

    """
    if TYPE_CHECKING:
        #: Protocol name of current reassembly object.
        __protocol_name__: 'str'
        #: Protocol of current reassembly object.
        __protocol_type__: 'Type[ProtocolBase]'

    @property
    def name(cls) -> 'str':
        """Protocol name of current reassembly object."""
        if hasattr(cls, '__protocol_name__'):
            return cls.__protocol_name__
        return cls.__name__

    @property
    def protocol(cls) -> 'Type[ProtocolBase]':
        """Protocol of current reassembly object."""
        if hasattr(cls, '__protocol_type__'):
            return cls.__protocol_type__
        return ProtocolBase.get_protocol(cls.name, Raw)

    @property
    def registry(cls) -> 'dict[ReassemblyName | str, ModuleDescriptor[ReassemblyBase] | Type[ReassemblyBase]]':
        """Mapping of protocol names to reassembly classes.

        Note:
            Unlike :attr:`EnumSchema.registry
            <pcapkit.protocols.schema.EnumSchema.registry>`, this is not
            a per-class mapping: every reassembly registration lands in the
            single :attr:`Extractor.__reassembly__
            <pcapkit.foundation.extraction.Extractor.__reassembly__>` table, so
            reading it through any subclass returns that same object. The
            property exists so ``MyReassembly.registry`` is spelled the same way
            here as it is for schemas.

            Note also that :class:`EnumSchema` carries *two* ``registry``
            properties, one on its metaclass and one on the class body, so it
            answers on an instance as well. This one is on the metaclass only,
            so it is available as a class attribute and **not** on an instance.

        """
        from pcapkit.foundation.extraction import \
            Extractor  # pylint: disable=import-outside-toplevel

        return Extractor.__reassembly__


class ReassemblyBase(ReduceAsProtocol2, Generic[_PT, _DT, _IT, _BT], metaclass=ReassemblyMeta):
    """Base class for reassembly procedure.

    Args:
        strict: if :data:`True`, report a datagram that is not completely
            reassembled as the tuple of its received runs; otherwise as one
            contiguous payload, its holes zero-filled -- or, for IP while the
            total length is unknown and for SCTP, only the prefix up to the
            first hole; for TLS, a record's fragment, zero-filled to the length
            its header declares
        store: if store reassembled datagram in memory, i.e.,
            :attr:`self._dtgram
            <pcapkit.foundation.reassembly.reassembly.Reassembly._dtgram>`
            (if not, datagram will be discarded after callback)
        timeout: reassembly timeout in seconds, measured on the
            *capture's* clock; :data:`None` selects the protocol's own
            :attr:`__timeout__
            <pcapkit.foundation.reassembly.reassembly.Reassembly.__timeout__>`
            default, or :data:`math.inf` with
            :data:`~pcapkit.utilities.config.MIMIC` at ``'wireshark'`` or
            ``'scapy'``

    Note:
        This class is for internal use only. For customisation, please use
        :class:`Reassembly` instead.

    """
    if TYPE_CHECKING:
        #: Protocol name of current reassembly object.
        __protocol_name__: 'str'
        #: Protocol of current reassembly object.
        __protocol_type__: 'Type[ProtocolBase]'

        #: List of callback functions upon reassembled datagram.
        __callback_fn__: 'list[CallbackFn]'

    _flag_s: 'bool'
    _flag_d: 'bool'
    _flag_n: 'bool'
    _flag_c: 'bool'
    _timeout: 'float'

    # Internal data storage for cached properties.
    __cached__: 'dict[str, Any]'

    ##########################################################################
    # Defaults.
    ##########################################################################

    #: float: Default reassembly timeout, in seconds, for this protocol --
    #: overridden per protocol, e.g.
    #: :attr:`IPv6.__timeout__ <pcapkit.foundation.reassembly.ipv6.reassembly.IPv6.__timeout__>`.
    #: :data:`math.inf` means "never expire", which is the base default because
    #: nothing here knows what a protocol's specification asks for.
    __timeout__: 'float' = math.inf

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def timeout(self) -> 'float':
        """Reassembly timeout, in seconds, of the current reassembly object.

        A buffer whose first-arriving fragment is older than this many seconds
        **on the capture's own clock** is abandoned rather than held for the life
        of the object -- see :meth:`expire`. :data:`math.inf` disables expiry.

        """
        return self._timeout

    @property
    def name(self) -> 'str':
        """Protocol name of current reassembly object.

        Note:
            The same value is also available as a class attribute,
            from the property of the same name on :class:`ReassemblyMeta`.

        """
        if hasattr(self, '__protocol_name__'):
            return self.__protocol_name__
        return type(self).name  # type: ignore[return-value]

    @property
    def protocol(self) -> 'Type[ProtocolBase]':
        """Protocol of current reassembly object.

        Note:
            The same value is also available as a class attribute,
            from the property of the same name on :class:`ReassemblyMeta`.

        """
        if hasattr(self, '__protocol_type__'):
            return self.__protocol_type__
        return type(self).protocol  # type: ignore[return-value]

    # total number of reassembled packets
    @property
    def count(self) -> 'int':
        """Total number of reassembled packets.

        Read from a callback, it counts the stored datagrams only, as
        :attr:`datagram` reports them there.

        """
        # NOTE: a callback's read bypasses the cache, as its ``datagram`` lacks the outstanding
        # buffers (#2867).
        if self._flag_c:
            return len(self.datagram)

        if self._flag_n:
            self.__cached__.clear()
            self._flag_n = False

        if (cached := self.__cached__.get('count')) is not None:
            return cached

        ret = len(self.datagram)
        self.__cached__['count'] = ret
        return ret

    # reassembled datagram
    @property
    def datagram(self) -> 'tuple[_DT, ...]':
        """Reassembled datagram.

        Read from a callback, it holds the stored datagrams only, without
        submitting the outstanding buffers; see :meth:`fetch`.

        Raises:
            UnsupportedCall: If :attr:`self._flag_d <_flag_d>` is
                set to :data:`False`.

        """
        if not self._flag_d:
            raise UnsupportedCall(f'{self.__class__.__name__}(store=False) has no attribute "datagram"')

        if self._buffer:
            return self.fetch()
        return tuple(self._dtgram)

    ##########################################################################
    # Methods.
    ##########################################################################

    # reassembly procedure
    @abc.abstractmethod
    def reassembly(self, info: '_PT') -> 'None':
        """Reassembly procedure.

        Arguments:
            info: :term:`info` record of packets to be reassembled

        """
        # clear cache
        self._flag_n = False
        self.__cached__['count'] = None
        self.__cached__['fetch'] = None

    # submit reassembled payload
    @abc.abstractmethod
    def submit(self, buf: '_BT', **kwargs: 'Any') -> 'list[_DT]':
        """Submit reassembled payload.

        Arguments:
            buf: buffer dict of reassembled packets
            **kwargs: arbitrary keyword arguments; implementations accept
                ``expired``, set when the buffer is being submitted because
                :meth:`expire` abandoned it rather than because it completed or
                the capture ended, and ``store``, set when the buffer has left
                :attr:`_buffer` for good, which they pass on to :meth:`_notify`

        .. versionchanged:: 1.7.0

           A custom ``submit`` must accept ``store`` and pass it on to
           :meth:`_notify`, which stores the datagrams before the callbacks
           run; :meth:`_release` stores what one dropping ``store`` returns,
           after its callbacks. :meth:`expire` stores what it returns, so a
           caller must not also extend :attr:`_dtgram` with it (:issue:`2856`).
           The ``timeout`` flag is renamed ``expired``, with no alias, as
           ``timeout`` is a number of seconds everywhere else (:issue:`2839`).

        """

    # abandon timed-out buffers
    def expire(self, timestamp: 'float') -> 'list[_DT]':
        """Abandon every buffer whose reassembly timeout has elapsed.

        Arguments:
            timestamp: Current time on the capture's clock, in seconds since the
                Unix epoch -- i.e. the capture timestamp of the packet just
                handed to :meth:`reassembly`.

        Returns:
            Datagrams of the buffers abandoned, reported with
            :attr:`Completion.TIMEOUT <pcapkit.foundation.reassembly.data.Completion.TIMEOUT>`
            and already stored in :attr:`datagram`, through :meth:`_release`.
            Empty when nothing expired, which is the overwhelmingly common case.

        A buffer expires when more than :attr:`timeout` seconds separate
        ``timestamp`` from the capture timestamp of its **first-arriving**
        fragment, which is the deadline :rfc:`8200#section-4.5` states ("within
        60 seconds of the reception of the first-arriving fragment") and which
        :rfc:`815` suggests implementing by reading "the clock when each first
        fragment arrives". A later fragment therefore does not extend the
        deadline.

        Note:
            The clock is the capture's timestamps, the only evidence an offline
            parser has that time has moved on. Fed by hand, a reassembly object
            sees only the packets handed to it, so a buffer followed by none is
            reported as
            :attr:`Completion.PARTIAL <pcapkit.foundation.reassembly.data.Completion.PARTIAL>`
            at the end of the capture. The
            :class:`~pcapkit.foundation.extraction.Extractor` calls
            :meth:`advance` with every frame's timestamp, so there a buffer
            expires once any later frame passes its deadline.

        .. versionchanged:: 1.7.0

           The :class:`~pcapkit.foundation.extraction.Extractor` advances the
           clock on every frame, where it advanced only on the packets a
           reassembly object was fed (:issue:`2814`). It stores what it returns,
           where its caller stored it after the callbacks, so a callback that
           raises cannot lose a datagram and a caller must not store one again
           (:issue:`2856`).

        """
        if math.isinf(self._timeout) or not self._buffer:
            return []

        # NOTE: compared against the buffer's own origin, not a per-packet countdown, so a
        # replay depends only on the capture's timestamps and stays deterministic.
        deadline = timestamp - self._timeout
        expired = [
            bufid for (bufid, buffer) in self._buffer.items()
            if cast('Any', buffer).timestamp < deadline
        ]

        ret = []  # type: list[_DT]
        for bufid in expired:
            buffer = self._buffer.pop(bufid)

            # NOTE: :rfc:`8200#section-4.5` and :rfc:`1122#section-3.3.2` owe an ICMP Time Exceeded
            # once the offset-zero fragment arrived; offline, it is reported instead.
            owed_icmp = bool(getattr(buffer, 'header', None) or getattr(buffer, 'hdr', None))
            logger.debug('%s: abandoning buffer %s after %.6fs > %.6fs timeout '
                         '(ICMP Time Exceeded owed: %s)', self.name, bufid,
                         timestamp - cast('Any', buffer).timestamp, self._timeout, owed_icmp)

            ret.extend(self._release(buffer, bufid=bufid, expired=True))
        return ret

    # advance the capture clock
    def advance(self, timestamp: 'float') -> 'None':
        """Advance the capture clock, keeping what it times out.

        Arguments:
            timestamp: Capture timestamp of the current frame, in seconds since
                the Unix epoch.

        The datagrams :meth:`expire` abandons at ``timestamp`` join
        :attr:`datagram`. The :class:`~pcapkit.foundation.extraction.Extractor`
        calls this with every frame's timestamp, before the frame is fed, so the
        clock does not wait on this protocol's own traffic.

        .. versionadded:: 1.7.0

        """
        held = len(self._buffer)
        try:
            self.expire(timestamp)
        finally:
            # NOTE: in a ``finally``: a buffer that left was stored before its callbacks ran, so the
            # caches are stale even when one of them raised (#2856).
            if len(self._buffer) < held:
                self.__cached__.clear()

    # fetch datagram
    def fetch(self) -> 'tuple[_DT, ...]':
        """Fetch datagram.

        Returns:
            Tuple of reassembled datagrams.

        Fetch reassembled datagrams from
        :attr:`self._dtgram <pcapkit.foundation.reassembly.reassembly.Reassembly._dtgram>`
        and returns a *tuple* of such datagrams.

        If no cache found, the method will call
        :meth:`self.submit <pcapkit.foundation.reassembly.reassembly.Reassembly.submit>`
        to *forcedly* obtain newly reassembled payload. Otherwise, the
        already calculated
        :attr:`self._dtgram <pcapkit.foundation.reassembly.reassembly.Reassembly._dtgram>`
        will be returned.

        Called from a callback, it returns what :attr:`_dtgram` holds and
        submits nothing, since a submission would run the callbacks again.

        .. versionchanged:: 1.7.0

           A callback reading :attr:`datagram` while a buffer is outstanding
           gets the stored datagrams, where it recursed until
           :exc:`RecursionError` (:issue:`2867`).

        """
        # NOTE: ahead of the caches, which are stale while ``expire`` runs its callbacks (#2867).
        if self._flag_c:
            return tuple(self._dtgram)

        if self._flag_n:
            self.__cached__.clear()
            self._flag_n = False

        if (cached := self.__cached__.get('fetch')) is not None:
            return cached

        logger.debug('%s: flushing %d outstanding buffer(s)', self.name, len(self._buffer))

        temp_dtgram = []  # type: list[_DT]
        for (bufid, buffer) in self._buffer.items():
            temp_dtgram.extend(
                self.submit(buffer, bufid=bufid)
            )
        temp_dtgram.extend(self._dtgram)
        ret = tuple(temp_dtgram)

        logger.debug('%s: fetched %d datagram(s)', self.name, len(ret))

        self.__cached__['fetch'] = ret
        return ret

    # return datagram index
    def index(self, pkt_num: 'int') -> 'Optional[int]':
        """Return datagram index.

        Arguments:
            pkt_num: index of packet

        Returns:
            Reassembled datagram index which was from No. ``pkt_num`` packet;
            if not found, returns :obj:`None`.

        """
        for counter, datagram in enumerate(self.datagram):
            if pkt_num in datagram.index:  # type: ignore[attr-defined]
                return counter
        return None

    # run automatically
    def run(self, packets: 'list[_PT]') -> 'None':
        """Run automatically.

        Arguments:
            packets: list of packet dicts to be reassembled

        """
        logger.debug('%s: reassembling %d packet(s)', self.name, len(packets))
        for packet in packets:
            self.reassembly(packet)

    # register callback function
    @classmethod
    def register_callback(cls, callback: 'CallbackFn', *, index: 'Optional[int]' = None) -> 'None':
        """Register callback function.

        Arguments:
            callback: callback function, which will be called
                when reassembled datagram is obtained, with the
                list of reassembled datagrams as its only argument
            index: index to be inserted in the callback list; by
                default, the callback will be appended to the end
                of the list

        Every callback runs on each submission. One raising an
        :exc:`Exception` does not stop the rest, and the first such error
        propagates once they have run.

        .. versionchanged:: 1.7.0

           Renamed from ``register``, with no alias, to match
           :meth:`TraceFlow.register_callback
           <pcapkit.foundation.traceflow.traceflow.TraceFlow.register_callback>`
           (:issue:`2839`). A callback that raises no longer stops the ones after
           it (:issue:`2881`).

        """
        if index is not None:
            cls.__callback_fn__.insert(index, callback)
        else:
            cls.__callback_fn__.append(callback)

    ##########################################################################
    # Data models.
    ##########################################################################

    def __new__(cls, *args: 'Any', **kwargs: 'Any') -> 'Self':  # pylint: disable=unused-argument
        self = super().__new__(cls)

        # NOTE: Assign this attribute after ``__new__`` to avoid shared memory
        # reference between instances.
        self.__cached__ = {}

        return self

    def __init__(self, *, strict: 'bool' = True, store: 'bool' = True,
                 timeout: 'Optional[float]' = None) -> 'None':
        """Initialise packet reassembly.

        Args:
            strict: if :data:`True`, report a datagram that is not completely
                reassembled as the tuple of its received runs; otherwise as one
                contiguous payload, its holes zero-filled -- or, for IP while the
                total length is unknown and for SCTP, only the prefix up to the
                first hole; for TLS, a record's fragment, zero-filled to the
                length its header declares
            store: if store reassembled datagram in memory, i.e.,
                :attr:`self._dtgram <_dtgram>` (if not, datagram
                will be discarded after callback)
            timeout: reassembly timeout in seconds, measured on the capture's
                own clock rather than the host's; :data:`None` selects this
                protocol's :attr:`__timeout__` default, or :data:`math.inf`
                with :data:`~pcapkit.utilities.config.MIMIC` at
                ``'wireshark'`` or ``'scapy'``, and
                :data:`math.inf` disables expiry entirely

        Raises:
            FieldValueError: If ``timeout`` is negative.

        """
        #: bool: Strict mode flag. If set to :data:`True`, a datagram
        #: not completely reassembled is reported as the tuple of its
        #: received runs; otherwise, as one contiguous payload, its
        #: holes zero-filled -- or, for IP while the total length is
        #: unknown and for SCTP, only the prefix up to the first hole; for
        #: TLS, a record's fragment, zero-filled to the length its header
        #: declares.
        self._flag_s = strict
        #: bool: Store mode flag. If set to :data:`True`, all
        #: reassembled datagram will be stored in memory, i.e.,
        #: :attr:`self._dtgram <_dtgram>`; otherwise, datagram
        #: will be discarded after callback.
        self._flag_d = store
        #: bool: New datagram flag. If set to :data:`True`, the
        #: :attr:`self._dtgram <_dtgram>` will be repopulated.
        self._flag_n = False
        #: bool: Callback flag. Set while the callbacks run, so a callback
        #: reading :attr:`datagram` gets :attr:`self._dtgram <_dtgram>`
        #: rather than a submission that would run them again.
        self._flag_c = False

        if timeout is None:
            timeout = math.inf if engine_verdict(MIMIC_RULES.expiry) == Verdict.NEVER else self.__timeout__
        elif timeout < 0:
            raise FieldValueError(f'{type(self).__name__}: reassembly timeout must not be '
                                  f'negative, got {timeout!r}')
        #: float: Reassembly timeout in seconds, on the capture's clock.
        #: :data:`math.inf` disables expiry.
        self._timeout = float(timeout)
        #: dict[str, Any]: Keyword arguments a reassembled payload's parse takes:
        #: the stops and context the engine parses its frames with, as
        #: :meth:`EngineBase._setup_reassembly
        #: <pcapkit.foundation.engines.engine.EngineBase._setup_reassembly>`
        #: hands them over (:issue:`2933`).
        self._parse_keywords = {}  # type: dict[str, Any]

        #: dict[_IT, _BT]: Dict buffer field. This field is used to
        #: store reassembled packets in the form of ``{bufid: buffer}``.
        self._buffer = {}  # type: dict[_IT, _BT]
        #: list[_DT]: List reassembled datagram. This list is used
        #: to store reassembled datagrams.
        self._dtgram = []  # type: list[_DT]

        logger.debug('%s reassembly initialised (strict=%s, store=%s, timeout=%s)',
                     self.name, strict, store, self._timeout)

    def __call__(self, packet: '_PT') -> 'None':
        """Call packet reassembly.

        Arguments:
            packet: packet dict to be reassembled
                (detailed format described in corresponding protocol)

        """
        self._flag_n = True
        self.reassembly(packet)

    def __init_subclass__(cls) -> 'None':
        """Initialise subclass.

        This method is to be used for generating necessary attributes
        for the :class:`Reassembly` class. It can be useful to reduce
        unnecessary registry calls and simplify the customisation process.

        """
        cls.__callback_fn__ = []

    ##########################################################################
    # Utilities.
    ##########################################################################

    # submit a buffer that has left the buffers for good
    def _release(self, buf: '_BT', **kwargs: 'Any') -> 'list[_DT]':
        """Submit a buffer that has left :attr:`_buffer` for good, storing its
        datagrams exactly once.

        Arguments:
            buf: buffer to submit
            **kwargs: keyword arguments for :meth:`submit`, which is also
                passed ``store``

        Returns:
            The datagrams :meth:`submit` returned, now in :attr:`_dtgram`.

        A :meth:`submit` that passes ``store`` on to :meth:`_notify` has stored
        them before its callbacks ran. One that drops ``store`` stored none,
        so they are stored here, after its callbacks.

        .. versionadded:: 1.7.0

        """
        size = len(self._dtgram)
        datagrams = self.submit(buf, store=True, **kwargs)
        # NOTE: compared by identity, so only the very datagrams ``submit`` returned count as
        # stored, even when a callback appended after them.
        stored = self._dtgram[size:size + len(datagrams)]
        if len(stored) < len(datagrams) or any(kept is not datagram
                                                for (kept, datagram) in zip(stored, datagrams)):
            self._dtgram.extend(datagrams)
        return datagrams

    # run the callbacks on submitted datagrams
    def _notify(self, datagrams: 'list[_DT]', *, store: 'bool' = False) -> 'list[_DT]':
        """Run each callback on the datagrams :meth:`submit` built.

        Arguments:
            datagrams: datagrams to report
            store: whether their buffer has left :attr:`_buffer` for good, so
                they join :attr:`_dtgram` before the callbacks run, and one
                that raises cannot lose them

        Returns:
            ``datagrams``, for :meth:`submit` to return.

        Every callback runs, through
        :func:`~pcapkit.utilities.callbacks.run_callbacks`: the first
        :exc:`Exception` one raises propagates once the last has run. While they
        run, :meth:`fetch` returns what :attr:`_dtgram` holds, so a callback
        reading :attr:`datagram` does not run them again.

        .. versionadded:: 1.7.0

        """
        # NOTE: stored before the callbacks run, so one that raises cannot lose them (#2856).
        if store:
            self._dtgram.extend(datagrams)

        # NOTE: restored rather than cleared, as a callback feeding a packet nests a run (#2867).
        held, self._flag_c = self._flag_c, True
        try:
            run_callbacks(self.__callback_fn__, datagrams, logger=logger, subject=f'{self.name} reassembly')
        finally:
            self._flag_c = held
        return datagrams


class Reassembly(ReassemblyBase[_PT, _DT, _IT, _BT], Generic[_PT, _DT, _IT, _BT]):
    """Base reassembly class.

    Example:

        Registration is opt-in. Pass keyword argument ``protocol`` at class
        definition to register the reassembly under that protocol name:

        .. code-block:: python

           class MyProtocol(Reassembly, protocol='my_protocol'):
               ...

        Omit it and the subclass is *not* registered, which is how a class
        that is not meant to be selectable by name declines:

        .. code-block:: python

           class MyMixin(Reassembly):  # not registered
               ...

        Such a class can still be registered later, on demand:

        .. code-block:: python

           Extractor.register_reassembly('my_mixin', MyMixin)

        An engine feeds a registered reassembly through the
        :mod:`pcapkit.toolkit` adapter it holds for that name, and an
        :class:`~pcapkit.foundation.extraction.Extractor` enables it by name:

        .. code-block:: python

           PCAP.register_reassembly('my_protocol', my_adapter)
           Extractor('in.pcap', reassembly=['my_protocol'])

    Arguments:
        strict: if :data:`True`, report a datagram that is not completely
            reassembled as the tuple of its received runs; otherwise as one
            contiguous payload, its holes zero-filled -- or, for IP while the
            total length is unknown and for SCTP, only the prefix up to the
            first hole; for TLS, a record's fragment, zero-filled to the length
            its header declares
        store: if store reassembled datagram in memory, i.e.,
            :attr:`self._dtgram <_dtgram>` (if not, datagram
            will be discarded after callback)
        timeout: reassembly timeout in seconds, on the capture's own clock;
            :data:`None` selects the protocol's :attr:`__timeout__` default

    .. versionchanged:: 1.3.0

       :attr:`name` and :attr:`protocol` are read from ``__protocol_name__``
       and ``__protocol_type__``, where they were abstract properties each
       reassembly implemented, and the built-in names are short: ``'IPv4'``
       rather than ``'Internet Protocol version 4'``. A subclass registers
       itself with :class:`~pcapkit.foundation.extraction.Extractor` at class
       definition.

    .. versionchanged:: 1.5.0

       Registration is opt-in, under the ``protocol`` class keyword; 1.4.x
       registered every subclass, under its :attr:`name` when the keyword was
       omitted (:issue:`514`). The ``timeout`` argument is added: a buffer
       older than it on the capture's clock is abandoned.

    """

    def __init_subclass__(cls, /, protocol: 'Optional[str]' = None, *args: 'Any', **kwargs: 'Any') -> 'None':
        """Initialise subclass.

        This method is to be used for registering the reassembly class to
        :class:`~pcapkit.foundation.extraction.Extractor` class.

        Args:
            protocol: Protocol name to register the subclass under, lowercased.
                :data:`None` (the default) skips registration entirely.
            *args: Arbitrary positional arguments.
            **kwargs: Arbitrary keyword arguments.

        Raises:
            UnsupportedCall: If any unrecognised class keyword is given.

        Registration is **opt-in**: the subclass is registered if and only if
        ``protocol`` is given. This is what lets a subclass decline registration
        rather than having to inherit :class:`ReassemblyBase` to avoid it, and it
        matches :meth:`EnumSchema.__init_subclass__
        <pcapkit.protocols.schema.EnumSchema.__init_subclass__>`, which
        guards on its own ``code`` keyword the same way.

        Note:
            :attr:`__protocol_name__` is *not* an opt-in. It supplies the
            :attr:`name <pcapkit.foundation.reassembly.reassembly.Reassembly.name>`
            the reassembly reports, which it does whether or not the class is
            registered; only the keyword decides registration.

        See Also:
            For more details, please refer to
            :meth:`pcapkit.foundation.extraction.Extractor.register_reassembly`.

        """
        # NOTE: ``engine=`` or ``name=`` here is the expected mistake, and left in ``**kwargs``
        # it would silently skip registration; see ``Engine.__init_subclass__``.
        if args or kwargs:
            unexpected = ', '.join([*map(repr, args), *sorted(kwargs)])
            raise UnsupportedCall(f'{cls.__name__}: unexpected class keyword(s): {unexpected}')

        if protocol is not None:
            from pcapkit.foundation.extraction import \
                Extractor  # pylint: disable=import-outside-toplevel

            Extractor.register_reassembly(protocol.lower(), cls)

        return super().__init_subclass__()
