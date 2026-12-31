# -*- coding: utf-8 -*-
"""DTLS - Datagram Transport Layer Security
==============================================

.. module:: pcapkit.protocols.application.dtls.protocol

:mod:`pcapkit.protocols.application.dtls.protocol` holds
:class:`~pcapkit.protocols.application.dtls.protocol.DTLS`, the extractor for the
DTLS record-layer family -- DTLS 1.0 (:rfc:`4347`), DTLS
1.2 (:rfc:`6347`) and its connection-ID records (:rfc:`9146`), and DTLS 1.3's
legacy-format and unified-header records (:rfc:`9147`) -- and
:class:`~pcapkit.protocols.application.dtls.protocol.DTLSContext`, which holds the
connection IDs those records carry.
:attr:`UDP.__proto__ <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>`
binds it at port 5684, and
:attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
at the over-DTLS PPIDs (:rfc:`6083`). As with :class:`~pcapkit.protocols.application.tls.protocol.TLS`,
:meth:`~DTLS.read` sets :attr:`~DTLS.alias` from the record's legacy version,
or to ``DTLS 1.3`` for a unified-header record.

Connection IDs
--------------

A ``tls12_cid`` record carries a connection ID between its sequence number
and its length (:rfc:`9146#section-4`), and a DTLS 1.3 unified header with
its ``C`` bit set carries one between its first octet and its sequence number
(:rfc:`9147#section-4`). Either way the ID's length is negotiated rather than
carried. :class:`DTLSContext` resolves it for both, in this order:

* a connection ID that a ``ClientHello`` or ``ServerHello``
  ``connection_id`` extension negotiated earlier in the capture, each peer
  naming the one it receives (:rfc:`9146#section-3`,
  :rfc:`9147#section-9.1`), and that the record's ID begins with;
* the ``cid_length`` the caller gives :class:`DTLSContext`.

Without either the record stays :class:`~pcapkit.protocols.misc.raw.protocol.Raw`.
A dissected one reports its connection ID alongside its other header fields,
and keeps its encrypted content as octets. The context reaches DTLS through
:mod:`pcapkit.corekit.context`:

.. code-block:: python

   import pcapkit
   from pcapkit.protocols.application.dtls.protocol import DTLSContext

   extraction = pcapkit.extract('dtls.pcap', context=DTLSContext(cid_length=8))

The connection IDs a :class:`DTLSContext` learns belong to that instance. A
new instance starts with none, and one the caller reuses keeps what it has
learned. An extraction given none gets its own in its own registry, so it
carries what its handshakes negotiate across its capture and no further.
A registry passed as ``context`` to several parses carries its instance
across them.

A rebuild parses each layer's octets again, so ``from_data`` takes the same
``context``. Without it the octets still rebuild exactly, and
``DTLS.from_data`` keeps its chain, but a record with a connection ID under a
rebuilt UDP layer reads as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`.

Records in One Datagram
-----------------------

A whole record after the first in a UDP datagram is dissected as a further
:class:`DTLS` layer, the previous record's payload (:rfc:`6347#section-4.1.1`,
:rfc:`9147#section-4.3`, :issue:`2535`): a ``ChangeCipherSpec`` followed by an
``Alert`` reads ``UDP:DTLS 1.2:DTLS 1.2``. A unified-header record is delimited
by its length; one without a length runs to the end of the datagram, so it is
the last (:rfc:`9147#section-4`). The exceptions:

* A whole record that fails to decode becomes
  :class:`~pcapkit.protocols.misc.raw.protocol.Raw` together with everything after it.
* Octets that open no whole record stay raw, with no error: an unsupported
  content type, a legacy version outside ``0xFExx``, a header cut short, a
  length past the end of the datagram or past the RFCs' bound (``2 ** 14 +
  2048``, or 16 to ``2 ** 14 + 256`` for a unified header), or a connection ID
  whose length is not known, which leaves the record's end unknown.
* A parse told to stop at DTLS (``protocol='DTLS'`` or ``layer='Application'``)
  keeps the rest of the datagram raw.
* Each record is a layer, so :data:`~pcapkit.utilities.config.FRAME_LAYER_LIMIT`
  bounds how many are dissected.

An SCTP user message carries exactly one record (:rfc:`6083#section-4.1`), so
octets after the record opening one, a further record or not, warn once and are
read on as in a datagram (:issue:`3581`); a construction of DTLS knows no
carrier, so builds them. A record knows its carrier by the code it was
dispatched on, a
:class:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier`
member from SCTP and a port from UDP.

A record read as DTLS that breaks a format or value rule warns and is read on,
and a construction refuses it, as for
:class:`~pcapkit.protocols.application.tls.protocol.TLS` (:issue:`3234`): those
rules, with ``2 ** 14 + 256`` in a DTLS 1.3 record, and a unified header's
ciphertext of under 16 or over ``2 ** 14 + 256`` octets (:rfc:`9147#section-4`,
:rfc:`9147#section-4.2.3`).

Known Limitations
-----------------

**A handshake message split across DTLS records is not decoded here**
(:rfc:`6347#section-4.2.3`, :issue:`2440`). Each fragment's body stays raw
octets, flagged
:attr:`~pcapkit.protocols.application.dtls.data.DTLSHandshake.is_fragmented`.
``Extractor(fin, reassembly=['dtls'])`` reassembles the message
(:class:`~pcapkit.foundation.reassembly.dtls.reassembly.DTLS`), and
:func:`~pcapkit.foundation.analysis.dtls.dtls_handshake` decodes it with
:meth:`DTLS.analyze_handshake`, which reads it with :meth:`DTLS.read_handshake`.
Only the first record of each datagram is reassembled.

**A connection ID or cipher suite negotiated in a fragmented hello is not
learned**: the message is not decoded here, so neither its ``connection_id``
extension nor its ``cipher_suite`` is read, and a reassembled message is read
with no :class:`~pcapkit.protocols.application.ssl.protocol.TLSContext`.

**A connection ID a DTLS 1.3** ``NewConnectionId`` **issues is not learned**
(:rfc:`9147#section-9`, :issue:`2625`): the message is encrypted, so only the
caller can give it to :class:`DTLSContext`.

**A unified-header record carries only the low two bits of the epoch**, and
its sequence number is header-protected, so the values it reports are the
ones on the wire.

.. versionadded:: 1.6.0

.. versionchanged:: 1.10.0

   A record read as DTLS that breaks a format or value rule warns and is read
   on, and a construction refuses it; one past its length bound, or a unified
   header's ciphertext under 16 octets, was refused, and the others were read
   silently (:issue:`3272`).

.. versionchanged:: 1.11.0

   The handshake messages after the hellos and ``EncryptedExtensions``, a
   ``heartbeat`` record and an ``ack`` record decode; they were kept as
   octets (:issue:`2969`).

   Octets after the record opening an SCTP user message warn; they were
   read silently (:issue:`3581`).

.. versionchanged:: 1.12.0

   A ``ServerKeyExchange`` and a ``ClientKeyExchange`` decode by the cipher
   suite a ``ServerHello`` before them in their record selects (:issue:`3653`),
   or else a :class:`~pcapkit.protocols.application.ssl.protocol.TLSContext`
   holds (:issue:`3679`); they were kept as octets.

"""
from typing import TYPE_CHECKING, cast

from pcapkit.const.sctp.payload_protocol_identifier import \
    PayloadProtocolIdentifier as Enum_PayloadProtocolIdentifier
from pcapkit.const.tls.content_type import ContentType as Enum_ContentType
from pcapkit.const.tls.extension_type import ExtensionType as Enum_ExtensionType
from pcapkit.corekit.context import ProtocolContext
from pcapkit.corekit.decorators import beholder
from pcapkit.corekit.module import ModuleDescriptor
from pcapkit.corekit.schema.short_read import carry_cut
from pcapkit.protocols.application.dtls.const import (_CID_MAX_LENGTH, _CID_OFFSET,
                                                      _CIPHERTEXT_MIN_LENGTH,
                                                      _DTLS13_LEGACY_VERSIONS, _DTLSV1_2_VERSION,
                                                      _LEGACY_HEADER_LENGTH, _UNIFIED_PREFIX)
from pcapkit.protocols.application.dtls.data import DTLS as Data_DTLS
from pcapkit.protocols.application.dtls.data import DTLSCIDCiphertext as Data_DTLSCIDCiphertext
from pcapkit.protocols.application.dtls.data import DTLSCiphertext as Data_DTLSCiphertext
from pcapkit.protocols.application.dtls.data import DTLSHandshake as Data_DTLSHandshake
from pcapkit.protocols.application.dtls.schema import DTLS as Schema_DTLS
from pcapkit.protocols.application.dtls.schema import DTLSCIDCiphertext as Schema_DTLSCIDCiphertext
from pcapkit.protocols.application.dtls.schema import DTLSCiphertext as Schema_DTLSCiphertext
from pcapkit.protocols.application.ssl.const import (_DTLS_VERSION_MAJOR, _DTLSV1_0_VERSION,
                                                     _RECORD_MAX_LENGTH, _TLS13_RECORD_MAX_LENGTH,
                                                     _WIRE_CONTENT_TYPES, DTLS13_VERSION)
from pcapkit.protocols.application.ssl.data import ConnectionId as Data_ConnectionId
from pcapkit.protocols.application.ssl.mimic import MIMIC_RULES
from pcapkit.protocols.application.ssl.protocol import SSL
from pcapkit.utilities.contextvars import frame_depth
from pcapkit.utilities.exceptions import CaughtByCaller, ProtocolError

if TYPE_CHECKING:
    from typing import Any, Iterable, Literal, Optional

    from pcapkit.const.reg.apptype.udp import UDP as AppType_UDP
    from pcapkit.const.tls.handshake_type import HandshakeType as Enum_HandshakeType
    from pcapkit.protocols.protocol import ProtocolBase
    from pcapkit.protocols.schema import Schema

__all__ = ['DTLS', 'DTLSContext']

#: The UDP port registry :meth:`DTLS.index_member` reads its member from, resolved
#: there rather than imported, as ``import pcapkit`` leaves it unloaded
#: (:issue:`1538`), so its first import holds
#: :data:`~pcapkit.utilities.importlib.import_lock` (:issue:`2771`).
_UDP: 'ModuleDescriptor[AppType_UDP]' = ModuleDescriptor('pcapkit.const.reg.apptype.udp', 'UDP')


def _is_cid(value: 'Any') -> 'bool':
    """Whether ``value`` can be a record's connection ID.

    A ``tls12_cid`` record's is one or more octets (:rfc:`9146#section-4`),
    and at most :data:`~pcapkit.protocols.application.dtls.const._CID_MAX_LENGTH`.

    Args:
        value: Candidate connection ID.

    Returns:
        Whether ``value`` is :obj:`bytes` of an allowed length.

    """
    return isinstance(value, bytes) and 1 <= len(value) <= _CID_MAX_LENGTH


def _is_unified_header(octet: int) -> bool:
    """Whether ``octet`` opens a unified-header record.

    Legacy records open with a content type of 20 through 27, whose top three
    bits are ``000``, so the ``001`` prefix never matches one of them.

    Args:
        octet: First octet of the record.

    Returns:
        Whether the octet's top three bits are the unified-header prefix.

    """
    return octet >> 5 == _UNIFIED_PREFIX


def _unified_flags(octet: 'int') -> 'dict[str, int]':
    """The ``C``, ``S`` and ``L`` bits of a unified header's first octet, ``001CSLEE``.

    Args:
        octet: First octet of the record.

    Returns:
        The bits, keyed as the header schema's ``flags`` keys them.

    """
    return {'connection_id': octet >> 4 & 1, 'sequence_long': octet >> 3 & 1, 'length_present': octet >> 2 & 1}


def _ciphertext_header_length(flags: 'dict[str, int]', cid_length: 'int' = 0) -> 'int':
    """Length of a unified header, from its first octet's decoded flags.

    Args:
        flags: Decoded first octet, as the header schema holds it.
        cid_length: Length of the connection ID the header carries, if any.

    Returns:
        First octet, connection ID, sequence number and, if present, the
        length field.

    """
    return 1 + cid_length + (2 if flags['sequence_long'] else 1) + (2 if flags['length_present'] else 0)


def _record_cid_length(data: 'bytes', context: 'Optional[DTLSContext]') -> 'Optional[int]':
    """Length of the connection ID of the record ``data`` opens with, as ``context`` matches it.

    A ``tls12_cid`` record's ID follows its sequence number, just before its
    length (:rfc:`9146#section-4`). A unified header's follows its first
    octet, before its sequence number and the length, if present
    (:rfc:`9147#section-4`).

    Args:
        data: A ``tls12_cid`` record, or a unified-header one with ``C`` set.
        context: Connection IDs known to the parse, if any.

    Returns:
        The connection ID's length, or :data:`None` when ``context`` has no
        candidate for it.

    """
    if context is None:
        return None
    if _is_unified_header(data[0]):
        flags = _unified_flags(data[0])
        return context.match(data[1:], sequence_length=2 if flags['sequence_long'] else 1,
                             length_present=bool(flags['length_present']),
                             min_content_length=_CIPHERTEXT_MIN_LENGTH)
    return context.match(data[_CID_OFFSET:])


def _opens_whole_record(data: 'bytes', context: 'Optional[DTLSContext]') -> 'bool':
    """Whether ``data`` opens with a whole DTLS record.

    Only the record header is read. A legacy header gets the checks of
    :meth:`SSL._validate_tls_record
    <pcapkit.protocols.application.ssl.protocol.SSL._validate_tls_record>`: a content
    type a genuine record carries, a ``0xFExx`` legacy version, and a fragment
    of at most ``2 ** 14 + 2048`` octets that ends inside ``data``. A
    ``tls12_cid`` header needs DTLS 1.2's version, a connection ID ``context``
    knows the length of, and the same of its fragment. A unified header needs
    the same of its connection ID, if it carries one, and a fragment of 16 to
    ``2 ** 14 + 256`` octets that ends inside ``data``; without a length it runs
    to the end of ``data``, as the last record of a datagram does
    (:rfc:`9147#section-4`, :rfc:`9147#section-4.2.3`). Each bound refuses here,
    where octets are sniffed for a record, and a record :meth:`DTLS.read` reads
    warns of it instead (:issue:`3272`).

    Args:
        data: Octets after a record.
        context: Connection IDs known to the parse, if any.

    Returns:
        Whether a further record opens ``data`` and ends inside it.

    """
    if not data:
        return False
    if _is_unified_header(data[0]):
        flags = _unified_flags(data[0])
        cid_length = _record_cid_length(data, context) if flags['connection_id'] else 0
        if cid_length is None:
            return False
        header = _ciphertext_header_length(flags, cid_length)
        if len(data) < header:
            return False
        if not flags['length_present']:
            return _CIPHERTEXT_MIN_LENGTH <= len(data) - header <= _TLS13_RECORD_MAX_LENGTH
        minimum, limit = _CIPHERTEXT_MIN_LENGTH, _TLS13_RECORD_MAX_LENGTH
    elif data[0] == Enum_ContentType.tls12_cid:
        cid_length = _record_cid_length(data, context)
        if cid_length is None or int.from_bytes(data[1:3], 'big') != _DTLSV1_2_VERSION:
            return False
        header = _LEGACY_HEADER_LENGTH + cid_length
        if len(data) < header:
            return False
        minimum, limit = 0, _RECORD_MAX_LENGTH
    else:
        header = _LEGACY_HEADER_LENGTH
        if len(data) < header or data[0] not in _WIRE_CONTENT_TYPES or data[1] != _DTLS_VERSION_MAJOR:
            return False
        minimum, limit = 0, _RECORD_MAX_LENGTH
    # Every header ends with its 16-bit length.
    length = int.from_bytes(data[header - 2:header], 'big')
    return minimum <= length <= limit and header + length <= len(data)


class DTLSContext(ProtocolContext):
    """Connection IDs for the :class:`DTLS` records that carry one (:rfc:`9146`, :rfc:`9147`).

    Neither a ``tls12_cid`` record nor a DTLS 1.3 unified header carries its
    connection ID's length, so :meth:`match` finds it: from the connection IDs
    registered here, then from :attr:`cid_length`. :class:`DTLS` registers
    those a ``ClientHello`` or ``ServerHello`` negotiates, and those of the
    records a constructed one carries as its payload. Those a DTLS 1.3
    ``NewConnectionId`` issues are encrypted, so only the caller can register
    them (:rfc:`9147#section-9`).

    The IDs belong to the instance: a new one starts with none, one reused
    across parses or extractions keeps what it has learned, and nothing is
    kept anywhere else. An extraction given no instance gets its own, in its
    own registry, the first time a hello negotiates an ID.

    Matching by value relies on IDs being self-delineating
    (:rfc:`9146#section-4`): with ``c1c2c3c4`` registered, a record whose ID
    is ``c1c2c3c400010203`` reads as carrying ``c1c2c3c4``. Where one
    registered ID is a prefix of another, a record carrying the shorter can
    read as carrying the longer, when the octets after it repeat the longer
    one's rest and the record still fits; a unified header must also leave
    room for its record-number sample, which rules most such readings out.

    Args:
        *connection_ids: Connection IDs known out of band.
        cid_length: Connection ID length of a record that no registered one opens.

    Raises:
        ProtocolError: If a connection ID is not 1 to 255 octets, or
            ``cid_length`` is not an :class:`int` from 1 to 255.

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def connection_ids(self) -> 'tuple[bytes, ...]':
        """Registered connection IDs, in the order registered."""
        return tuple(self.__connection_ids__)

    @property
    def cid_length(self) -> 'Optional[int]':
        """Connection ID length of a record that no registered one opens."""
        return self.__cid_length__

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def protocol(cls) -> 'tuple[Literal["DTLS"]]':
        """Index ID of the protocol this context applies to."""
        return ('DTLS',)

    def register(self, cid: 'bytes') -> 'None':
        """Add a connection ID; one already registered is left as it is.

        Args:
            cid: Connection ID to add.

        Raises:
            ProtocolError: If ``cid`` is not 1 to 255 octets.

        """
        if not _is_cid(cid):
            raise ProtocolError(f'DTLS: invalid connection ID: {cid!r}')
        if cid not in self.__connection_ids__:
            self.__connection_ids__.append(cid)

    def match(self, octets: 'bytes', *, sequence_length: 'int' = 0, length_present: 'bool' = True,
              min_content_length: 'int' = 0) -> 'Optional[int]':
        """Find the length of the connection ID that ``octets`` opens with.

        Each registered connection ID that ``octets`` begins with is a
        candidate, longest first, and :attr:`cid_length` comes last. The first
        whose record ends inside ``octets`` and carries at least
        ``min_content_length`` octets of content is the answer. After the ID
        come ``sequence_length`` octets, then a 16-bit length and that many
        octets, or, without the length, the rest of ``octets``. Failing that it
        is the first candidate, so that reading the record reports what is
        wrong with it.

        Args:
            octets: A record from its connection ID on.
            sequence_length: Octets between the ID and the length: none in a
                ``tls12_cid`` record (:rfc:`9146#section-4`), and a unified
                header's sequence number (:rfc:`9147#section-4`).
            length_present: Whether the record carries its length, as a unified
                header's ``L`` bit says; a ``tls12_cid`` record always does.
            min_content_length: Fewest content octets a record may carry: a
                unified header's record-number sample (:rfc:`9147#section-4.2.3`).
                A ``tls12_cid`` record's minimum depends on its cipher suite,
                so none is assumed for it.

        Returns:
            The connection ID's length, or :data:`None` with no candidate.

        """
        candidates = sorted({len(cid) for cid in self.__connection_ids__ if octets.startswith(cid)},
                            reverse=True)
        if self.__cid_length__ is not None:
            candidates.append(self.__cid_length__)
        for length in candidates:
            end = length + sequence_length + (2 if length_present else 0)
            content = int.from_bytes(octets[end - 2:end], 'big') if length_present else len(octets) - end
            if min_content_length <= content and end + content <= len(octets):
                return length
        return candidates[0] if candidates else None

    ##########################################################################
    # Data models.
    ##########################################################################

    def __init__(self, *connection_ids: 'bytes', cid_length: 'Optional[int]' = None) -> 'None':
        if cid_length is not None and (isinstance(cid_length, bool) or not isinstance(cid_length, int)
                                       or not 1 <= cid_length <= _CID_MAX_LENGTH):
            raise ProtocolError(f'DTLS: invalid connection ID length: {cid_length!r}')
        self.__cid_length__ = cid_length  # type: Optional[int]
        self.__connection_ids__ = []  # type: list[bytes]
        for cid in connection_ids:
            self.register(cid)


class DTLS(SSL[Data_DTLS, Schema_DTLS], schema=Schema_DTLS, data=Data_DTLS):
    """This class implements all protocols in the DTLS record-layer family.

    - Datagram Transport Layer Security 1.0 [:rfc:`4347`]
    - Datagram Transport Layer Security 1.2 [:rfc:`6347`], and its connection-ID records [:rfc:`9146`]
    - Datagram Transport Layer Security 1.3, legacy-format and unified-header records [:rfc:`9147`]

    Note:
        The subpackage does not track the dispatch tier: DTLS is dispatched
        from :attr:`UDP.__proto__ <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>`
        at port 5684 (``coaps``, :rfc:`7252`) alone, though IANA registers
        other DTLS-borne UDP services, and from
        :attr:`SCTP.__proto__ <pcapkit.protocols.transport.sctp.protocol.SCTP.__proto__>`
        at the over-DTLS PPIDs (:rfc:`6083`); bind more with
        :func:`pcapkit.foundation.registry.protocols.transport.register_udp`.

    """

    #: Tier :meth:`read` identified, e.g. ``'DTLS 1.2'``; ``'DTLS'`` until then.
    _alias = 'DTLS'  # type: Literal["DTLS", "DTLS 1.0", "DTLS 1.2", "DTLS 1.3"]
    #: The records are DTLS's, so a DTLS-only extension decodes (:rfc:`9146#section-10.2`).
    _dtls = True
    #: The ``supported_versions`` value of DTLS 1.3.
    _version13 = DTLS13_VERSION
    #: Whether :meth:`read` found the record opening an SCTP user message, which
    #: carries it alone (:rfc:`6083#section-4.1`).
    _user_message = False

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Datagram Transport Layer Security"]':
        """Name of current protocol."""
        return 'Datagram Transport Layer Security'

    @property
    def alias(self) -> 'Literal["DTLS", "DTLS 1.0", "DTLS 1.2", "DTLS 1.3"]':
        """Acronym of current protocol -- the concrete tier :meth:`read` identified."""
        return self._alias

    @property
    def length(self) -> 'int':
        """Header length of current protocol -- the record header, the
        fragment excluded. Fixed at 13 octets for a legacy record, and the
        connection ID's length more for a ``tls12_cid`` one; a unified
        header's length follows from its first octet and its connection ID.

        """
        schema = getattr(self, '__header__', None)
        if isinstance(schema, Schema_DTLSCiphertext):
            return _ciphertext_header_length(schema.flags, len(schema.cid or b''))
        if isinstance(schema, Schema_DTLSCIDCiphertext):
            return _LEGACY_HEADER_LENGTH + len(schema.cid)
        return _LEGACY_HEADER_LENGTH

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["DTLS"]]':  # type: ignore[override]
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol. Fixed, regardless of which tier
            :meth:`read` identifies the record as -- see
            :meth:`TLS.id <pcapkit.protocols.application.tls.protocol.TLS.id>` for why.

        """
        return ('DTLS',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_DTLS':
        """Read Datagram Transport Layer Security (DTLS).

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the record cannot be a genuine DTLS record --
                see :meth:`_read_dtls_record`.

        Warns:
            ProtocolWarning: As :meth:`_read_dtls_record` does, and, once, if
                octets follow a record that opens an SCTP user message
                (:rfc:`6083#section-4.1`), through
                :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._conform`.

        """
        # NOTE: The code a layer was dispatched on is its ``alias``: SCTP's a PPID member, UDP's a port.
        self._user_message = isinstance(kwargs.get('alias'), Enum_PayloadProtocolIdentifier)
        return self._read_dtls_record(length, **kwargs)

    def make(self, *,
             content_type: 'Enum_ContentType | int' = Enum_ContentType.application_data,
             version: 'int' = 0xFEFD,
             epoch: 'int' = 0,
             sequence_number: 'int' = 0,
             content: 'Any' = b'',
             data: 'Optional[bytes]' = None,
             payload: 'bytes | ProtocolBase | Schema' = b'',
             ciphertext: 'bool' = False,
             sequence_long: 'bool' = False,
             length_present: 'bool' = True,
             cid: 'Optional[bytes]' = None,
             **kwargs: 'Any') -> 'Schema_DTLS | Schema_DTLSCiphertext | Schema_DTLSCIDCiphertext':
        """Make (construct) packet data, for every tier: ``version`` is written as is.

        Args:
            content_type: Record content type.
            version: Legacy record version (``major << 8 | minor``), e.g.
                ``0xFEFD`` for DTLS 1.2 and (the legacy value DTLS 1.3 keeps
                here) DTLS 1.3.
            epoch: Epoch. A unified-header record carries only its low two
                bits, so a larger value is refused.
            sequence_number: Sequence number within ``epoch`` (48-bit); for a
                unified-header record, 8 or 16 bits as ``sequence_long`` says.
            content: Record content: a :obj:`tuple` of
                :class:`~pcapkit.protocols.application.dtls.data.DTLSHandshake`
                for ``handshake``, an
                :class:`~pcapkit.protocols.application.ssl.data.Alert`, a
                :class:`~pcapkit.protocols.application.ssl.data.ChangeCipherSpec`,
                or raw :obj:`bytes`, as :meth:`read` would decode it. For a
                unified-header or ``tls12_cid`` record, the ciphertext as
                :obj:`bytes`.
            data: Pre-encoded record fragment. When given, it is used
                verbatim in place of ``content`` and ``length`` is computed
                from it.
            payload: Octets after the record, e.g. a further record
                coalesced in the same buffer. The connection IDs of the
                records a :class:`DTLS` payload carries are registered, so
                that its octets parse again (:class:`DTLSContext`).
            ciphertext: Make a unified-header record (:rfc:`9147#section-4.1`)
                instead of a legacy one; ``content_type``, ``version`` and
                ``data`` do not apply.
            sequence_long: Whether a unified-header record's sequence number is
                16 bits rather than 8.
            length_present: Whether a unified-header record carries its length;
                if not, it runs to the end of the datagram.
            cid: Connection ID of a ``tls12_cid`` record (:rfc:`9146#section-4`),
                which needs one, or of a unified-header record, which sets its
                ``C`` bit (:rfc:`9147#section-4`); 1 to 255 octets. No other
                record takes one.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If ``cid`` is invalid, missing for a ``tls12_cid``
                record, or given for a legacy-format one of another type; if a
                legacy-format record's ``content_type`` is a name, a
                :obj:`bool`, or a member or code the 8-bit content type field
                cannot carry; or if an extension of ``content`` given as a
                ``(type, kwargs)`` pair has such a type for its 16-bit field. On a
                construction, :meth:`read` then refuses a record breaking a format
                or value rule, as a fragment longer than the RFCs allow,
                ``2 ** 14 + 2048`` octets, or ``2 ** 14 + 256`` for a unified
                header, which must also carry 16 or more.
            StructError: If another record-header field, or a field of
                ``content``, does not fit its width.
            FieldValueError: If a unified-header record's ``epoch`` does not
                fit its two bits.

        """
        self._learn_payload_connection_ids(payload)
        if ciphertext:
            if cid is not None and not _is_cid(cid):
                raise ProtocolError(f'{self.alias}: invalid connection ID: {cid!r} '
                                    '(a unified header carries 1 to 255 octets)')
            # NOTE: packed first for the reason below; ``epoch`` is a bit sub-field the schema refuses itself.
            self._make_pack(sequence_number, size=2 if sequence_long else 1)
            if length_present:
                self._make_pack(len(content), size=2)
            return Schema_DTLSCiphertext(
                flags={
                    'fixed': _UNIFIED_PREFIX,
                    'connection_id': int(cid is not None),
                    'sequence_long': int(sequence_long),
                    'length_present': int(length_present),
                    'epoch': epoch,
                },
                cid=cid,
                sequence_number=sequence_number,
                length=len(content) if length_present else None,
                fragment=content,
                payload=payload,
            )

        content_type_ = self._make_index(content_type, Enum_ContentType, bits=8, name='content type')

        fragment = data if data is not None else self._make_tls_content(content_type_, content,
                                                                        dtls=True, version=version)
        # NOTE: the schema masks a field to its width, so each is packed here first, to
        # refuse a wider value with the StructError the content makers raise.
        for value, size in ((version, 2), (epoch, 2), (len(fragment), 2)):
            self._make_pack(value, size=size)
        self._make_pack(sequence_number, size=6)
        if content_type_ == Enum_ContentType.tls12_cid:
            if cid is None or not _is_cid(cid):
                raise ProtocolError(f'{self.alias}: invalid connection ID: {cid!r} '
                                    '(a tls12_cid record carries 1 to 255 octets)')
            return Schema_DTLSCIDCiphertext(
                content_type=content_type_,
                version=version,
                epoch=epoch,
                sequence_number=sequence_number,
                cid=cid,
                length=len(fragment),
                fragment=fragment,
                payload=payload,
            )
        if cid is not None:
            raise ProtocolError(f'{self.alias}: invalid connection ID: of the legacy-format records, '
                                'only a tls12_cid one carries one')
        return Schema_DTLS(
            content_type=content_type_,
            version=version,
            epoch=epoch,
            sequence_number=sequence_number,
            length=len(fragment),
            fragment=fragment,
            payload=payload,
        )

    def unpack(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_DTLS | Data_DTLSCiphertext':
        """Unpack (parse) packet data, with the header schema its first octet selects.

        A unified-header record (:rfc:`9147#section-4.1`) is parsed by
        :class:`~pcapkit.protocols.application.dtls.schema.DTLSCiphertext`,
        and a ``tls12_cid`` one (:rfc:`9146#section-4`) by
        :class:`~pcapkit.protocols.application.dtls.schema.DTLSCIDCiphertext`,
        rather than the legacy header; every other record uses the inherited
        behaviour. Either schema reads a connection ID with the length
        :class:`DTLSContext` finds. Parsed on its own, the record is read as
        ending with the data, as :meth:`Protocol.unpack
        <pcapkit.protocols.protocol.Protocol.unpack>` reads a header
        (:issue:`2880`).

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If a record's connection ID length is not known.

        .. versionchanged:: 1.12.1

           Parsed on its own, a unified-header or ``tls12_cid`` record the data
           ends inside warns nothing before :meth:`read` refuses it
           (:issue:`3798`).

        """
        octets = self._data[:1]
        header = cast('Optional[Schema_DTLS | Schema_DTLSCiphertext]', self.__header__)
        if header is not None or not octets:
            if isinstance(header, Schema_DTLSCiphertext) and header.cid is not None:
                # NOTE: a made header holding raw items is read again from its octets (#1312),
                # which do not carry the connection ID's length.
                kwargs['__packet__'] = {**kwargs.get('__packet__', {}), '__cid_length__': len(header.cid)}
            return super().unpack(length, **kwargs)
        unified = _is_unified_header(octets[0])
        if not unified and octets[0] != Enum_ContentType.tls12_cid:
            return super().unpack(length, **kwargs)
        if unified:
            self._alias = 'DTLS 1.3'
        packet = kwargs.get('__packet__', {})  # packet data
        # NOTE: On its own a record ends with the data, so the record a cut ends inside warns
        # nothing before ``read`` refuses it (#2880, #3798).
        if not frame_depth.get():
            packet = carry_cut(dict(packet))
        if not unified or _unified_flags(octets[0])['connection_id']:
            data = self._data if length is None else self._data[:length]
            cid_length = _record_cid_length(data, self._get_context(DTLSContext))
            if cid_length is None:
                record = ('a unified-header record (RFC 9147 section 4)' if unified
                          else 'a tls12_cid record (RFC 9146 section 4)')
                raise ProtocolError(f'{self.alias}: invalid format: no connection ID length is known for {record}')
            packet = {**packet, '__cid_length__': cid_length}
        if unified:
            self.__header__ = Schema_DTLSCiphertext.unpack(self._file, length, packet)  # type: ignore[call-arg,misc]
            return self.read(length, **kwargs)
        self.__header__ = Schema_DTLSCIDCiphertext.unpack(self._file, length, packet)  # type: ignore[call-arg,misc]
        return self.read(length, **kwargs)

    @classmethod
    def read_handshake(cls, message: 'bytes', *, version: 'int' = _DTLSV1_2_VERSION) -> 'Data_DTLSHandshake':
        """Read one handshake message from its own octets, outside any record.

        A message's ``length`` is 24-bit (:rfc:`6347#section-4.2.2`) but a
        record's is 16-bit, so a message reassembled from its fragments may be
        too long for any record to carry to :meth:`read`.

        Args:
            message: The handshake header, fragment header and body.
            version: The version the message is read under, which picks the
                structure of a message whose structure differs by version
                (:meth:`SSL._read_tls_handshake_messages
                <pcapkit.protocols.application.ssl.protocol.SSL._read_tls_handshake_messages>`);
                DTLS 1.2's, as DTLS 1.3 encrypts every message after its hellos.

        Returns:
            The message, decoded as :meth:`read` decodes one in a record.

        Raises:
            ProtocolError: If ``message`` is not exactly one handshake message,
                or a hello's or an ``EncryptedExtensions``' body is malformed.

        .. versionchanged:: 1.11.0

           Takes ``version``, and decodes every message type
           :attr:`SSL.__handshake__ <pcapkit.protocols.application.ssl.protocol.SSL.__handshake__>`
           registers (:issue:`2969`).

        """
        # NOTE: a bare instance, for the ``alias`` the shared decoders name in an error.
        self = cls.__new__(cls)
        messages = self._read_tls_handshake_messages(message, dtls=True, version=version)
        if len(messages) != 1:
            raise ProtocolError(f'{self.alias}: invalid format: {len(messages)} handshake '
                                'messages where exactly one is expected')
        return cast('Data_DTLSHandshake', messages[0])

    @classmethod
    def analyze_handshake(cls, header: 'tuple[Enum_HandshakeType, int, int]', body: 'bytes', *,
                          version: 'int' = _DTLSV1_2_VERSION) -> 'Data_DTLSHandshake':
        """Analyse a reassembled handshake message from its header and body.

        :func:`~pcapkit.foundation.analysis.dtls.dtls_handshake` runs this, and
        so does the :class:`~pcapkit.foundation.reassembly.data.Deferred`
        that :class:`~pcapkit.foundation.reassembly.dtls.reassembly.DTLS` stores as a
        complete message's ``packet`` (:issue:`2622`).

        The message is read by :meth:`read_handshake` as if it had arrived
        unfragmented, ``fragment_offset`` 0 and ``fragment_length`` its
        ``length`` (:rfc:`6347#section-4.2.3`). A body that does not decode
        as its ``msg_type`` stays raw octets. That refusal is handled here, so
        it is quiet (:issue:`2588`): nothing is logged and no exception hook
        installed.

        Args:
            header: The message's ``(msg_type, length, message_seq)``.
            body: The reassembled body.
            version: The version the message is read under, as for
                :meth:`read_handshake`.

        Returns:
            The message, unfragmented, its body raw if it does not decode.

        .. versionchanged:: 1.11.0

           Takes ``version`` (:issue:`2969`).

        """
        msg_type, length, message_seq = header
        message = (bytes([int(msg_type)]) + length.to_bytes(3, 'big')
                   + message_seq.to_bytes(2, 'big') + bytes(3)  # fragment_offset 0
                   + length.to_bytes(3, 'big') + body)
        try:
            with CaughtByCaller(ProtocolError):
                return cls.read_handshake(message, version=version)
        except ProtocolError:
            return Data_DTLSHandshake(
                msg_type=msg_type,
                length=length,
                body=body,
                message_seq=message_seq,
                fragment_offset=0,
                fragment_length=length,
                is_fragmented=False,
            )

    @classmethod
    def index_member(cls) -> 'AppType_UDP':
        """Registry member of the protocol.

        Returns:
            Registry member of the protocol in `IANA`_ service names and
            port numbers: :attr:`UDP.coaps <pcapkit.const.reg.apptype.udp.UDP.coaps>`,
            UDP port 5684, which
            :attr:`UDP.__proto__ <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>`
            dispatches here (:ref:`registry-protocol-index`).

        .. _IANA: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml

        """
        return _UDP.klass.coaps  # type: ignore[return-value]

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'Literal[13]':
        """Return an estimated length for the object."""
        return _LEGACY_HEADER_LENGTH  # type: ignore[return-value]

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_DTLS | Data_DTLSCiphertext | Data_DTLSCIDCiphertext') -> 'dict[str, Any]':  # type: ignore[override] # pylint: disable=line-too-long
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        Note:
            Dispatches on the fields of ``data`` rather than on its class, since
            :meth:`Protocol.from_data <pcapkit.protocols.protocol.Protocol.from_data>`
            reads a :obj:`dict` as the legacy data model (:issue:`2762`): a
            ``tls12_cid`` record by its content type, and a unified header by
            ``sequence_long``, its ``S`` bit, which no other record has.

        .. versionchanged:: 1.13.0

           A unified-header record without ``length`` takes the ``length_present``
           default of :meth:`make` (:issue:`4083`).

        """
        # NOTE: Hand-written rather than a table, as the keywords it gives depend on the record's layout (#4323).
        if data.get('content_type') == Enum_ContentType.tls12_cid:
            data = cast('Data_DTLSCIDCiphertext', data)
            return {
                'content_type': data.content_type,
                'version': data.version,
                'epoch': data.epoch,
                'sequence_number': data.sequence_number,
                'cid': data.cid,
                'content': data.content,
                'payload': cls._make_payload(data),
            }
        if 'sequence_long' in data:
            data = cast('Data_DTLSCiphertext', data)
            fields = {
                'ciphertext': True,
                'epoch': data.epoch,
                'cid': data.cid,
                'sequence_number': data.sequence_number,
                'sequence_long': data.sequence_long,
                'content': data.content,
                'payload': cls._make_payload(data),
            }  # type: dict[str, Any]
            # NOTE: ``length`` doubles as the ``L`` bit, ``None`` where the record has no Length
            # field; absent, :meth:`make`'s default sets the bit (#4083).
            if 'length' in data:
                fields['length_present'] = data.length is not None
            return fields
        data = cast('Data_DTLS', data)
        return {
            'content_type': data.content_type,
            'version': data.version,
            'epoch': data.epoch,
            'sequence_number': data.sequence_number,
            'content': data.content,
            'payload': cls._make_payload(data),
        }

    def _read_dtls_record(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_DTLS | Data_DTLSCiphertext | Data_DTLSCIDCiphertext':  # pylint: disable=unused-argument,line-too-long
        """Read a DTLS record, identifying its concrete tier as it goes.

        A unified-header record is handed to :meth:`_read_dtls_ciphertext`,
        and a ``tls12_cid`` one to :meth:`_read_dtls_cid_ciphertext`. A
        handshake record registers the connection IDs its hellos negotiate
        before the next record is read (:meth:`_learn_connection_ids`).

        Structure of DTLS record layer [:rfc:`9147#section-4`]:

        .. code-block:: text

           struct {
               ContentType type;
               ProtocolVersion legacy_record_version;
               uint16 epoch = 0;
               uint48 sequence_number;
               uint16 length;
               opaque fragment[DTLSPlaintext.length];
           } DTLSPlaintext;

        The legacy version names the tier, except that DTLS 1.3 reuses
        ``0xFEFD`` (or ``0xFEFF`` on an initial ``ClientHello``) and is found
        by peeking ``supported_versions`` (:meth:`SSL._tls_negotiates
        <pcapkit.protocols.application.ssl.protocol.SSL._tls_negotiates>`). An unknown
        ``0xFExx`` keeps the generic ``'DTLS'`` alias.

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the record header cannot be a genuine DTLS
                record -- an unrecognised content type, a legacy version
                outside DTLS's range, or a declared ``length`` that runs past
                the end of the buffer -- or if the record fragment is
                malformed for its content type. On a construction, also if it
                breaks a format or value rule, as below.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the record breaks a
                format or value rule, once per rule, as
                :meth:`TLS.read <pcapkit.protocols.application.tls.protocol.TLS.read>`
                lists, or as :meth:`_read_dtls_ciphertext` and
                :meth:`_read_dtls_cid_ciphertext` do.

        """
        if isinstance(self.__header__, Schema_DTLSCiphertext):
            return self._read_dtls_ciphertext(length, **kwargs)
        if isinstance(self.__header__, Schema_DTLSCIDCiphertext):
            return self._read_dtls_cid_ciphertext(length, **kwargs)

        schema = self.__header__
        available = length if length is not None else len(self)
        self._validate_tls_record(schema, available=available, dtls=True)

        # NOTE: DTLS 1.3 is checked first, at 0xFEFF too: an initial ClientHello may carry
        # {254, 255} (RFC 9147, section 4). Unknown versions keep the generic alias.
        tls13 = schema.version in _DTLS13_LEGACY_VERSIONS and self._tls_negotiates(schema, DTLS13_VERSION, dtls=True)
        if tls13:
            self._alias = 'DTLS 1.3'
        elif schema.version == _DTLSV1_0_VERSION:
            self._alias = 'DTLS 1.0'
        elif schema.version == _DTLSV1_2_VERSION:
            self._alias = 'DTLS 1.2'
        else:
            self._alias = 'DTLS'

        self._check_tls_record(schema, tls13=tls13,
                               trailing=available > self.length + schema.length)
        content = self._read_tls_content(schema.content_type, schema.fragment,
                                         dtls=True, version=schema.version, epoch=schema.epoch)
        self._learn_connection_ids(content)
        self._learn_cipher_suite(content)
        dtls = Data_DTLS(
            content_type=schema.content_type,
            version=schema.version,
            epoch=schema.epoch,
            sequence_number=schema.sequence_number,
            length=schema.length,
            content=content,
        )

        remaining = available - (self.length + schema.length)
        return self._decode_next_layer(dtls, -1, remaining)

    def _learn_payload_connection_ids(self, payload: 'Any') -> 'None':
        """Register the connection IDs of the records in ``payload``.

        A constructed record parses its payload's octets again, which needs
        the connection IDs that the payload's records carry.

        Args:
            payload: Payload given to :meth:`make`.

        """
        cids = []  # type: list[bytes]
        layer = payload
        while isinstance(layer, DTLS):
            if isinstance(layer.info, (Data_DTLSCIDCiphertext, Data_DTLSCiphertext)) and layer.info.cid is not None:
                cids.append(layer.info.cid)
            layer = layer.payload
        self._register_connection_ids(cids)

    def _read_dtls_ciphertext(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_DTLSCiphertext':  # pylint: disable=unused-argument
        """Read a unified-header ciphertext record (:rfc:`9147#section-4.1`).

        Structure of a unified header [:rfc:`9147#section-4`], whose
        connection ID is as long as :class:`DTLSContext` says:

        .. code-block:: text

           0 1 2 3 4 5 6 7
           +-+-+-+-+-+-+-+-+
           |0|0|1|C|S|L|E E|
           +-+-+-+-+-+-+-+-+
           | Connection ID |   if C is set
           +-+-+-+-+-+-+-+-+
           |  8 or 16 bit  |   as S says
           |Sequence Number|
           +-+-+-+-+-+-+-+-+
           | 16 bit Length |   if L is set
           +-+-+-+-+-+-+-+-+

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If ``C`` is set but no connection ID is carried, or if
                the header or its declared length runs past the buffer. On a
                construction, also if the ciphertext breaks a bound below.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the ciphertext is
                shorter than the record-number sample, 16 octets
                (:rfc:`9147#section-4.2.3`), or longer than a TLS 1.3 record's
                ``2 ** 14 + 256`` (:rfc:`9147#section-4`, :rfc:`9846#section-5.2`),
                through :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._conform`.

        """
        self._alias = 'DTLS 1.3'
        schema = cast('Schema_DTLSCiphertext', self.__header__)
        flags = schema.flags
        available = length if length is not None else len(self)

        if flags['connection_id'] and not _is_cid(schema.cid):
            raise ProtocolError(f'{self.alias}: invalid format: the C bit is set but no connection ID is carried')
        needed = self.length + (schema.length or 0)
        if needed > available:
            raise ProtocolError(f'{self.alias}: invalid format: record of {needed} octets '
                                'runs past the end of the buffer')
        fragment = schema.fragment or b''
        if len(fragment) < _CIPHERTEXT_MIN_LENGTH:
            self._conform(f'invalid ciphertext of {len(fragment)} octets: shorter than the '
                          'record-number sample (RFC 9147 section 4.2.3)')
        if len(fragment) > _TLS13_RECORD_MAX_LENGTH:
            self._conform(f'invalid ciphertext of {len(fragment)} octets: exceeds '
                          f'{_TLS13_RECORD_MAX_LENGTH} (record_overflow)')

        dtls = Data_DTLSCiphertext(
            epoch=flags['epoch'],
            cid=schema.cid,
            sequence_number=schema.sequence_number,
            sequence_long=bool(flags['sequence_long']),
            length=schema.length,
            content=schema.fragment,
        )
        remaining = available - (self.length + len(schema.fragment))
        return self._decode_next_layer(dtls, -1, remaining)

    def _read_dtls_cid_ciphertext(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_DTLSCIDCiphertext':  # pylint: disable=unused-argument,line-too-long
        """Read a DTLS 1.2 record with a connection ID.

        Structure of a ``tls12_cid`` record [:rfc:`9146#section-4`]:

        .. code-block:: text

           struct {
               ContentType outer_type = tls12_cid;
               ProtocolVersion version;
               uint16 epoch;
               uint48 sequence_number;
               opaque cid[cid_length];
               uint16 length;
               opaque enc_content[DTLSCiphertext.length];
           } DTLSCiphertext;

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the legacy version is not DTLS 1.2's, the only
                one ``tls12_cid`` applies to (:rfc:`9146#section-10.3`); if the
                connection ID is empty; or if the record's length runs past the
                end of the buffer. On a construction, also if it runs past the
                bound below.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, the record's length
                runs past the ``2 ** 14 + 2048`` of DTLS 1.2 (:rfc:`9146#section-4`,
                :rfc:`5246#section-6.2.3`), through
                :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._conform`.

        """
        schema = cast('Schema_DTLSCIDCiphertext', self.__header__)
        available = length if length is not None else len(self)

        if schema.version != _DTLSV1_2_VERSION:
            raise ProtocolError(f'{self.alias}: invalid format: legacy record version {schema.version:#06x} '
                                'is not DTLS 1.2, which tls12_cid needs')
        self._alias = 'DTLS 1.2'
        if not _is_cid(schema.cid):
            raise ProtocolError(f'{self.alias}: invalid format: a tls12_cid record carries no connection ID')
        if self.length + schema.length > available:
            raise ProtocolError(f'{self.alias}: invalid format: record length {schema.length} runs past '
                                'the end of the buffer')
        if schema.length > _RECORD_MAX_LENGTH:
            self._conform(f'invalid record length {schema.length}: exceeds {_RECORD_MAX_LENGTH} (record_overflow)',
                          MIMIC_RULES.record_overflow, schema.length)

        dtls = Data_DTLSCIDCiphertext(
            content_type=schema.content_type,
            version=schema.version,
            epoch=schema.epoch,
            sequence_number=schema.sequence_number,
            cid=schema.cid,
            length=schema.length,
            content=schema.fragment,
        )
        remaining = available - (self.length + schema.length)
        # NOTE: the class is generic in the legacy record's data model, which this one is not.
        return cast('Data_DTLSCIDCiphertext', self._decode_next_layer(cast('Data_DTLS', dtls), -1, remaining))

    def _learn_connection_ids(self, content: 'Any') -> 'None':
        """Register the connection IDs the hellos in ``content`` negotiate.

        Each peer's ``connection_id`` extension names the connection ID it
        receives, and an empty one asks for none (:rfc:`9146#section-3`).

        Args:
            content: Decoded record content.

        """
        if not isinstance(content, tuple):
            return
        self._register_connection_ids(
            extension.data.cid
            for message in content
            for extension in getattr(getattr(message, 'body', None), 'extensions', None) or ()
            if extension.type == Enum_ExtensionType.connection_id and isinstance(extension.data, Data_ConnectionId)
        )

    def _register_connection_ids(self, cids: 'Iterable[bytes]') -> 'None':
        """Register ``cids`` with the parse's :class:`DTLSContext`, adding one if it has none.

        Args:
            cids: Connection IDs; any a ``tls12_cid`` record cannot carry are skipped.

        """
        registry = self._exctx
        valid = [cid for cid in cids if _is_cid(cid)]
        if not valid or registry is None:
            return
        context = registry.match(self.id(), DTLSContext)
        if context is None:
            if any(name in registry for name in self.id()):
                return  # a context of another type holds the name
            context = DTLSContext()
            registry.register(context)
        for cid in valid:
            context.register(cid)

    def _import_next_layer(self, proto: 'int', length: 'Optional[int]' = None, *,  # type: ignore[override]
                           packet: 'Optional[dict[str, Any]]' = None) -> 'ProtocolBase':
        """Import next layer extractor: a further whole record, or the rest undissected.

        A UDP datagram may carry several records (:rfc:`9147#section-4.3`,
        :issue:`2535`). So the ``-1`` remainder is dissected as this class when
        :func:`_opens_whole_record` finds a whole record opening it, and is
        otherwise kept as :class:`~pcapkit.protocols.misc.raw.protocol.Raw`, as
        :meth:`Application._import_next_layer
        <pcapkit.protocols.application.application.Application._import_next_layer>`
        keeps it.

        An SCTP user message carries exactly one record (:rfc:`6083#section-4.1`),
        so octets after the record opening one, a further record or not, break a
        rule, reported once and read on as in a datagram (:issue:`3581`).

        Arguments:
            proto: next layer protocol index; only the ``-1`` sentinel
                (the rest of the datagram) is accepted
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack <pcapkit.protocols.protocol.Protocol.unpack>`)

        Returns:
            Instance of this class for a further record, or as
            :meth:`Application._import_next_layer
            <pcapkit.protocols.application.application.Application._import_next_layer>`
            returns otherwise.

        Warns:
            ProtocolWarning: If octets follow a record that opens an SCTP user
                message, through
                :meth:`~pcapkit.protocols.application.ssl.protocol.SSL._conform`.

        """
        rest = self._get_payload()[:length]
        if proto == -1 and rest and self._user_message:
            self._conform(f'invalid SCTP user message: {len(rest)} octets follow its record, '
                          'which it carries alone (RFC 6083 section 4.1)')
        if proto == -1 and not self._sigterm and _opens_whole_record(rest, self._get_context(DTLSContext)):
            return self._import_next_record(proto, length, packet=packet)  # type: ignore[misc,call-arg]
        return super()._import_next_layer(proto, length, packet=packet)

    @beholder  # type: ignore[arg-type]
    def _import_next_record(self, proto: 'int', length: 'Optional[int]' = None, *,  # type: ignore[misc]
                            packet: 'Optional[dict[str, Any]]' = None) -> 'ProtocolBase':
        """Import the further record :meth:`_import_next_layer` found.

        Arguments:
            proto: next layer protocol index, the ``-1`` sentinel
            length: valid (*non-padding*) length
            packet: packet info (passed from :meth:`self.unpack <pcapkit.protocols.protocol.Protocol.unpack>`)

        Returns:
            Instance of this class, or of :class:`~pcapkit.protocols.misc.raw.protocol.Raw`
            when :func:`~pcapkit.corekit.decorators.beholder` replaces a record
            that fails to parse.

        """
        file_ = self._get_payload()
        return self._parse_next_layer(type(self), file_, len(file_) if length is None else length,
                                      alias=proto, packet=packet, layer=self._exlayer,
                                      protocol=self._exproto, context=self._exctx)
