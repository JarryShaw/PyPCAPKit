# -*- coding: utf-8 -*-
"""DDP - Direct Data Placement
=================================

.. module:: pcapkit.protocols.application.ddp.protocol

:mod:`pcapkit.protocols.application.ddp.protocol` holds
:class:`~pcapkit.protocols.application.ddp.protocol.DDP`, the extractor for the
Direct Data Placement (DDP) protocol [:rfc:`5041`] over SCTP [:rfc:`5043`], with
the Remote Direct Memory Access Protocol (RDMAP) [:rfc:`5040`] it carries where
:class:`~pcapkit.protocols.application.ddp.protocol.DDPContext` names it. It is
bound to SCTP payload protocol identifiers 16 and 17, of a DDP Segment Chunk and a
DDP Stream Session Control message
(:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.DDP_Segment_Chunk`
and
:attr:`~pcapkit.const.sctp.payload_protocol_identifier.PayloadProtocolIdentifier.DDP_Stream_Session_Control`,
:rfc:`5043#section-5.2`).

.. versionadded:: 1.12.0

"""
from typing import TYPE_CHECKING

from pcapkit.const.sctp.payload_protocol_identifier import \
    PayloadProtocolIdentifier as Enum_PayloadProtocolIdentifier
from pcapkit.corekit.context import ProtocolContext
from pcapkit.protocols.application.application import Application
from pcapkit.protocols.application.ddp.const import (DDP_CONTROL_LENGTH, DDP_FUNCTIONS,
                                                     DDP_PRIVATE_DATA, DDP_RSVDULP, DDP_SSN_LENGTH,
                                                     DDP_TAGGED_LENGTH, DDP_TERMINATE, DDP_ULPS,
                                                     DDP_UNTAGGED_LENGTH, DDP_VERSION,
                                                     RDMAP_INVALIDATE, RDMAP_NO_PAYLOAD,
                                                     RDMAP_OPCODES, RDMAP_QUEUES,
                                                     RDMAP_READ_REQUEST, RDMAP_READ_REQUEST_FIELDS,
                                                     RDMAP_READ_REQUEST_LENGTH, RDMAP_TAGGED,
                                                     RDMAP_TERMINATE, RDMAP_TERMINATE_ERRORS,
                                                     RDMAP_TERMINATE_LENGTH, RDMAP_TERMINATE_LLP,
                                                     RDMAP_VERSIONS)
from pcapkit.protocols.application.ddp.data import DDP as Data_DDP
from pcapkit.protocols.application.ddp.data import ReadRequest as Data_ReadRequest
from pcapkit.protocols.application.ddp.data import Terminate as Data_Terminate
from pcapkit.protocols.application.ddp.schema import DDP as Schema_DDP
from pcapkit.utilities.conformance import nonconforming
from pcapkit.utilities.exceptions import ProtocolError

if TYPE_CHECKING:
    from typing import Any, Mapping, Optional

    from typing_extensions import Literal

__all__ = ['DDP', 'DDPContext']


class DDPContext(ProtocolContext):
    """The Upper Layer Protocol of the DDP Streams of a parse, which a segment does not name.

    The RsvdULP field of a DDP header and the ULP Payload after it are opaque to
    DDP (:rfc:`5041#section-4.2`, :rfc:`5041#section-4.3`), and neither SCTP nor DDP
    names the ULP whose fields they are. One context covers every stream of a parse
    or an extraction, so the ULP is the caller's to give; without one,
    :class:`DDP` keeps both as octets.

    Args:
        ulp: The ULP, ``'RDMAP'`` for the Remote Direct Memory Access Protocol
            (:rfc:`5040`).

    Raises:
        ProtocolError: If ``ulp`` is not ``'RDMAP'``.

    .. versionadded:: 1.12.0

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def ulp(self) -> 'Literal["RDMAP"]':
        """The ULP, ``'RDMAP'``."""
        return self.__ulp__

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def protocol(cls) -> 'tuple[Literal["DDP"]]':
        """Index ID of the protocol this context applies to."""
        return ('DDP',)

    ##########################################################################
    # Data models.
    ##########################################################################

    def __init__(self, ulp: 'Literal["RDMAP"]') -> 'None':
        if not isinstance(ulp, str) or ulp not in DDP_ULPS:
            raise ProtocolError(f'DDP: invalid ULP: {ulp!r}')
        self.__ulp__ = ulp  # type: Literal["RDMAP"]

    def __repr__(self) -> 'str':
        """Representation of the context, naming its ULP."""
        return f'{type(self).__name__}({self.__ulp__!r})'


class DDP(Application[Data_DDP, Schema_DDP],
          data=Data_DDP, schema=Schema_DDP):
    """This class implements Direct Data Placement.

    An SCTP user message is one chunk (:rfc:`5043#section-5.2`), the DDP-SSN opening
    either. A DDP Segment Chunk, which an SCTP user message of payload protocol
    identifier 16 and a construction without ``function`` are, holds a DDP segment:
    the DDP header of a Tagged or an Untagged Buffer (:rfc:`5041#section-4`), then
    the ULP Payload. Its RsvdULP field and ULP Payload are the ULP's, which no field
    names, so both are kept as octets, unless a :class:`DDPContext` names RDMAP as
    the ULP: then the RsvdULP field is read as RDMAP's Control Field, and an
    Untagged Buffer's Invalidate STag (:rfc:`5040#section-4.1`), and the RDMA Read
    Request and Terminate Headers after the DDP header are read
    (:rfc:`5040#section-4.4`, :rfc:`5040#section-4.8`). A DDP Stream Session Control
    message, which one of identifier 17 and a construction with ``function`` are,
    holds its Function Code and Private Data (:rfc:`5043#section-5.2.3`). A DDP
    Version other than 1 and a Function Code :rfc:`5043` does not define are
    refused, as are, under RDMAP, an RDMA Version other than 0 and 1 and an OpCode
    :rfc:`5040` does not define, as no format is known for any of them.

    A chunk breaking one of these format and value rules warns on a parse and is
    refused on a construction, as :ref:`rfc-conformance` has it:

    * a DDP Rsvd field other than zero (:rfc:`5041#section-4.1`);
    * Private Data longer than 512 octets, or in a DDP Stream Session Terminate
      (:rfc:`5043#section-5.2.3`);

    and, under RDMAP alone:

    * an RDMAP Rsv field other than zero (:rfc:`5040#section-4.1`), and a Terminate
      Header Reserved field other than zero (:rfc:`5040#section-4.8`);
    * a Tagged flag, a Queue Number or an Invalidate STag other than its OpCode
      takes (:rfc:`5040#section-4.1`);
    * ULP Payload in an RDMA Read Request or a Terminate (:rfc:`5040#section-4.2`);
    * a Terminate Control whose Layer, EType and Error Code are not a combination
      Figure 9 of :rfc:`5040#section-4.8` lists, those of the LLP taken as any
      (:data:`~pcapkit.protocols.application.ddp.const.RDMAP_TERMINATE_ERRORS`).

    """

    ##########################################################################
    # Properties.
    ##########################################################################

    @property
    def name(self) -> 'Literal["Direct Data Placement"]':
        """Name of current protocol."""
        return 'Direct Data Placement'

    @property
    def length(self) -> 'int':
        """Header length of current protocol -- the octets of its chunk."""
        return len(self.__header__.data)

    ##########################################################################
    # Methods.
    ##########################################################################

    @classmethod
    def id(cls) -> 'tuple[Literal["DDP"]]':
        """Index ID of the protocol.

        Returns:
            Index ID of the protocol.

        """
        return ('DDP',)

    def read(self, length: 'Optional[int]' = None, **kwargs: 'Any') -> 'Data_DDP':  # pylint: disable=unused-argument
        """Read Direct Data Placement (DDP).

        Args:
            length: Length of packet data.
            **kwargs: Arbitrary keyword arguments; ``alias``, the payload protocol
                identifier SCTP dispatched on, and ``function``, which a
                construction gives, tell a DDP Stream Session Control message.

        Returns:
            Parsed packet data.

        Raises:
            ProtocolError: If the chunk is malformed, or of a version, an OpCode
                under RDMAP or a Function Code the RFCs do not define; or, on a
                construction, if it breaks a format or value rule the class lists.

        Warns:
            ProtocolWarning: If, on a parse or a rebuild, it breaks such a rule,
                once per rule.

        """
        data = self.__header__.data
        if len(data) < DDP_SSN_LENGTH:
            raise ProtocolError(f'DDP: invalid format: {len(data)} octet(s) for the DDP-SSN')
        ddp = Data_DDP(ssn=int.from_bytes(data[:DDP_SSN_LENGTH], 'big'))

        # NOTE: The code a layer was dispatched on is its ``alias``, an SCTP PPID member here.
        alias = kwargs.get('alias')
        control = Enum_PayloadProtocolIdentifier.DDP_Stream_Session_Control
        if kwargs.get('function') is not None or (isinstance(alias, Enum_PayloadProtocolIdentifier)
                                                 and alias == control):
            if len(data) < DDP_CONTROL_LENGTH:
                raise ProtocolError(f'DDP: invalid format: {len(data)} octet(s) for the session control')
            function = int.from_bytes(data[DDP_SSN_LENGTH:DDP_CONTROL_LENGTH], 'big')
            if function not in DDP_FUNCTIONS:
                raise ProtocolError(f'DDP: unsupported function code: {function:#05x}')
            private = data[DDP_CONTROL_LENGTH:]
            if private and function == DDP_TERMINATE:
                nonconforming(f'DDP: invalid private data: {len(private)} octet(s) in a Terminate')
            if len(private) > DDP_PRIVATE_DATA:
                nonconforming(f'DDP: invalid private data: {len(private)} octet(s), more than {DDP_PRIVATE_DATA}')
            ddp.__update__(function=function, data=private)
            return ddp

        fields, payload = self._read_segment(data)
        ddp.__update__(**fields, data=payload)
        return ddp

    def make(self, *,
             ssn: 'int' = 0,
             function: 'Optional[int]' = None,
             tagged: 'Optional[bool]' = None,
             last: 'Optional[bool]' = None,
             reserved: 'Optional[int]' = None,
             version: 'Optional[int]' = None,
             rsvdulp: 'Optional[bytes | bytearray]' = None,
             rdmap_version: 'Optional[int]' = None,
             rdmap_reserved: 'Optional[int]' = None,
             opcode: 'Optional[int]' = None,
             stag: 'Optional[int]' = None,
             invalidate: 'Optional[int]' = None,
             queue: 'Optional[int]' = None,
             msn: 'Optional[int]' = None,
             offset: 'Optional[int]' = None,
             read_request: 'Optional[Mapping[str, Any]]' = None,
             terminate: 'Optional[Mapping[str, Any]]' = None,
             data: 'bytes | bytearray' = b'',
             **kwargs: 'Any') -> 'Schema_DDP':
        """Make (construct) packet data.

        A DDP Stream Session Control message is made where ``function`` is given,
        and a DDP Segment Chunk otherwise, of its RDMAP fields where a
        :class:`DDPContext` names RDMAP, and of its RsvdULP field where none does.

        Args:
            ssn: DDP Source Sequence Number (DDP-SSN).
            function: Function Code, of a DDP Stream Session Control message.
            tagged: T, Tagged flag; :obj:`None` for the one ``opcode`` takes, or
                zero without RDMAP.
            last: L, Last flag; :obj:`None` for one.
            reserved: Rsvd; :obj:`None` for zero.
            version: DV, DDP Version; :obj:`None` for one.
            rsvdulp: RsvdULP, its octets, without RDMAP; :obj:`None` for zeros.
            rdmap_version: RV, RDMA Version, under RDMAP; :obj:`None` for one.
            rdmap_reserved: Rsv, under RDMAP; :obj:`None` for zero.
            opcode: RDMA Message OpCode, of a DDP Segment Chunk under RDMAP.
            stag: STag, of a segment to a Tagged Buffer; :obj:`None` for zero.
            invalidate: Invalidate STag, of a segment to an Untagged Buffer under
                RDMAP; :obj:`None` for zero.
            queue: QN, of a segment to an Untagged Buffer; :obj:`None` for the one
                ``opcode`` takes, or zero without RDMAP.
            msn: MSN, of a segment to an Untagged Buffer; :obj:`None` for one.
            offset: TO or MO; :obj:`None` for zero.
            read_request: RDMA Read Request Header, of an RDMA Read Request, a
                mapping of its fields, each zero where not given.
            terminate: Terminate Header, of a Terminate, a mapping of its fields as
                :meth:`read` returns them; a flag not given is set where the header
                it names is given.
            data: Private Data, or ULP Payload.
            **kwargs: Arbitrary keyword arguments.

        Returns:
            Constructed packet data.

        Raises:
            ProtocolError: If a field is given that the chunk does not carry, or one
                it cannot be made without is not; if a field does not fit its bits;
                or if ``data`` is not octets, or ``rsvdulp`` not the octets of its
                field.

        """
        if not isinstance(data, (bytes, bytearray)):
            raise ProtocolError(f'DDP: invalid data: {data!r}')
        head = self._make_pack(self._make_uint(ssn, bits=16, name='DDP-SSN'), size=2)
        segment = {
            'tagged': tagged, 'last': last, 'reserved': reserved, 'version': version, 'rsvdulp': rsvdulp,
            'rdmap_version': rdmap_version, 'rdmap_reserved': rdmap_reserved, 'opcode': opcode, 'stag': stag,
            'invalidate': invalidate, 'queue': queue, 'msn': msn, 'offset': offset,
            'read_request': read_request, 'terminate': terminate,
        }

        if function is not None:
            given = [name for name, value in segment.items() if value is not None]
            if given:
                raise ProtocolError(f'DDP: invalid session control: {", ".join(given)} given')
            function_code = self._make_uint(function, bits=16, name='function code')
            return Schema_DDP(data=head + self._make_pack(function_code, size=2) + bytes(data))

        rdmap = self._get_context(DDPContext) is not None
        names = ('rsvdulp',) if rdmap else ('rdmap_version', 'rdmap_reserved', 'opcode', 'invalidate',
                                            'read_request', 'terminate')
        given = [name for name in names if segment[name] is not None]
        if given:
            raise ProtocolError(f'DDP: invalid segment: {", ".join(given)} given, '
                                f'{"under" if rdmap else "without"} a DDPContext naming RDMAP')
        if opcode is None and rdmap:
            raise ProtocolError("DDP: invalid format: no 'opcode' or 'function' given")
        code = None if opcode is None else self._make_uint(opcode, bits=4, name='opcode')
        if tagged is None:
            tagged = code in RDMAP_TAGGED
        first = ((self._make_uint(tagged, bits=1, name='tagged flag') << 7)
                 | (self._make_uint(True if last is None else last, bits=1, name='last flag') << 6)
                 | (self._make_uint(0 if reserved is None else reserved, bits=4, name='reserved') << 2)
                 | self._make_uint(DDP_VERSION if version is None else version, bits=2, name='DDP version'))
        if code is None:
            ulp = bytes(DDP_RSVDULP[bool(tagged)]) if rsvdulp is None else rsvdulp
            if not isinstance(ulp, (bytes, bytearray)) or len(ulp) != DDP_RSVDULP[bool(tagged)]:
                raise ProtocolError(f'DDP: invalid RsvdULP: {ulp!r}')
        else:
            ulp = bytes([(self._make_uint(1 if rdmap_version is None else rdmap_version, bits=2,
                                          name='RDMA version') << 6)
                         | (self._make_uint(0 if rdmap_reserved is None else rdmap_reserved, bits=2,
                                            name='RDMAP reserved') << 4)
                         | code])
            if not tagged:
                ulp += self._make_pack(self._make_uint(invalidate or 0, bits=32, name='invalidate STag'), size=4)
        header = head + bytes([first]) + bytes(ulp)
        if tagged:
            if invalidate is not None or queue is not None or msn is not None:
                raise ProtocolError('DDP: invalid tagged segment: untagged fields given')
            header += (self._make_pack(self._make_uint(stag or 0, bits=32, name='STag'), size=4)
                       + self._make_pack(self._make_uint(offset or 0, bits=64, name='tagged offset'), size=8))
        else:
            if stag is not None:
                raise ProtocolError('DDP: invalid untagged segment: STag given')
            default = 0 if code is None else RDMAP_QUEUES.get(code, 0)
            header += (self._make_pack(self._make_uint(default if queue is None else queue,
                                                       bits=32, name='queue number'), size=4)
                       + self._make_pack(self._make_uint(1 if msn is None else msn, bits=32,
                                                         name='message sequence number'), size=4)
                       + self._make_pack(self._make_uint(offset or 0, bits=32, name='message offset'), size=4))
        if code is None:
            return Schema_DDP(data=header + bytes(data))

        if (read_request is None) == (code == RDMAP_READ_REQUEST):
            raise ProtocolError(f'DDP: invalid read request: {read_request!r} for opcode {code}')
        if (terminate is None) == (code == RDMAP_TERMINATE):
            raise ProtocolError(f'DDP: invalid terminate: {terminate!r} for opcode {code}')
        if read_request is not None:
            header += self._make_read_request(read_request)
        if terminate is not None:
            header += self._make_terminate(terminate)
        return Schema_DDP(data=header + bytes(data))

    ##########################################################################
    # Data models.
    ##########################################################################

    def __length_hint__(self) -> 'int':
        """Return an estimated length for the object, the octets of a DDP-SSN and the
        DDP header of a segment to a Tagged Buffer."""
        return DDP_SSN_LENGTH + DDP_TAGGED_LENGTH

    ##########################################################################
    # Utilities.
    ##########################################################################

    @classmethod
    def _make_data(cls, data: 'Data_DDP') -> 'dict[str, Any]':  # type: ignore[override]
        """Create key-value pairs from ``data`` for protocol construction.

        Args:
            data: protocol data

        Returns:
            Key-value pairs for protocol construction.

        """
        names = ('function', 'tagged', 'last', 'reserved', 'version', 'rsvdulp', 'rdmap_version', 'rdmap_reserved',
                 'opcode', 'stag', 'invalidate', 'queue', 'msn', 'offset', 'read_request', 'terminate')
        fields = {name: data.get(name) for name in names}  # type: dict[str, Any]
        fields.update(ssn=data.ssn, data=data.data)
        return fields

    def _read_segment(self, data: 'bytes') -> 'tuple[dict[str, Any], bytes]':
        """Read a DDP Segment Chunk.

        Args:
            data: The chunk.

        Returns:
            The fields of its headers, and its ULP Payload.

        Raises:
            ProtocolError: If it is malformed, or of a version, or an OpCode under
                RDMAP, the RFCs do not define.

        Warns:
            ProtocolWarning: If it breaks a format or value rule the class lists.

        """
        if len(data) < DDP_SSN_LENGTH + 2:
            raise ProtocolError(f'DDP: invalid format: {len(data)} octet(s) for the DDP header')
        first, control = data[2], data[3]
        tagged, version = bool(first & 0x80), first & 0x03
        if version != DDP_VERSION:
            raise ProtocolError(f'DDP: unsupported DDP version: {version}')
        end = DDP_SSN_LENGTH + (DDP_TAGGED_LENGTH if tagged else DDP_UNTAGGED_LENGTH)
        if len(data) < end:
            raise ProtocolError(f'DDP: invalid format: {len(data)} octet(s) for the DDP header')
        rdmap = self._get_context(DDPContext) is not None
        rdmap_version, opcode = control >> 6, control & 0x0F
        if rdmap and rdmap_version not in RDMAP_VERSIONS:
            raise ProtocolError(f'DDP: unsupported RDMA version: {rdmap_version}')
        if rdmap and opcode not in RDMAP_OPCODES:
            raise ProtocolError(f'DDP: unsupported RDMA opcode: {opcode:#x}')

        reserved, rdmap_reserved = (first >> 2) & 0x0F, (control >> 4) & 0x03
        if reserved:
            nonconforming(f'DDP: invalid Rsvd field: {reserved:#x}, not zero')
        fields = {'tagged': tagged, 'last': bool(first & 0x40), 'reserved': reserved,
                  'version': version}  # type: dict[str, Any]
        if rdmap:
            if rdmap_reserved:
                nonconforming(f'DDP: invalid RDMAP Rsv field: {rdmap_reserved:#x}, not zero')
            if tagged != (opcode in RDMAP_TAGGED):
                nonconforming(f'DDP: invalid tagged flag: {int(tagged)} of opcode {opcode}')
            fields.update(rdmap_version=rdmap_version, rdmap_reserved=rdmap_reserved, opcode=opcode)
        else:
            fields.update(rsvdulp=data[3:3 + DDP_RSVDULP[tagged]])

        if tagged:
            fields.update(stag=int.from_bytes(data[4:8], 'big'), offset=int.from_bytes(data[8:16], 'big'))
        else:
            invalidate, queue = int.from_bytes(data[4:8], 'big'), int.from_bytes(data[8:12], 'big')
            if rdmap:
                if invalidate and opcode not in RDMAP_INVALIDATE:
                    nonconforming(f'DDP: invalid invalidate STag: {invalidate:#010x} of opcode {opcode}, not zero')
                if opcode in RDMAP_QUEUES and queue != RDMAP_QUEUES[opcode]:
                    nonconforming(f'DDP: invalid queue number: {queue} of opcode {opcode}, '
                                  f'not {RDMAP_QUEUES[opcode]}')
                fields.update(invalidate=invalidate)
            fields.update(queue=queue, msn=int.from_bytes(data[12:16], 'big'),
                          offset=int.from_bytes(data[16:20], 'big'))

        payload = data[end:]
        if not rdmap:
            return fields, payload
        if opcode == RDMAP_READ_REQUEST:
            if len(payload) < RDMAP_READ_REQUEST_LENGTH:
                raise ProtocolError(f'DDP: invalid format: {len(payload)} octet(s) for the read request header')
            values, pos = {}, 0
            for name, bits in RDMAP_READ_REQUEST_FIELDS:
                values[name] = int.from_bytes(payload[pos:pos + bits // 8], 'big')
                pos += bits // 8
            fields['read_request'] = Data_ReadRequest(**values)
            payload = payload[RDMAP_READ_REQUEST_LENGTH:]
        elif opcode == RDMAP_TERMINATE:
            fields['terminate'], payload = self._read_terminate(payload)
        if payload and opcode in RDMAP_NO_PAYLOAD:
            nonconforming(f'DDP: invalid ULP payload: {len(payload)} octet(s) of opcode {opcode}')
        return fields, payload

    def _make_read_request(self, item: 'Mapping[str, Any]') -> 'bytes':
        """Make an RDMA Read Request Header.

        Args:
            item: Its fields, each zero where not given.

        Returns:
            Its octets.

        Raises:
            ProtocolError: If ``item`` is not a mapping, or a field does not fit.

        """
        if not hasattr(item, 'get'):
            raise ProtocolError(f'DDP: invalid read request: {item!r}')
        return b''.join(self._make_pack(self._make_uint(item.get(name, 0), bits=bits, name=name), size=bits // 8)
                        for name, bits in RDMAP_READ_REQUEST_FIELDS)

    def _read_terminate(self, data: 'bytes') -> 'tuple[Data_Terminate, bytes]':
        """Read a Terminate Header.

        Args:
            data: The octets after the DDP header.

        Returns:
            The Terminate Header, and the octets after it.

        Raises:
            ProtocolError: If the header, or a header it includes, runs past ``data``.

        Warns:
            ProtocolWarning: If its Layer, EType and Error Code are not a combination
                Figure 9 of :rfc:`5040#section-4.8` lists, or its Reserved field is
                not zero.

        """
        if len(data) < RDMAP_TERMINATE_LENGTH:
            raise ProtocolError(f'DDP: invalid format: {len(data)} octet(s) for the terminate header')
        word = int.from_bytes(data[:RDMAP_TERMINATE_LENGTH], 'big')
        layer, etype, code = word >> 28, (word >> 24) & 0x0F, (word >> 16) & 0xFF
        codes = RDMAP_TERMINATE_ERRORS.get((layer, etype), ())
        if layer != RDMAP_TERMINATE_LLP and codes is not None and code not in codes:
            nonconforming(f'DDP: invalid terminate control: layer {layer:#x}, error type {etype:#x}, '
                          f'error code {code:#04x}')
        if word & 0x1FFF:
            nonconforming(f'DDP: invalid terminate reserved field: {word & 0x1FFF:#x}, not zero')
        terminate = Data_Terminate(layer=layer, etype=etype, code=code,
                                   segment_length_valid=bool(word & 0x8000), ddp_header_included=bool(word & 0x4000),
                                   rdma_header_included=bool(word & 0x2000), reserved=word & 0x1FFF)

        pos = RDMAP_TERMINATE_LENGTH
        if terminate.ddp_header_included:
            if len(data) < pos + 3:
                raise ProtocolError(f'DDP: invalid format: {len(data) - pos} octet(s) for the terminated DDP header')
            end = pos + 2 + (DDP_TAGGED_LENGTH if data[pos + 2] & 0x80 else DDP_UNTAGGED_LENGTH)
            if len(data) < end:
                raise ProtocolError(f'DDP: invalid format: {len(data) - pos} octet(s) for the terminated DDP header')
            terminate.__update__(segment_length=int.from_bytes(data[pos:pos + 2], 'big'), ddp_header=data[pos + 2:end])
            pos = end
        if terminate.rdma_header_included:
            if len(data) < pos + RDMAP_READ_REQUEST_LENGTH:
                raise ProtocolError(f'DDP: invalid format: {len(data) - pos} octet(s) for the terminated RDMA header')
            terminate.__update__(rdma_header=data[pos:pos + RDMAP_READ_REQUEST_LENGTH])
            pos += RDMAP_READ_REQUEST_LENGTH
        return terminate, data[pos:]

    def _make_terminate(self, item: 'Mapping[str, Any]') -> 'bytes':
        """Make a Terminate Header.

        Args:
            item: Its fields, as :meth:`read` returns them; a flag not given is set
                where the header it names is given.

        Returns:
            Its octets.

        Raises:
            ProtocolError: If ``item`` is not a mapping; if a field does not fit; or
                if a header is given its flag does not include, or is not given, or
                not of its size, where its flag does.

        """
        if not hasattr(item, 'get'):
            raise ProtocolError(f'DDP: invalid terminate: {item!r}')
        ddp_header, rdma_header = item.get('ddp_header'), item.get('rdma_header')
        ddp_flag = item.get('ddp_header_included', ddp_header is not None)
        rdma_flag = item.get('rdma_header_included', rdma_header is not None)
        word = ((self._make_uint(item.get('layer', 0), bits=4, name='layer') << 28)
                | (self._make_uint(item.get('etype', 0), bits=4, name='error type') << 24)
                | (self._make_uint(item.get('code', 0), bits=8, name='error code') << 16)
                | (self._make_uint(item.get('segment_length_valid', False), bits=1, name='M bit') << 15)
                | (self._make_uint(ddp_flag, bits=1, name='D bit') << 14)
                | (self._make_uint(rdma_flag, bits=1, name='R bit') << 13)
                | self._make_uint(item.get('reserved', 0), bits=13, name='reserved'))
        value = self._make_pack(word, size=RDMAP_TERMINATE_LENGTH)

        if (ddp_header is None) == bool(ddp_flag):
            raise ProtocolError(f'DDP: invalid terminated DDP header: {ddp_header!r}, D bit {int(ddp_flag)}')
        if ddp_header is not None:
            if not isinstance(ddp_header, (bytes, bytearray)) or len(ddp_header) != (
                    DDP_TAGGED_LENGTH if ddp_header[:1] and ddp_header[0] & 0x80 else DDP_UNTAGGED_LENGTH):
                raise ProtocolError(f'DDP: invalid terminated DDP header: {ddp_header!r}')
            value += (self._make_pack(self._make_uint(item.get('segment_length', 0), bits=16,
                                                      name='DDP segment length'), size=2) + bytes(ddp_header))
        elif item.get('segment_length') is not None:
            raise ProtocolError('DDP: invalid terminate: DDP segment length given without the DDP header')

        if (rdma_header is None) == bool(rdma_flag):
            raise ProtocolError(f'DDP: invalid terminated RDMA header: {rdma_header!r}, R bit {int(rdma_flag)}')
        if rdma_header is not None:
            value += self._make_octets(rdma_header, size=RDMAP_READ_REQUEST_LENGTH, name='terminated RDMA header')
        return value
