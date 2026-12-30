SCTP - Stream Control Transmission Protocol
===========================================

.. module:: pcapkit.protocols.transport.sctp
.. module:: pcapkit.protocols.transport.sctp.protocol

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.transport.sctp.CRC32C_TABLE``, with no alias: it is in this
   module, and :mod:`pcapkit.protocols.transport.sctp` exports the protocol class alone
   (:issue:`2534`).

.. versionremoved:: 1.13.0

   ``SCTP.checksum_valid``, ``SCTP.validate_checksum``, ``SCTP.calculate_checksum``
   and ``SCTP.crc32c``, ``pcapkit.protocols.transport.sctp.protocol.CRC32C_TABLE``
   and ``pcapkit.protocols.transport.sctp.const``, with no alias: a parse records
   ``checksum_status`` under :data:`~pcapkit.utilities.config.CHECKSUM_VERIFY`,
   and :mod:`pcapkit.corekit.checksum.crc` computes the CRC32c (:issue:`3949`).

:mod:`pcapkit.protocols.transport.sctp.protocol` contains
:class:`~pcapkit.protocols.transport.sctp.protocol.SCTP`,
which implements the extractor for Stream Control
Transmission Protocol (SCTP) [*]_, whose structure is:

======= ========= ========================= =======================================
Octets      Bits        Name                    Description
======= ========= ========================= =======================================
  0           0   ``sctp.srcport``          Source Port
  2          16   ``sctp.dstport``          Destination Port
  4          32   ``sctp.vtag``             Verification Tag
  8          64   ``sctp.chksum``           Checksum (CRC32c)
  12         96   ``sctp.chunks``           Chunks
======= ========= ========================= =======================================

.. autoclass:: pcapkit.protocols.transport.sctp.protocol.SCTP
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __checksum__
      :no-value:

   .. autoattribute:: __proto__
      :no-value:

   .. autoattribute:: __proto_bits__

   .. autoattribute:: __proto_key__
      :no-value:

   .. autoattribute:: __chunk__
      :no-value:

   .. autoattribute:: __parameter__
      :no-value:

   .. autoattribute:: __cause__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length
   .. autoproperty:: src
   .. autoproperty:: dst
   .. autoproperty:: ppid

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: analyze
   .. automethod:: register
   .. automethod:: register_chunk
   .. automethod:: register_parameter
   .. automethod:: register_cause
   .. automethod:: index_member
   .. automethod:: unpack

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _read_sctp_chunks
   .. automethod:: _make_sctp_chunks
   .. automethod:: _decode_next_layer
   .. automethod:: _read_chunk_donone
   .. automethod:: _read_chunk_data
   .. automethod:: _read_chunk_init
   .. automethod:: _read_chunk_init_ack
   .. automethod:: _read_chunk_sack
   .. automethod:: _read_chunk_heartbeat
   .. automethod:: _read_chunk_heartbeat_ack
   .. automethod:: _read_chunk_abort
   .. automethod:: _read_chunk_shutdown
   .. automethod:: _read_chunk_shutdown_ack
   .. automethod:: _read_chunk_error
   .. automethod:: _read_chunk_cookie_echo
   .. automethod:: _read_chunk_cookie_ack
   .. automethod:: _read_chunk_shutdown_complete
   .. automethod:: _read_chunk_i_data
   .. automethod:: _read_chunk_pad
   .. automethod:: _read_chunk_forward_tsn
   .. automethod:: _read_chunk_i_forward_tsn
   .. automethod:: _read_param_donone
   .. automethod:: _read_param_hbinfo
   .. automethod:: _read_param_ipv4
   .. automethod:: _read_param_ipv6
   .. automethod:: _read_param_cookie
   .. automethod:: _read_param_unrecognized
   .. automethod:: _read_param_preservative
   .. automethod:: _read_param_hostname
   .. automethod:: _read_param_addrtypes
   .. automethod:: _read_param_pad
   .. automethod:: _read_param_extensions
   .. automethod:: _read_param_forward_tsn_supported
   .. automethod:: _read_cause_donone
   .. automethod:: _read_cause_invalid_stream
   .. automethod:: _read_cause_missing_param
   .. automethod:: _read_cause_stale_cookie
   .. automethod:: _read_cause_out_of_resource
   .. automethod:: _read_cause_unresolvable_addr
   .. automethod:: _read_cause_unrecognized_chunk
   .. automethod:: _read_cause_invalid_param
   .. automethod:: _read_cause_unrecognized_params
   .. automethod:: _read_cause_no_user_data
   .. automethod:: _read_cause_cookie_shutdown
   .. automethod:: _read_cause_restart_addr
   .. automethod:: _read_cause_user_abort
   .. automethod:: _read_cause_protocol_violation
   .. automethod:: _make_chunk_donone
   .. automethod:: _make_chunk_data
   .. automethod:: _make_chunk_init
   .. automethod:: _make_chunk_init_ack
   .. automethod:: _make_chunk_sack
   .. automethod:: _make_chunk_heartbeat
   .. automethod:: _make_chunk_heartbeat_ack
   .. automethod:: _make_chunk_abort
   .. automethod:: _make_chunk_shutdown
   .. automethod:: _make_chunk_shutdown_ack
   .. automethod:: _make_chunk_error
   .. automethod:: _make_chunk_cookie_echo
   .. automethod:: _make_chunk_cookie_ack
   .. automethod:: _make_chunk_shutdown_complete
   .. automethod:: _make_chunk_i_data
   .. automethod:: _make_chunk_pad
   .. automethod:: _make_chunk_forward_tsn
   .. automethod:: _make_chunk_i_forward_tsn
   .. automethod:: _make_param_donone
   .. automethod:: _make_param_hbinfo
   .. automethod:: _make_param_ipv4
   .. automethod:: _make_param_ipv6
   .. automethod:: _make_param_cookie
   .. automethod:: _make_param_unrecognized
   .. automethod:: _make_param_preservative
   .. automethod:: _make_param_hostname
   .. automethod:: _make_param_addrtypes
   .. automethod:: _make_param_pad
   .. automethod:: _make_param_extensions
   .. automethod:: _make_param_forward_tsn_supported
   .. automethod:: _make_cause_donone
   .. automethod:: _make_cause_invalid_stream
   .. automethod:: _make_cause_missing_param
   .. automethod:: _make_cause_stale_cookie
   .. automethod:: _make_cause_out_of_resource
   .. automethod:: _make_cause_unresolvable_addr
   .. automethod:: _make_cause_unrecognized_chunk
   .. automethod:: _make_cause_invalid_param
   .. automethod:: _make_cause_unrecognized_params
   .. automethod:: _make_cause_no_user_data
   .. automethod:: _make_cause_cookie_shutdown
   .. automethod:: _make_cause_restart_addr
   .. automethod:: _make_cause_user_abort
   .. automethod:: _make_cause_protocol_violation
   .. automethod:: _get_payload
   .. automethod:: _make_sctp_chunk
   .. automethod:: _read_sctp_parameters
   .. automethod:: _make_sctp_parameters
   .. automethod:: _make_sctp_parameter
   .. automethod:: _read_sctp_causes
   .. automethod:: _make_sctp_causes
   .. automethod:: _make_sctp_cause
   .. automethod:: _make_param_types

.. _mimic-mode-sctp:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`.

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - SCTP, the checksum, :meth:`SCTP.read
       <pcapkit.protocols.transport.sctp.protocol.SCTP.read>` and
       :meth:`SCTP.make <pcapkit.protocols.transport.sctp.protocol.SCTP.make>`
     - unset
     - verified, and computed where it is not given, as the CRC32c of
       :rfc:`9260#section-6.8` over the whole packet; one given, zeros too, is
       built as given, as a rebuild gives the parsed one
   * -
     - ``wireshark``
     - as unset, since Wireshark verifies no SCTP checksum by default:
       ``dissect_sctp_packet`` verifies one only under its ``checksum``
       preference, ``None`` by default, and then as :rfc:`9260` has it
       (:file:`dissectors/packet-sctp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT verifies no SCTP checksum: ``SCTP.unpack`` keeps
       the field as read, but ``SCTP.__bytes__`` computes one given as zeros
       again, which :mod:`pcapkit` does not follow, so that a rebuild gives the
       parsed octets back (:file:`dpkt/sctp.py`)
   * -
     - ``scapy``
     - as unset, since Scapy verifies no SCTP checksum: ``SCTP.post_build``
       computes it, as :rfc:`9260` has it, only where the field is left out,
       and builds one given, zeros too, as given (:file:`scapy/layers/sctp.py`)
   * - SCTP, a chunk's Length,
       :func:`~pcapkit.protocols.transport.sctp.mimic.chunk_length_mimic`
     - unset
     - as for :ref:`TCP <mimic-mode-tcp>`, the Length padded to 4 octets (:rfc:`9260#section-3.2`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_sctp_chunk`` flags none;
       a SACK or SHUTDOWN whose fields run past its padded Length is refused,
       as ``dissect_sack_chunk`` reads the blocks its counts give and
       ``dissect_shutdown_chunk`` its TSN (:file:`dissectors/packet-sctp.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``SCTP.unpack`` steps over each
       chunk by its Length and keeps its value raw. DPKT pads only a DATA
       chunk's Length, which :mod:`pcapkit` does not follow, as it would
       misread a padded chunk of another type (:file:`dpkt/sctp.py`)
   * -
     - ``scapy``
     - it is read and built silently by its Length. Scapy hands on what
       follows a class of fixed or counted fields and sizes another's value
       by its Length, which :mod:`pcapkit` follows only as far as the Length,
       as its chunks size their padding by it. One whose fields run past the
       data Scapy keeps as ``Raw``, as its dissector fails on them, which
       :mod:`pcapkit` does not follow, as it frames the chunks by their
       Lengths (:file:`scapy/layers/sctp.py`, :file:`scapy/packet.py`)
   * - SCTP, a parameter's or error cause's Length,
       :func:`~pcapkit.protocols.transport.sctp.mimic.parameter_length_mimic`,
       :func:`~pcapkit.protocols.transport.sctp.mimic.heartbeat_parameter_length_mimic`
       and :func:`~pcapkit.protocols.transport.sctp.mimic.cause_length_mimic`
     - unset
     - as for a chunk (:rfc:`9260#section-3.2.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_parameters`` and
       ``dissect_error_causes`` hand each one on padded to 4 octets, the last
       what is left of its chunk's Length; one whose fields run past those is
       refused, as reading them throws, its list kept as octets as for any
       refused item (:issue:`3221`). A last parameter whose Length leaves
       padding inside its chunk's Length is as unset, as
       ``dissect_parameter`` flags it with
       ``ei_sctp_parameter_padding``; so is a HEARTBEAT's first parameter its
       chunk's value outlasts, as ``dissect_heartbeat_chunk`` hands it the
       value as its last parameter, refusing one whose fields run past the
       value, and those after it, which Wireshark reads none of.
       ``dissect_error_cause`` flags no cause (:file:`dissectors/packet-sctp.c`)
   * -
     - ``dpkt``
     - as unset: ``SCTP.unpack`` keeps a chunk's value raw (:file:`dpkt/sctp.py`)
   * -
     - ``scapy``
     - an IPv4 Address, IPv6 Address, Cookie Preservative or Forward-TSN
       Supported parameter is read and built silently by its fields, with no
       padding, whatever its Length, the next where they end, as
       ``_SCTPChunkParam.extract_padding`` hands the rest on; another, or one
       whose fields, padded as its Length gives, run past the list, of which
       ``ChunkParamField`` keeps the rest as ``Raw``, by its Length, silently.
       One whose fields alone reach into its chunk's padding keeps the list as
       octets, as Scapy keeps those its chunk's Length leaves as ``Raw``. A
       list the next item of which then fails to frame is kept as octets,
       where Scapy keeps the rest as ``Raw``, which :mod:`pcapkit` does not
       follow, as it keeps a list holding an item it cannot read whole
       (:issue:`3221`); so is one holding another parameter whose Length is
       below its four-octet header, its value sized by a negative length,
       which :mod:`pcapkit` does not follow, as that value takes in the items
       after it. An error cause is as unset, as ``SCTPChunkError`` and
       ``SCTPChunkAbort`` keep the causes as octets
       (:file:`scapy/layers/sctp.py`)
   * - SCTP, a last chunk, parameter or error cause cut inside its padding,
       its Length disagreeing with fields read whole,
       :class:`~pcapkit.protocols.transport.sctp.schema.PaddedOptionField`
     - unset
     - as with its padding present, the octets captured kept for its rebuild
       (:rfc:`9260#section-3.2`)
   * -
     - ``wireshark``
     - as with its padding present, whatever of it is kept:
       ``dissect_parameters`` and ``dissect_error_causes`` hand an item no
       more than its chunk's Length, and ``dissect_sctp_chunk`` reads a
       chunk's value within its Length, then what is kept of its padding; a
       capture cut ends the read there as a capture limit, not a flag
       (:file:`dissectors/packet-sctp.c`)
   * -
     - ``dpkt``
     - as with its padding present: DPKT reads no item, so a parameter or
       cause is as unset, and a chunk is read silently. So is it in DPKT with
       none of its padding kept, as ``Chunk.unpack`` takes its Length and
       keeps its value raw; with some or all kept, ``SCTP.unpack`` reads the
       next chunk where that Length ends, padding a DATA chunk's alone, and
       raises ``NeedData`` on the padding octets. :mod:`pcapkit` does not
       follow that, as for a padded chunk above, since it would misread a
       padded chunk of another type (:file:`dpkt/sctp.py`)
   * -
     - ``scapy``
     - as with its padding present, silently whatever of it is kept:
       ``ChunkParamField`` reads a chunk's parameters within its Length, and
       ``_SCTPChunkGuessPayload`` hands on what follows a chunk's fields, its
       padding kept included, as ``Padding`` below 4 octets, else as the
       chunk its first octet names, or ``Raw``. :mod:`pcapkit` follows that
       only as far as the Length, as its chunks size their padding by it
       (:file:`scapy/layers/sctp.py`)
   * - SCTP, a parameter's or error cause's Length ending inside fields the
       data ends inside before its padding does,
       :class:`~pcapkit.protocols.transport.sctp.schema.NestedOptionField`
     - unset
     - warned of, as with its padding present, since the Length alone breaks
       :rfc:`9260#section-3.2.1`; the list is kept as octets, as its fields
       cannot be read
   * -
     - ``wireshark``
     - refused, its list kept as octets as for any refused item
       (:issue:`3221`), as ``dissect_init_chunk``, ``dissect_heartbeat_chunk``,
       ``dissect_abort_chunk`` and ``dissect_error_chunk`` hand the list no
       more than the chunk's Length, past which reading the fields throws
       (:file:`dissectors/packet-sctp.c`)
   * -
     - ``dpkt``
     - as unset, as DPKT reads no item: ``Chunk.unpack`` keeps a chunk's value
       raw. With some of the chunk's padding kept, ``SCTP.unpack`` raises
       ``NeedData`` on it, which :mod:`pcapkit` does not follow, since it
       would misread a padded chunk of another type (:file:`dpkt/sctp.py`)
   * -
     - ``scapy``
     - a parameter is kept as octets silently, as ``ChunkParamField`` keeps
       one its class cannot read as ``Raw``. An error cause is as unset, as
       ``SCTPChunkError`` and ``SCTPChunkAbort`` keep the causes as octets
       (:file:`scapy/layers/sctp.py`)
   * - SCTP, a last chunk's Length ending inside fields the data ends inside
       before its padding does,
       :class:`~pcapkit.protocols.transport.sctp.schema.PaddedOptionField`
     - unset
     - warned of once and read on, as with its padding present, since the
       Length alone breaks :rfc:`9260#section-3.2`, the octets captured kept
       for its rebuild; its fields past the data are the cut's, not an overrun
       (:meth:`Chunk.pre_unpack
       <pcapkit.protocols.transport.sctp.schema.Chunk.pre_unpack>`)
   * -
     - ``wireshark``
     - a SACK or SHUTDOWN is refused, as ``dissect_sctp_chunks`` hands a chunk
       no more than the octets left, and ``dissect_sack_chunk`` and
       ``dissect_shutdown_chunk`` read its fields past them, which throws;
       another is read silently, as its dissector checks its Length before
       reading its fields (:file:`dissectors/packet-sctp.c`)
   * -
     - ``dpkt``
     - read silently, as DPKT reads it with none of its padding kept:
       ``Chunk.unpack`` takes its Length and keeps its value raw. With some
       kept, ``SCTP.unpack`` reads the next chunk where that Length ends,
       padding a DATA chunk's alone, and raises ``NeedData`` on the padding
       octets, which :mod:`pcapkit` does not follow, as for a padded chunk
       above, since it would misread a padded chunk of another type
       (:file:`dpkt/sctp.py`)
   * -
     - ``scapy``
     - read silently. Scapy keeps the chunk as ``Raw`` silently, as its
       dissector fails on the class's fields past the data, which
       :mod:`pcapkit` does not follow, as it frames the chunks by their
       Lengths and keeps as octets only those past the last chunk the data
       holds (:class:`~pcapkit.protocols.transport.sctp.schema.ChunkListField`,
       :file:`scapy/layers/sctp.py`, :file:`scapy/packet.py`)
   * - SCTP, a chunk's or error cause's reserved bit set,
       :meth:`SCTP._read_sctp_chunks
       <pcapkit.protocols.transport.sctp.protocol.SCTP._read_sctp_chunks>`,
       :meth:`SCTP._read_sctp_causes
       <pcapkit.protocols.transport.sctp.protocol.SCTP._read_sctp_causes>`,
       :meth:`SCTP._read_chunk_i_forward_tsn
       <pcapkit.protocols.transport.sctp.protocol.SCTP._read_chunk_i_forward_tsn>`
     - unset
     - it is read on and warned of, rebuilt as read, and refused on
       construction, as a sender zeroes them: the flags of an INIT, INIT ACK,
       SACK, HEARTBEAT, HEARTBEAT ACK, SHUTDOWN, SHUTDOWN ACK, ERROR, COOKIE
       ECHO, COOKIE ACK, FORWARD TSN, PAD, I-FORWARD-TSN, AUTH, RE-CONFIG,
       ASCONF or ASCONF-ACK, which defines none (:rfc:`9260#section-3.2`,
       :rfc:`3758#section-3.2`, :rfc:`4820#section-3`, :rfc:`8260#section-2.3.1`,
       :rfc:`4895#section-5.1`, :rfc:`6525#section-3.1`), an I-FORWARD-TSN
       entry's Reserved
       (:rfc:`8260#section-2.3.1`), a DATA's ``Res`` bits
       (:rfc:`9260#section-3.3.1`), an ABORT's and a SHUTDOWN COMPLETE's
       Reserved bits (:rfc:`9260#section-3.3.7`, :rfc:`9260#section-3.3.13`),
       an Invalid Stream Identifier cause's Reserved
       (:rfc:`9260#section-3.3.10.1`), and an I-DATA's ``Res`` bits and
       Reserved (:rfc:`8260#section-2.1`)
   * -
     - ``wireshark``
     - it is read and built silently, with no expert info: ``dissect_sctp_chunk``
       shows the flags as ``sctp.chunk_flags``, ``dissect_data_chunk`` an
       I-DATA's Reserved as ``sctp.data_reserved``,
       ``dissect_i_forward_tsn_chunk`` an entry's as ``sctp.i_forward_tsn_res``,
       and ``dissect_invalid_stream_identifier_cause`` the cause's as
       ``sctp.cause_reserved`` (:file:`dissectors/packet-sctp.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``Chunk`` keeps the flags as an
       octet and the rest of the chunk as octets (:file:`dpkt/sctp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's chunks read them as
       ``reserved``, ``reserved_16`` or ``flags``, an ERROR's or ABORT's causes
       as ``error_causes`` octets, and an AUTH, ASCONF or ASCONF-ACK of a bare
       header as ``Raw``; it reads an I-FORWARD-TSN's entries
       through ``ChunkParamField`` as parameters, whose type is the Stream
       Identifier, rather than as ``SCTPIForwardSkip`` (:file:`scapy/layers/sctp.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.transport.sctp.schema

.. versionremoved:: 1.13.0

   ``pcapkit.protocols.transport.sctp.schema.chunk_length_mimic``,
   ``pcapkit.protocols.transport.sctp.schema.parameter_length_mimic``,
   ``pcapkit.protocols.transport.sctp.schema.heartbeat_parameter_length_mimic`` and
   ``pcapkit.protocols.transport.sctp.schema.cause_length_mimic``, no longer
   defined or exported there; import them from
   :mod:`pcapkit.protocols.transport.sctp.mimic` (:issue:`4338`).

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.transport.sctp``, with no alias: the module moved here
   (:issue:`2534`).

.. autoclass:: pcapkit.protocols.transport.sctp.schema.SCTP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.Chunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.UnknownChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.DATAChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.INITChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.INITACKChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.SACKChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.HeartbeatChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.HeartbeatACKChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.AbortChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.ShutdownChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.ShutdownACKChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.ErrorChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.CookieEchoChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.CookieACKChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.ShutdownCompleteChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.IDATAChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.PaddingChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.ForwardTSNChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.IForwardTSNChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.GapAckBlock
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.ForwardTSNStream
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.IForwardTSNStream
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.Parameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.UnknownParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.HeartbeatInfoParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.IPv4AddressParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.IPv6AddressParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.StateCookieParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.UnrecognizedParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.CookiePreservativeParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.HostNameAddressParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.SupportedAddressTypesParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.PaddingParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.SupportedExtensionsParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.ForwardTSNSupportedParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.ErrorCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.UnknownCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.InvalidStreamIdentifierCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.MissingMandatoryParameterCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.StaleCookieCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.OutOfResourceCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.UnresolvableAddressCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.UnrecognizedChunkTypeCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.InvalidMandatoryParameterCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.UnrecognizedParametersCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.NoUserDataCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.CookieReceivedWhileShuttingDownCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.RestartOfAnAssociationWithNewAddressesCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.UserInitiatedAbortCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.ProtocolViolationCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.PaddedOptionField
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.NestedOptionField
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.ChunkListField
   :members:
   :show-inheritance:

Type Stubs
~~~~~~~~~~

.. autoclass:: pcapkit.protocols.transport.sctp.schema.DATAChunkFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.TBitFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.schema.IForwardTSNStreamFlags
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.transport.sctp.schema.padding_length
.. autofunction:: pcapkit.protocols.transport.sctp.schema.pre_pack_padding
.. autofunction:: pcapkit.protocols.transport.sctp.schema.padded_length
.. autofunction:: pcapkit.protocols.transport.sctp.schema.bounded
.. autofunction:: pcapkit.protocols.transport.sctp.schema.nested_length
.. autofunction:: pcapkit.protocols.transport.sctp.schema.raw_padding_length
.. autofunction:: pcapkit.protocols.transport.sctp.schema.keep_raw
.. autofunction:: pcapkit.protocols.transport.sctp.schema.reported_octets
.. autofunction:: pcapkit.protocols.transport.sctp.schema.entries_length
.. autofunction:: pcapkit.protocols.transport.sctp.schema.whole_chunks_length

Data Models
-----------

.. module:: pcapkit.protocols.transport.sctp.data

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.data.transport.sctp``, with no alias: the module moved here
   (:issue:`2534`).

.. autoclass:: pcapkit.protocols.transport.sctp.data.SCTP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.DATAChunkFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.TBitFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.GapAckBlock
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.ForwardTSNStream
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.IForwardTSNStream
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.Chunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.UnknownChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.DATAChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.INITChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.INITACKChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.SACKChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.HeartbeatChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.HeartbeatACKChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.AbortChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.ShutdownChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.ShutdownACKChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.ErrorChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.CookieEchoChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.CookieACKChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.ShutdownCompleteChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.IDATAChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.PaddingChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.ForwardTSNChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.IForwardTSNChunk
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.Parameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.UnknownParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.HeartbeatInfoParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.IPv4AddressParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.IPv6AddressParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.StateCookieParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.UnrecognizedParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.CookiePreservativeParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.HostNameAddressParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.SupportedAddressTypesParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.PaddingParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.SupportedExtensionsParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.ForwardTSNSupportedParameter
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.ErrorCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.UnknownCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.InvalidStreamIdentifierCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.MissingMandatoryParameterCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.StaleCookieCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.OutOfResourceCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.UnresolvableAddressCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.UnrecognizedChunkTypeCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.InvalidMandatoryParameterCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.UnrecognizedParametersCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.NoUserDataCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.CookieReceivedWhileShuttingDownCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.RestartOfAnAssociationWithNewAddressesCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.UserInitiatedAbortCause
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.sctp.data.ProtocolViolationCause
   :members:
   :show-inheritance:

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.transport.sctp.mimic

.. versionadded:: 1.13.0

.. autofunction:: pcapkit.protocols.transport.sctp.mimic.chunk_length_mimic

.. autofunction:: pcapkit.protocols.transport.sctp.mimic.parameter_length_mimic

.. autofunction:: pcapkit.protocols.transport.sctp.mimic.heartbeat_parameter_length_mimic

.. autofunction:: pcapkit.protocols.transport.sctp.mimic.cause_length_mimic

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Stream_Control_Transmission_Protocol
