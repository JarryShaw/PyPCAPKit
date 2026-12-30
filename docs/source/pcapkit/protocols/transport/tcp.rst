TCP - Transmission Control Protocol
===================================

.. module:: pcapkit.protocols.transport.tcp
.. module:: pcapkit.protocols.transport.tcp.protocol

:mod:`pcapkit.protocols.transport.tcp.protocol` contains
:class:`~pcapkit.protocols.transport.tcp.protocol.TCP` only,
which implements the extractor for Transmission Control
Protocol (TCP) [*]_, whose structure is:

======= ========= ========================= =======================================
Octets      Bits        Name                    Description
======= ========= ========================= =======================================
  0           0   ``tcp.srcport``           Source Port
  2          16   ``tcp.dstport``           Destination Port
  4          32   ``tcp.seq``               Sequence Number
  8          64   ``tcp.ack``               Acknowledgement Number (if ACK set)
  12         96   ``tcp.hdr_len``           Data Offset
  12        100   ``tcp.flags.reserved``    Reserved (must be ``\x00``)
  12        103   ``tcp.flags.ns``          ECN Concealment Protection (NS)
  13        104   ``tcp.flags.cwr``         Congestion Window Reduced (CWR)
  13        105   ``tcp.flags.ece``         ECN-Echo (ECE)
  13        106   ``tcp.flags.urg``         Urgent (URG)
  13        107   ``tcp.flags.ack``         Acknowledgement (ACK)
  13        108   ``tcp.flags.psh``         Push Function (PSH)
  13        109   ``tcp.flags.rst``         Reset Connection (RST)
  13        110   ``tcp.flags.syn``         Synchronize Sequence Numbers (SYN)
  13        111   ``tcp.flags.fin``         Last Packet from Sender (FIN)
  14        112   ``tcp.window_size``       Size of Receive Window
  16        128   ``tcp.checksum``          Checksum
  18        144   ``tcp.urgent_pointer``    Urgent Pointer (if URG set)
  20        160   ``tcp.options``           TCP Options (if data offset > 5)
======= ========= ========================= =======================================

.. autoclass:: pcapkit.protocols.transport.tcp.protocol.TCP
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

   .. autoattribute:: __option__
      :no-value:

   .. autoattribute:: __mp_option__
      :no-value:

   .. rubric:: Properties

   .. autoproperty:: name
   .. autoproperty:: length
   .. autoproperty:: src
   .. autoproperty:: dst
   .. autoproperty:: connection

   .. rubric:: Methods

   .. automethod:: read
   .. automethod:: make
   .. automethod:: register_option
   .. automethod:: register_mp_option
   .. automethod:: index_member
   .. automethod:: unpack

   .. rubric:: Utilities

   .. automethod:: _make_data
   .. automethod:: _read_tcp_options
   .. automethod:: _make_tcp_options
   .. automethod:: _read_mode_donone
   .. automethod:: _read_mode_eool
   .. automethod:: _read_mode_nop
   .. automethod:: _read_mode_mss
   .. automethod:: _read_mode_ws
   .. automethod:: _read_mode_sackpmt
   .. automethod:: _read_mode_sack
   .. automethod:: _read_mode_echo
   .. automethod:: _read_mode_echore
   .. automethod:: _read_mode_ts
   .. automethod:: _read_mode_poc
   .. automethod:: _read_mode_pocsp
   .. automethod:: _read_mode_cc
   .. automethod:: _read_mode_ccnew
   .. automethod:: _read_mode_ccecho
   .. automethod:: _read_mode_chkreq
   .. automethod:: _read_mode_chksum
   .. automethod:: _read_mode_sig
   .. automethod:: _read_mode_scps
   .. automethod:: _read_mode_snack
   .. automethod:: _read_mode_recbound
   .. automethod:: _read_mode_correxp
   .. automethod:: _read_mode_qs
   .. automethod:: _read_mode_timeout
   .. automethod:: _read_mode_ao
   .. automethod:: _read_mode_mp
   .. automethod:: _read_mptcp_unknown
   .. automethod:: _read_mptcp_capable
   .. automethod:: _read_mptcp_join
   .. automethod:: _read_mptcp_dss
   .. automethod:: _read_mptcp_addaddr
   .. automethod:: _read_mptcp_remove
   .. automethod:: _read_mptcp_prio
   .. automethod:: _read_mptcp_fail
   .. automethod:: _read_mptcp_fastclose
   .. automethod:: _read_mptcp_tcprst
   .. automethod:: _read_mode_fastopen
   .. automethod:: _read_mode_eno
   .. automethod:: _read_mode_accecn
   .. automethod:: _read_mode_exp
   .. automethod:: _make_mode_donone
   .. automethod:: _make_mode_eool
   .. automethod:: _make_mode_nop
   .. automethod:: _make_mode_mss
   .. automethod:: _make_mode_ws
   .. automethod:: _make_mode_sackpmt
   .. automethod:: _make_mode_sack
   .. automethod:: _make_mode_echo
   .. automethod:: _make_mode_echore
   .. automethod:: _make_mode_ts
   .. automethod:: _make_mode_poc
   .. automethod:: _make_mode_pocsp
   .. automethod:: _make_mode_cc
   .. automethod:: _make_mode_ccnew
   .. automethod:: _make_mode_ccecho
   .. automethod:: _make_mode_chkreq
   .. automethod:: _make_mode_chksum
   .. automethod:: _make_mode_sig
   .. automethod:: _make_mode_scps
   .. automethod:: _make_mode_snack
   .. automethod:: _make_mode_recbound
   .. automethod:: _make_mode_correxp
   .. automethod:: _make_mode_qs
   .. automethod:: _make_mode_timeout
   .. automethod:: _make_mode_ao
   .. automethod:: _make_mode_mp
   .. automethod:: _make_mptcp_unknown
   .. automethod:: _make_mptcp_capable
   .. automethod:: _make_mptcp_join
   .. automethod:: _make_mptcp_dss
   .. automethod:: _make_mptcp_addaddr
   .. automethod:: _make_mptcp_remove
   .. automethod:: _make_mptcp_prio
   .. automethod:: _make_mptcp_fail
   .. automethod:: _make_mptcp_fastclose
   .. automethod:: _make_mptcp_tcprst
   .. automethod:: _make_mode_fastopen
   .. automethod:: _make_mode_eno
   .. automethod:: _make_mode_accecn
   .. automethod:: _make_mode_exp
   .. automethod:: _read_join_syn
   .. automethod:: _read_join_synack
   .. automethod:: _read_join_ack
   .. automethod:: _make_join_syn
   .. automethod:: _make_join_synack
   .. automethod:: _make_join_ack

.. _mimic-mode-tcp:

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
   * - TCP, a Reserved bit set, :meth:`TCP.read
       <pcapkit.protocols.transport.tcp.protocol.TCP.read>`
     - unset
     - it is read on and warned of, rebuilt as read, and refused on
       construction, as a sender zeroes them (:rfc:`9293#section-3.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_tcp`` reads them as
       ``tcp.flags.res`` with no expert info (:file:`dissectors/packet-tcp.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``TCP`` reads them as ``_rsv``
       (:file:`dpkt/tcp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``TCP`` reads them as
       ``reserved`` (:file:`scapy/layers/inet.py`)
   * - TCP, an option's Reserved bit set, :meth:`TCP._read_tcp_options
       <pcapkit.protocols.transport.tcp.protocol.TCP._read_tcp_options>`
     - unset
     - it is read on and warned of, rebuilt as read, and refused on
       construction: a Quick-Start Response's ``Resv.`` and ``R`` bits, which
       :rfc:`4782#section-4.2` reserves and gives no sender rule for (the
       zeroing of :rfc:`4782#section-3.1` is the IP option's), an MP_JOIN's
       (:rfc:`8684#section-3.2`), a DSS's (:rfc:`8684#section-3.3`) and an
       MP_TCPRST's ``U``, ``V`` and ``W`` flags (:rfc:`8684#section-3.6`), which
       a sender zeroes, and a REMOVE_ADDR's (:rfc:`8684#section-3.4.2`), an
       MP_PRIO's (:rfc:`8684#section-3.3.8`), an MP_FASTCLOSE's
       (:rfc:`8684#section-3.5`) and an MP_FAIL's (:rfc:`8684#section-3.7`),
       which their figures reserve and their text gives no sender rule for
   * -
     - ``wireshark``
     - it is read and built silently, with no expert info: ``dissect_tcpopt_qs``
       masks the ``Resv.`` bits off the rate and reads no nonce, and
       ``dissect_tcpopt_mptcp`` shows an MP_JOIN's and an MP_PRIO's flags
       through ``tcp_option_mptcp_join_flags``, which holds the backup flag
       alone, an MP_TCPRST's through ``tcp_option_mptcp_tcprst_flags``, an
       MP_JOIN ACK's, an MP_FASTCLOSE's and an MP_FAIL's Reserved as
       ``tcp.options.mptcp.reserved``, and masks a DSS's flags with ``0x1F``
       and a REMOVE_ADDR's subtype octet with ``0xF0`` (:file:`dissectors/packet-tcp.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``parse_opts`` keeps either option as
       octets (:file:`dpkt/tcp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as Scapy 2.8.0's ``TCPOptionsField``
       keeps an option of kind 27 or 30 as octets (:file:`scapy/layers/inet.py`)
   * - TCP, an MP_CAPABLE option's ``B`` flag set, :meth:`TCP._read_mptcp_capable
       <pcapkit.protocols.transport.tcp.protocol.TCP._read_mptcp_capable>`,
       :func:`~pcapkit.protocols.transport.tcp.mimic.capable_keeps_octets`
     - unset
     - it is warned of on a parse and a rebuild, and refused on a construction,
       and the octets after the flags are kept as ``data``: :rfc:`8684#section-3.1`
       has a sender clear it, and leaves the layout it sets to a later specification
   * -
     - ``wireshark``
     - it is read and built silently, as with ``B`` clear, and a construction
       given ``data`` is refused, as ``dissect_tcpopt_mptcp`` shows it as
       ``tcp.options.mptcp.extensibility.flag`` with no expert info and reads the
       keys by the Length either way (:file:`dissectors/packet-tcp.c`)
   * -
     - ``dpkt``
     - it is read and built silently, the octets after the flags kept as
       ``data``, and a construction given a key is refused, as ``parse_opts``
       keeps the option as octets (:file:`dpkt/tcp.py`)
   * -
     - ``scapy``
     - it is read and built silently, the octets after the flags kept as
       ``data``, and a construction given a key is refused, as Scapy 2.8.0's
       ``TCPOptionsField`` keeps an option of kind 30 as octets
       (:file:`scapy/layers/inet.py`)
   * - TCP, an option's Length,
       :func:`~pcapkit.protocols.transport.tcp.mimic.option_length_mimic`
     - unset
     - one that disagrees with the fields its RFC fixes ends at its Length, its
       surplus kept or itself read short, and is warned of on a parse and
       refused on a construction (:rfc:`9293#section-3.2`)
   * -
     - ``wireshark``
     - as unset, as ``tcp_option_len_check`` flags it (:issue:`3316`); a
       Partial Order or Alternate Checksum Request option is read and built
       silently, as ``tcp.option`` registers no dissector for it; a Multipath
       TCP option is read and built silently, but a short DSS, MP_FAIL,
       MP_FASTCLOSE or MP_TCPRST, or another subtype whose Length ends before its
       subtype's octet, or MP_CAPABLE's before its flags, is refused, as
       ``dissect_tcpopt_mptcp`` reads those within the Length
       (:file:`dissectors/packet-tcp.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``TCP.unpack`` keeps the options as
       raw octets (:file:`dpkt/tcp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``TCPOptionsField.m2i`` steps over
       each option by its Length and keeps a value of another size as octets
       (:file:`scapy/layers/inet.py`)
   * - TCP, a TCP-ENO option in a SYN segment, :meth:`TCP._read_mode_eno
       <pcapkit.protocols.transport.tcp.protocol.TCP._read_mode_eno>`
     - unset
     - a second TCP-ENO option (:rfc:`8547#section-4.1`), a second global
       suboption, one with a zero bit set (:rfc:`8547#section-4.2`), and a
       length byte that runs past the option or is followed by no TEP
       identifier with data each warn on a parse and are refused on a
       construction; after such a length byte the option, one a host ignores,
       keeps its contents as octets (:rfc:`8547#section-4.4`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``tcp.option`` registers no dissector
       for kind 69 and ``dissect_tcpopt_unknown`` keeps it as octets
       (:file:`dissectors/packet-tcp.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``TCP.unpack`` keeps the options as
       raw octets (:file:`dpkt/tcp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``TCPOptionsField.m2i`` keeps an option
       ``TCPOptions`` does not name as octets (:file:`scapy/layers/inet.py`)
   * - TCP, an AccECN option's Length, :meth:`TCP._read_mode_accecn
       <pcapkit.protocols.transport.tcp.protocol.TCP._read_mode_accecn>`
     - unset
     - one other than ``2``, ``5``, ``8`` or ``11`` warns on a parse and is
       refused on a construction, and the option is read as the whole fields
       that fit, the octets past them padding (:rfc:`9768#section-3.2.3`)
   * -
     - ``wireshark``
     - as unset, as ``dissect_tcpopt_acc_ecn`` flags it with
       ``ei_tcp_opt_len_invalid`` (:issue:`3316`, :file:`dissectors/packet-tcp.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``TCP.unpack`` keeps the options as
       raw octets (:file:`dpkt/tcp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``TCPOptionsField.m2i`` keeps an option
       ``TCPOptions`` does not name as octets (:file:`scapy/layers/inet.py`)
   * - TCP, an SCPS Capabilities option, :meth:`TCP._read_mode_scps
       <pcapkit.protocols.transport.tcp.protocol.TCP._read_mode_scps>`
     - unset
     - in a SYN segment, a first one of a Length other than ``4`` or a later one
       of ``4`` (CCSDS 714.0-B-2 section 3.2.5.1), ``SN2`` set without ``SN1``
       (table 3-1), and an escaped extended capability that sets its reserved
       bits, or of length ``0`` whose identifier the option ends inside
       (section 3.2.5.2.5), each warn on a parse and are refused on a
       construction
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_tcpopt_scps`` flags none of
       these, an extended option with no standard one before it in the flow
       marked illegal in its text alone; it reads no escape either, walking each
       extended capability as two octets and the 16-bit words of its length,
       so ``255`` is an identifier like any other and one above ``255`` is
       refused on a construction (:file:`dissectors/packet-tcp.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``TCP.unpack`` keeps the options as
       raw octets (:file:`dpkt/tcp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``TCPOptionsField.m2i`` keeps an option
       ``TCPOptions`` does not name as octets (:file:`scapy/layers/inet.py`)
   * - TCP, a SNACK option's bit-vector, :meth:`TCP._read_mode_snack
       <pcapkit.protocols.transport.tcp.protocol.TCP._read_mode_snack>`
     - unset
     - it is read and built silently, the octets past a Length of ``6``
       (CCSDS 714.0-B-2 section 3.5.2.2.2)
   * -
     - ``wireshark``
     - it warns on a parse, a rebuild and a construction, and is built, as
       ``dissect_tcpopt_snack`` flags any Length other than ``6`` through
       ``tcp_option_len_check`` (:issue:`3354`, :file:`dissectors/packet-tcp.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``TCP.unpack`` keeps the options as
       raw octets (:file:`dpkt/tcp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``TCPOptionsField.m2i`` keeps an option
       ``TCPOptions`` does not name as octets (:file:`scapy/layers/inet.py`)
   * - TCP, an experimental option's ExID and Length, :meth:`TCP._read_mode_exp
       <pcapkit.protocols.transport.tcp.protocol.TCP._read_mode_exp>`
     - unset
     - the ExID is the first two octets, or the first four where they hold a
       32-bit one :class:`~pcapkit.const.tcp.exid.ExID` records, an option of
       fewer holding none, and the option is read and built silently whatever
       its Length (:rfc:`6994#section-3`)
   * -
     - ``wireshark``
     - the ExID is the first two octets, as ``dissect_tcpopt_exp`` reads it in
       16 bits, and one of 32 bits is refused on a construction; a Length below
       ``4``, or other than ``4`` or ``5`` with ExID ``0x00AC``, or than ``4``,
       ``7``, ``10`` or ``13`` with ``0xACC0`` or ``0xACC1``, warns on a parse, a
       rebuild and a construction, and is built, as it flags those with
       ``ei_tcp_opt_len_invalid`` (:issue:`3354`, :file:`dissectors/packet-tcp.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``TCP.unpack`` keeps the options as
       raw octets (:file:`dpkt/tcp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``TCPOptionsField.m2i`` keeps an option
       ``TCPOptions`` does not name as octets (:file:`scapy/layers/inet.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.transport.tcp.schema

.. versionremoved:: 1.13.0

   ``pcapkit.protocols.transport.tcp.schema.option_length_mimic``, no
   longer defined or exported there; import
   :func:`pcapkit.protocols.transport.tcp.mimic.option_length_mimic`
   (:issue:`4338`).

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.schema.transport.tcp``, with no alias: the module moved here
   (:issue:`2534`).

.. versionremoved:: 1.7.0

   ``pcapkit.protocols.transport.tcp.schema.TCP_MIN_HEADER_LEN`` and
   ``pcapkit.protocols.transport.tcp.schema.TCP_DATA_OFFSET_OCTET``, now
   :data:`pcapkit.corekit.const.tcp_header.TCP_MIN_HEADER_LEN` and
   :data:`pcapkit.corekit.const.tcp_header.TCP_DATA_OFFSET_OCTET` (:issue:`2883`).

.. autoclass:: pcapkit.protocols.transport.tcp.schema.TCP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.Flags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.Option
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.UnassignedOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.EndOfOptionList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.NoOperation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MaximumSegmentSize
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.WindowScale
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.SACKPermitted
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.SACK
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.SACKBlock
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.Echo
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.EchoReply
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.Timestamps
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.PartialOrderConnectionPermitted
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.PartialOrderServiceProfile
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.CC
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.CCNew
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.CCEcho
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.AlternateChecksumRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.AlternateChecksumData(kind, length, data)
   :no-members:
   :show-inheritance:

   .. autoattribute:: data

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MD5Signature(kind, length, digest)
   :no-members:
   :show-inheritance:

   .. autoattribute:: digest

.. autoclass:: pcapkit.protocols.transport.tcp.schema.SCPSCapabilities
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.SNACK
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.RecordBoundary
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.CorruptionExperienced
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.QuickStartResponse
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.UserTimeout
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.Authentication
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.FastOpenCookie
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.EncryptionNegotiation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.AccurateECN
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.Experimental
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema._MPTCP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPUnknown
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPCapable
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPJoin
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPJoinSYN
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPJoinSYNACK
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPJoinACK
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPDSS
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPAddAddress
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPRemoveAddress
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPPriority
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPFallback
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPFastclose
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPSubflowReset
   :members:
   :show-inheritance:

Type Stubs
~~~~~~~~~~

.. autoclass:: pcapkit.protocols.transport.tcp.schema.OffsetFlag
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.POCProfile
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.QuickStartFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.QuickStartNonce
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.TimeoutInfo
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPSubtypeTest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPSubtypeUnknown
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPSubtypeCapable
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPCapableFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPSubtypeJoin
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPSubtype
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPDSSFlags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPSubtypeAddAddress
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPSubtypePriority
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.schema.MPTCPSubtypeReset
   :members:
   :show-inheritance:

Auxiliary Functions
~~~~~~~~~~~~~~~~~~~

.. autofunction:: pcapkit.protocols.transport.tcp.schema.option_length
.. autofunction:: pcapkit.protocols.transport.tcp.schema.mptcp_data_selector
.. autofunction:: pcapkit.protocols.transport.tcp.schema.mptcp_add_address_selector
.. autofunction:: pcapkit.protocols.transport.tcp.schema.mptcp_dss_checksum
.. autofunction:: pcapkit.protocols.transport.tcp.schema.mptcp_dss_ack_selector
.. autofunction:: pcapkit.protocols.transport.tcp.schema.mptcp_dss_dsn_selector

Data Models
-----------

.. module:: pcapkit.protocols.transport.tcp.data

.. versionremoved:: 1.6.0

   ``pcapkit.protocols.data.transport.tcp``, with no alias: the module moved here
   (:issue:`2534`).

.. autoclass:: pcapkit.protocols.transport.tcp.data.TCP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.Flags
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.Option
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.UnassignedOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.EndOfOptionList
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.NoOperation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.MaximumSegmentSize
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.WindowScale
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.SACKPermitted
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.SACK
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.SACKBlock
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.Echo
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.EchoReply
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.Timestamps
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.PartialOrderConnectionPermitted
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.PartialOrderServiceProfile
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.CC
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.CCNew
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.CCEcho
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.AlternateChecksumRequest
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.AlternateChecksumData(kind, length, data)
   :no-members:
   :show-inheritance:

   .. autoattribute:: data

.. autoclass:: pcapkit.protocols.transport.tcp.data.MD5Signature(kind, length, digest)
   :no-members:
   :show-inheritance:

   .. autoattribute:: digest

.. autoclass:: pcapkit.protocols.transport.tcp.data.SCPSCapabilities
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.SCPSExtendedCapabilities
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.SCPSExtendedCapability
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.SNACK
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.RecordBoundary
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.CorruptionExperienced
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.QuickStartResponse
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.UserTimeout
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.Authentication
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.FastOpenCookie
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.ENOSuboption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.ENOGlobalSuboption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.ENOTEPSuboption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.EncryptionNegotiation
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.AccurateECN
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.Experimental
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.MPTCP
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.MPTCPUnknown
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.MPTCPCapable
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.MPTCPCapableFlag
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.MPTCPJoin
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.MPTCPJoinSYN
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.MPTCPJoinSYNACK
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.MPTCPJoinACK
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.MPTCPDSS
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.MPTCPAddAddress
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.MPTCPRemoveAddress
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.MPTCPPriority
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.MPTCPFallback
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.MPTCPFastclose
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.transport.tcp.data.MPTCPSubflowReset
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.transport.tcp.const

:mod:`pcapkit.protocols.transport.tcp.const` holds the engines' verdicts on an option
breaking a rule, and on an ExID wider than an engine reads (:ref:`mimic-mode-tcp`).

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.transport.tcp.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.transport.tcp.mimic.MIMIC_RULES
   :no-value:

.. autofunction:: pcapkit.protocols.transport.tcp.mimic.option_length_mimic

.. autofunction:: pcapkit.protocols.transport.tcp.mimic.capable_keeps_octets

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Transmission_Control_Protocol
