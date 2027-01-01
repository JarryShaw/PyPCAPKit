NTP - Network Time Protocol
===========================

.. module:: pcapkit.protocols.application.ntp
.. module:: pcapkit.protocols.application.ntp.protocol

:mod:`pcapkit.protocols.application.ntp.protocol` holds
:class:`~pcapkit.protocols.application.ntp.protocol.NTP`, the abstract base of the
Network Time Protocol (NTP) family at UDP port 123. Each message opens with the
same octet, of the Leap Indicator, the Version Number and the Mode, and the Mode
names its member:

.. list-table::
   :header-rows: 1

   * - Mode
     - Message
     - Class
     - Specification
   * - 0 to 5
     - NTP message, of NTPv2, NTPv3 or NTPv4
     - :class:`~pcapkit.protocols.application.ntp_message.protocol.NTPMessage`
     - :rfc:`1119`, :rfc:`1305`, :rfc:`5905`, and the extension fields of
       :rfc:`7822`
   * - 6
     - NTP control message
     - :class:`~pcapkit.protocols.application.ntp_control.protocol.NTPControl`
     - :rfc:`9327`

Mode 7, reserved for private use, has no member. UDP port 123 carries every Mode,
so :attr:`UDP.__proto__ <pcapkit.protocols.transport.udp.protocol.UDP.__proto__>`
binds this base, and it picks the member by the Mode in the low three bits of the
first octet, and in :meth:`~pcapkit.protocols.application.ntp.protocol.NTP.from_data`
by the data model; fields through it are refused, so each member builds itself, as
:ref:`protocol-family-dispatch` has it. Its timestamps are
:class:`~pcapkit.corekit.ntp_timestamp.NTPTimestamp`, which the Mobility Header
reads too.

.. versionadded:: 1.11.0

.. autoclass:: pcapkit.protocols.application.ntp.protocol.NTP
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: info_name

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: index_member
   .. automethod:: from_data

   .. rubric:: Utilities

   .. automethod:: _member_of_octets
   .. automethod:: _member_of_mode

   .. rubric:: Data Models

   .. automethod:: __new__

.. _mimic-mode-ntp:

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
   * - NTP, a Mode of 0,
       :class:`~pcapkit.protocols.application.ntp_message.protocol.NTPMessage`
     - unset
     - it is read as an NTP message and warned of, and refused on
       construction, as the Mode is reserved (:rfc:`5905#section-7.3`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_ntp`` hands every Mode but 6
       and 7 to ``dissect_ntp_std`` with no expert info
       (:file:`dissectors/packet-ntp.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``NTP.unpack`` reads every Mode as the
       48-octet header (:file:`dpkt/ntp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``_ntp_dispatcher`` reads every Mode
       but 6 and 7 as ``NTPHeader`` (:file:`scapy/layers/ntp.py`)
   * - NTP, a reference identifier or kiss code that is not zero-padded ASCII,
       :class:`~pcapkit.protocols.application.ntp_message.protocol.NTPMessage`
     - unset
     - it is read on as its four octets and warned of, and refused on
       construction, at stratum 0 or 1 (:rfc:`5905#section-7.3`,
       :rfc:`1305#section-3.2.1`)
   * -
     - ``wireshark``
     - it is read and built silently, as ``dissect_ntp_std`` reads it as ASCII
       at either stratum with no expert info (:file:`dissectors/packet-ntp.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``NTP.unpack`` keeps the field's
       four octets (:file:`dpkt/ntp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``NTPHeader`` keeps it in a
       ``StrFixedLenEnumField`` below stratum 2 (:file:`scapy/layers/ntp.py`)
   * - NTP, the octets after the header,
       :class:`~pcapkit.protocols.application.ntp_message.protocol.NTPMessage`
     - unset
     - in NTPv4, extension fields while more than 24 octets remain, then the
       MAC (:rfc:`7822#section-3`); before NTPv4, an authenticator alone
       (:rfc:`1305#appendix-C`). A MAC of more than 24 octets, as SHA-2 gives,
       reads as an extension field and a MAC under a wrong ``key_id``, or is
       refused; so construction refuses it, as it does any split that would not
       read back as made, though :rfc:`7822#section-3` allows one after an
       extension field whose specification defines it, and with none where client
       and server agree on it (sections 7.5.1.1 and 7.5.1.3 of the update)
   * -
     - ``wireshark``
     - in any version, extension fields while a Length of 16 octets or more
       fits, then the MAC, the last extension field taken back into it where
       fewer than 20 octets and no crypto-NAK follow, as ``dissect_ntp_std``
       splits them (:file:`dissectors/packet-ntp.c`); one to three octets left
       are refused, where Wireshark leaves them undecoded, as they hold no Key
       Identifier and the message takes the whole datagram
   * -
     - ``dpkt``
     - as unset, since DPKT has no extension field or MAC: ``NTP.unpack`` keeps
       the octets after the header as its data (:file:`dpkt/ntp.py`)
   * -
     - ``scapy``
     - in any version, a MAC alone where its digest is 16, 20, 32, 48 or 64
       octets, as ``NTPHeader.guess_payload_class`` reads an
       ``NTPAuthenticator``; else, past 20 octets, extension fields before a
       20-octet MAC, as ``NTPExtPacketListField.getfield`` splits them, each to
       its Length or the end of the fields (:file:`scapy/layers/ntp.py`); as
       unset for 19 octets or fewer, which Scapy keeps as a raw payload. A span
       of fewer than four octets is refused, where Scapy keeps it raw.
       Construction refuses a split Scapy reads otherwise, though the RFC allows
       it: an extension field of 16 octets and a MAC of 20 or 24, or one of 28
       octets with no MAC or a crypto-NAK
   * - NTP, an extension field shorter than 16 octets,
       :class:`~pcapkit.protocols.application.ntp_message.protocol.NTPMessage`
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`7822#section-3`)
   * -
     - ``wireshark``
     - it is read into the MAC silently, as ``dissect_ntp_std`` ends the
       extension fields before it, by the row above, and refused on
       construction, as it would not read back as made
       (:file:`dissectors/packet-ntp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no extension field: ``NTP.unpack`` keeps the
       octets after the header as its data (:file:`dpkt/ntp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``NTPExtPacketListField.getfield``
       checks no Length (:file:`scapy/layers/ntp.py`)
   * - NTP, an extension field not a multiple of four octets,
       :class:`~pcapkit.protocols.application.ntp_message.protocol.NTPMessage`
     - unset
     - it is read on and warned of, and refused on construction
       (:rfc:`7822#section-3`)
   * -
     - ``wireshark``
     - as unset, since ``dissect_ntp_ext_data`` flags it with
       ``ntp.ext.invalid_length`` (:file:`dissectors/packet-ntp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no extension field: ``NTP.unpack`` keeps the
       octets after the header as its data (:file:`dpkt/ntp.py`)
   * -
     - ``scapy``
     - it is read and built silently, as ``NTPExtPacketListField.getfield``
       checks no Length (:file:`scapy/layers/ntp.py`)
   * - NTP, a control message whose Leap Indicator is not zero, whose Opcode is
       reserved, 0 or 13 to 30, whose Count is more than 468 octets, or whose
       padding is not zeros,
       :class:`~pcapkit.protocols.application.ntp_control.protocol.NTPControl`
     - unset
     - each is read on and warned of, and refused on construction
       (:rfc:`9327#section-2`)
   * -
     - ``wireshark``
     - each is read and built silently, as ``dissect_ntp_ctrl`` checks none of
       them (:file:`dissectors/packet-ntp.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT has no control message: ``NTP.unpack`` reads every
       Mode as the 48-octet header (:file:`dpkt/ntp.py`)
   * -
     - ``scapy``
     - each is read and built silently, as ``NTPControl`` checks none of them
       and its ``PadField`` drops the padding (:file:`scapy/layers/ntp.py`)
   * - NTP, the padding of a control message before its authenticator,
       :class:`~pcapkit.protocols.application.ntp_control.protocol.NTPControl`
     - unset
     - it reaches a four-octet boundary after the data, and refused on
       construction otherwise (:rfc:`9327#section-2`)
   * -
     - ``wireshark``
     - it reaches an eight-octet boundary from the first octet in a request, or
       in a response whose data answers ``CONFIGURE``, ``SAVECONFIG``,
       ``READ_MRU``, ``READ_ORDLIST_A`` or ``REQ_NONCE``, Opcodes 8 to 12, on a
       parse and a construction, as ``dissect_ntp_ctrl`` reads the padding and
       authenticator only there (:file:`dissectors/packet-ntp.c`); elsewhere, as
       unset, where Wireshark reads neither. Not followed: Wireshark decodes an
       authenticator only of 20 or 24 octets and leaves any other octets after
       the padding undecoded, where four or more are read as a Key Identifier and
       a digest, and one to three are refused, as they hold no Key Identifier and
       the message takes the whole datagram
   * -
     - ``dpkt``
     - as unset, since DPKT has no control message: ``NTP.unpack`` reads every
       Mode as the 48-octet header (:file:`dpkt/ntp.py`)
   * -
     - ``scapy``
     - as unset, since ``NTPControl``'s ``PadField`` pads the data to four
       octets before its ``NTPAuthenticator`` (:file:`scapy/layers/ntp.py`)

Constants
---------

.. module:: pcapkit.protocols.application.ntp.const

.. versionremoved:: 1.13.0

   ``pcapkit.protocols.application.ntp.const.NTP_WIRESHARK_MAC_MIN``,
   ``pcapkit.protocols.application.ntp.const.NTP_WIRESHARK_CONTROL_ALIGN``,
   ``pcapkit.protocols.application.ntp.const.NTP_WIRESHARK_AUTH_OPCODES``,
   ``pcapkit.protocols.application.ntp.const.NTP_SCAPY_DIGESTS``,
   ``pcapkit.protocols.application.ntp.const.NTP_SCAPY_MAC`` and
   ``pcapkit.protocols.application.ntp.const.NTP_MIMIC_ACCEPT``, no longer defined or
   exported there; import
   :data:`pcapkit.protocols.application.ntp_message.mimic.NTP_WIRESHARK_MAC_MIN`,
   :data:`pcapkit.protocols.application.ntp_control.mimic.NTP_WIRESHARK_CONTROL_ALIGN`,
   :data:`pcapkit.protocols.application.ntp_control.mimic.NTP_WIRESHARK_AUTH_OPCODES`,
   :data:`pcapkit.protocols.application.ntp_message.mimic.NTP_SCAPY_DIGESTS`,
   :data:`pcapkit.protocols.application.ntp_message.mimic.NTP_SCAPY_MAC` and
   :data:`pcapkit.protocols.application.ntp.mimic.NTP_MIMIC_ACCEPT` (:issue:`4338`).

.. autodata:: pcapkit.protocols.application.ntp.const.NTP_VERSIONS

.. autodata:: pcapkit.protocols.application.ntp.const.NTP_CONTROL_MODE

.. autodata:: pcapkit.protocols.application.ntp.const.NTP_PRIVATE_MODE

.. autodata:: pcapkit.protocols.application.ntp.const.NTP_HEADER_LENGTH

.. autodata:: pcapkit.protocols.application.ntp.const.NTP_CONTROL_HEADER_LENGTH

.. autodata:: pcapkit.protocols.application.ntp.const.NTP_MAC_MAX

.. autodata:: pcapkit.protocols.application.ntp.const.NTP_EXTENSION_MIN

.. autodata:: pcapkit.protocols.application.ntp.const.NTP_CONTROL_DATA_MAX

.. autodata:: pcapkit.protocols.application.ntp.const.NTP_CONTROL_ALIGN

.. autodata:: pcapkit.protocols.application.ntp.const.NTP_CONTROL_RESERVED_OPCODES

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.application.ntp.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.application.ntp.mimic.MIMIC_RULES
   :no-value:

.. autodata:: pcapkit.protocols.application.ntp.mimic.NTP_MIMIC_ACCEPT
   :no-value:

