ICMP - Internet Control Message Protocol
========================================

.. module:: pcapkit.protocols.internet.icmp
.. module:: pcapkit.protocols.internet.icmp.protocol

:mod:`pcapkit.protocols.internet.icmp.protocol` contains
:class:`~pcapkit.protocols.internet.icmp.protocol.ICMP` only,
which is a base class for Internet Control Message
Protocol (ICMP) protocol family [*]_, e.g.
:class:`~pcapkit.protocols.internet.icmpv4.protocol.ICMPv4` and
:class:`~pcapkit.protocols.internet.icmpv6.protocol.ICMPv6`. Parsing octets through the
base, or building it from fields, gives the one its ``version`` keyword
names, which a member checks as its own on both paths (:issue:`2840`), and is
refused without it, since an ICMP message carries no version of its own. Its
:meth:`~pcapkit.protocols.internet.icmp.protocol.ICMP.from_data` gives the one whose data
model it is handed (:issue:`2574`).

The base also reads and makes, for ICMPv4 and ICMPv6, the ICMP Extension
Structure of :rfc:`4884` after an original datagram field, and the bodies of
the Experimental Mobility messages of :rfc:`4065` (:issue:`2983`,
:issue:`3750`, :issue:`3771`). A message reaches the structure, and each object
in it the reader its registry names, by its type, and an Extended Information
Object by its code as well, Code 8 of an ICMPv6 Destination Unreachable alone
(:rfc:`8883#section-3.1`):

.. mermaid::

   ---
   config:
     flowchart:
       nodeSpacing: 20
   ---
   flowchart TD
       accTitle: ICMP Extension Objects
       accDescr {
           Flowchart: by the message type, ICMPv4 3, 11 and 12 and ICMPv6 1 and 3 read
           the original datagram field with _read_original_datagram, then the structure
           the length attribute places, and ICMPv4 42 and ICMPv6 160 read with
           _read_probe, then the structure. _read_extension reads the ICMP Extension
           Structure, and _read_object each object by its Class-Num through __object__:
           1 as MPLSLabelStackObject, 2, 5 and 7 as InterfaceInformationObject,
           NodeIdentificationObject and ExtendedInterfaceInformationObject, 3 as
           InterfaceIdentificationByName, ByIndex and ByAddress, 4 and 6 as
           ExtendedInformationObject and ReflectAllObject, and any other, or one out of
           the message's scope, as UnknownObject.
       }

       TYPE{"the message type"}
       TYPE -->|"ICMPv4 3, 11, 12<br/>ICMPv6 1, 3"| ORIG["_read_original_datagram<br/>the original datagram field"]
       TYPE -->|"ICMPv4 42<br/>ICMPv6 160"| PROBE["_read_probe"]
       ORIG -->|"a structure the<br/>length attribute places"| EXT
       PROBE --> EXT
       EXT["_read_extension<br/>the ICMP Extension Structure"] --> OBJ{"_read_object<br/>__object__,<br/>by Class-Num"}
       OBJ -->|"1"| MPLS["MPLSLabelStackObject"]
       OBJ -->|"2, 5, 7"| INFO["InterfaceInformationObject<br/>NodeIdentificationObject<br/>ExtendedInterfaceInformationObject"]
       OBJ -->|"3"| IDENT["InterfaceIdentificationByName<br/>ByIndex, ByAddress"]
       OBJ -->|"4, 6"| EXTINFO["ExtendedInformationObject<br/>ReflectAllObject"]
       OBJ -->|"any other, or out<br/>of the message's scope"| UNKNOWN["UnknownObject"]

       click ORIG "icmp.html#pcapkit.protocols.internet.icmp.protocol.ICMP._read_original_datagram"
       click PROBE "icmp.html#pcapkit.protocols.internet.icmp.protocol.ICMP._read_probe"
       click EXT "icmp.html#pcapkit.protocols.internet.icmp.protocol.ICMP._read_extension"
       click OBJ "icmp.html#pcapkit.protocols.internet.icmp.protocol.ICMP._read_object"

An Experimental Mobility message, of ICMPv4 type 41 or ICMPv6 type 150, its body
by its subtype:

.. mermaid::

   ---
   config:
     flowchart:
       nodeSpacing: 20
   ---
   flowchart TD
       accTitle: ICMP Experimental Mobility Subtypes
       accDescr {
           Flowchart: _read_mobility reads the body by its subtype through __mobility__.
           Subtype 0, CARD, goes to _read_card_options, which reads each option by type
           through __card_option__: 137, of ICMPv4, as CARDSignatureOption, 138 and 139
           as CARDRequestOption and CARDReplyOption, and any other as UnknownCARDOption,
           but Neighbor Discovery option 12, of ICMPv6, read by _read_card_nd_option as
           SignatureOption.
           Subtype 1, CXTP, goes to _read_mobility_cxtp, which reads by type through
           __cxtp_message__ at version 1: 1 and 2 as CTARMessage and CTAAMessage, and
           any other as UnknownCXTPMessage. 2 to 5, FMIPv6, of ICMPv6 alone, are
           FMIPv6Message with the reserved octets read, its options read by
           _read_nd_options as Neighbor Discovery options. 6 to 9, FMIPv4, of ICMPv4 alone, are
           RtSolPrMessage, PrRtAdvMessage, HIMessage and HAckMessage with the reserved
           octets read, then go to _read_fmipv4_options, which reads each option by type
           through __fmipv4_option__: 20, 21 and 22 as FMIPv4LinkLayerAddressOption,
           FMIPv4NewIPv4AddressOption and FMIPv4NewRouterPrefixInformationOption, and
           any other as UnknownFMIPv4Option. Any other subtype, or one out of the
           message's scope, goes to _read_mobility_none, kept as its octets.
       }

       MOB["_read_mobility"] --> SUB{"__mobility__,<br/>by subtype"}
       SUB -->|"0, CARD"| CARD{"_read_card_options<br/>__card_option__,<br/>by type"}
       SUB -->|"1, CXTP"| CXTP{"_read_mobility_cxtp<br/>__cxtp_message__,<br/>by type, at version 1"}
       SUB -->|"2 to 5, FMIPv6,<br/>ICMPv6 alone"| FMIP6["FMIPv6Message<br/>the reserved octets read"]
       SUB -->|"6 to 9, FMIPv4,<br/>ICMPv4 alone"| FMIP["RtSolPrMessage, PrRtAdvMessage<br/>HIMessage, HAckMessage<br/>the reserved octets read"]
       SUB -->|"any other, or out<br/>of the message's scope"| NONE["_read_mobility_none<br/>kept as its octets"]
       CARD -->|"137, of ICMPv4"| SIGNATURE["CARDSignatureOption"]
       CARD -->|"138, 139"| OPTION["CARDRequestOption<br/>CARDReplyOption"]
       CARD -->|"any other"| UOPTION["UnknownCARDOption"]
       CARD -->|"ND option 12,<br/>of ICMPv6"| NDSIG["_read_card_nd_option<br/>SignatureOption"]
       CXTP -->|"1, 2"| MESSAGE["CTARMessage<br/>CTAAMessage"]
       CXTP -->|"any other"| UMESSAGE["UnknownCXTPMessage"]
       FMIP6 --> NDOPT["_read_nd_options<br/>Neighbor Discovery options"]
       FMIP --> FOPT{"_read_fmipv4_options<br/>__fmipv4_option__,<br/>by type"}
       FOPT -->|"20, 21, 22"| FOPTION["FMIPv4LinkLayerAddressOption<br/>FMIPv4NewIPv4AddressOption<br/>FMIPv4NewRouterPrefixInformationOption"]
       FOPT -->|"any other"| UFOPT["UnknownFMIPv4Option"]

       click MOB "icmp.html#pcapkit.protocols.internet.icmp.protocol.ICMP._read_mobility"
       click CARD "icmp.html#pcapkit.protocols.internet.icmp.protocol.ICMP._read_card_options"
       click NDSIG "icmpv6.html#pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_card_nd_option"
       click CXTP "icmp.html#pcapkit.protocols.internet.icmp.protocol.ICMP._read_mobility_cxtp"
       click NONE "icmp.html#pcapkit.protocols.internet.icmp.protocol.ICMP._read_mobility_none"
       click FMIP6 "icmpv6.html#pcapkit.protocols.internet.icmpv6.protocol.ICMPv6._read_fmipv6_body"
       click FOPT "icmp.html#pcapkit.protocols.internet.icmp.protocol.ICMP._read_fmipv4_options"

.. versionadded:: 1.6.0

.. autoclass:: pcapkit.protocols.internet.icmp.protocol.ICMP
   :no-members:
   :show-inheritance:

   .. rubric:: Defaults

   .. autoattribute:: __object__
      :no-value:
   .. autoattribute:: __mobility__
      :no-value:
   .. autoattribute:: __card_option__
      :no-value:
   .. autoattribute:: __cxtp_message__
      :no-value:
   .. autoattribute:: __fmipv4_option__
      :no-value:

   .. rubric:: Methods

   .. automethod:: id
   .. automethod:: register_object
   .. automethod:: register_mobility
   .. automethod:: register_card_option
   .. automethod:: register_cxtp_message
   .. automethod:: register_fmipv4_option
   .. automethod:: from_data

   .. rubric:: Data Models

   .. automethod:: __init__
   .. automethod:: __new__

   .. rubric:: Utilities

   .. automethod:: _read_obj_none
   .. automethod:: _read_obj_mpls_label_stack
   .. automethod:: _read_obj_interface_information
   .. automethod:: _read_obj_interface_identification
   .. automethod:: _read_obj_extended_information
   .. automethod:: _read_obj_node_identification
   .. automethod:: _read_obj_reflect_all
   .. automethod:: _read_obj_extended_interface_information
   .. automethod:: _read_mobility_none
   .. automethod:: _read_mobility_card
   .. automethod:: _read_mobility_cxtp
   .. automethod:: _read_mobility_rtsolpr_for_ipv4
   .. automethod:: _read_mobility_prrtadv_for_ipv4
   .. automethod:: _read_mobility_hi_for_ipv4
   .. automethod:: _read_mobility_hack_for_ipv4
   .. automethod:: _read_card_none
   .. automethod:: _read_card_signature
   .. automethod:: _read_card_request
   .. automethod:: _read_card_reply
   .. automethod:: _read_cxtp_none
   .. automethod:: _read_cxtp_ctar
   .. automethod:: _read_cxtp_ctaa
   .. automethod:: _read_fmipv4_none
   .. automethod:: _read_fmipv4_lla
   .. automethod:: _read_fmipv4_address
   .. automethod:: _read_fmipv4_prefix
   .. automethod:: _make_obj_none
   .. automethod:: _make_obj_mpls_label_stack
   .. automethod:: _make_obj_interface_information
   .. automethod:: _make_obj_interface_identification
   .. automethod:: _make_obj_extended_information
   .. automethod:: _make_obj_node_identification
   .. automethod:: _make_obj_reflect_all
   .. automethod:: _make_obj_extended_interface_information
   .. automethod:: _make_mobility_none
   .. automethod:: _make_mobility_card
   .. automethod:: _make_mobility_cxtp
   .. automethod:: _make_mobility_rtsolpr_for_ipv4
   .. automethod:: _make_mobility_prrtadv_for_ipv4
   .. automethod:: _make_mobility_hi_for_ipv4
   .. automethod:: _make_mobility_hack_for_ipv4
   .. automethod:: _make_card_none
   .. automethod:: _make_card_signature
   .. automethod:: _make_card_request
   .. automethod:: _make_card_reply
   .. automethod:: _make_cxtp_none
   .. automethod:: _make_cxtp_ctar
   .. automethod:: _make_cxtp_ctaa
   .. automethod:: _make_fmipv4_none
   .. automethod:: _make_fmipv4_lla
   .. automethod:: _make_fmipv4_address
   .. automethod:: _make_fmipv4_prefix
   .. automethod:: _cut_short
   .. automethod:: _read_original_datagram
   .. automethod:: _make_original_datagram
   .. automethod:: _read_extension
   .. automethod:: _make_extension
   .. automethod:: _object_in_scope
   .. automethod:: _read_object
   .. automethod:: _make_object
   .. automethod:: _read_sub_objects
   .. automethod:: _make_sub_objects
   .. automethod:: _read_probe
   .. automethod:: _mobility_in_scope
   .. automethod:: _read_mobility
   .. automethod:: _make_mobility
   .. automethod:: _card_option_in_scope
   .. automethod:: _read_card_nd_option
   .. automethod:: _make_card_nd_option
   .. automethod:: _read_card_options
   .. automethod:: _make_card_options
   .. automethod:: _read_card_sub_options
   .. automethod:: _make_card_sub_options
   .. automethod:: _read_cxtp_blocks
   .. automethod:: _make_cxtp_blocks
   .. automethod:: _make_cxtp_addresses
   .. automethod:: _read_fmipv4_options
   .. automethod:: _make_fmipv4_options
   .. automethod:: _check_reserved
   .. automethod:: _member_of_version
   .. automethod:: _construction_member

.. _mimic-mode-icmp:

Mimic Mode
----------

Under :envvar:`PCAPKIT_MIMIC`, each site below follows the engine it names,
by the rules on :ref:`Engine Support <mimic-mode>`. No engine reads the CARD,
CXTP and FMIPv4 bodies of the Experimental Mobility messages, whose rules have no
site; the codes of the FMIPv4 messages are on :ref:`the ICMPv4 page
<mimic-mode-icmpv4>`, and the FMIPv6 bodies of subtypes 2 to 5 on :ref:`the ICMPv6
page <mimic-mode-icmpv6>`. Wireshark reads an ICMPv6 one of any other subtype as
the FMIPv6 message of :rfc:`4068` that those carry, its body as Neighbor Discovery
options, a misreading of subtypes 0 and 1 (:rfc:`4065#section-8`), and of subtypes 6
to 9, which ICMPv4 alone carries (:rfc:`4988#section-8`), that :mod:`pcapkit` does
not follow (:file:`dissectors/packet-icmpv6.c`).

.. list-table::
   :header-rows: 1
   :widths: 26 14 60
   :merge-leading:

   * - Site
     - Value
     - Behaviour
   * - ICMP, the length attribute, :meth:`ICMP._read_original_datagram
       <pcapkit.protocols.internet.icmp.protocol.ICMP._read_original_datagram>`
     - unset
     - the extension structure is the one the attribute places, and none follows a
       zero (:rfc:`4884#section-5.4`); nor does one follow an attribute short of 128
       octets, since a structure begins 128 octets or more into the field
       (:rfc:`4884#section-5.1`), so the octets after it stay in the field. An
       attribute past the field, short of 128 octets before more of it, or not
       counting the field it is built with, is warned of on a parse and a rebuild,
       and refused on construction, and a structure after a field short of 128
       octets is refused (:rfc:`4884#section-3`)
   * -
     - ``wireshark``
     - an attribute short of 128 octets before more of the field is read silently and
       built, as neither ``dissect_icmp`` nor ``dissect_icmpv6`` checks the attribute;
       any other is as unset. For ICMPv4, in a message over 136 octets, after a
       quoted datagram whose Total Length is at most 128, ``dissect_icmp`` reads a
       structure at the larger of the attribute and 128 octets
       (:file:`dissectors/packet-icmp.c`). :mod:`pcapkit` reads the same one after
       an attribute of 32 words or more, and none after a short or zero attribute.
       After a longer quoted datagram, ``dissect_icmp`` reads none while
       its ``favor_icmp_mpls`` preference is off, as by default, and :mod:`pcapkit`
       the one the attribute places. In a message of 136 octets or fewer neither
       reads one. Where they differ, :mod:`pcapkit` does not follow
       ``dissect_icmp``, as :rfc:`4884#section-5.4` has a compliant application
       examine the attribute, and the parse at a fixed location, which assumes a
       128-octet field, is a non-default TRACEROUTE mode for a message that
       specifies no length attribute (:rfc:`4884#section-5.5`); so the attribute
       alone places a structure, and the octets a fixed lookup would read stay in
       the field, with no superset decoding, ruled in review of :pr:`2874`
       (:issue:`2853`). For ICMPv6, ``dissect_icmpv6`` reads a structure wherever a
       nonzero attribute places it, and none after a zero one
       (:file:`dissectors/packet-icmpv6.c`). :mod:`pcapkit` reads the same one after
       an attribute of 16 words or more, and none after a short one, as a structure
       begins 128 octets or more into the field (:rfc:`4884#section-5.1`), so the
       octets after a short attribute stay in the field, with no superset decoding.
       An attribute of 128 words or more is as unset, by design, as
       ``dissect_icmpv6`` reads it into a ``char``, a negative count where that is
       signed, as on x86-64, a misreading
   * -
     - ``dpkt``
     - as unset: neither ``ICMP`` nor ``ICMP6`` reads an extension structure
       (:file:`dpkt/icmp.py`, :file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - an attribute short of 128 octets before more of the field is read silently and
       built, as Scapy checks no attribute; any other is as unset. In a message of
       144 octets or more, ``_ICMPExtensionField`` reads a structure at octet 136
       whatever the attribute. :mod:`pcapkit` reads the same one after an attribute
       of 32 words for ICMPv4 and 16 for ICMPv6, none after a short or zero
       attribute, and after a longer attribute the one it places. In a message under
       144 octets Scapy reads none, as :mod:`pcapkit` does after a short or zero
       attribute. Where they differ,
       :mod:`pcapkit` does not follow Scapy, as :rfc:`4884#section-5.4` has a
       compliant application examine the attribute, and the parse at a fixed
       location, which assumes a 128-octet field, is a non-default TRACEROUTE mode
       for a message that specifies no length attribute (:rfc:`4884#section-5.5`);
       so the attribute alone places a structure, and the octets a fixed lookup
       would read stay in the field, with no superset decoding, ruled in review of
       :pr:`2874` (:issue:`2853`). Scapy decodes no object after the first, while
       :mod:`pcapkit` reads each, as a structure holds one or more
       (:rfc:`4884#section-7`, :file:`scapy/layers/inet.py`,
       :file:`scapy/layers/inet6.py`)
   * - ICMP, fewer octets than an extension header, :meth:`ICMP._read_extension
       <pcapkit.protocols.internet.icmp.protocol.ICMP._read_extension>`
     - unset
     - one to three where the length attribute places a structure, or in an Extended
       Echo Request, are refused (:rfc:`4884#section-7`)
   * -
     - ``wireshark``
     - they are read silently and built, after an original datagram field as part of
       it and in an Extended Echo Request as its ``data``, as
       ``dissect_icmp_extension`` returns on fewer octets than its common header,
       flagging none, and ``dissect_icmpv6`` reads them as data
       (:file:`dissectors/packet-icmp.c`, :file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: neither ``ICMP`` nor ``ICMP6`` reads an extension structure
       (:file:`dpkt/icmp.py`, :file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy reads no structure after a probe, and after an error message
       places one by the size of the message rather than by the attribute, which
       :mod:`pcapkit` does not follow, as the length attribute has it above
       (:file:`scapy/layers/inet.py`, :file:`scapy/layers/inet6.py`)
   * - ICMP, an extension version other than 2, :meth:`ICMP._read_extension
       <pcapkit.protocols.internet.icmp.protocol.ICMP._read_extension>`
     - unset
     - it is read on as version 2 and warned of, and refused on construction
       (:rfc:`4884#section-7`)
   * -
     - ``wireshark``
     - it is read silently and built, as ``dissect_icmp_extension`` checks no
       version; past a version other than 1 and 2 it returns before reading any
       object, so the octets after the header are read as the structure's
       ``data``, which a construction builds in place of objects
       (:file:`dissectors/packet-icmp.c`)
   * -
     - ``dpkt``
     - as unset: neither ``ICMP`` nor ``ICMP6`` reads an extension structure
       (:file:`dpkt/icmp.py`, :file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - after an error message it is read silently and built, as
       ``ICMPExtension_Header`` checks no version; after a probe, as unset, as Scapy
       reads no structure there (:file:`scapy/layers/inet.py`,
       :file:`scapy/layers/inet6.py`)
   * - ICMP, the reserved bits, object lengths and objects of an extension, :meth:`ICMP._read_extension
       <pcapkit.protocols.internet.icmp.protocol.ICMP._read_extension>`
     - unset
     - reserved bits not zero, an object length not a whole number of words, no
       object, and two Interface Information or Extended Interface Information
       Objects of one role are each warned of on a parse and a rebuild, and refused
       on construction (:rfc:`4884#section-7`, :rfc:`4884#section-8`,
       :rfc:`5837#section-4.5`)
   * -
     - ``wireshark``
     - they are read silently and built, as ``dissect_icmp_extension`` checks none
       of them, but a role given twice among Extended Interface Information Objects,
       which it does not decode, is as unset (:file:`dissectors/packet-icmp.c`)
   * -
     - ``dpkt``
     - as unset: neither ``ICMP`` nor ``ICMP6`` reads an extension structure
       (:file:`dpkt/icmp.py`, :file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - after an error message they are read silently and built, as
       ``ICMPExtension_Header`` and ``ICMPExtension_Object`` check none of them, but
       a role given twice among Extended Interface Information Objects, which Scapy
       does not decode, is as unset; after a probe, as unset, as Scapy reads no
       structure there (:file:`scapy/layers/inet.py`, :file:`scapy/layers/inet6.py`)
   * - ICMP, the octets after the last object of an extension, :meth:`ICMP._read_extension
       <pcapkit.protocols.internet.icmp.protocol.ICMP._read_extension>`
     - unset
     - one to three, short of an object header, are refused (:rfc:`4884#section-7`)
   * -
     - ``wireshark``
     - one to three are read silently as the structure's ``excess``, and built, as
       ``dissect_icmp_extension`` reads an object only while its header fits and
       flags none of the octets left; four or more begin another object
       (:file:`dissectors/packet-icmp.c`)
   * -
     - ``dpkt``
     - as unset: neither ``ICMP`` nor ``ICMP6`` reads an extension structure
       (:file:`dpkt/icmp.py`, :file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset, by design: after an error message Scapy reads them into the first
       object's payload, past its length, a misreading; after a probe it reads no
       structure (:file:`scapy/layers/inet.py`, :file:`scapy/layers/inet6.py`)
   * - ICMP, the checksum of an extension, :meth:`ICMP._read_extension
       <pcapkit.protocols.internet.icmp.protocol.ICMP._read_extension>`
     - unset
     - under :envvar:`PCAPKIT_CHECKSUM_VERIFY`, the one's complement sum over the
       whole structure (:rfc:`4884#section-7`) is verified and recorded as
       ``checksum_status``, all zeros as not computed, and a wrong one warns with a
       :exc:`~pcapkit.utilities.warnings.ChecksumWarning`; a construction leaving it
       out computes it, unless :envvar:`PCAPKIT_CHECKSUM_COMPUTE` is off, and writes
       one given, as a rebuild gives the parsed one, as given
   * -
     - ``wireshark``
     - as unset, by design: ``dissect_icmp_extension`` sums the structure only up to
       the end of its first Interface Identification Object, short of the whole
       structure the checksum covers (:rfc:`4884#section-7`), so it can flag a
       right one wherever more of the structure follows that object, a misreading;
       past a version other than 1 and 2 it verifies none
       (:file:`dissectors/packet-icmp.c`)
   * -
     - ``dpkt``
     - as unset: neither ``ICMP`` nor ``ICMP6`` reads an extension structure
       (:file:`dpkt/icmp.py`, :file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset, since Scapy verifies no extension checksum:
       ``_ICMPExtensionField`` compares the sum, an integer, with two octets of the
       structure, which never match (:file:`scapy/layers/inet.py`)
   * - ICMP, an object whose C-Type's pieces run past its length, :meth:`ICMP._read_object
       <pcapkit.protocols.internet.icmp.protocol.ICMP._read_object>`
     - unset
     - it is read as not decoded and warned of on a parse and a rebuild, and refused
       on construction (:rfc:`4884#section-8`)
   * -
     - ``wireshark``
     - an MPLS Label Stack or Interface Information Object is read silently as not
       decoded, and built, as Wireshark reads the pieces that fit, which no data
       model holds a part of; an Interface Identification Object is as unset, by
       design, as Wireshark reads it on past its end, a misreading; another class,
       which it does not decode, is as unset (:file:`dissectors/packet-icmp.c`)
   * -
     - ``dpkt``
     - as unset: neither ``ICMP`` nor ``ICMP6`` reads an extension structure
       (:file:`dpkt/icmp.py`, :file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - an Interface Information Object is as unset, by design, as
       ``ICMPExtension_InterfaceInformation`` reads it on past its end, a misreading;
       another class, which Scapy does not decode, is as unset
       (:file:`scapy/layers/inet.py`)
   * - ICMP, an Interface Identification Object, :meth:`ICMP._read_obj_interface_identification
       <pcapkit.protocols.internet.icmp.protocol.ICMP._read_obj_interface_identification>`
     - unset
     - one by index whose length is not 8 is read as not decoded, and one by address
       whose Address Length runs past the address is read on; each is warned of on a
       parse and a rebuild, and refused on construction (:rfc:`8335#section-2.1`)
   * -
     - ``wireshark``
     - they are read silently and built, as ``dissect_icmp_extension`` checks
       neither: it reads an index from the four octets after the object header, and
       addresses on past the object's end (:file:`dissectors/packet-icmp.c`)
   * -
     - ``dpkt``
     - as unset: neither ``ICMP`` nor ``ICMP6`` reads an extension structure
       (:file:`dpkt/icmp.py`, :file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy reads no structure after a probe
       (:file:`scapy/layers/inet.py`, :file:`scapy/layers/inet6.py`)
   * - ICMP, an Extended Information Object, :meth:`ICMP._read_obj_extended_information
       <pcapkit.protocols.internet.icmp.protocol.ICMP._read_obj_extended_information>`
     - unset
     - in the ICMPv6 Destination Unreachable of Code 8 it is appended to, one of
       the Pointer sub-type whose length is not 8 is read as not decoded, warned of
       on a parse and a rebuild, and refused on construction
       (:rfc:`8883#section-3.1`)
   * -
     - ``wireshark``
     - as unset: ``dissect_icmp_extension`` does not decode the class
       (:file:`dissectors/packet-icmp.c`)
   * -
     - ``dpkt``
     - as unset: ``ICMP6`` reads no extension structure (:file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: no variant of ``ICMPExtension_Object`` decodes the class
       (:file:`scapy/layers/inet.py`)
   * - ICMP, an IP Address Sub-Object AFI, :meth:`ICMP._read_sub_objects
       <pcapkit.protocols.internet.icmp.protocol.ICMP._read_sub_objects>`
     - unset
     - one other than 1 and 2 reads the object as not decoded, and one not of the
       family of the datagram the message answers is read on; each is warned of on a
       parse and a rebuild, and refused on construction (:rfc:`5837#section-4.2`)
   * -
     - ``wireshark``
     - in an Interface Information Object, they are read silently and built, as
       ``dissect_interface_information_object`` checks neither and keeps the octets
       of an address of another AFI; in an Extended one or a Node Identification
       Object, which Wireshark does not decode, as unset
       (:file:`dissectors/packet-icmp.c`)
   * -
     - ``dpkt``
     - as unset: neither ``ICMP`` nor ``ICMP6`` reads an extension structure
       (:file:`dpkt/icmp.py`, :file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - in an Interface Information Object, one not of the datagram's family is read
       silently and built, as ``ICMPExtension_InterfaceInformation`` checks neither;
       one other than 1 and 2 is as unset, by design, as Scapy reads the sub-objects
       after it from the address, a misreading; in an Extended one or a Node
       Identification Object, which Scapy does not decode, as unset
       (:file:`scapy/layers/inet.py`)
   * - ICMP, an Interface Name Sub-Object length, :meth:`ICMP._read_sub_objects
       <pcapkit.protocols.internet.icmp.protocol.ICMP._read_sub_objects>`
     - unset
     - one that is not a multiple of 4 from 4 to 64 is read on and warned of, and
       refused on construction (:rfc:`5837#section-4.3`)
   * -
     - ``wireshark``
     - in an Interface Information Object, it is read silently and built, as
       ``dissect_interface_information_object`` checks none, but a zero is as unset,
       which it flags; in an Extended one or a Node Identification Object, which
       Wireshark does not decode, as unset (:file:`dissectors/packet-icmp.c`)
   * -
     - ``dpkt``
     - as unset: neither ``ICMP`` nor ``ICMP6`` reads an extension structure
       (:file:`dpkt/icmp.py`, :file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - in an Interface Information Object, it is read silently and built, as
       ``ICMPExtension_InterfaceInformation`` checks none; in an Extended one or a
       Node Identification Object, which Scapy does not decode, as unset
       (:file:`scapy/layers/inet.py`)
   * - ICMP, the extension structure of an Extended Echo Request, :meth:`ICMP._read_probe
       <pcapkit.protocols.internet.icmp.protocol.ICMP._read_probe>`
     - unset
     - no structure, other than exactly one Interface Identification Object, or the
       L bit clear with no object by address is warned of on a parse and a rebuild,
       and refused on construction (:rfc:`8335#section-2`); so is, in an ICMPv6
       request, a Reflect All Object among other objects or of a C-Type other than
       0, where it stands in for the Interface Identification Object
       (draft-ietf-6man-icmpv6-reflection-19 section 5)
   * -
     - ``wireshark``
     - they are read silently and built, as neither ``dissect_icmp`` nor
       ``dissect_icmpv6`` checks any of them, but the rules on a Reflect All
       Object, which ``dissect_icmp_extension`` does not decode, are as unset
       (:file:`dissectors/packet-icmp.c`, :file:`dissectors/packet-icmpv6.c`)
   * -
     - ``dpkt``
     - as unset: neither ``ICMP`` nor ``ICMP6`` reads an extension structure
       (:file:`dpkt/icmp.py`, :file:`dpkt/icmp6.py`)
   * -
     - ``scapy``
     - as unset: Scapy reads no structure after a probe
       (:file:`scapy/layers/inet.py`, :file:`scapy/layers/inet6.py`)

Header Schemas
--------------

.. module:: pcapkit.protocols.internet.icmp.schema

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.protocols.internet.icmp.schema.Extension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.ExtensionObject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.UnknownObject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.MPLSLabelStackObject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.InterfaceInformationObject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.NodeIdentificationObject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.InterfaceIdentificationObject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.ExtendedInformationObject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.ReflectAllObject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.LabelStackEntry
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.CARDOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.UnknownCARDOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.CARDSignatureOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.CARDRequestOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.CARDReplyOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.CARDSubOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.CXTPMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.UnknownCXTPMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.CTARMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.CTAAMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.ContextDataBlock
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.ContextStatus
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.RtSolPrMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.PrRtAdvMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.HIMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.HAckMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.FMIPv4Option
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.UnknownFMIPv4Option
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.FMIPv4LinkLayerAddressOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.FMIPv4NewIPv4AddressOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.schema.FMIPv4NewRouterPrefixInformationOption
   :members:
   :show-inheritance:

Data Models
-----------

.. module:: pcapkit.protocols.internet.icmp.data

.. versionadded:: 1.13.0

.. autoclass:: pcapkit.protocols.internet.icmp.data.Extension
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.ExtensionObject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.UnknownObject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.MPLSLabelStackObject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.InterfaceInformationObject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.NodeIdentificationObject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.ExtendedInterfaceInformationObject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.InterfaceIdentificationByName
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.InterfaceIdentificationByIndex
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.InterfaceIdentificationByAddress
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.ExtendedInformationObject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.ReflectAllObject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.LabelStackEntry
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.AddressSubObject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.NameSubObject
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.MobilityMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.CARDMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.CXTPMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.CARDOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.UnknownCARDOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.CARDSignatureOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.CARDRequestOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.CARDReplyOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.CARDSubOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.UnknownCXTPMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.CTARMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.CTAAMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.ContextDataBlock
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.ContextStatus
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.RtSolPrMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.PrRtAdvMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.HIMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.HAckMessage
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.FMIPv4Option
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.UnknownFMIPv4Option
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.FMIPv4LinkLayerAddressOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.FMIPv4NewIPv4AddressOption
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.protocols.internet.icmp.data.FMIPv4NewRouterPrefixInformationOption
   :members:
   :show-inheritance:

Constants
---------

.. module:: pcapkit.protocols.internet.icmp.const

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.internet.icmp.const.MPLS_LABEL_STACK_MESSAGES
.. autodata:: pcapkit.protocols.internet.icmp.const.INTERFACE_INFORMATION_MESSAGES
.. autodata:: pcapkit.protocols.internet.icmp.const.INTERFACE_IDENTIFICATION_MESSAGES
.. autodata:: pcapkit.protocols.internet.icmp.const.EXTENDED_INFORMATION_MESSAGES
.. autodata:: pcapkit.protocols.internet.icmp.const.REFLECT_ALL_MESSAGES
.. autodata:: pcapkit.protocols.internet.icmp.const.FMIPV4_MESSAGES
.. autodata:: pcapkit.protocols.internet.icmp.const.FMIPV4_CODES
.. autodata:: pcapkit.protocols.internet.icmp.const.FMIPV4_REQUIRED_OPTIONS
.. autodata:: pcapkit.protocols.internet.icmp.const.FMIPV4_RESERVED_BITS
.. autodata:: pcapkit.protocols.internet.icmp.const.FMIPV6_MESSAGES
.. autodata:: pcapkit.protocols.internet.icmp.const.FMIPV6_CODES

Mimic Mode Tables
-----------------

.. module:: pcapkit.protocols.internet.icmp.mimic

.. versionadded:: 1.13.0

.. autodata:: pcapkit.protocols.internet.icmp.mimic.MIMIC_RULES
   :no-value:

.. rubric:: Footnotes

.. [*] https://en.wikipedia.org/wiki/Internet_Control_Message_Protocol
