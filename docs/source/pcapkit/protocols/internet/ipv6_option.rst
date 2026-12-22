IPv6 Options - Shared Option Helpers
====================================

.. currentmodule:: pcapkit.protocols.internet.ipv6_ext.schema

:mod:`pcapkit.protocols.internet.ipv6_ext.schema` contains the field helpers
shared by the option schemas of
:mod:`~pcapkit.protocols.internet.hopopt.schema` (HOPOPT) and
:mod:`~pcapkit.protocols.internet.ipv6_opts.schema` (IPv6-Opts), since both
headers carry the same IPv6 options [*]_. A helper that reports an error takes
the header's name as ``prefix``, and a selector takes the header's option
schemas. Each header module binds them in a function of the same name, which
is what its fields use.

.. _mimic-mode-ipv6-option:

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
   * - HOPOPT and IPv6-Opts, the CALIPSO option's checksum,
       :meth:`HOPOPT._read_opt_calipso
       <pcapkit.protocols.internet.hopopt.protocol.HOPOPT._read_opt_calipso>`,
       :meth:`HOPOPT._make_opt_calipso
       <pcapkit.protocols.internet.hopopt.protocol.HOPOPT._make_opt_calipso>` and
       their IPv6-Opts counterparts
     - unset
     - under :envvar:`PCAPKIT_CHECKSUM_VERIFY`, the CRC-16 over the option
       (:rfc:`5570#section-5.1.7`) is verified and recorded as
       ``checksum_status``, and a wrong one warns with a
       :exc:`~pcapkit.utilities.warnings.ChecksumWarning`; a construction
       leaving it out computes it, unless :envvar:`PCAPKIT_CHECKSUM_COMPUTE`
       is off, and writes one given, as a rebuild gives the parsed one, as
       given
   * -
     - ``wireshark``
     - as unset, since Wireshark verifies no CALIPSO checksum:
       ``dissect_opt_calipso`` adds it to the tree unverified
       (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - as unset, since DPKT verifies no CALIPSO checksum:
       ``IP6OptsHeader.unpack`` keeps an option's type, length and data alone
       (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - as unset, since Scapy verifies no CALIPSO checksum: it has no class for
       the option, which ``HBHOptUnknown`` reads as octets
       (:file:`scapy/layers/inet6.py`)
   * - HOPOPT and IPv6-Opts, the SMF TaggerID of
       :meth:`HOPOPT._read_opt_smf_dpd
       <pcapkit.protocols.internet.hopopt.protocol.HOPOPT._read_opt_smf_dpd>`
       and :meth:`IPv6_Opts._read_opt_smf_dpd
       <pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._read_opt_smf_dpd>`
     - unset
     - a ``NULL``, ``IPv4`` or ``IPv6`` TaggerID whose ``TidLen`` is not ``0``,
       ``3`` or ``15`` (:rfc:`6621#section-6.1.1`) is read as ``TidLen + 1``
       octets, none for ``NULL``, and warned of, and a construction refuses it
   * -
     - ``wireshark``
     - it is read so silently and built, as ``dissect_opt_smf_dpd`` reads
       ``TidLen + 1`` octets for any type but ``NULL``
       (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - as unset
   * -
     - ``scapy``
     - as unset
   * - HOPOPT and IPv6-Opts, the seed of an MPL option whose ``S`` is ``0``,
       :meth:`HOPOPT._read_opt_mpl
       <pcapkit.protocols.internet.hopopt.protocol.HOPOPT._read_opt_mpl>` and
       :meth:`IPv6_Opts._read_opt_mpl
       <pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._read_opt_mpl>`
     - unset
     - ``seed_id`` is the IPv6 Source Address, the seed such an ``S`` names
       (:rfc:`7731#section-6.1`), and :obj:`None` where no IPv6 source reaches
       the option. Behind IPv4, which the RFC is silent on, the option is
       warned of on a parse and a rebuild, which hand it its carrier's
       address, as :ref:`rfc-conformance` has such a site report what it
       observed
   * -
     - ``wireshark``
     - as unset, as ``dissect_opt_mpl`` reads no seed for it, over any carrier,
       and its ``ei_ipv6_opt_mpl_ipv6_src_seed_id``, a comment that the seed is
       the IPv6 Source Address, is added for every such option and flags none,
       so behind IPv4 none is warned of. Behind IPv6 :mod:`pcapkit` gives that
       address as ``seed_id``, as the
       RFC makes it the seed (:file:`dissectors/packet-ipv6.c`, :issue:`1185`)
   * -
     - ``dpkt``
     - as unset, since DPKT reads no seed: ``IP6OptsHeader.unpack`` keeps an
       option's type, length and data alone, and behind IPv4 ``IP._protosw``
       holds no class for an Options header (:file:`dpkt/ip6.py`,
       :file:`dpkt/ip.py`)
   * -
     - ``scapy``
     - as unset, since Scapy reads no seed: it has no class for the option,
       which ``HBHOptUnknown`` reads as octets, and behind IPv4 ``IP`` binds no
       Options header (:file:`scapy/layers/inet6.py`,
       :file:`scapy/layers/inet.py`)
   * - HOPOPT and IPv6-Opts, an option's ``Opt Data Len``,
       :func:`~pcapkit.protocols.internet.ipv6_ext.schema.option_length_mimic`
     - unset
     - as for :ref:`TCP <mimic-mode-tcp>` (:rfc:`8200#section-4.2`). Under each
       value, an option the capture cuts after its Length reads as the whole
       one does, its fields running past the data only where they run past
       the area: here, a short read within that Length, warned of once the
       octets read size its fields (:issue:`3871`)
   * -
     - ``wireshark``
     - as unset, as ``dissect_opts`` flags the octets a long one leaves
       (:issue:`3316`). A short one is framed by its fields, the next option
       read where they end, and is warned of on a parse and refused on a
       construction, as ``dissect_opts`` goes on where the option's dissector
       stops, which flags its Length as ``ei_ipv6_opt_invalid_len``
       (:issue:`3850`); a short MPL or SMF I-DPD option, or a CALIPSO option
       of an ``Opt Data Len`` of at least 8, is so framed silently, as
       ``dissect_opt_mpl`` and ``dissect_opt_smf_dpd`` check no Length and
       ``dissect_opt_calipso`` flags one below 8 alone, and an SMF H-DPD
       option of an ``Opt Data Len`` of 0 ends at it silently, as
       ``dissect_opt_smf_dpd`` reads it no Hash Assist Value (:issue:`3911`). One
       whose fields run past the header ends at its
       Length, and one whose Length does is refused, as unset, though
       ``dissect_opts`` reads either on into what follows: those octets are
       the next header's, which a rebuild would write twice. One whose fields
       run past the end of the data is refused, as reading them throws. A
       Line Identification option is read and built silently where it has
       data, as ``dissect_opt_lio`` clamps its Line ID to the Length, and as
       unset where it has none, which it flags and reads nothing of
       (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - it is read and built silently, as ``IP6OptsHeader.unpack`` steps over
       each option by its Length (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - a Router Alert, RPL (``0x63``), Jumbo Payload or Home Address option
       is read and built silently by its fields, the next option where they
       end, as its class's ``extract_padding`` hands the rest on; another, or
       one whose fields run past the options, of which ``_OptionsField`` keeps
       the rest as ``Raw``, by its Length, silently, as ``HBHOptUnknown``
       reads it (:file:`scapy/layers/inet6.py`)
   * - HOPOPT and IPv6-Opts, the padding of a ``PadN``,
       :meth:`HOPOPT._read_opt_pad
       <pcapkit.protocols.internet.hopopt.protocol.HOPOPT._read_opt_pad>` and
       :meth:`IPv6_Opts._read_opt_pad
       <pcapkit.protocols.internet.ipv6_opts.protocol.IPv6_Opts._read_opt_pad>`
     - unset
     - octets that are not zeros (:rfc:`8200#section-4.2`) are kept and warned
       of on a parse and a rebuild, and a construction refuses them, through
       :func:`~pcapkit.corekit.schema.padding.check_padding` (:issue:`3945`)
   * -
     - ``wireshark``
     - they are read silently and built, as ``dissect_opts`` shows a ``PadN``'s
       octets with no expert info (:file:`dissectors/packet-ipv6.c`)
   * -
     - ``dpkt``
     - they are read silently and built, as ``IP6OptsHeader.unpack`` steps over
       a ``PadN`` by its Length (:file:`dpkt/ip6.py`)
   * -
     - ``scapy``
     - they are read silently and built, as ``PadN`` reads them through a
       ``StrLenField`` and checks none (:file:`scapy/layers/inet6.py`)

Auxiliary Functions
-------------------

.. autofunction:: pcapkit.protocols.internet.ipv6_ext.schema.rpl_opt_sub_tlv_len
.. autofunction:: pcapkit.protocols.internet.ipv6_ext.schema.mpl_opt_seed_id_len
.. autofunction:: pcapkit.protocols.internet.ipv6_ext.schema.pad_opt_data_len
.. autofunction:: pcapkit.protocols.internet.ipv6_ext.schema.option_length
.. autofunction:: pcapkit.protocols.internet.ipv6_ext.schema.option_length_mimic
.. autofunction:: pcapkit.protocols.internet.ipv6_ext.schema.calipso_pad_len
.. autofunction:: pcapkit.protocols.internet.ipv6_ext.schema.mpl_opt_pad_len

.. autofunction:: pcapkit.protocols.internet.ipv6_ext.schema.smf_dpd_data_selector
.. autofunction:: pcapkit.protocols.internet.ipv6_ext.schema.smf_i_dpd_tid_selector
.. autofunction:: pcapkit.protocols.internet.ipv6_ext.schema.smf_i_dpd_id_len
.. autofunction:: pcapkit.protocols.internet.ipv6_ext.schema.quick_start_data_selector

.. rubric:: Footnotes

.. [*] https://www.rfc-editor.org/rfc/rfc8200#section-4.2
