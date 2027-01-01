Core Interface
==============

.. module:: pcapkit.interface.core

:mod:`pcapkit.interface.core` defines the core user-facing functions and
constants, which wrap the classes in :mod:`pcapkit.foundation`.

.. autofunction:: pcapkit.interface.core.extract

.. autofunction:: pcapkit.interface.core.reassemble

.. autofunction:: pcapkit.interface.core.trace

.. autofunction:: pcapkit.interface.core._traceflow_name

Constants Definition
--------------------

Output File Formats
~~~~~~~~~~~~~~~~~~~

Each is a :class:`~pcapkit.dumpkit.common.DumpFormat` member, equal to its
:class:`str` value.

.. data:: TREE
   :value: DumpFormat.TREE

.. data:: JSON
   :value: DumpFormat.JSON

.. data:: PLIST
   :value: DumpFormat.PLIST

.. data:: PCAP
   :value: DumpFormat.PCAP

.. data:: PCAP_NG
   :value: DumpFormat.PCAPNG

   .. versionadded:: 1.7.0

.. data:: JSONL
   :value: DumpFormat.JSONL

   .. versionadded:: 1.13.0

.. data:: TOML
   :value: DumpFormat.TOML

   .. versionadded:: 1.13.0

.. data:: YAML
   :value: DumpFormat.YAML

   .. versionadded:: 1.13.0

.. versionchanged:: 1.13.0

   A :class:`~pcapkit.dumpkit.common.DumpFormat` member, where each was the
   :class:`str` it equals (:issue:`4456`).

Layer Thresholds
~~~~~~~~~~~~~~~~

Each but :data:`RAW`, which sets no limit, is a
:class:`~pcapkit.protocols.protocol.Layer` member.

.. data:: RAW
   :value: 'none'

.. data:: LINK
   :value: Layer.LINK

.. data:: INET
   :value: Layer.INTERNET

.. data:: TRANS
   :value: Layer.TRANSPORT

.. data:: APP
   :value: Layer.APPLICATION

.. versionchanged:: 1.13.0

   A :class:`~pcapkit.protocols.protocol.Layer` member, spelt as
   :attr:`~pcapkit.protocols.protocol.ProtocolBase.__layer__` spells it, so
   :data:`LINK` is ``'Link'``, where each was the lower-cased :class:`str`
   (:issue:`4456`). ``layer`` takes either, in any case.

Extraction Engines
~~~~~~~~~~~~~~~~~~

.. data:: DPKT
   :value: ExtractorEngine.DPKT

.. data:: Scapy
   :value: ExtractorEngine.SCAPY

.. data:: PCAPKit
   :value: ExtractorEngine.DEFAULT

.. data:: PyShark
   :value: ExtractorEngine.PYSHARK

.. data:: PyPCAP
   :value: ExtractorEngine.PYPCAP

.. data:: PCAP_CT
   :value: ExtractorEngine.PCAP_CT

.. data:: PyPCAPFile
   :value: ExtractorEngine.PYPCAPFILE

.. versionchanged:: 1.13.0

   An :class:`~pcapkit.foundation.engines.engine.ExtractorEngine` member, where each
   was the :class:`str` it equals (:issue:`4368`).

.. note::

   Every ``engine=`` string :mod:`pcapkit` ships has a constant here, and the
   constant equals the string, so :data:`PyPCAP` and ``'pypcap'`` are
   interchangeable; :data:`PCAPKit` selects the built-in PCAP or PCAP-NG engine
   by the file's magic number. An engine registered at runtime with
   :func:`~pcapkit.foundation.registry.foundation.register_extractor_engine` has
   no constant, and is named by the string it was registered under.

   .. seealso::

      :doc:`../foundation/engines/index` for the full engine list, what each one
      supports, and the installation prerequisites the third-party ones carry.
