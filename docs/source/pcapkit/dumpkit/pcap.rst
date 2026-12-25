PCAP Dumper
===========

.. module:: pcapkit.dumpkit.pcap

:mod:`pcapkit.dumpkit.pcap` is the dumper for the PCAP format, like those in
:mod:`dictdumper`.

.. autoclass:: pcapkit.dumpkit.pcap.PCAPIO
   :no-members:
   :show-inheritance:

   .. rubric:: Properties

   .. autoproperty:: kind

   .. rubric:: Data Models

   .. automethod:: __init__

   .. rubric:: Methods

   .. automethod:: open
   .. automethod:: close

   .. automethod:: write_block

   .. rubric:: Utilities

   .. automethod:: _make_timestamp
