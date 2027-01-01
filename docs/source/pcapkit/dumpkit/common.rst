Common Utilities
================

.. module:: pcapkit.dumpkit.common

:mod:`pcapkit.dumpkit.common` holds the utilities shared by
:mod:`pcapkit.dumpkit`, chiefly customised hooks for :class:`dictdumper.dumper.Dumper`
classes.

.. autofunction:: pcapkit.dumpkit.common.make_dumper

.. autoclass:: pcapkit.dumpkit.common.DumpFormat
   :members: PCAP, CAP, PCAPNG, PLIST, XML, JSON, TREE, TEXT, TXT, JSONL, TOML, YAML

.. autoclass:: pcapkit.dumpkit.common.Dumper
   :members:
   :show-inheritance:

Internal Definitions
--------------------

.. autofunction:: pcapkit.dumpkit.common.render_enum

.. autoclass:: pcapkit.dumpkit.common.DumperBase
   :members:
   :show-inheritance:
