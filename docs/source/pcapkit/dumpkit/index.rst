==============
Dump Utilities
==============

.. module:: pcapkit.dumpkit

:mod:`pcapkit.dumpkit` holds :mod:`pcapkit`'s own dumpers, beside those of
:mod:`dictdumper`.

.. toctree::
   :maxdepth: 2

   common
   pcap
   pcapng
   null

Every dumper class subclasses :class:`dictdumper.dumper.Dumper`, writing parsed
packet data to a formatted output file:

.. mermaid::

   ---
   config:
     flowchart:
       nodeSpacing: 30
   ---
   flowchart TD
       accTitle: The Dumper Class Hierarchy
       accDescr {
           Flowchart: DictDumper's Dumper is the base of other customisation, of the
           built-in dumpers Tree, XML, whose subclass is PLIST, and JSON, whose
           deprecated subclass is VueJS, and of DumperBase. DumperBase is the base of
           the PyPCAPKit dumpers PCAPIO, PCAPNGIO, NotImplementedIO and Dumper, which
           user customisation derives.
       }

       A{{Dumper}} --> D([other customisation ...])

       subgraph builtins [Built-in Dumpers]
           Tree & XML & JSON
           XML --> PLIST
           JSON -- deprecated --x VueJS
       end
       A --> Tree & XML & JSON

       subgraph pcapkit [PyPCAPKit Dumpers]
           DumperBase --> PCAPIO & PCAPNGIO & NotImplementedIO
           DumperBase --> Dumper --> E([user customisation ...])
       end
       A --> DumperBase
       PLIST ~~~ DumperBase
       NotImplementedIO ~~~ Dumper

       click A "https://dictdumper.jarryshaw.me/en/v0.8.5/dictdumper.dumper.html#dictdumper.dumper.Dumper"

       click Tree "https://dictdumper.jarryshaw.me/en/v0.8.5/dictdumper.tree.html#dictdumper.tree.Tree"
       click XML "https://dictdumper.jarryshaw.me/en/v0.8.5/dictdumper.xml.html#dictdumper.xml.XML"
       click JSON "https://dictdumper.jarryshaw.me/en/v0.8.5/dictdumper.json.html#dictdumper.json.JSON"
       click PLIST "https://dictdumper.jarryshaw.me/en/v0.8.5/dictdumper.plist.html#dictdumper.plist.PLIST"
       click VueJS "https://dictdumper.jarryshaw.me/en/v0.8.5/dictdumper.vuejs.html#dictdumper.vuejs.VueJS"

       click DumperBase "common.html#pcapkit.dumpkit.common.DumperBase"
       click Dumper "common.html#pcapkit.dumpkit.common.Dumper"
       click PCAPIO "pcap.html#pcapkit.dumpkit.pcap.PCAPIO"
       click PCAPNGIO "pcapng.html#pcapkit.dumpkit.pcapng.PCAPNGIO"
       click NotImplementedIO "null.html#pcapkit.dumpkit.null.NotImplementedIO"

.. note::

   The ``tree`` output (also ``text`` and ``txt``) is a lossy, human-readable
   view that nothing reads back. It renders ``''``, ``b''``, :data:`None` and
   ``{}`` all as ``NIL``, writes a newline inside a short string as is, breaking
   the layout, and rewraps a longer one, turning its newlines into spaces. Use
   ``json`` or ``plist`` (also ``xml``) where the report has to round-trip.
