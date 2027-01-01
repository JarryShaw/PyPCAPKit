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
           built-in dumpers Tree, XML, whose subclass is PLIST, JSON, whose subclass
           is JSONL, TOML and YAML, and of DumperBase. DumperBase is the base of
           the PyPCAPKit dumpers PCAPIO, PCAPNGIO, NotImplementedIO and Dumper, which
           user customisation derives.
       }

       A{{Dumper}} --> D([other customisation ...])

       subgraph builtins [Built-in Dumpers]
           Tree & XML & JSON & TOML & YAML
           XML --> PLIST
           JSON --> JSONL
       end
       A --> Tree & XML & JSON & TOML & YAML

       subgraph pcapkit [PyPCAPKit Dumpers]
           DumperBase --> PCAPIO & PCAPNGIO & NotImplementedIO
           DumperBase --> Dumper --> E([user customisation ...])
       end
       A --> DumperBase
       PLIST ~~~ DumperBase
       NotImplementedIO ~~~ Dumper

       click A "https://dictdumper.jarryshaw.me/en/v1.1.0/dictdumper.dumper.html#dictdumper.dumper.Dumper"

       click Tree "https://dictdumper.jarryshaw.me/en/v1.1.0/dictdumper.formats.tree.html#dictdumper.formats.tree.Tree"
       click XML "https://dictdumper.jarryshaw.me/en/v1.1.0/dictdumper.formats.xml.html#dictdumper.formats.xml.XML"
       click JSON "https://dictdumper.jarryshaw.me/en/v1.1.0/dictdumper.formats.json.html#dictdumper.formats.json.JSON"
       click PLIST "https://dictdumper.jarryshaw.me/en/v1.1.0/dictdumper.formats.plist.html#dictdumper.formats.plist.PLIST"
       click JSONL "https://dictdumper.jarryshaw.me/en/v1.1.0/dictdumper.formats.jsonl.html#dictdumper.formats.jsonl.JSONL"
       click TOML "https://dictdumper.jarryshaw.me/en/v1.1.0/dictdumper.formats.toml.html#dictdumper.formats.toml.TOML"
       click YAML "https://dictdumper.jarryshaw.me/en/v1.1.0/dictdumper.formats.yaml.html#dictdumper.formats.yaml.YAML"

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
   ``json``, ``jsonl``, ``plist`` (also ``xml``) or ``yaml`` where the report has to
   round-trip. ``toml`` round-trips too, as a mapping since TOML tables keep no key
   order, but for a :data:`None` value: TOML has no null, and as of DictDumper 1.1
   the report leaves it out (:issue:`4472`, JarryShaw/DictDumper#623).
