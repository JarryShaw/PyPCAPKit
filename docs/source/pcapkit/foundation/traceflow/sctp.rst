Follow SCTP Associations
========================

.. module:: pcapkit.foundation.traceflow.sctp
.. module:: pcapkit.foundation.traceflow.sctp.traceflow

.. versionadded:: 1.11.0

:mod:`pcapkit.foundation.traceflow.sctp.traceflow` traces SCTP associations as flows
from a series of packets.

.. autoclass:: pcapkit.foundation.traceflow.sctp.traceflow.SCTP
   :no-members:
   :show-inheritance:

   .. Hand-written: TraceFlowMeta's class properties shadow TraceFlowBase's,
      so autoproperty finds no property to document (#2910).

   .. property:: name
      :type: str

      Protocol name of current flow tracing object.

      .. note::

         The same value is also available as a class attribute, from the
         property of the same name on
         :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowMeta`.

   .. property:: protocol
      :type: typing.Type[pcapkit.protocols.protocol.ProtocolBase]

      Protocol of current flow tracing object.

      .. note::

         The same value is also available as a class attribute, from the
         property of the same name on
         :class:`~pcapkit.foundation.traceflow.traceflow.TraceFlowMeta`.

   .. autoattribute:: __callback_fn__
      :no-value:

   .. rubric:: Defaults

   .. autoattribute:: __protocol_name__
   .. autoattribute:: __protocol_type__

   .. rubric:: Methods

   .. automethod:: make_bufid
   .. automethod:: dump
   .. automethod:: trace
   .. automethod:: finish
   .. automethod:: submit

   .. rubric:: Data Models

   .. automethod:: __init__

   .. rubric:: Utilities

   .. automethod:: _record
   .. automethod:: _directions
   .. automethod:: _lookup
   .. automethod:: _learn
   .. automethod:: _finalise
   .. automethod:: _make_index
   .. automethod:: _make_reassembly

Terminology
-----------

.. glossary::

   trace.sctp.packet
       Data structure for **SCTP flow tracing**
       (:meth:`TraceFlow.dump <pcapkit.foundation.traceflow.traceflow.TraceFlow.dump>`)
       is as follows:

       .. code-block:: python

          trace_dict = dict(
              protocol=data_link,                     # data link type from global header
              index=frame.info.number,                # frame number
              frame=frame.info,                       # extracted frame info
              src=ip.src,                             # source IP
              dst=ip.dst,                             # destination IP
              srcport=sctp.srcport,                   # SCTP source port
              dstport=sctp.dstport,                   # SCTP destination port
              vtag=sctp.vtag,                         # verification tag
              timestamp=float(
                  frame.info.time_epoch),             # frame timestamp
              chunks=(chunk.type, ...),               # type of each chunk, in order
              init_tag=init.init_tag,                 # Initiate Tag of an INIT or INIT ACK
              reflected=abort.flags.T,                # T bit of an ABORT or SHUTDOWN COMPLETE
              user_data=(reasm_packet, ...),          # each DATA or I-DATA chunk
          )

       .. seealso:: :class:`pcapkit.foundation.traceflow.sctp.data.Packet`

   trace.sctp.buffer
       Data structure for internal buffering when performing flow tracing algorithms
       (:attr:`TraceFlow._buffer <pcapkit.foundation.traceflow.traceflow.TraceFlow._buffer>`)
       is as follows:

       .. code-block:: text

          (dict) buffer --> memory buffer for flow tracing
           |--> (tuple) BUFID : (dict)
           |       |--> sctp.srcport   |
           |       |--> sender's tag   |
           |       |--> sctp.dstport   |
           |       |--> receiver's tag |
           |                           |--> 'fpout' : (dictdumper.dumper.Dumper) output dumper object
           |                           |--> 'index': (list) list of frame index, both directions
           |                           |              |--> (int) frame index
           |                           |--> 'label': (str) flow label generated from the packet
           |                           |                   that opened the flow
           |                           |--> 'forward': (list) frame index sent in the direction
           |                           |                      that opened the flow
           |                           |--> 'reverse': (list) frame index sent the other way
           |                           |--> 'directions': (dict) each direction learnt, to whether
           |                           |                         it goes forward
           |                           |--> 'reassembly': (Optional[SCTP]) the flow's reassembler,
           |                                              or None when analyze is off
           |--> (tuple) BUFID ...

       ``BUFID`` is the opening packet's, each tag :data:`None` if that packet did
       not show it. A flow is found by its **directions**: an endpoint, named by its
       port, its own tag and its peer's port, and whether the packets go to it or
       from it (:data:`~pcapkit.foundation.traceflow.sctp.data.Direction`). Every
       packet shows the direction to its receiver, by its Verification Tag, but an
       INIT, which shows the direction from its sender, by its Initiate Tag, as an
       ABORT or SHUTDOWN COMPLETE with its T bit set does by its Verification Tag;
       an INIT ACK shows both (:rfc:`9260#section-8.5.1`). Leaving the addresses
       out has a cost: two associations between different hosts that share both
       ports and both tags are one flow, which a SHUTDOWN COMPLETE or an ABORT on
       either ends, as Wireshark's ``sctp.assoc_index`` merges them too.

       .. mermaid::

          stateDiagram-v2
              accTitle: SCTP Flow States
              accDescr {
                  State diagram: a packet showing no direction learnt creates a buffer,
                  labelled from it, and opens a flow, which records each packet in
                  index, and in forward or reverse, and learns the directions it shows
                  for the flow, bidirectionally their reverses too, as the flow's
                  reverse. A packet bundling an ABORT or a SHUTDOWN COMPLETE,
                  unidirectionally the other direction's flow too, SCTP.finish() at the
                  end of the capture, or, given a timeout, that long idle, finalises it,
                  and _finalise unlearns its directions, pops the buffer, stores its
                  Index, then calls each __callback_fn__.
              }

              direction TB
              state "open" as O
              state "finalised" as F
              O : each packet recorded in index, and in forward or reverse
              O : the directions it shows learnt for the flow
              O : bidirectionally, their reverses too, as the flow's reverse
              [*] --> O : a packet showing no direction learnt,<br/>buffer created, label from it
              O --> F : a packet bundling an ABORT or a SHUTDOWN COMPLETE,<br/>unidirectionally the other direction's flow too,<br/>SCTP.finish() at the end of the capture,<br/>or, given a timeout, that long idle
              F --> [*] : \_finalise unlearns its directions, pops the buffer,<br/>stores its Index, then calls each \_\_callback\_fn\_\_

       .. seealso:: :class:`pcapkit.foundation.traceflow.sctp.data.Buffer`

   trace.sctp.index
       Data structure for **SCTP flow tracing** (element from
       :attr:`TraceFlow.index <pcapkit.foundation.traceflow.traceflow.TraceFlow.index>`
       *tuple*) is as follows:

       .. code-block:: text

          (tuple) index
           |--> (Info) data
           |     |--> 'fpout' : (Optional[str]) output filename, or None when
           |     |                              the format writes no file
           |     |--> 'index': (tuple) tuple of frame index, both directions,
           |     |                     in capture order
           |     |              |--> (int) frame index
           |     |--> 'label': (str) flow label generated from the packet that
           |     |                   opened the flow
           |     |--> 'forward': (tuple) frame index in the direction that
           |     |                       opened the flow
           |     |--> 'reverse': (tuple) frame index the other way; empty when
           |     |                      tracing unidirectionally
           |     |--> 'packet': (Optional[tuple]) the association's user
           |                    messages (reasm.sctp.datagram), or None when
           |                    analyze is off
           |--> (Info) data ...

       ``packet`` is reassembled on its *first read*.

       .. seealso:: :class:`pcapkit.foundation.traceflow.sctp.data.Index`

Data Structures
---------------

.. module:: pcapkit.foundation.traceflow.sctp.data

.. currentmodule:: pcapkit.foundation.traceflow.sctp.traceflow

.. autoclass:: pcapkit.foundation.traceflow.sctp.data.Packet
   :members:
   :show-inheritance:

.. autodata:: pcapkit.foundation.traceflow.sctp.data.End

.. autodata:: pcapkit.foundation.traceflow.sctp.data.Direction

.. autodata:: pcapkit.foundation.traceflow.sctp.data.BufferID

.. autoclass:: pcapkit.foundation.traceflow.sctp.data.Buffer
   :members:
   :show-inheritance:

.. autoclass:: pcapkit.foundation.traceflow.sctp.data.Index
   :members:
   :show-inheritance:

Type Variables
--------------

.. data:: _AT
   :module: pcapkit.foundation.traceflow.sctp.data
   :type: ipaddress.IPv4Address | ipaddress.IPv6Address

   IP address type.
