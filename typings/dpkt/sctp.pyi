"""``dpkt.sctp`` as of dpkt 1.9.8: the SCTP packet and its chunks."""
from . import dpkt

class Chunk(dpkt.Packet):
    type: int
    flags: int
    len: int

    # ``unpack`` keeps the chunk's value undecoded, cut to its Length
    data: bytes
    # set by ``unpack``: the octets after a DATA chunk up to the next four-octet
    # boundary, and none after any other chunk
    padding: bytes

class SCTP(dpkt.Packet):
    sport: int
    dport: int
    vtag: int

    # set by ``unpack``: each chunk, in the order it was read
    chunks: list[Chunk]
