"""Hand-built SWaT-shaped EtherNet/IP frames (synthetic bytes; no real capture content).

Layouts follow what Logix PLC traffic looks like on a mirrored port: every frame
seen twice (untagged, then 802.1Q VLAN 1), class 3 connected messaging (0x70)
with symbolic Write_Tag/Read_Tag, Unconnected_Send-wrapped requests on 0x6f,
Forward_Open/Forward_Close connection management, and UDP 2222 cyclic I/O.
"""
import struct

SESSION = 0x1e02ee
CONTEXT = b'_synthc_'


def symbolic(tag):
    out = b''
    for part in tag.split('.'):
        raw = part.encode('ascii')
        out += bytes([0x91, len(raw)]) + raw + (b'\0' if len(raw) & 1 else b'')
    return out


def cip_request(service, path, data=b''):
    assert len(path) % 2 == 0
    return bytes([service, len(path) // 2]) + path + data


def write_tag(tag, type_code, value_bytes, count=1):
    return cip_request(0x4d, symbolic(tag), struct.pack('<HH', type_code, count) + value_bytes)


def read_tag(tag, count=1):
    return cip_request(0x4c, symbolic(tag), struct.pack('<H', count))


def cip_reply(service, status=0, data=b''):
    return bytes([service | 0x80, 0, status, 0]) + data


def unconnected_send(embedded):
    body = b'\x07\xea' + struct.pack('<H', len(embedded)) + embedded + (b'\0' if len(embedded) & 1 else b'')
    route = b'\x01\x00\x01\x00'
    return cip_request(0x52, b'\x20\x06\x24\x01', body + bytes([len(route) // 2, 0]) + route)


def send_rr(cip, context=CONTEXT, session=SESSION):
    body = struct.pack('<IHHHHHH', 0, 10, 2, 0, 0, 0xb2, len(cip)) + cip
    return struct.pack('<HHII8sI', 0x6f, len(body), session, 0, context, 0) + body


def send_unit(cip, connection_id, sequence, context=CONTEXT, session=SESSION):
    data = struct.pack('<H', sequence) + cip
    body = struct.pack('<IHHHHI', 0, 0, 2, 0xa1, 4, connection_id) + struct.pack('<HH', 0xb1, len(data)) + data
    return struct.pack('<HHII8sI', 0x70, len(body), session, 0, context, 0) + body


def register_session(session=0):
    return struct.pack('<HHII8sI', 0x65, 4, session, 0, CONTEXT, 0) + b'\x01\x00\x00\x00'


def forward_open():
    return send_rr(cip_request(0x54, b'\x20\x06\x24\x01', b'\x0a\x0e' + b'\0' * 34))


def forward_open_reply():
    return send_rr(cip_reply(0x54, data=b'\0' * 26))


def ipv4(src, dst, proto, l4):
    header = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(l4), 1, 0, 128, proto, 0,
                         bytes(map(int, src.split('.'))), bytes(map(int, dst.split('.'))))
    return header + l4


def tcp_frame(src, dst, sport, dport, seq, payload, flags=0x18, vlan=None):
    tcp = struct.pack('!HHIIBBHHH', sport, dport, seq, 1, 0x50, flags, 4096, 0, 0) + payload
    return ethernet(ipv4(src, dst, 6, tcp), vlan)


def udp_frame(src, dst, sport, dport, payload, vlan=None):
    return ethernet(ipv4(src, dst, 17, struct.pack('!HHHH', sport, dport, 8 + len(payload), 0) + payload), vlan)


def arp_frame():
    return b'\xff' * 6 + b'\x00\x0c\x29\x00\x00\x01' + b'\x08\x06' + b'\0' * 28


def ethernet(packet, vlan=None, ethertype=b'\x08\x00'):
    macs = b'\x00\x1d\x9c\xc8\xbd\xe7\x00\x0c\x29\x74\x0b\xc7'
    tag = b'' if vlan is None else b'\x81\x00' + struct.pack('!H', vlan)
    return macs + tag + ethertype + packet


class Conversation:
    """One TCP connection client->PLC:44818 producing mirrored (untagged + VLAN) frames."""

    def __init__(self, client, plc, sport, mirror=True):
        self.client, self.plc, self.sport, self.mirror = client, plc, sport, mirror
        self.seq = {True: 1000, False: 5000}
        self.frames = []

    def _emit(self, when, to_plc, payload, flags=0x18):
        src, dst = (self.client, self.plc) if to_plc else (self.plc, self.client)
        sport, dport = (self.sport, 44818) if to_plc else (44818, self.sport)
        seq = self.seq[to_plc]
        for vlan in ((None, 1) if self.mirror else (None,)):
            self.frames.append((when, tcp_frame(src, dst, sport, dport, seq, payload, flags, vlan)))
        self.seq[to_plc] = (seq + len(payload) + (1 if flags & 3 else 0)) % 2**32

    def syn(self, when):
        self._emit(when, True, b'', 0x02)
        self._emit(when + 0.0001, False, b'', 0x12)

    def request(self, when, pdu):
        self._emit(when, True, pdu)

    def reply(self, when, pdu):
        self._emit(when, False, pdu)

    def fin(self, when):
        self._emit(when, True, b'', 0x11)
        self._emit(when + 0.0001, False, b'', 0x11)


def pcap(records, base=1575606600):
    """records: (seconds offset, frame). Classic pcap, microsecond, linktype Ethernet."""
    out = b'\xd4\xc3\xb2\xa1' + struct.pack('<HHiiII', 2, 4, 0, 0, 65535, 1)
    for when, raw in sorted(records, key=lambda r: r[0]):
        seconds = int(when)
        micros = round((when - seconds) * 1000000)
        out += struct.pack('<IIII', base + seconds, micros, len(raw), len(raw)) + raw
    return out


def attack_like_capture():
    """A pycomm-style workstation writes FIT101 simulation tags on PLC1 over 0x70,
    surrounded by routine PLC-to-PLC traffic, ARP and UDP 2222 I/O."""
    records = []
    attacker = Conversation('192.168.1.201', '192.168.1.10', 50201)
    attacker.syn(1.0)
    attacker.request(1.01, register_session())
    attacker.reply(1.02, struct.pack('<HHII8sI', 0x65, 4, SESSION, 0, CONTEXT, 0) + b'\x01\x00\x00\x00')
    attacker.request(1.03, forward_open())
    attacker.reply(1.04, forward_open_reply())
    attacker.request(2.000, send_unit(write_tag('HMI_FIT101.Sim', 0xc1, b'\x01'), 0xffe1583f, 0x336f))
    attacker.reply(2.012, send_unit(cip_reply(0x4d), 0x71190427, 0x336f))
    attacker.request(2.030, send_unit(write_tag('HMI_FIT101.Sim_PV', 0xca, struct.pack('<f', 2.5)), 0xffe1583f, 0x3370))
    attacker.reply(2.045, send_unit(cip_reply(0x4d), 0x71190427, 0x3370))
    attacker.fin(2.1)
    records += attacker.frames
    plc = Conversation('192.168.1.30', '192.168.1.20', 60030)
    plc.syn(0.5)
    plc.request(0.6, register_session())
    plc.reply(0.61, struct.pack('<HHII8sI', 0x65, 4, SESSION, 0, CONTEXT, 0) + b'\x01\x00\x00\x00')
    for n in range(3):
        t = 1.5 + n * 0.5
        plc.request(t, send_rr(unconnected_send(write_tag('HMI_PLANT_AUTO', 0x02a0, b'\xdb\x48' + b'\0' * 4)
                                               .replace(b'\xa0\x02', b'\xa0\x02', 1)), context=bytes([n + 1]) * 8))
        plc.reply(t + 0.01, send_rr(cip_reply(0x4d), context=bytes([n + 1]) * 8))
        plc.request(t + 0.1, send_unit(read_tag('HMI_FIT201'), 0x1000, 7 + n))
        plc.reply(t + 0.11, send_unit(cip_reply(0x4c, data=struct.pack('<Hf', 0xca, 1.25)), 0x2000, 7 + n))
    records += plc.frames
    for n in range(20):
        records.append((0.05 * n, udp_frame('192.168.1.10', '239.192.1.10', 2222, 2222, b'\x02\x00' + b'\0' * 30)))
    records.append((0.3, arp_frame()))
    return records
