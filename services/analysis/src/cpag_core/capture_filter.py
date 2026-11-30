"""Mapping-driven connection filter for captures far above the per-run frame budget.

A 15-minute SWaT capture holds ~22 million frames; the engineering capacity
profiles admit 100,000. This tool streams a classic PCAP (constant memory) in two
passes and writes a smaller classic PCAP holding, byte for byte and in original
order, every frame of each TCP connection to port 44818 that carries a symbolic
request naming one of the selected tags (optionally only to selected PLC
addresses and inside a time window).

Invariant: any Write_Tag a tag mapping could match travels on a kept connection,
so the set of mapped operations is unchanged. Frames of other connections are
dropped and counted. The manifest records the source hash, the criteria and the
kept frame numbers so the reduction can be re-derived and audited. The filtered
file, not the source, is what evidence references point to.
"""
import argparse
from datetime import datetime
import hashlib
import json
from pathlib import Path
import struct

TOOL = 'cpag-capture-filter-1'
MAGICS = {b'\xd4\xc3\xb2\xa1': ('<', 1000000), b'\xa1\xb2\xc3\xd4': ('>', 1000000),
          b'\x4d\x3c\xb2\xa1': ('<', 1000000000), b'\xa1\xb2\x3c\x4d': ('>', 1000000000)}


class FilterError(ValueError):
    pass


def _records(path):
    """Yield (frame_number, seconds_float, header_bytes, frame_bytes) from a classic PCAP."""
    with Path(path).open('rb') as stream:
        header = stream.read(24)
        if len(header) < 24 or header[:4] not in MAGICS:
            raise FilterError('classic_pcap_required')
        endian, resolution = MAGICS[header[:4]]
        if struct.unpack_from(endian + 'I', header, 20)[0] != 1:
            raise FilterError('ethernet_linktype_required')
        yield 0, None, header, b''
        number = 0
        while True:
            record = stream.read(16)
            if not record:
                return
            if len(record) < 16:
                raise FilterError('truncated_record_header')
            seconds, fraction, captured, _ = struct.unpack(endian + 'IIII', record)
            frame = stream.read(captured)
            if len(frame) < captured:
                raise FilterError('truncated_frame')
            number += 1
            yield number, seconds + fraction / resolution, record, frame


def _tcp(frame):
    """Return (src, sport, dst, dport, payload) for IPv4/TCP (one optional VLAN tag)."""
    l2 = 14
    kind = frame[12:14]
    if kind == b'\x81\x00' and len(frame) >= 18:
        kind, l2 = frame[16:18], 18
    if kind != b'\x08\x00' or len(frame) < l2 + 20 or frame[l2] >> 4 != 4 or frame[l2 + 9] != 6:
        return None
    ihl = (frame[l2] & 15) * 4
    total = int.from_bytes(frame[l2 + 2:l2 + 4], 'big')
    tcp = l2 + ihl
    if len(frame) < tcp + 20 or total < ihl + 20:
        return None
    payload = frame[tcp + (frame[tcp + 12] >> 4) * 4:l2 + total]
    return (frame[l2 + 12:l2 + 16], int.from_bytes(frame[tcp:tcp + 2], 'big'),
            frame[l2 + 16:l2 + 20], int.from_bytes(frame[tcp + 2:tcp + 4], 'big'), payload)


def _ip(raw):
    return '.'.join(str(b) for b in raw)


def needle(tag):
    """Bytes of the first symbolic segment of a tag path (``91 len name``)."""
    first = tag.split('.')[0].split('[')[0].encode('ascii')
    if not first or len(first) > 255:
        raise FilterError('invalid_tag_path')
    return bytes([0x91, len(first)]) + first


def _epoch(value):
    return datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp()


def criteria_from_profile(profile):
    rules = [r for r in profile.get('mappings', []) if r.get('service') == 77 and 'tag_path' in r]
    if not rules:
        raise FilterError('profile_has_no_tag_mappings')
    return sorted({r['tag_path'] for r in rules}), sorted({r['destination_ip'] for r in rules})


def _ranges(numbers):
    out = []
    for n in numbers:
        if out and out[-1][1] == n - 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return out


def filter_capture(source, output, *, tags, servers=None, start=None, end=None):
    needles = {needle(tag) for tag in tags}
    if not needles:
        raise FilterError('no_tags_selected')
    servers = set(servers or [])
    low = _epoch(start) if start else None
    high = _epoch(end) if end else None
    selected, total, digest = set(), 0, hashlib.sha256()
    # A symbolic segment can straddle two TCP segments: search each payload together
    # with the tail of the previous payload in the same direction (over-keeping is safe).
    carry, overlap = {}, max(len(item) for item in needles) - 1
    first = last = None
    for number, when, header, frame in _records(source):
        digest.update(header)
        digest.update(frame)
        if number == 0:
            continue
        total = number
        first = when if first is None else first
        last = when
        parsed = _tcp(frame)
        if parsed is None or not parsed[4]:
            continue
        src, sport, dst, dport, payload = parsed
        if dport != 44818 or (low is not None and when < low) or (high is not None and when > high):
            continue
        if servers and _ip(dst) not in servers:
            continue
        direction = (src, sport, dst, dport)
        window = carry.get(direction, b'') + payload
        carry[direction] = window[-overlap:] if overlap else b''
        if any(item in window for item in needles):
            selected.add(tuple(sorted(((src, sport), (dst, dport)))))
    kept, kept_numbers = 0, []
    out_digest = hashlib.sha256()
    with Path(output).open('wb') as sink:
        for number, _, header, frame in _records(source):
            if number:
                parsed = _tcp(frame)
                if parsed is None or tuple(sorted(((parsed[0], parsed[1]), (parsed[2], parsed[3])))) not in selected:
                    continue
                kept += 1
                kept_numbers.append(number)
            sink.write(header + frame)
            out_digest.update(header + frame)
    return {'tool': TOOL,
            'source': {'name': Path(source).name, 'sha256': digest.hexdigest(), 'size_bytes': Path(source).stat().st_size,
                       'frames': total, 'first_time': first, 'last_time': last},
            'criteria': {'tags': sorted(tags), 'servers': sorted(servers), 'start': start, 'end': end,
                         'rule': 'whole TCP connections to port 44818 carrying a symbolic request naming a selected tag'},
            'selected_connections': sorted([{'client': f'{_ip(a[0])}:{a[1]}', 'server': f'{_ip(b[0])}:{b[1]}'}
                                            for a, b in (sorted(key, key=lambda e: e[1] == 44818) for key in selected)],
                                           key=lambda c: (c['server'], c['client'])),
            'output': {'name': Path(output).name, 'sha256': out_digest.hexdigest(), 'frames': kept,
                       'source_frame_ranges': _ranges(kept_numbers)},
            'limitations': ['frames_outside_selected_connections_not_analyzed', 'connection_identity_is_capture_4_tuple',
                            'tag_match_is_byte_pattern_then_verified_by_decoder']}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('source')
    parser.add_argument('--output', required=True)
    parser.add_argument('--manifest', required=True)
    parser.add_argument('--profile', help='take tag paths and PLC addresses from its tag mappings')
    parser.add_argument('--tag', action='append', default=[])
    parser.add_argument('--server', action='append', default=[])
    parser.add_argument('--start', help='ISO time with zone; selection window only')
    parser.add_argument('--end')
    args = parser.parse_args()
    try:
        tags, servers = list(args.tag), list(args.server)
        if args.profile:
            profile_tags, profile_servers = criteria_from_profile(json.loads(Path(args.profile).read_text()))
            tags += profile_tags
            servers += profile_servers
        manifest = filter_capture(args.source, args.output, tags=tags, servers=servers, start=args.start, end=args.end)
    except (FilterError, OSError, ValueError) as error:
        parser.exit(2, str(error) + '\n')
    Path(args.manifest).write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n')
    print(json.dumps({k: manifest[k] for k in ('source', 'output')}, sort_keys=True))


if __name__ == '__main__':
    main()
