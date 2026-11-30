"""Bounded EtherNet/IP + CIP decoder for Logix-style tag traffic (real-capable subset).

Used only in extended (``bounded-real-capable-v1``) analysis, after the strict
``packet_protocol.decode_payload`` subset has rejected a PDU. It covers what the
SWaT A6 (Dec 2019) captures actually carry:

* encapsulation SendRRData (0x6f, unconnected) and SendUnitData (0x70, connected);
* CIP Read_Tag (0x4c) and Write_Tag (0x4d) addressed by ANSI symbolic segments
  (``91 len name``) with optional member / element segments;
* Get/Set_Attribute_Single (0x0e/0x10) with 8- or 16-bit logical segments;
* Unconnected_Send (0x52) wrapping exactly one embedded request (unwrapped); a
  router failure reply (0xd2) is a response paired with the routed request;
* Multiple_Service_Packet (0x0a) reported as one opaque operation (not unwrapped);
* session and connection management (RegisterSession, Forward_Open/Close ...)
  classified as control PDUs that carry no operation.

Every other variant fails closed with a named reason. Decoded values describe the
bytes on the wire only: no device identity, authorization or physical effect is
asserted. Byte ranges returned in ``ranges`` are relative to the PDU.
"""
import math
import struct

from .packet_envelope import CaptureError

# Encapsulation commands that carry no CIP operation (session / discovery).
CONTROL_COMMANDS = {0x0004: 'list_services', 0x0063: 'list_identity', 0x0064: 'list_interfaces',
                    0x0065: 'register_session', 0x0066: 'unregister_session'}
# CIP connection management (Connection Manager object, class 6).
CONTROL_SERVICES = {0x54: 'forward_open', 0x4e: 'forward_close', 0x5b: 'large_forward_open'}
TAG_SERVICES = {0x4c: 'read_tag', 0x4d: 'write_tag'}
ATTRIBUTE_SERVICES = {0x0e: 'read_attribute', 0x10: 'write_attribute'}
OPAQUE_SERVICES = {0x0a: 'multiple_service', 0x01: 'get_attributes_all', 0x03: 'get_attribute_list'}
# Atomic CIP data types: code -> (name, struct format, size).
ATOMIC = {0xc1: ('BOOL', '<B', 1), 0xc2: ('SINT', '<b', 1), 0xc3: ('INT', '<h', 2), 0xc4: ('DINT', '<i', 4),
          0xc5: ('LINT', '<q', 8), 0xc6: ('USINT', '<B', 1), 0xc7: ('UINT', '<H', 2), 0xc8: ('UDINT', '<I', 4),
          0xc9: ('ULINT', '<Q', 8), 0xca: ('REAL', '<f', 4), 0xcb: ('LREAL', '<d', 8),
          0xd1: ('BYTE', '<B', 1), 0xd2: ('WORD', '<H', 2), 0xd3: ('DWORD', '<I', 4)}
MAX_TAG_PATH = 255
SYMBOL_CLASS = 0x6b


def _need(condition, reason):
    if not condition:
        raise CaptureError(reason)


def parse_path(path):
    """Decode an EPATH of symbolic, member/element and logical segments.

    Returns {'tag': 'A.B[3]'} for symbolic paths, {'logical': {...}} for logical
    class/instance/attribute paths. Mixed or unknown segments fail closed.
    """
    pos, names, logical = 0, [], {}
    while pos < len(path):
        kind = path[pos]
        if kind == 0x91:
            _need(pos + 2 <= len(path), 'truncated_symbolic_segment')
            size = path[pos + 1]
            end = pos + 2 + size
            _need(size and end <= len(path), 'truncated_symbolic_segment')
            raw = path[pos + 2:end]
            _need(all(32 < b < 127 for b in raw), 'symbolic_segment_not_printable_ascii')
            _need(not logical, 'mixed_symbolic_and_logical_path')
            names.append(raw.decode('ascii'))
            pos = end + (size & 1)
        elif kind in (0x28, 0x29, 0x2a):
            width = {0x28: 1, 0x29: 2, 0x2a: 4}[kind]
            start = pos + (1 if width == 1 else 2)
            _need(start + width <= len(path), 'truncated_element_segment')
            _need(names, 'element_segment_without_symbol')
            names[-1] += '[%d]' % int.from_bytes(path[start:start + width], 'little')
            pos = start + width
        elif kind in (0x20, 0x21, 0x24, 0x25, 0x30, 0x31, 0x2c, 0x2d):
            name = {0x20: 'class', 0x21: 'class', 0x24: 'instance', 0x25: 'instance',
                    0x30: 'attribute', 0x31: 'attribute', 0x2c: 'connection_point', 0x2d: 'connection_point'}[kind]
            _need(not names, 'mixed_symbolic_and_logical_path')
            _need(name not in logical, 'repeated_logical_segment')
            if kind & 1:
                _need(pos + 4 <= len(path), 'truncated_logical_segment')
                logical[name] = int.from_bytes(path[pos + 2:pos + 4], 'little')
                pos += 4
            else:
                _need(pos + 2 <= len(path), 'truncated_logical_segment')
                logical[name] = path[pos + 1]
                pos += 2
        else:
            raise CaptureError('cip_path_segment_unsupported')
    if names:
        tag = '.'.join(names)
        _need(len(tag) <= MAX_TAG_PATH, 'tag_path_too_long')
        return {'tag': tag}
    _need(logical, 'empty_cip_path')
    return {'logical': logical}


def _number(value):
    # JSON cannot carry NaN/inf; keep the bytes and report no numeric value.
    if isinstance(value, float) and not math.isfinite(value):
        return None
    return value


def decode_typed(data):
    """Decode CIP typed data (type code, optional struct handle, then bytes).

    Returns (data_type, value, payload_offset). value is a single scalar for a
    one-element atomic array, otherwise None (the raw bytes stay in data_hex).
    """
    _need(len(data) >= 2, 'short_typed_data')
    code = int.from_bytes(data[:2], 'little')
    if code == 0x02a0:
        _need(len(data) >= 4, 'short_structure_handle')
        return {'code': code, 'name': 'STRUCT', 'structure_handle': int.from_bytes(data[2:4], 'little')}, None, 4
    _need(code in ATOMIC, 'cip_data_type_unsupported')
    name, fmt, size = ATOMIC[code]
    return {'code': code, 'name': name}, (fmt, size, code), 2


def _scalar(layout, data):
    fmt, size, code = layout
    if len(data) != size:
        return None
    value = struct.unpack(fmt, data)[0]
    if code == 0xc1:
        return 1 if value else 0  # Logix treats any nonzero BOOL byte as 1; value_hex keeps the byte
    return _number(value)


def decode_cip_request(cip, base):
    """Decode one CIP request. ``base`` is the PDU offset of the service byte."""
    _need(len(cip) >= 2, 'short_cip')
    service = cip[0]
    _need(not service & 0x80, 'unexpected_cip_response')
    end = 2 + cip[1] * 2
    _need(end <= len(cip), 'truncated_cip_path')
    path, data = cip[2:end], cip[end:]
    ranges = {'cip.service': (base, 1), 'cip.path': (base + 2, end - 2)}
    if data:
        ranges['cip.data'] = (base + end, len(data))
    result = {'service': service, 'direction': 'request', 'data_hex': data.hex()}
    if service == 0x52:
        # Unconnected_Send to the Connection Manager: unwrap the single embedded request.
        _need(parse_path(path) == {'logical': {'class': 6, 'instance': 1}}, 'unconnected_send_target_unsupported')
        _need(len(data) >= 4, 'short_unconnected_send')
        size = int.from_bytes(data[2:4], 'little')
        _need(4 + size <= len(data), 'truncated_unconnected_send')
        inner = decode_cip_request(data[4:4 + size], base + end + 4)
        tail = data[4 + size + (size & 1):]
        _need(len(tail) >= 2 and len(tail) == 2 + tail[0] * 2, 'unconnected_send_route_invalid')
        route = tail[2:]
        inner['routing'] = {'via': 'unconnected_send', 'route_path_hex': route.hex()}
        return inner
    decoded_path = parse_path(path)
    if service in CONTROL_SERVICES:
        # Connection management only when addressed to the Connection Manager; on a
        # tag the same codes mean something else (0x4e = Read_Modify_Write_Tag).
        _need(decoded_path == {'logical': {'class': 6, 'instance': 1}},
              'read_modify_write_tag_unsupported' if service == 0x4e and 'tag' in decoded_path else 'cip_service_unsupported')
        return {'control': CONTROL_SERVICES[service]}
    logical = decoded_path.get('logical', {})
    if service in TAG_SERVICES and 'tag' not in decoded_path and logical.get('class') != SYMBOL_CLASS:
        # 0x4c/0x4d are object-specific codes: on another class (e.g. SCADA polls on
        # class 0xb2 with no request data) they are not Read/Write_Tag. Report opaque.
        _need({'class', 'instance'} <= set(logical), 'tag_service_path_incomplete')
        # Only object-level (class + instance) addressing; anything finer stays unsupported.
        _need(set(logical) == {'class', 'instance'}, 'cip_service_unsupported')
        result.update(operation='object_specific_service', logical_path=logical)
    elif service in TAG_SERVICES:
        if 'tag' in decoded_path:
            result.update(operation=TAG_SERVICES[service], tag=decoded_path['tag'])
        else:
            # Symbol object instance addressing: the tag name is not on the wire.
            _need('instance' in logical, 'tag_service_path_incomplete')
            result.update(operation=TAG_SERVICES[service], logical_path=logical)
        if service == 0x4c:
            _need(len(data) == 2, 'read_tag_request_data_unsupported')
            result['element_count'] = int.from_bytes(data, 'little')
        else:
            data_type, layout, offset = decode_typed(data)
            _need(len(data) >= offset + 2, 'short_write_tag_request')
            count = int.from_bytes(data[offset:offset + 2], 'little')
            payload = data[offset + 2:]
            _need(count >= 1, 'write_tag_zero_elements')
            if layout is not None:
                _need(len(payload) == count * layout[1], 'write_tag_length_mismatch')
            result.update(data_type=data_type, element_count=count, value_hex=payload.hex(),
                          value=_scalar(layout, payload) if layout is not None and count == 1 else None)
            ranges['cip.value'] = (base + end + offset + 2, len(payload))
    elif service in ATTRIBUTE_SERVICES:
        _need('logical' in decoded_path, 'attribute_service_requires_logical_path')
        logical = decoded_path['logical']
        _need({'class', 'instance', 'attribute'} <= set(logical), 'attribute_path_incomplete')
        _need(service != 0x0e or not data, 'get_request_data_unsupported')
        result.update(operation=ATTRIBUTE_SERVICES[service], logical_path=logical)
        if set(logical) == {'class', 'instance', 'attribute'} and max(logical.values()) <= 255:
            # Same shape the strict subset emits, so attribute mappings keep matching.
            result['path'] = {'class': logical['class'], 'instance': logical['instance'], 'attribute': logical['attribute']}
    elif service in OPAQUE_SERVICES:
        result.update(operation=OPAQUE_SERVICES[service], **decoded_path)
        if 'logical' in result:
            result['logical_path'] = result.pop('logical')
    else:
        raise CaptureError('cip_service_unsupported')
    result['ranges'] = ranges
    return result


def decode_cip_response(cip, base):
    _need(len(cip) >= 4 and cip[0] & 0x80 and cip[1] == 0, 'invalid_cip_response_header')
    service = cip[0] & 0x7f
    end = 4 + 2 * cip[3]
    _need(len(cip) >= end, 'truncated_additional_status')
    data = cip[end:]
    if service in CONTROL_SERVICES:
        return {'control': CONTROL_SERVICES[service]}
    # A routed request that succeeds is answered by the target's own reply (inner
    # service | 0x80); an 0xd2 reply is the router reporting that delivery failed.
    # It is kept as a response so the wrapped request is answered, not dropped.
    _need(service in TAG_SERVICES or service in ATTRIBUTE_SERVICES or service in OPAQUE_SERVICES
          or service == 0x52, 'cip_service_unsupported')
    operation = (TAG_SERVICES.get(service) or ATTRIBUTE_SERVICES.get(service) or OPAQUE_SERVICES.get(service)
                 or 'unconnected_send_error')
    result = {'service': service, 'direction': 'response', 'operation': operation, 'general_status': cip[2],
              'additional_status': list(struct.unpack('<' + 'H' * cip[3], cip[4:end])), 'data_hex': data.hex(),
              'ranges': {'cip.service': (base, 1), 'cip.general_status': (base + 2, 1)}}
    if data:
        result['ranges']['cip.data'] = (base + end, len(data))
    if service == 0x4c and cip[2] == 0 and data:
        try:
            data_type, layout, offset = decode_typed(data)
        except CaptureError:
            data_type, layout, offset = None, None, 0
        if data_type is not None:
            payload = data[offset:]
            result.update(data_type=data_type, value_hex=payload.hex(),
                          value=_scalar(layout, payload) if layout is not None else None)
    return result


def decode_logix_payload(payload):
    """Decode exactly one encapsulation PDU (0x6f or 0x70) or classify it as control."""
    _need(len(payload) >= 24, 'segmentation_or_short_encapsulation')
    command, length, session, status, context, options = struct.unpack_from('<HHII8sI', payload)
    _need(len(payload) == 24 + length, 'segmentation_or_coalescing_unsupported')
    if command in CONTROL_COMMANDS:
        return {'control': CONTROL_COMMANDS[command], 'session_handle': session}
    _need(command in (0x6f, 0x70), 'encapsulation_command_unsupported')
    _need(options == 0 and status == 0 and session != 0, 'encapsulation_status_options_or_session_unsupported')
    body = payload[24:]
    _need(len(body) >= 8, 'short_cpf')
    interface, timeout, count = struct.unpack_from('<IHH', body)
    _need(interface == 0 and count == 2, 'cpf_layout_unsupported')
    pos, items = 8, []
    for _ in range(count):
        _need(pos + 4 <= len(body), 'short_cpf_item')
        kind, size = struct.unpack_from('<HH', body, pos)
        _need(pos + 4 + size <= len(body), 'cpf_length_mismatch')
        items.append((kind, pos + 4, size))
        pos += 4 + size
    _need(pos == len(body), 'cpf_length_mismatch')
    (address, a_start, a_size), (data, d_start, d_size) = items
    connection = None
    if command == 0x6f:
        _need(address == 0 and a_size == 0 and data == 0xb2, 'cpf_layout_unsupported')
        cip_start, cip_size = d_start, d_size
    else:
        _need(address == 0xa1 and a_size == 4 and data == 0xb1 and d_size >= 2, 'cpf_layout_unsupported')
        connection = {'id': int.from_bytes(body[a_start:a_start + 4], 'little'),
                      'sequence': int.from_bytes(body[d_start:d_start + 2], 'little')}
        cip_start, cip_size = d_start + 2, d_size - 2
    cip = body[cip_start:cip_start + cip_size]
    _need(len(cip) >= 2, 'short_cip')
    base = 24 + cip_start
    decoded = decode_cip_response(cip, base) if cip[0] & 0x80 else decode_cip_request(cip, base)
    if 'control' in decoded:
        return {'control': decoded['control'], 'session_handle': session}
    decoded.update(session_handle=session, sender_context=context.hex(), timeout_raw=timeout,
                   encapsulation_command=command)
    if connection is not None:
        decoded['connection'] = connection
        decoded['ranges']['cip.connection_sequence'] = (24 + d_start, 2)
    return decoded
