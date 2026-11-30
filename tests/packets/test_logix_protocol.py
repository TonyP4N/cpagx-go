"""Real-capable (extended) ENIP/CIP decoding of Logix tag traffic on synthetic SWaT-shaped bytes."""
import copy
from datetime import datetime, timezone
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'services/analysis/src'))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from cpag_core.capture_filter import filter_capture  # noqa: E402
from cpag_core.dual_source import run_dual  # noqa: E402
from cpag_core.dual_source_rules import validate_profile  # noqa: E402
from cpag_core.packet_pipeline import analyze_capture  # noqa: E402
from cpag_core.parsers.logix_protocol import decode_logix_payload  # noqa: E402
from cpag_core.parsers.packet_envelope import CaptureError  # noqa: E402
import logix_fixtures as fx  # noqa: E402

BASE = 1575606600
WINDOW = ('2019-12-06T04:00:00Z', '2019-12-06T06:00:00Z')


def profile(**mapping):
    path = ROOT / 'profiles/swat-a6-attack2.example.json'
    config = json.loads(path.read_text())
    config['synthetic'] = True
    for clock in config['clocks'].values():
        clock.update(valid_from=WINDOW[0], valid_to=WINDOW[1], drift_anchor=WINDOW[0], offset_seconds=0,
                     uncertainty_seconds=0, precision_seconds=0)
    config['source_provenance']['collection_range'] = {'start': WINDOW[0], 'end': WINDOW[1]}
    config['process']['columns'] = {'FIT101_Pv': config['process']['columns']['FIT101_Pv']}
    rule = config['mappings'][0]
    rule.update(valid_from=WINDOW[0], valid_to=WINDOW[1], **mapping)
    for key, value in list(rule.items()):
        if value is None:
            del rule[key]
    return config


class LogixDecodeTests(unittest.TestCase):
    def test_connected_write_tag_with_member_path_and_real_value(self):
        pdu = fx.send_unit(fx.write_tag('HMI_FIT101.Sim_PV', 0xca, struct.pack('<f', 2.5)), 0xffe1583f, 0x336f)
        decoded = decode_logix_payload(pdu)
        self.assertEqual((decoded['operation'], decoded['tag'], decoded['value']), ('write_tag', 'HMI_FIT101.Sim_PV', 2.5))
        self.assertEqual(decoded['data_type'], {'code': 0xca, 'name': 'REAL'})
        self.assertEqual(decoded['connection'], {'id': 0xffe1583f, 'sequence': 0x336f})
        start, length = decoded['ranges']['cip.value']
        self.assertEqual(pdu[start:start + length], struct.pack('<f', 2.5))

    def test_unconnected_send_is_unwrapped_and_structs_keep_bytes(self):
        inner = fx.write_tag('HMI_PLANT_AUTO', 0x02a0, b'\xdb\x48' + b'\0' * 4)
        decoded = decode_logix_payload(fx.send_rr(fx.unconnected_send(inner)))
        self.assertEqual((decoded['service'], decoded['tag'], decoded['value']), (0x4d, 'HMI_PLANT_AUTO', None))
        self.assertEqual(decoded['data_type']['name'], 'STRUCT')
        self.assertEqual(decoded['routing']['via'], 'unconnected_send')

    def test_read_reply_value_and_control_pdus(self):
        reply = decode_logix_payload(fx.send_unit(fx.cip_reply(0x4c, data=struct.pack('<Hf', 0xca, 1.25)), 1, 2))
        self.assertEqual((reply['direction'], reply['operation'], reply['value']), ('response', 'read_tag', 1.25))
        self.assertEqual(decode_logix_payload(fx.register_session())['control'], 'register_session')
        self.assertEqual(decode_logix_payload(fx.forward_open())['control'], 'forward_open')

    def test_instance_addressed_tags_and_object_specific_services(self):
        # Symbol-object instance addressing (class 0x6b): Read_Tag without a name on the wire.
        decoded = decode_logix_payload(fx.send_unit(fx.cip_request(0x4c, b'\x20\x6b\x25\x00\x21\x00', b'\x01\x00'), 1, 1))
        self.assertEqual((decoded['operation'], decoded['logical_path']), ('read_tag', {'class': 0x6b, 'instance': 0x21}))
        self.assertNotIn('tag', decoded)
        # SCADA polls seen on SWaT: 0x4c to class 0xb2 with no data is not Read_Tag.
        decoded = decode_logix_payload(fx.send_unit(fx.cip_request(0x4c, b'\x20\xb2\x25\x00\x21\x00'), 1, 1))
        self.assertEqual((decoded['operation'], decoded['logical_path']), ('object_specific_service', {'class': 0xb2, 'instance': 0x21}))

    def test_bool_nonzero_is_one_and_attribute_path_kept(self):
        decoded = decode_logix_payload(fx.send_unit(fx.write_tag('HMI_P101.Cmd', 0xc1, b'\xff'), 1, 1))
        self.assertEqual((decoded['value'], decoded['value_hex']), (1, 'ff'))
        decoded = decode_logix_payload(fx.send_unit(fx.cip_request(0x10, b'\x20\x01\x24\x01\x30\x01', b'\x01\x00'), 1, 1))
        self.assertEqual(decoded['path'], {'class': 1, 'instance': 1, 'attribute': 1})

    def test_connection_manager_codes_only_on_connection_manager(self):
        # 0x4e on a tag is Read_Modify_Write_Tag (it writes), never a Forward_Close.
        with self.assertRaisesRegex(CaptureError, 'read_modify_write_tag_unsupported'):
            decode_logix_payload(fx.send_unit(fx.cip_request(0x4e, fx.symbolic('HMI_P101.Cmd'), b'\x02\x00' + b'\x01\x00\xfe\xff'), 1, 1))
        with self.assertRaisesRegex(CaptureError, 'cip_service_unsupported'):
            decode_logix_payload(fx.send_rr(fx.cip_request(0x54, b'\x20\x02\x24\x01', b'\0' * 36)))

    def test_fail_closed_variants(self):
        for cip, reason in ((fx.cip_request(0x4b, fx.symbolic('X')), 'cip_service_unsupported'),
                            (fx.cip_request(0x4c, b'\x20\x6b', b'\x01\x00'), 'tag_service_path_incomplete'),
                            (fx.cip_request(0x4d, fx.symbolic('X'), b'\xca\x00\x01\x00\x00'), 'write_tag_length_mismatch'),
                            (fx.cip_request(0x4c, b'\x91\x05ab'), 'truncated_symbolic_segment')):
            with self.assertRaisesRegex(CaptureError, reason):
                decode_logix_payload(fx.send_unit(cip, 1, 1))


class LogixPipelineTests(unittest.TestCase):
    def analyze(self, records, extended=True):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'capture.pcap'
            path.write_bytes(fx.pcap(records))
            return analyze_capture(str(path), synthetic=True, extended=extended, real_traffic=extended)

    def test_mirrored_vlan_capture_decodes_each_write_once(self):
        result = self.analyze(fx.attack_like_capture())
        self.assertEqual(result['unsupported'], [])
        self.assertEqual(result['ignored']['out_of_scope_frames'], {'ipv4_non_tcp': 20, 'non_ip_ethertype_0806': 1})
        writes = [o for o in result['observations'] if o['direction'] == 'request' and o.get('tag', '').startswith('HMI_FIT101')]
        self.assertEqual([(o['tag'], o['value']) for o in writes], [('HMI_FIT101.Sim', 1), ('HMI_FIT101.Sim_PV', 2.5)])
        self.assertTrue(all(o['association_status'] == 'matched' for o in result['observations']))
        self.assertEqual(len(result['graph']['edges']), 8)

    def test_shared_count_without_learned_link_is_ambiguous(self):
        talk = fx.Conversation('192.168.1.30', '192.168.1.10', 61600, mirror=False)
        talk.syn(0)
        talk.request(1.00, fx.send_unit(fx.write_tag('HMI_A', 0xc3, b'\x01\x00'), 0x11, 1))
        talk.request(1.01, fx.send_unit(fx.write_tag('HMI_B', 0xc3, b'\x02\x00'), 0x12, 1))
        talk.reply(1.02, fx.send_unit(fx.cip_reply(0x4d, status=0), 0x22, 1))
        talk.reply(1.03, fx.send_unit(fx.cip_reply(0x4d, status=5), 0x21, 1))
        result = self.analyze(talk.frames)
        self.assertEqual(result['graph']['edges'], [])
        self.assertEqual({o['association_reason'] for o in result['observations']}, {'sequence_count_shared_by_cip_connections'})

    def test_several_cip_connections_on_one_tcp_connection_pair_per_connection(self):
        talk = fx.Conversation('192.168.1.100', '192.168.1.10', 61700, mirror=False)
        talk.syn(0)
        # Two CIP connections (O->T 0x11/0x12 answered on T->O 0x21/0x22) with their own counters.
        talk.request(1.00, fx.send_unit(fx.write_tag('HMI_A', 0xc3, b'\x01\x00'), 0x11, 1))
        talk.reply(1.01, fx.send_unit(fx.cip_reply(0x4d), 0x21, 1))
        talk.request(1.02, fx.send_unit(fx.write_tag('HMI_B', 0xc3, b'\x02\x00'), 0x12, 40))
        talk.reply(1.03, fx.send_unit(fx.cip_reply(0x4d, status=5), 0x22, 40))
        # Both later reach count 7; the replies come back in the opposite order.
        talk.request(1.10, fx.send_unit(fx.write_tag('HMI_A', 0xc3, b'\x03\x00'), 0x11, 7))
        talk.request(1.11, fx.send_unit(fx.write_tag('HMI_B', 0xc3, b'\x04\x00'), 0x12, 7))
        talk.reply(1.12, fx.send_unit(fx.cip_reply(0x4d, status=5), 0x22, 7))
        talk.reply(1.13, fx.send_unit(fx.cip_reply(0x4d), 0x21, 7))
        result = self.analyze(talk.frames)
        self.assertEqual({o['association_status'] for o in result['observations']}, {'matched'})
        by_id = {e['event_id']: o for e, o in zip(result['events'], result['observations'])}
        pairs = sorted((by_id[e['source']]['tag'], by_id[e['source']]['connection']['sequence'],
                        by_id[e['target']]['connection']['id'], by_id[e['target']]['general_status'])
                       for e in result['graph']['edges'])
        self.assertEqual(pairs, [('HMI_A', 1, 0x21, 0), ('HMI_A', 7, 0x21, 0), ('HMI_B', 7, 0x22, 5), ('HMI_B', 40, 0x22, 5)])

    def test_object_specific_reply_takes_request_operation(self):
        talk = fx.Conversation('192.168.1.200', '192.168.1.10', 61500, mirror=False)
        talk.syn(0)
        talk.request(1, fx.send_unit(fx.cip_request(0x4c, b'\x20\xb2\x25\x00\x21\x00'), 3, 9))
        talk.reply(1.01, fx.send_unit(fx.cip_reply(0x4c, data=struct.pack('<Hf', 0xca, 7.0)), 4, 9))
        result = self.analyze(talk.frames)
        self.assertEqual([o['operation'] for o in result['observations']], ['object_specific_service'] * 2)
        self.assertNotIn('value', result['observations'][1])
        self.assertIn('operation_from_matched_request', result['events'][1]['quality']['reasons'])

    def test_ipv6_tcp_on_other_ports_is_out_of_scope(self):
        def ipv6_tcp(dport):
            tcp = struct.pack('!HHIIBBHHH', 50000, dport, 1, 1, 0x50, 0x18, 4096, 0, 0) + b'x'
            header = struct.pack('!IHBB', 6 << 28, len(tcp), 6, 64) + b'\xfe\x80' + b'\0' * 14 + b'\xfe\x80' + b'\0' * 14
            return fx.ethernet(header + tcp, ethertype=b'\x86\xdd')
        result = self.analyze(fx.attack_like_capture() + [(0.4, ipv6_tcp(445))])
        self.assertEqual(result['ignored']['out_of_scope_frames']['ipv6_tcp_other_port'], 1)
        self.assertTrue(all(o['association_status'] == 'matched' for o in result['observations']))
        result = self.analyze(fx.attack_like_capture() + [(0.4, ipv6_tcp(44818))])
        self.assertTrue(all(o['association_reason'] == 'unknown_transport_in_capture' for o in result['observations']))

    def test_previous_bounded_semantics_without_real_traffic_decoder(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'capture.pcap'
            path.write_bytes(fx.pcap(fx.attack_like_capture()))
            result = analyze_capture(str(path), synthetic=True, extended=True)
        self.assertNotIn('ignored', result)
        self.assertFalse(any(o.get('tag') for o in result['observations']))
        self.assertTrue(any(r['reason'] == 'non_ipv4_or_vlan' for r in result['unsupported']))
        with self.assertRaisesRegex(ValueError, 'real_traffic requires extended'):
            analyze_capture(str(path), synthetic=True, extended=False, real_traffic=True)

    def test_strict_mode_is_unchanged(self):
        result = self.analyze(fx.attack_like_capture(), extended=False)
        self.assertEqual(result['events'], [])
        self.assertTrue(any(r['reason'] == 'non_ipv4_or_vlan' for r in result['unsupported']))

    def test_reused_sequence_counts_pair_in_order(self):
        talk = fx.Conversation('192.168.1.30', '192.168.1.10', 61000, mirror=False)
        talk.syn(0)
        for n in range(2):
            talk.request(1 + n, fx.send_unit(fx.read_tag('HMI_LIT301'), 9, 5))
            talk.reply(1.01 + n, fx.send_unit(fx.cip_reply(0x4c, data=struct.pack('<Hf', 0xca, n)), 8, 5))
        result = self.analyze(talk.frames)
        self.assertEqual(len(result['graph']['edges']), 2)
        values = [o['value'] for o in result['observations'] if o['direction'] == 'response']
        self.assertEqual(values, [0.0, 1.0])

    def test_reused_sequence_count_with_missing_reply_is_ambiguous(self):
        talk = fx.Conversation('192.168.1.30', '192.168.1.10', 61100, mirror=False)
        talk.syn(0)
        talk.request(1, fx.send_unit(fx.read_tag('HMI_LIT301'), 9, 5))  # reply not captured
        talk.request(2, fx.send_unit(fx.read_tag('HMI_LIT301'), 9, 5))
        talk.reply(2.01, fx.send_unit(fx.cip_reply(0x4c, data=struct.pack('<Hf', 0xca, 1.0)), 8, 5))
        result = self.analyze(talk.frames)
        self.assertEqual(result['graph']['edges'], [])
        self.assertEqual({o['association_reason'] for o in result['observations']}, {'reused_sequence_count_unbalanced'})

    def test_router_failure_reply_answers_routed_request(self):
        talk = fx.Conversation('192.168.1.201', '192.168.1.10', 50400, mirror=False)
        talk.syn(0)
        talk.request(1, fx.send_rr(fx.unconnected_send(fx.write_tag('HMI_MV101.Cmd', 0xc1, b'\x01'))))
        talk.reply(1.01, fx.send_rr(fx.cip_reply(0x52, status=0x01, data=b'')))
        result = self.analyze(talk.frames)
        self.assertEqual(len(result['graph']['edges']), 1)
        reply = result['observations'][1]
        self.assertEqual((reply['operation'], reply['general_status']), ('write_tag', 1))
        self.assertEqual(result['events'][1]['response_status'], '1')

    def test_provably_non_tcp_fragments_and_extension_chains_are_out_of_scope(self):
        fragment = bytearray(fx.udp_frame('192.168.1.20', '192.168.1.10', 2222, 2222, b'x' * 16))
        fragment[20:22] = b'\x20\x00'  # more fragments
        def ipv6(chain, upper, l4):
            extensions, previous = b'', upper
            for kind in reversed(chain):
                extensions = bytes([previous, 0]) + b'\0' * 6 + extensions
                previous = kind
            header = struct.pack('!IHBB', 6 << 28, len(extensions) + len(l4), previous, 64) + b'\xfe\x80' + b'\0' * 30
            return fx.ethernet(header + extensions + l4, ethertype=b'\x86\xdd')
        tcp = struct.pack('!HHIIBBHHH', 50000, 44818, 1, 1, 0x50, 0x18, 4096, 0, 0) + b'x'
        extra = [(0.4, bytes(fragment)), (0.41, ipv6([0, 60], 17, b'\0' * 8)), (0.42, ipv6([0], 6, tcp[:2] + b'\x01\xbd' + tcp[4:]))]
        result = self.analyze(fx.attack_like_capture() + extra)
        self.assertEqual(result['ignored']['out_of_scope_frames']['ipv4_non_tcp'], 21)
        self.assertEqual(result['ignored']['out_of_scope_frames']['ipv6_non_tcp'], 1)
        self.assertEqual(result['ignored']['out_of_scope_frames']['ipv6_tcp_other_port'], 1)
        self.assertTrue(all(o['association_status'] == 'matched' for o in result['observations']))
        result = self.analyze(fx.attack_like_capture() + [(0.4, ipv6([0], 6, tcp))])
        self.assertTrue(all(o['association_reason'] == 'unknown_transport_in_capture' for o in result['observations']))


class TagMappingTests(unittest.TestCase):
    def run_case(self, config, records=None, rows=((0, 0), (1, 0), (2, 0), (3, 2.5), (4, 2.5), (5, 2.5), (6, 2.5))):
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            (d / 'network.pcap').write_bytes(fx.pcap(records or fx.attack_like_capture()))
            (d / 'process.csv').write_text('time,FIT101_Pv\n' + ''.join(
                f'{datetime.fromtimestamp(BASE + t, timezone.utc).isoformat().replace("+00:00", "Z")},{v}\n' for t, v in rows))
            (d / 'profile.json').write_text(json.dumps(config))
            run_dual([str(d / 'network.pcap')], str(d / 'process.csv'), str(d / 'profile.json'), str(d / 'out'))
            return json.loads((d / 'out/analysis.json').read_text())

    def mapped(self, result):
        return [o for o in result['operations'] if o['mapping']['status'] == 'matched']

    def test_written_value_becomes_expected_value(self):
        result = self.run_case(profile())
        [op] = self.mapped(result)
        self.assertEqual((op['tag_path'], op['written_value'], op['assessment']), ('HMI_FIT101.Sim_PV', 2.5, 'expected_change_observed'))
        self.assertEqual(op['mapping']['expected_value'], 2.5)
        self.assertEqual(len(result['candidates']), 1)

    def test_written_value_filter_and_fixed_expectation(self):
        self.assertEqual(self.mapped(self.run_case(profile(written_value=3.0))), [])
        [op] = self.mapped(self.run_case(profile(expected_from=None, expected_value=2.5, written_value=2.5)))
        self.assertEqual(op['assessment'], 'expected_change_observed')

    def test_no_change_is_counterevidence(self):
        [op] = self.mapped(self.run_case(profile(), rows=[(t, 0) for t in range(10)]))
        self.assertEqual(op['assessment'], 'no_expected_change_observed')

    def test_unsupported_records_taint_only_their_plc(self):
        other = fx.Conversation('192.168.1.40', '192.168.1.50', 62000, mirror=False)
        other.syn(0.2)
        other.request(0.3, fx.send_unit(fx.cip_request(0x4b, fx.symbolic('X')), 1, 1))
        result = self.run_case(profile(), fx.attack_like_capture() + other.frames)
        self.assertTrue(result['quality']['network_unsupported'])
        [op] = self.mapped(result)
        self.assertNotIn('unsupported_network_records_present', op['unknown_reasons'])
        same = fx.Conversation('192.168.1.41', '192.168.1.10', 62001, mirror=False)
        same.syn(0.2)
        same.request(0.3, fx.send_unit(fx.cip_request(0x4b, fx.symbolic('X')), 1, 1))
        [op] = self.mapped(self.run_case(profile(), fx.attack_like_capture() + same.frames))
        self.assertIn('unsupported_network_records_present', op['unknown_reasons'])

    def test_profile_rejects_mixed_mapping_fields(self):
        for change, reason in (({'path': {'class': 1, 'instance': 1, 'attribute': 1}}, 'tag_mapping_forbids_attribute_fields'),
                               ({'expected_value': 1}, 'tag_mapping_requires_one_expected_value_source')):
            config = profile()
            config['mappings'][0].update(change)
            with self.assertRaisesRegex(ValueError, reason):
                validate_profile(config)
        config = json.loads((ROOT / 'profiles/dual-source-synthetic.json').read_text())
        config['mappings'][0]['tag_path'] = 'X'
        with self.assertRaises(ValueError):
            validate_profile(config)


class CaptureFilterTests(unittest.TestCase):
    def test_filter_keeps_whole_mapped_connections_byte_for_byte(self):
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            source = d / 'big.pcap'
            source.write_bytes(fx.pcap(fx.attack_like_capture()))
            manifest = filter_capture(source, d / 'small.pcap', tags=['HMI_FIT101.Sim_PV'], servers=['192.168.1.10'])
            self.assertEqual(manifest['selected_connections'], [{'client': '192.168.1.201:50201', 'server': '192.168.1.10:44818'}])
            import hashlib
            self.assertEqual(manifest['source']['sha256'], hashlib.sha256(source.read_bytes()).hexdigest())
            self.assertEqual(manifest['output']['sha256'], hashlib.sha256((d / 'small.pcap').read_bytes()).hexdigest())
            result = analyze_capture(str(d / 'small.pcap'), synthetic=True, extended=True, real_traffic=True)
            tags = [o.get('tag') for o in result['observations'] if o['direction'] == 'request']
            self.assertEqual(tags, ['HMI_FIT101.Sim', 'HMI_FIT101.Sim_PV'])
            self.assertEqual(filter_capture(source, d / 'none.pcap', tags=['HMI_FIT101.Sim_PV'], servers=['192.168.1.99'])['output']['frames'], 0)

    def test_filter_finds_tag_split_across_tcp_segments(self):
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            talk = fx.Conversation('192.168.1.201', '192.168.1.10', 50300, mirror=False)
            talk.syn(0)
            pdu = fx.send_unit(fx.write_tag('HMI_FIT101.Sim_PV', 0xca, struct.pack('<f', 2.5)), 7, 1)
            cut = pdu.index(b'FIT101')  # split inside the symbolic name
            talk.request(1.0, pdu[:cut])
            talk.request(1.001, pdu[cut:])
            talk.reply(1.01, fx.send_unit(fx.cip_reply(0x4d), 8, 1))
            (d / 'split.pcap').write_bytes(fx.pcap(talk.frames))
            manifest = filter_capture(d / 'split.pcap', d / 'kept.pcap', tags=['HMI_FIT101.Sim_PV'])
            self.assertEqual(manifest['output']['frames'], len(talk.frames))
            result = analyze_capture(str(d / 'kept.pcap'), synthetic=True, extended=True, real_traffic=True)
            self.assertEqual([o.get('tag') for o in result['observations'] if o['direction'] == 'request'], ['HMI_FIT101.Sim_PV'])


    def test_filter_refuses_aliased_paths_and_publishes_atomically(self):
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            source = d / 'big.pcap'
            source.write_bytes(fx.pcap(fx.attack_like_capture()))
            original = source.read_bytes()
            (d / 'link.pcap').symlink_to(source)
            for output, manifest in ((source, d / 'm.json'), (d / 'link.pcap', d / 'm.json'),
                                     (d / 'out.pcap', source), (d / 'out.pcap', d / 'out.pcap')):
                with self.assertRaisesRegex(ValueError, 'source_output_manifest_must_differ'):
                    filter_capture(source, output, manifest=manifest, tags=['HMI_FIT101.Sim_PV'])
            self.assertEqual(source.read_bytes(), original)
            written = filter_capture(source, d / 'out.pcap', manifest=d / 'm.json', tags=['HMI_FIT101.Sim_PV'])
            self.assertEqual(json.loads((d / 'm.json').read_text()), json.loads(json.dumps(written)))
            self.assertEqual(sorted(p.name for p in d.iterdir()), ['big.pcap', 'link.pcap', 'm.json', 'out.pcap', 'out.pcap.lock'])

    def test_filter_rejects_oversized_frames_and_changed_sources(self):
        from cpag_core import capture_filter
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            source = d / 'big.pcap'
            source.write_bytes(fx.pcap(fx.attack_like_capture()))
            with self.assertRaisesRegex(ValueError, 'frame_exceeds_max_frame_bytes'):
                filter_capture(source, d / 'out.pcap', tags=['HMI_FIT101.Sim_PV'], max_frame_bytes=60)
            real, passes = capture_filter._records, []
            def changing(path, limit):
                passes.append(path)
                for number, when, header, frame in real(path, limit):
                    yield number, when, header, (frame + b'!' if len(passes) == 2 and number == 1 else frame)
            capture_filter._records = changing
            try:
                with self.assertRaisesRegex(ValueError, 'source_changed_during_filter'):
                    filter_capture(source, d / 'out.pcap', manifest=d / 'm.json', tags=['HMI_FIT101.Sim_PV'])
            finally:
                capture_filter._records = real
            self.assertEqual(sorted(p.name for p in d.iterdir()), ['big.pcap', 'out.pcap.lock'])

if __name__ == '__main__':
    unittest.main()
