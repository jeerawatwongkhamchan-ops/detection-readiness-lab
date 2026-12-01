import base64
import http.client
import json
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from detlab.web import create_server

ROOT = Path(__file__).resolve().parents[1]


class WebTests(unittest.TestCase):
    def setUp(self):
        self.server = create_server(ROOT, 0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def request(self, path, data=None, headers=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=15)
        defaults = {'X-Detlab-Token': self.server.token, 'Content-Type': 'application/json'}
        defaults.update(headers or {})
        connection.request('POST' if data is not None else 'GET', path,
                           json.dumps(data) if data is not None else None, defaults)
        response = connection.getresponse()
        result = response.status, response.read(), response.getheader('Content-Type')
        connection.close()
        return result

    def test_demo_then_upload_labels_and_download_use_same_evaluator(self):
        status, body, _ = self.request('/api/demo', {})
        self.assertEqual(status, 200, body)
        demo = json.loads(body)
        self.assertEqual(demo['report']['summary']['total'], 16)
        self.assertEqual(demo['report']['summary']['matched_events'], 5)
        data = base64.b64encode((ROOT / 'samples/multi/events.jsonl').read_bytes()).decode()
        labels = (ROOT / 'samples/multi/labels.json').read_text(encoding='utf-8')
        status, body, _ = self.request('/api/evaluate', {
            'format': 'jsonl', 'data': data, 'labels': labels,
            'rules': ['powershell_encoded_v2', 'lsass_access'],
        })
        self.assertEqual(status, 200, body)
        result = json.loads(body)
        self.assertEqual(result['report']['summary'], demo['report']['summary'])
        status, raw, mime = self.request(result['downloads']['json'])
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)['summary'], result['report']['summary'])
        self.assertIn('application/json', mime)
        status, html, _ = self.request(result['report']['rules'][0]['report_href'])
        self.assertEqual(status, 200)
        self.assertIn(b'PowerShell', html)
        self.assertEqual(self.request(demo['downloads']['json'])[0], 404)

    def test_local_origin_token_and_rule_paths_are_enforced(self):
        self.assertEqual(self.request('/api/demo', {}, {'X-Detlab-Token': 'wrong'})[0], 403)
        self.assertEqual(self.request('/api/demo', {}, {'Origin': 'https://example.com'})[0], 403)
        self.assertEqual(self.request('/', headers={'Host': 'malicious.example'})[0], 403)
        self.assertEqual(self.request('/../../README.md')[0], 404)
        self.assertEqual(self.request('/api/evaluate', {
            'format': 'jsonl', 'data': '', 'rules': ['../../README'],
        })[0], 400)

    def test_invalid_input_has_no_partial_result_and_previous_report_survives(self):
        _, body, _ = self.request('/api/demo', {})
        prior = json.loads(body)
        for payload in (
            {'rules': ['lsass_access'], 'format': 'jsonl', 'data': 'not base64!'},
            {'rules': [], 'format': 'jsonl', 'data': ''},
            {'rules': ['lsass_access'], 'format': 'csv', 'data': ''},
            {'rules': ['lsass_access'], 'format': 'jsonl', 'data': base64.b64encode(b'{bad}').decode()},
        ):
            status, body, _ = self.request('/api/evaluate', payload)
            self.assertEqual(status, 400, body)
            self.assertIn('error', json.loads(body))
        self.assertEqual(self.request(prior['downloads']['json'])[0], 200)

    def test_shell_assets_and_catalog_are_available_without_directory_listing(self):
        status, body, _ = self.request('/')
        self.assertEqual(status, 200)
        self.assertIn(self.server.token.encode(), body)
        status, body, _ = self.request('/api/config')
        self.assertEqual(status, 200)
        config = json.loads(body)
        self.assertEqual(len(config['rules']), 40)
        self.assertIn('evtx_supported', config)
        self.assertEqual(self.request('/rules/lsass_access.yml')[0], 404)

    def test_evtx_upload_and_single_rule_labels_route_through_existing_importer(self):
        from tests.test_evtx_import import xml_event
        fields = '<Data Name="TargetImage">lsass.exe</Data><Data Name="GrantedAccess">0x1010</Data>'
        xml = '<Events>' + xml_event(record=42, event=10, fields=fields) + '</Events>'
        payload = {'rules': ['lsass_access'], 'format': 'evtx', 'event_id': 10,
                   'data': base64.b64encode(b'ElfFile\x00test').decode()}
        with patch('detlab.evtx.read_windows_xml', return_value=xml):
            status, body, _ = self.request('/api/evaluate', payload)
        self.assertEqual(status, 200, body)
        result = json.loads(body)
        self.assertEqual(result['import_summary']['imported'], 1)
        self.assertEqual(result['report']['summary']['matched_events'], 1)
        event_id = result['report']['events'][0]['event_id']
        payload['labels'] = json.dumps({event_id: {'expected_positive': False, 'source': 'lab',
                                                  'rationale': 'Preapproved scanner'}})
        with patch('detlab.evtx.read_windows_xml', return_value=xml):
            status, body, _ = self.request('/api/evaluate', payload)
        self.assertEqual(status, 200, body)
        matrix = json.loads(body)['report']['rules'][0]['report']['summary']['confusion_matrix']
        self.assertEqual(matrix['FP'], 1)

    def test_busy_evaluations_and_oversized_requests_are_rejected(self):
        self.server.processing.acquire()
        try:
            self.assertEqual(self.request('/api/demo', {})[0], 409)
        finally:
            self.server.processing.release()
        self.assertEqual(self.request('/api/demo', {}, {'Content-Length': str(105 * 1024 * 1024)})[0], 413)

    def test_all_profiles_can_be_selected_on_an_unlabeled_upload(self):
        status, body, _ = self.request('/api/evaluate', {
            'rules': list(self.server.rules), 'format': 'jsonl',
            'data': base64.b64encode((ROOT / 'samples/multi/events.jsonl').read_bytes()).decode(),
        })
        self.assertEqual(status, 200, body)
        report = json.loads(body)['report']
        self.assertEqual(report['summary']['rules'], 40)
        self.assertEqual(report['summary']['total'], 16)
        self.assertTrue(all(entry['report']['summary']['counts']['scored'] == 0 for entry in report['rules']))
