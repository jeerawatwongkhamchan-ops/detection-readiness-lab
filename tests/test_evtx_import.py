import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detlab.evtx import import_sysmon_evtx, normalize_sysmon_xml
from tools.run_evtx_case import run_case


def xml_event(record=42, event=1, provider="Microsoft-Windows-Sysmon", fields=None):
    if fields is None:
        fields = '<Data Name="Image">C:\\Windows\\powershell.exe</Data>'
    return f'''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System><Provider Name="{provider}"/><EventID>{event}</EventID>
    <EventRecordID>{record}</EventRecordID><Computer>LAB</Computer>
    <TimeCreated SystemTime="2026-11-11T10:00:00Z"/><Channel>Microsoft-Windows-Sysmon/Operational</Channel></System>
    <EventData>{fields}</EventData></Event>'''


class EvtxImportTests(unittest.TestCase):
    def test_event_10_selects_process_access_and_preserves_original_mask(self):
        fields = ('<Data Name="TargetImage">C:\\Windows\\System32\\lsass.exe</Data>'
                  '<Data Name="GrantedAccess">0x1010</Data><Data Name="SourceImage">C:\\Lab\\probe.exe</Data>'
                  '<Data Name="CallTrace">sample.dll+123</Data>')
        xml = (f'<Events>{xml_event()}{xml_event(43, 10, fields=fields)}'
               f'{xml_event(44, 10, fields="")}{xml_event(45, 10, provider="Other")}</Events>')
        rows, summary = normalize_sysmon_xml(xml, '0' * 64, event_id=10)
        self.assertEqual((summary['scanned'], summary['imported'], summary['skipped']), (4, 2, 2))
        self.assertEqual(summary['missing_fields'], {'TargetImage': 1, 'GrantedAccess': 1})
        row = rows[0]
        self.assertEqual(row['EventID'], 10)
        self.assertEqual(row['external_provenance']['record_id'], 43)
        self.assertEqual(row['external_provenance']['record_index'], 2)
        self.assertEqual(row['GrantedAccess'], '0x1010')
        self.assertEqual(row['CallTrace'], 'sample.dll+123')
        self.assertNotIn('GrantedAccess', rows[1])

    def test_cli_rejects_unsupported_event_id_before_opening_input(self):
        result = subprocess.run([sys.executable, '-m', 'detlab', 'import-evtx', '--event-id', '13',
                                 '--input', 'missing.evtx', '--output', 'unused.jsonl'],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn('invalid choice', result.stderr)

    def test_lsass_case_scores_query_only_probe_as_fn_and_missing_mask_as_unknown(self):
        from tools.run_lsass_evtx_case import run_case

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            report = run_case(output)
            self.assertEqual(report['summary']['confusion_matrix'], {'TP': 1, 'TN': 2, 'FP': 1, 'FN': 1})
            self.assertEqual(report['summary']['counts']['scored'], 5)
            self.assertEqual(report['summary']['counts']['insufficient_data'], 1)
            results = {row['raw_event']['external_provenance']['record_id']: row for row in report['events']}
            self.assertEqual(results[3]['classification'], 'FP')
            self.assertEqual(results[4]['classification'], 'FN')
            self.assertIsNone(results[5]['classification'])
            self.assertTrue((output / 'report.html').is_file())

    def test_case_reports_distinguish_false_negatives_from_unknown(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            summary = run_case(output)
            v1 = summary['rules']['v1']
            v2 = summary['rules']['v2']
            self.assertEqual(v1['confusion_matrix'], {'TP': 1, 'TN': 1, 'FP': 2, 'FN': 2})
            self.assertEqual(v2['confusion_matrix'], {'TP': 2, 'TN': 2, 'FP': 1, 'FN': 1})
            self.assertEqual(v2['counts']['insufficient_data'], 1)
            self.assertEqual(v2['counts']['scored'], 6)
            report = json.loads((output / 'v2' / 'report.json').read_text(encoding='utf-8'))
            results = {row['raw_event']['external_provenance']['record_id']: row for row in report['events']}
            self.assertEqual(results[2]['classification'], 'TP')
            self.assertEqual(results[3]['classification'], 'FP')
            self.assertEqual(results[5]['classification'], 'FN')
            self.assertIsNone(results[7]['classification'])
            self.assertTrue((output / 'v2' / 'report.html').is_file())

    def test_scope_provenance_and_missing_fields(self):
        xml = f'<Events>{xml_event()}{xml_event(43, 10)}{xml_event(44, provider="Other")}</Events>'
        rows, summary = normalize_sysmon_xml(xml, "0" * 64)
        self.assertEqual((summary['scanned'], summary['imported'], summary['skipped']), (3, 1, 2))
        self.assertEqual(summary['missing_fields'], {'Image': 0, 'CommandLine': 1})
        row, = rows
        self.assertEqual(row['EventID'], 1)
        self.assertEqual(row['external_provenance']['record_id'], 42)
        self.assertEqual(row['external_provenance']['source_sha256'], '0' * 64)
        self.assertEqual(row['Computer'], 'LAB')
        self.assertNotIn('CommandLine', row)

    def test_rejects_entities_duplicates_and_reserved_field_collisions(self):
        for xml in (
            '<!DOCTYPE Events [<!ENTITY injected "text">]><Events/>',
            f'<Events>{xml_event()}{xml_event()}</Events>',
            '<Events>' + xml_event(fields='<Data Name="source">Other</Data>') + '</Events>',
            '<Events>' + xml_event(fields='<Data Name="Image">one</Data><Data Name="Image">two</Data>') + '</Events>',
        ):
            with self.subTest(xml=xml), self.assertRaises(ValueError):
                normalize_sysmon_xml(xml, '0' * 64)

    def test_import_binds_provenance_to_exact_file_and_protects_existing_output(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'input file.evtx'
            source.write_bytes(b'ElfFile\x00test bytes')
            output = Path(directory) / 'nested' / 'output.jsonl'
            with patch('detlab.evtx.read_windows_xml', return_value=f'<Events>{xml_event()}</Events>') as reader:
                import_sysmon_evtx(source, output)
                row = json.loads(output.read_text(encoding='utf-8'))
                self.assertEqual(row['external_provenance']['source_sha256'], hashlib.sha256(source.read_bytes()).hexdigest())
                with self.assertRaises(FileExistsError):
                    import_sysmon_evtx(source, output)
                self.assertEqual(reader.call_count, 1)
                self.assertEqual(json.loads(output.read_text(encoding='utf-8')), row)

    def test_rejects_invalid_archive_before_reader_and_leaves_no_output(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'input.evtx'
            source.write_bytes(b'not an archive')
            output = Path(directory) / 'output.jsonl'
            with patch('detlab.evtx.read_windows_xml') as reader, self.assertRaises(ValueError):
                import_sysmon_evtx(source, output)
            reader.assert_not_called()
            self.assertFalse(output.exists())
