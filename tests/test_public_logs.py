import unittest

from tools.public_log_benchmark import normalize_json, normalize_xml


class PublicLogTests(unittest.TestCase):
    def test_json_preserves_evidence(self):
        text = '{"SourceName":"Microsoft-Windows-Sysmon","EventID":1,"RecordNumber":12,"CommandLine":"powershell -enc ABC","Hostname":"lab"}'
        row = normalize_json(text, "sample")[0]
        self.assertEqual(row["source"], "Microsoft-Windows-Sysmon")
        self.assertIs(type(row["EventID"]), int)
        self.assertEqual(row["CommandLine"], "powershell -enc ABC")
        self.assertEqual(row["RecordNumber"], 12)
        self.assertEqual(row["event_id"], "sample:1")
        self.assertEqual(row["Computer"], "lab")

    def test_json_rejects_duplicates_and_mapping_collisions(self):
        for text in ('{"EventID":1,"EventID":2}', '{"event_id":"old"}', '{"source":"old"}'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                normalize_json(text, "sample")

    def test_xml_maps_native_system_and_data(self):
        xml = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID><EventRecordID>42</EventRecordID><Computer>lab</Computer><TimeCreated SystemTime="2021-01-01Z"/></System><EventData><Data Name="CommandLine">powershell -enc ABC</Data></EventData></Event>'
        row = normalize_xml(xml, "sample")[0]
        self.assertEqual(row["EventID"], 1)
        self.assertEqual(row["RecordNumber"], "42")
        self.assertEqual(row["CommandLine"], "powershell -enc ABC")
        self.assertEqual(row["source"], "Microsoft-Windows-Sysmon")
        self.assertEqual(row["timestamp"], "2021-01-01Z")
        with self.assertRaises(ValueError):
            normalize_xml(xml.replace('Name="CommandLine"', 'Name="EventID"'), "sample")

    def test_xml_rejects_declarations_and_unparsed_text(self):
        for text in ('<!DOCTYPE Event><Event/>', '<!ENTITY x "y"><Event/>', 'garbage'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                normalize_xml(text, "sample")
