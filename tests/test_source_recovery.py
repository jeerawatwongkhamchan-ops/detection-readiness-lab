import unittest
from tools.source_recovery_audit import identity, unique_match
class SourceRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.e={'SourceName':'PowerShell','EventID':800,'Hostname':'host','RecordNumber':123,'EventTime':'2020-09-04 16:00:00'}
    def test_exact_identity_and_candidate(self):
        self.assertEqual(identity(self.e),identity({**self.e,'Computer':'host'}))
        self.assertEqual(unique_match(self.e,[dict(self.e)]),self.e)
    def test_different_host_time_record_or_type_never_matches(self):
        for patch in [{'Hostname':'other'},{'EventTime':'2020-09-05 16:00:00'},{'RecordNumber':124},{'EventID':'800'}]:
            self.assertIsNone(unique_match(self.e,[{**self.e,**patch}]))
    def test_duplicate_or_conflicting_candidate_rejected(self):
        self.assertIsNone(unique_match(self.e,[self.e,self.e]))
        self.assertIsNone(unique_match({**self.e,'Message':'a'},[{**self.e,'Message':'b'}]))
        with self.assertRaises(ValueError):identity({**self.e,'Computer':'other'})
    def test_missing_identity_not_filled_from_neighbour(self):
        e=dict(self.e);del e['RecordNumber']
        self.assertIsNone(unique_match(e,[self.e]))
