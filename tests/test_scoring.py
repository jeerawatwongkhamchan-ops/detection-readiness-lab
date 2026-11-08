import unittest
from pathlib import Path

from detlab.detection import evaluate_event
from detlab.inputs import load_events, load_labels, load_rule
from detlab.scoring import classify, summarize


ROOT = Path(__file__).resolve().parents[1]


class ScoringTests(unittest.TestCase):
    def sample_results(self):
        rule = load_rule(ROOT / "rules/powershell_encoded.yml")
        events = load_events(ROOT / "samples/events.jsonl")
        labels = load_labels(ROOT / "samples/labels.json", {e["data"]["event_id"] for e in events})
        return [{**evaluate_event(rule, e["data"]), "label": labels.get(e["data"]["event_id"])} for e in events]

    def test_four_classifications_and_exclusions(self):
        results = self.sample_results()
        self.assertEqual([classify(r, r["label"]) for r in results], ["TP", "TN", "FP", "FN", None, None])

    def test_sample_metrics_have_explicit_denominators(self):
        summary = summarize(self.sample_results())
        self.assertEqual(summary["confusion_matrix"], {"TP": 1, "TN": 1, "FP": 1, "FN": 1})
        self.assertEqual(summary["counts"]["total"], 6)
        self.assertEqual(summary["counts"]["evaluated"], 5)
        self.assertEqual(summary["counts"]["scored"], 4)
        self.assertEqual(summary["counts"]["labeled"], 5)
        for metric in summary["metrics"].values():
            self.assertEqual(metric["value"], 0.5)
        self.assertEqual(summary["coverage"]["evaluated_applicable"]["value"], 5 / 6)
        self.assertEqual(summary["coverage"]["labeled_evaluated"]["value"], 4 / 5)

    def test_no_labels_does_not_turn_unknown_truth_into_negative(self):
        results = self.sample_results()
        for result in results:
            result["label"] = None
        summary = summarize(results)
        self.assertEqual(summary["counts"]["scored"], 0)
        self.assertTrue(all(m["value"] is None for m in summary["metrics"].values()))

    def test_empty_data_reports_undefined_rates(self):
        summary = summarize([])
        self.assertEqual(summary["counts"]["total"], 0)
        self.assertTrue(all(m["value"] is None for m in summary["metrics"].values()))
        self.assertTrue(all(m["value"] is None for m in summary["coverage"].values()))

    def test_no_alerts_with_known_positive_has_zero_recall_but_undefined_precision(self):
        result = self.sample_results()[3]
        summary = summarize([result])
        self.assertIsNone(summary["metrics"]["precision"]["value"])
        self.assertEqual(summary["metrics"]["recall"]["value"], 0)
        self.assertEqual(summary["metrics"]["f1"]["value"], 0)
        self.assertIsNone(summary["metrics"]["false_positive_rate"]["value"])

    def test_only_negatives_have_undefined_recall(self):
        summary = summarize([self.sample_results()[1]])
        self.assertIsNone(summary["metrics"]["recall"]["value"])
        self.assertEqual(summary["metrics"]["false_positive_rate"]["value"], 0)

    def test_source_unknown_is_not_counted_as_confirmed_applicable(self):
        result = self.sample_results()[0]
        result.update(status="insufficient_data", matched=None)
        result["source_checks"][0]["result"] = None
        summary = summarize([result])
        self.assertEqual(summary["counts"]["applicable"], 0)
        self.assertEqual(summary["counts"]["applicability_unknown"], 1)
        self.assertIsNone(summary["coverage"]["evaluated_applicable"]["value"])

    def test_outside_source_is_excluded_even_with_positive_label(self):
        result = self.sample_results()[0]
        result.update(status="not_applicable", matched=None)
        result["source_checks"][0]["result"] = False
        summary = summarize([result])
        self.assertIsNone(classify(result, result["label"]))
        self.assertEqual(summary["counts"]["not_applicable"], 1)
        self.assertEqual(summary["counts"]["scored"], 0)
