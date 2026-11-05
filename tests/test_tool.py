import unittest

from tool import audit


class BoundaryTests(unittest.TestCase):
    def test_missing_authorization_and_trust_labels_are_reported(self):
        report = audit({
            "servers": [{"id": "local", "tools": [{"name": "search", "description": "Search", "input_schema": {}, "annotations": {}}]}],
            "calls": [{"id": "a", "server_id": "local", "tool_name": "search", "authorized": False,
                       "input_trust": "trusted", "result_trust": "trusted"}],
        })
        codes = {item["code"] for item in report["findings"]}
        self.assertIn("no_authorization_evidence", codes)
        self.assertIn("tool_result_not_marked_untrusted", codes)

    def test_destructive_tool_requires_approval_reference(self):
        report = audit({
            "servers": [{"id": "s", "tools": [{"name": "delete", "description": "Delete record", "input_schema": {},
                       "annotations": {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": False}}]}],
            "calls": [{"server_id": "s", "tool_name": "delete", "authorized": True,
                       "input_trust": "untrusted", "result_trust": "untrusted"}],
        })
        self.assertIn("destructive_call_without_approval_reference", {x["code"] for x in report["findings"]})

    def test_annotation_values_are_not_claimed_as_enforcement(self):
        report = audit({"servers": [], "calls": []})
        self.assertIn("Annotations are hints", report["note"])


if __name__ == "__main__":
    unittest.main()
