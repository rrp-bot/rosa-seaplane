import importlib.util
import json
import unittest
from datetime import datetime, timezone
from pathlib import Path


MODULE_PATH = Path(__file__).with_name("analyze-cloudtrail-role.py")
SPEC = importlib.util.spec_from_file_location("analyze_cloudtrail_role", MODULE_PATH)
module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(module)


class AnalyzeCloudTrailRoleTest(unittest.TestCase):
    def setUp(self):
        self.role_arn = "arn:aws:iam::123456789012:role/rc-codebuild-role"
        self.start = datetime(2026, 6, 1, tzinfo=timezone.utc)
        self.end = datetime(2026, 6, 2, tzinfo=timezone.utc)

    def event(self, **values):
        return {
            "eventID": "event-1",
            "eventTime": "2026-06-01T12:00:00Z",
            "eventSource": "ec2.amazonaws.com",
            "eventName": "DescribeVpcs",
            "userIdentity": {"sessionContext": {"sessionIssuer": {"arn": self.role_arn}}},
            **values,
        }

    def test_action_mapping_and_unknown_resource_becomes_explicit_wildcard(self):
        event = self.event()
        _, policy = module.make_report(self.role_arn, self.start, self.end,
                                       [("us-east-1", {"CloudTrailEvent": json.dumps(event)})],
                                       ["us-east-1"], {})
        self.assertEqual(policy["Statement"][0]["Action"], "ec2:DescribeVpcs")
        self.assertEqual(policy["Statement"][0]["Resource"], ["*"])

    def test_failed_event_is_not_added_to_candidate_policy(self):
        event = self.event(eventName="CreateVpc", errorCode="AccessDenied")
        report, policy = module.make_report(self.role_arn, self.start, self.end,
                                            [("us-east-1", {"CloudTrailEvent": json.dumps(event)})],
                                            ["us-east-1"], {})
        self.assertEqual(policy["Statement"], [])
        self.assertEqual(report["denied_or_failed_events"][0]["error_code"], "AccessDenied")

    def test_observed_resources_are_kept_but_missing_resource_event_adds_wildcard(self):
        with_resource = self.event(eventID="1", eventName="DeleteVpc", resources=[
            {"ARN": "arn:aws:ec2:us-east-1:123456789012:vpc/vpc-123"}
        ])
        without_resource = self.event(eventID="2", eventName="DeleteVpc", resources=[])
        wrappers = [("us-east-1", {"CloudTrailEvent": json.dumps(event)})
                    for event in (with_resource, without_resource)]
        _, policy = module.make_report(self.role_arn, self.start, self.end,
                                       wrappers, ["us-east-1"], {})
        self.assertEqual(policy["Statement"][0]["Resource"], [
            "*", "arn:aws:ec2:us-east-1:123456789012:vpc/vpc-123"
        ])

    def test_service_endpoint_mapping(self):
        self.assertEqual(module.service_prefix("monitoring.amazonaws.com"), "cloudwatch")
        self.assertEqual(module.service_prefix("ec2.amazonaws.com"), "ec2")

    def test_default_window_is_last_seven_days(self):
        now = datetime(2026, 6, 10, 12, 0, tzinfo=timezone.utc)
        start, end = module.resolve_window(None, None, now)
        self.assertEqual(start, datetime(2026, 6, 3, 12, 0, tzinfo=timezone.utc))
        self.assertEqual(end, now)

    def test_explicit_window_endpoint_is_preserved(self):
        now = datetime(2026, 6, 10, 12, 0, tzinfo=timezone.utc)
        start, end = module.resolve_window(self.start, None, now)
        self.assertEqual(start, self.start)
        self.assertEqual(end, now)

        start, end = module.resolve_window(None, self.end, now)
        self.assertEqual(start, datetime(2026, 5, 26, tzinfo=timezone.utc))
        self.assertEqual(end, self.end)


if __name__ == "__main__":
    unittest.main()
