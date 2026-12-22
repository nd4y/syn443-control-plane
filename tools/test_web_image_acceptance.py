import json
import unittest

from check_web_image_acceptance import MOBILE_OIDC, OTP_CLONE_ROOT, PACKAGE, REQUIRED, report


def event(action, name=None, package=PACKAGE):
    data = {"Action": action, "Package": package}
    if name is not None:
        data["Test"] = name
    return json.dumps(data)


class WebImageAcceptanceTest(unittest.TestCase):
    def setUp(self):
        self.lines = [event("start"), *(event(action, name) for name in REQUIRED for action in ("run", "pass")), event("pass")]

    def test_requires_real_packaged_cases_for_both_modes(self):
        self.assertEqual(report(self.lines)["passed"], REQUIRED)
        for change in (lambda lines: lines[:-1], lambda lines: lines[:3] + lines[5:],
                       lambda lines: lines + [event("pass", REQUIRED[0])],
                       lambda lines: [v.replace(PACKAGE, "foreign") for v in lines],
                       lambda lines: lines + [event("skip", REQUIRED[1])]):
            with self.subTest(change=change), self.assertRaises(ValueError):
                report(change(self.lines))


    def test_each_mobile_code_and_negative_outcome_is_mandatory(self):
        self.assertEqual(len(set(MOBILE_OIDC)), 10)
        for name in MOBILE_OIDC:
            for action in ("run", "pass"):
                without = [line for line in self.lines if line != event(action, name)]
                for replacement in ([], [event(action, name + "-unrelated")], [event("skip", name)]):
                    with self.subTest(name=name, action=action), self.assertRaises(ValueError):
                        report(without + replacement)
            with self.subTest(duplicate=name), self.assertRaises(ValueError):
                report(self.lines + [event("pass", name)])

    def test_each_new_otp_clone_outcome_and_packaged_case_is_mandatory(self):
        names = [name for name in REQUIRED if name.startswith(OTP_CLONE_ROOT)]
        self.assertEqual(len(names), 8)
        for name in names:
            with self.subTest(name=name), self.assertRaises(ValueError):
                report([line for line in self.lines if json.loads(line).get("Test") != name])


    def test_failure_reports_a_public_source_location_without_fixture_values(self):
        name = REQUIRED[-1]
        failure = json.dumps({"Package": PACKAGE, "Test": name, "Action": "output",
                              "Output": "    personal_issuance_test.go:34: HTTP status 403, expected 200 (synthetic-private-body)"})
        with self.assertRaises(ValueError) as caught:
            report([event("start"), event("run", name), failure, event("fail", name)])
        self.assertIn("personal_issuance_test.go:34 (HTTP 403, expected 200)", str(caught.exception))
        self.assertNotIn("synthetic-private-body", str(caught.exception))
