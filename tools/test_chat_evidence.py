"""Negative cases for chat evidence that passes a plain title check."""
import unittest
import xml.etree.ElementTree as ET

from check_chat_evidence import require_chat_cases


class ChatEvidenceTest(unittest.TestCase):
    def cases(self):
        def case(name, suite='control-chat.spec.js'):
            return ET.Element('testcase', classname=suite, name=name)

        rows = [
            case('administrator sends text and hostile content remains text', 'chat.spec.js'),
            case('PatternFly console chat sends hostile text safely without leaving device administration'),
            case('console 429 survives manual refresh, navigation and visibility changes until Retry-After'),
        ]
        for surface in ('console', 'standalone'):
            rows.extend([
                case(f'429 holds an unconfirmed send for one minute and a network failure keeps the same IDs on {surface}'),
                case(f'chat downloads hostile file content as inert bytes with a safe basename on {surface}'),
                case(f'stale chat context rejects a prepared upload before publication on {surface}'),
                case(f'stale chat context rejects a resumed upload before publication on {surface}'),
                case(f'only displayed chat tails acknowledge and only outgoing rows show receipts on {surface}'),
                case(f'long inbox and message history remain navigable after new messages on {surface}'),
            ])
        return rows

    def test_both_surfaces_pass_with_unrelated_tests(self):
        require_chat_cases(self.cases() + [ET.Element('testcase', name='another scenario')])

    def test_missing_duplicate_or_wrong_suite_cannot_satisfy_an_outcome(self):
        for i in range(len(self.cases())):
            rows = self.cases()
            with self.subTest(name=rows[i].get('name')):
                with self.assertRaises(ValueError):
                    require_chat_cases(rows[:i] + rows[i + 1:])
                with self.assertRaises(ValueError):
                    require_chat_cases(rows + [rows[i]])
                rows[i].set('classname', 'other.spec.js')
                with self.assertRaises(ValueError):
                    require_chat_cases(rows)
