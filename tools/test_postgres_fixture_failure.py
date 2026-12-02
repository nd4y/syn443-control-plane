from pathlib import Path
import os
import subprocess
import unittest


class PostgresFixtureFailureTest(unittest.TestCase):
    def summarize(self, lines):
        classifier = Path(__file__).with_name("postgres_fixture_failure.awk")
        return subprocess.run(
            [os.environ.get("SYN443_TEST_AWK", "awk"), "-f", str(classifier)],
            input=lines,
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        ).stdout

    def test_counts_only(self):
        output = self.summarize(
            "LOG: server process (PID 4) was terminated by signal 9: Killed\n"
            "DETAIL: statement-contents-placeholder\n"
            "LOG: all server processes terminated; reinitializing\n"
            "LOG: database system was interrupted\n"
            "FATAL: the database system is in recovery mode\n"
            "ERROR: could not resize shared memory segment: No space left on device\n"
            "ERROR: could not create shared memory segment: No space left on device\n"
            "FATAL: sorry, too many clients already\n"
            "ERROR: could not extend file: No space left on device\n"
            "DETAIL: unrelated-statement-placeholder\n"
        )
        self.assertEqual(
            output,
            "PostgreSQL fixture events: signal9=1 reinitialize=1 recovery=2 "
            "shared_memory=2 connection_limit=1 disk_full=1\n",
        )

    def test_no_events(self):
        self.assertEqual(
            self.summarize("LOG: database system is ready to accept connections\n"),
            "PostgreSQL fixture events: signal9=0 reinitialize=0 recovery=0 "
            "shared_memory=0 connection_limit=0 disk_full=0\n",
        )
