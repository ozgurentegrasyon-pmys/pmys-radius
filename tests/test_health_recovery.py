import hashlib
import os
import unittest
from unittest.mock import Mock, patch

import psycopg2

with patch.dict(os.environ, PMYS_INTERNAL_TOKEN="fixture-internal-token"):
    import service


class HealthRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.running = Mock()
        self.running.poll.return_value = None
        self.enterContext(
            patch.multiple(
                service,
                PROCESS=self.running,
                LAST_SIGNATURE=hashlib.sha256(b"{}").hexdigest(),
                NAS_COUNT=0,
                ERROR="",
            )
        )
        self.read = self.enterContext(patch.object(service, "configuration_data"))
        self.read.return_value = ({}, [])
        self.render = self.enterContext(patch.object(service, "render"))
        self.check = self.enterContext(patch.object(service.subprocess, "run"))
        self.start = self.enterContext(patch.object(service.subprocess, "Popen"))
        self.start.return_value.poll.return_value = None
        self.enterContext(patch.object(service, "write"))
        self.enterContext(patch.object(service.time, "sleep"))

    def test_database_read_recovers_without_restarting_the_serving_process(self):
        self.read.side_effect = [psycopg2.OperationalError(), ({}, [])]
        with self.assertRaises(psycopg2.OperationalError):
            service.refresh()
        self.assertEqual(service.ERROR, "OperationalError")
        service.refresh()
        self.assertEqual(service.ERROR, "")
        self.assertIs(service.PROCESS, self.running)
        self.render.assert_not_called()
        self.running.terminate.assert_not_called()

    def test_failed_reload_requires_a_successful_configuration_check_and_start(self):
        self.check.return_value.returncode = 1
        with self.assertRaises(RuntimeError):
            service.refresh(force=True)
        self.read.side_effect = [psycopg2.OperationalError(), ({}, []), ({}, [])]
        with self.assertRaises(psycopg2.OperationalError):
            service.refresh()
        with self.assertRaises(RuntimeError):
            service.refresh()
        self.assertEqual(service.ERROR, "FreeRADIUS yapılandırması doğrulanamadı.")
        self.running.terminate.assert_not_called()
        self.start.assert_not_called()
        self.check.return_value.returncode = 0
        service.refresh()
        self.assertEqual(service.ERROR, "")
        self.running.terminate.assert_called_once()
        self.start.assert_called_once()
        self.assertIs(service.PROCESS, self.start.return_value)
