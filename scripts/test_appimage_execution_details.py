"""Synthetic execution reports only: no guest, display or document backend."""
import json
from pathlib import Path
import runpy
import sqlite3
import unittest
from unittest.mock import patch


executions = runpy.run_path(str(Path(__file__).with_name('appimage_catalog.py')))['executions']


class ExecutionDetails(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.executescript('''
            CREATE TABLE running(slot, id, revision, token);
            CREATE TABLE execution_control(token, execution_id, requested, deadline, supervised,
                                           started_at, ready_at, heartbeat_at);
            CREATE TABLE guest_groups(token, leaf, inode);
            CREATE TABLE health_profiles(id, epoch, interval, timeout, restart);
            CREATE TABLE documents(id, revision);
            CREATE TABLE pending_save(token, request, snapshot);
            INSERT INTO running VALUES (1,'first',7,'private-a'), (2,'second',9,'private-b');
            INSERT INTO execution_control VALUES ('private-a','one',10,20,1,1,2,NULL),
                                                 ('private-b','two',NULL,NULL,0,NULL,NULL,NULL);
            INSERT INTO documents VALUES ('first',3);
            INSERT INTO pending_save VALUES ('private-a','private-request','private-payload');
        ''')
        self.db.execute('PRAGMA query_only=ON')
        stub = patch.dict(executions.__globals__, catalog=lambda root: self.db)
        stub.start()
        self.addCleanup(stub.stop)

    def test_overdue_hold_and_pending_save_are_independent(self):
        with patch('time.time', return_value=100):
            default = executions(None)
            first, second = executions(None, details=True)
            self.assertEqual(executions(None), default)
        self.assertNotIn('reservation', default[0])
        self.assertNotIn('private_documents', default[0])
        self.assertEqual((first['phase'], first['overdue'], first['reservation']), ('stopping', True, 'held'))
        self.assertEqual((second['phase'], second['reservation']), ('running', 'held'))
        for row in (first, second):
            self.assertEqual(row['viewer_visibility'], 'unknown')
            self.assertNotIn('private-', json.dumps(row))
        self.assertEqual(first['revision'], 7)
        self.assertEqual(first['private_documents'], {
            'guest_path': '$HOME/Documents', 'selected_revision': 3, 'pending_save': True,
        })
        self.assertEqual(second['private_documents'], {
            'guest_path': '$HOME/Documents', 'selected_revision': 0, 'pending_save': False,
        })

    def test_unrelated_pending_save_does_not_follow_reused_slot(self):
        self.db.execute('PRAGMA query_only=OFF')
        self.db.execute("UPDATE running SET token='replacement' WHERE slot=1")
        self.db.execute("UPDATE execution_control SET token='replacement', execution_id='new' WHERE execution_id='one'")
        self.db.execute('PRAGMA query_only=ON')
        first = executions(None, details=True)[0]
        self.assertEqual(first['execution_id'], 'new')
        self.assertFalse(first['private_documents']['pending_save'])


if __name__ == '__main__':
    unittest.main()
