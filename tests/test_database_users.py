"""Run the installer role transaction against a disposable, isolated PostgreSQL."""
import secrets
import shutil
import subprocess
import time
import unittest
import uuid
from pathlib import Path

import yaml
from jinja2 import Template

ROOT = Path(__file__).resolve().parents[1]
IMAGE = 'postgres@sha256:cc4e2396139bef278ab10859a6c70354cdf388d845381a01ca0aadce12f104c0'


@unittest.skipUnless(shutil.which('docker'), 'Docker required')
class DatabaseUsers(unittest.TestCase):
    def test_role_boundaries_and_repeat_setup(self):
        name = 'cl-roles-' + uuid.uuid4().hex[:12]
        passwords = {role: secrets.token_hex(32) for role in ('postgres', 'certlocker_app', 'certlocker_monitor')}

        def run(*args, data=None):
            return subprocess.run(args, input=data, capture_output=True, text=True, timeout=120)

        def query(user, sql):
            return run('docker', 'exec', '-e', 'PGPASSWORD=' + passwords[user], name,
                       'psql', '-XAt', '-h', '127.0.0.1', '-U', user, '-d', 'certlocker', '-c', sql)

        started = run('docker', 'run', '--rm', '-d', '--network=none', '--name', name,
                      '-e', 'POSTGRES_DB=certlocker', '-e', 'POSTGRES_PASSWORD=' + passwords['postgres'],
                      '-e', 'POSTGRESQL_POSTGRES_PASSWORD=' + passwords['postgres'], IMAGE)
        self.assertEqual(started.returncode, 0)
        self.addCleanup(run, 'docker', 'rm', '-fv', name)
        for _ in range(60):
            if query('postgres', 'SELECT 1').returncode == 0:
                break
            time.sleep(.25)
        else:
            self.fail('Disposable database did not start')

        tasks = yaml.safe_load((ROOT / 'playbooks/tasks/ha_database_users.yml').read_text())
        task = tasks[-1]
        self.assertTrue(task['no_log'])
        self.assertFalse(task['diff'])
        command = task['ansible.builtin.command']
        # The isolated test server has no TLS certificate or external network.
        argv = [Template(arg).render(ha_db_container=name).replace('PGSSLMODE=require', 'PGSSLMODE=disable')
                for arg in command['argv']]
        data = Template(command['stdin']).render(vault_certlocker_postgres_app_password=passwords['certlocker_app'],
                                                 vault_certlocker_postgres_monitor_password=passwords['certlocker_monitor'])
        for _ in range(2):
            self.assertEqual(run(*argv, data=data + '\n').returncode, 0)
        self.assertEqual(query('certlocker_app', 'CREATE TABLE jeremy.fixture (id int)').returncode, 0)
        self.assertEqual(query('certlocker_monitor', "SELECT pg_has_role(current_user,'pg_monitor','member')").stdout.strip(), 't')
        self.assertNotEqual(query('certlocker_monitor', 'SELECT * FROM jeremy.fixture').returncode, 0)
        for user in ('certlocker_app', 'certlocker_monitor'):
            self.assertNotEqual(query(user, 'CREATE ROLE forbidden').returncode, 0)
        self.assertEqual(query('postgres', 'ALTER ROLE certlocker_monitor SUPERUSER').returncode, 0)
        self.assertNotEqual(run(*argv, data=data + '\n').returncode, 0)
