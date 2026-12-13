"""Run the rendered installer ingress against a synthetic local backend."""
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
import uuid
from jinja2 import Environment, StrictUndefined

ROOT = Path(__file__).resolve().parents[1]


def run(*args):
    result = subprocess.run(args, text=True, capture_output=True, timeout=60)
    if result.returncode:
        raise RuntimeError(args[0] + ' failed: ' + result.stderr)
    return result.stdout


def port():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        return listener.getsockname()[1]


class Backend(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"success":true}'
        self.send_response(200)
        self.send_header('X-Body-Type', 'fixture')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET
    do_OPTIONS = do_GET

    def log_message(self, *_):
        pass


@unittest.skipUnless(shutil.which('docker') and shutil.which('openssl'), 'Docker/OpenSSL required')
class IngressRateTests(unittest.TestCase):
    def exercise(self, limit, *, private_ingress=False, backoffice_policy=False):
        image = re.search(r'image: (\S+)', (ROOT / 'uncloud/ingress/compose.yaml.j2').read_text())[1]
        backend = ThreadingHTTPServer(('127.0.0.1', 0), Backend)
        threading.Thread(target=backend.serve_forever, daemon=True).start()
        name = 'installer-rate-test-' + uuid.uuid4().hex[:10]
        started = False
        try:
            with tempfile.TemporaryDirectory(prefix='installer-http-rate-') as temp:
                directory = Path(temp)
                run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                    '-keyout', str(directory / 'key'), '-out', str(directory / 'cert'))
                (directory / 'ingress.pem').write_bytes((directory / 'key').read_bytes() + (directory / 'cert').read_bytes())
                values = dict(inventory_hostname='fixture', groups={'uncloud': ['fixture']},
                              hostvars={'fixture': {'uncloud_mesh_ip': '127.0.0.1'}},
                              uncloud_vpn_cidrs=['127.0.0.1/32', '198.51.100.10/32'], uncloud_api_single_owner=False,
                              uncloud_ingress_settings={'hostname': 'localhost',
                                'backoffice_hostname': 'backoffice.test', 'grafana_hostname': 'grafana.test'})
                if backoffice_policy:
                    values['uncloud_vpn_cidrs'] = ['198.51.100.10/32']
                if private_ingress:
                    values['uncloud_ingress_cidrs'] = ['127.0.0.3/32']
                if limit is not None:
                    values['uncloud_http_rate_limit'] = limit
                env = Environment(undefined=StrictUndefined, keep_trailing_newline=True)
                env.filters['bool'] = bool
                config = env.from_string((ROOT / 'uncloud/ingress/haproxy.cfg.j2').read_text()).render(**values)
                tls_port = port()
                config = config.replace('bind :443', f'bind 127.0.0.1:{tls_port}')
                # Synthetic source addresses exercise the unchanged production ACLs.
                if backoffice_policy:
                    config = config.replace(f'bind 127.0.0.1:{tls_port} ssl', f'bind 127.0.0.1:{tls_port} accept-proxy ssl')
                config = config.replace('bind :80', f'bind 127.0.0.1:{port()}')
                readiness_port = port()
                config = config.replace('bind 127.0.0.1:8404', f'bind 127.0.0.1:{readiness_port}')
                config = config.replace('/run/secrets/ingress.pem', '/fixture/ingress.pem')
                config = config.replace('/run/haproxy/admin.sock', '/tmp/admin.sock')
                config = re.sub(r'127\.0\.0\.1:(3080|3081|8300|3001|9090)\b', f'127.0.0.1:{backend.server_port}', config)
                (directory / 'haproxy.cfg').write_text(config)
                run('docker', 'run', '--rm', '--user', '0:0', '-v', f'{temp}:/fixture:ro', image,
                    'haproxy', '-c', '-f', '/fixture/haproxy.cfg')
                run('docker', 'run', '-d', '--name', name, '--network', 'host', '--user', '0:0',
                    '-v', f'{temp}:/fixture:ro', image, 'haproxy', '-W', '-db', '-f', '/fixture/haproxy.cfg')
                started = True
                context = ssl.create_default_context(cafile=str(directory / 'cert'))

                def request(host, path='/', spoof='198.51.100.1', source=None, method='GET'):
                    conn = http.client.HTTPSConnection('localhost', tls_port, context=context, timeout=3,
                                                       source_address=(source, 0) if source and not backoffice_policy else None)
                    try:
                        if backoffice_policy:
                            address = source or '127.0.0.1'
                            family, destination = ('TCP6', '::1') if ':' in address else ('TCP4', '127.0.0.1')
                            sock = socket.create_connection(('127.0.0.1', tls_port), timeout=3)
                            sock.sendall(f'PROXY {family} {address} {destination} 12345 {tls_port}\r\n'.encode())
                            conn.sock = context.wrap_socket(sock, server_hostname='localhost')
                        headers = {'Host': host, 'X-Forwarded-For': spoof or '', 'X-Real-IP': spoof or ''}
                        if spoof is not None:
                            headers['CF-Connecting-IP'] = spoof
                        conn.request(method, path, headers=headers)
                        response = conn.getresponse()
                        response.read()
                        self.assertEqual(response.getheader('Strict-Transport-Security'), 'max-age=31536000')
                        self.assertIsNone(response.getheader('X-Body-Type'))
                        if host.lower().split(':')[0] in ('localhost', 'backoffice.test'):
                            csp = response.getheader('Content-Security-Policy') or ''
                            script = next((v for v in csp.split(';') if v.strip().startswith('script-src ')), '')
                            self.assertIn("'self'", script)
                            self.assertNotIn("'unsafe-inline'", script)
                        else:
                            self.assertIsNone(response.getheader('Content-Security-Policy'))
                        if response.status == 429:
                            self.assertEqual(response.getheader('Retry-After'), '60' if 'security/v1/' in path else '10')
                        return response.status
                    finally:
                        conn.close()

                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    try:
                        if request('localhost', '/health/ready') == 200:
                            break
                    except OSError:
                        pass
                    time.sleep(0.1)
                else:
                    self.fail('Synthetic ingress did not become ready')
                if backoffice_policy:
                    vpns = ('195.184.243.253', '185.88.1.113', '88.81.117.228', '198.51.100.10')
                    for address in ('127.0.0.1', '10.77.0.2', '172.18.0.2', '192.168.1.2', '::1', 'fd00::2'):
                        self.assertEqual(request('backoffice.test', source=address, spoof=vpns[0]), 403)
                    for address in vpns:
                        self.assertEqual(request('backoffice.test', source=address), 200)
                    for address in vpns:
                        for edge in ('173.245.48.1', '2400:cb00::1'):
                            self.assertEqual(request('BACKOFFICE.TEST:443', source=edge, spoof=address), 200)
                    for path in ('/', '/login', '/assets/app.js', '/health/ready',
                                 '/rest/security/v1/register', '/rest/security/v1/verify-email',
                                 '/rest/security/v1/session-renew', '/rest/user/v1/paged', '/gateway/rest/health'):
                        for method in ('GET', 'POST', 'OPTIONS'):
                            self.assertEqual(request('backoffice.test', path, source='203.0.113.44', method=method), 403)
                            self.assertEqual(request('BACKOFFICE.TEST:443', path, source='173.245.48.1',
                                                     spoof='203.0.113.44', method=method), 403)
                    for address in ('203.0.113.44', '2001:db8::44'):
                        for claimed in (*vpns, '10.77.0.1', '127.0.0.1'):
                            self.assertEqual(request('backoffice.test', source=address, spoof=claimed), 403)
                        self.assertEqual(request('localhost', source=address), 200)
                    for claimed in (None, '', 'not-an-ip', '10.77.0.1', 'fd00::2'):
                        self.assertEqual(request('backoffice.test', source='173.245.48.1', spoof=claimed), 403)
                    return
                if private_ingress:
                    self.assertEqual(request('localhost', '/health/ready', source='127.0.0.3'), 200)
                    with self.assertRaises(OSError):
                        request('localhost', '/health/ready', spoof='127.0.0.3', source='127.0.0.2')
                for index in range(60 if limit is None else limit):
                    self.assertEqual(request(('localhost', 'backoffice.test')[index % 2],
                                             spoof=f'198.51.100.{index + 1}'), 200)
                if limit is None:
                    candidate = directory / 'haproxy.candidate'
                    revision = 'a' * 64
                    candidate.write_text(config.replace('X-Ingress-Revision "installed"', f'X-Ingress-Revision "{revision}"'))
                    run('docker', 'exec', name, 'haproxy', '-c', '-f', '/fixture/haproxy.candidate')
                    candidate.replace(directory / 'haproxy.cfg')
                    run('docker', 'exec', name, 'sh', '-c', 'kill -USR2 1')
                    deadline = time.monotonic() + 10
                    while time.monotonic() < deadline:
                        conn = http.client.HTTPConnection('127.0.0.1', readiness_port, timeout=2)
                        try:
                            conn.request('GET', '/health/ready')
                            response = conn.getresponse()
                            response.read()
                            if response.status == 200 and response.getheader('X-Ingress-Revision') == revision:
                                break
                        finally:
                            conn.close()
                        time.sleep(.1)
                    else:
                        self.fail('New worker did not serve the expected revision')
                    self.assertEqual(request('unknown.test'), 404)
                    self.assertEqual(request('grafana.test'), 200)
                    self.assertEqual(request('localhost', '/ws/terminal?claims=private-log-fixture'), 200)
                    logs = run('docker', 'logs', name)
                    self.assertIn('/ws/terminal', logs)
                    self.assertNotIn('private-log-fixture', logs)
                    for index in range(10):
                        path = ('/edge' if index % 2 else '') + '/rest/security/v1/verify-email'
                        self.assertEqual(request('localhost', path, method='POST'), 200)
                    self.assertEqual(request('localhost', '/rest/security/v1/verify-email/', method='POST'), 429)
                    self.assertEqual(request('backoffice.test', '/rest/security/v1/sign-in', method='POST'), 200)
                    self.assertEqual(request('localhost', '/rest/health', method='OPTIONS'), 200)
                if limit is not None:
                    self.assertEqual(request('localhost', spoof='203.0.113.1'), 429)
                    self.assertEqual(request('backoffice.test', spoof='203.0.113.2'), 429)
                    self.assertEqual(request('localhost', '/health/ready'), 200)
        finally:
            if started:
                run('docker', 'rm', '-f', name)
            backend.shutdown()
            backend.server_close()

    def test_private_ingress_accepts_only_configured_sources(self):
        self.exercise(4, private_ingress=True)

    def test_backoffice_allows_only_vpns(self):
        self.exercise(None, backoffice_policy=True)

    def test_default_allows_browser_burst(self):
        self.exercise(None)

    def test_custom_budget_covers_both_frontends_and_rejects_spoofed_client_headers(self):
        self.exercise(4)
