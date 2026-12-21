"""Launch the packaged app outside the checkout and verify the demo over HTTP."""

import http.client
import hashlib
import json
import os
import re
import signal
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

from detlab import __version__, portable


if __name__ == '__main__':
    binary = Path('output/windows-release', portable.ASSET).resolve(strict=True)
    with tempfile.TemporaryDirectory() as directory:
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        # Feed the real built binary through the updater's verification and self-test.
        with patch('detlab.portable.request', side_effect=lambda _: binary.open('rb')):
            installed = portable.install_update(Path(directory) / 'updates', __version__,
                                                'https://example.test/fixture', binary.stat().st_size, digest)
        with subprocess.Popen([str(installed), '--no-update', '--no-browser'], cwd=directory,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                              env={**os.environ, 'PATH': str(Path(os.environ['SystemRoot']) / 'System32')},
                              creationflags=subprocess.CREATE_NEW_PROCESS_GROUP) as process:
            try:
                line = process.stdout.readline()
                address = re.search(r'http://127\.0\.0\.1:(\d+)', line)
                if not address:
                    raise RuntimeError(f'EXE failed to open workspace: {line}')
                http = http.client.HTTPConnection('127.0.0.1', int(address[1]), timeout=10)
                try:
                    http.request('GET', '/')
                    response = http.getresponse()
                    assert response.status == 200
                    token = re.search(rb'name="detlab-token" content="([^"]+)"', response.read())[1].decode()
                    http.request('GET', '/api/config')
                    configuration = json.loads(http.getresponse().read())
                    assert configuration['evtx_supported'] and len(configuration['rules']) == 40
                    http.request('POST', '/api/demo', '{}', {'Content-Type': 'application/json', 'X-Detlab-Token': token})
                    response = http.getresponse()
                    assert response.status == 200
                    summary = json.loads(response.read())['report']['summary']
                    assert summary['total'] == 16 and summary['matched_events'] == 5
                finally:
                    http.close()
                print('Packaged EXE served the workspace and evaluated 16 bundled events.')
            finally:
                if process.poll() is None:
                    process.send_signal(signal.CTRL_BREAK_EVENT)
                    try:
                        process.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        process.kill()
