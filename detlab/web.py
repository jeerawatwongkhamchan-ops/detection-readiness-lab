"""Single-user, loopback-only workspace for the existing detection evaluator."""

import base64
import binascii
import json
import os
import secrets
import threading
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from detlab import __version__
from detlab.detection import source_contract, validate_supported_rule
from detlab.evtx import MAX_EVTX_BYTES, import_sysmon_evtx
from detlab.inputs import MAX_INPUT_BYTES, _json_data, load_rule
from detlab.pack import build_pack
from detlab.pack_rendering import render_pack_html
from detlab.rendering import render_html

ASSETS = Path(__file__).parent / 'templates'
MAX_REQUEST_BYTES = 104 * 1024 * 1024


def catalog(project: Path) -> dict:
    rules = {}
    for path in sorted((project / 'rules').glob('*.yml')):
        if path.stem == 'powershell_encoded' or 'practice' in path.stem:
            continue
        rule = load_rule(path)
        validate_supported_rule(rule)
        contract = source_contract(rule)
        rules[path.stem] = {'key': path.stem, 'title': rule['title'], 'id': rule['id'],
                            'event_id': contract['EventID'], 'path': path}
    if not rules:
        raise ValueError('Open the project folder containing rules/ before starting the web workspace.')
    return rules


def evaluate_upload(project: Path, rules: dict, payload: dict) -> tuple[dict, dict | None]:
    keys = payload.get('rules')
    if (not isinstance(keys, list) or not 1 <= len(keys) <= 64
            or any(not isinstance(key, str) or key not in rules for key in keys)
            or len(set(keys)) != len(keys)):
        raise ValueError('Choose one or more distinct rules from the rule list.')
    kind = payload.get('format')
    if kind not in ('jsonl', 'evtx'):
        raise ValueError('Supported log files are .jsonl and .evtx.')
    encoded = payload.get('data')
    if not isinstance(encoded, str):
        raise ValueError('Choose a log file first.')
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error) as error:
        raise ValueError('The uploaded file could not be decoded. Choose it again.') from error
    limit = MAX_EVTX_BYTES if kind == 'evtx' else MAX_INPUT_BYTES
    if len(raw) > limit:
        raise ValueError(f'The {kind.upper()} file exceeds {limit // (1024 * 1024)} MiB.')
    labels = payload.get('labels', '')
    if not isinstance(labels, str) or len(labels.encode('utf-8')) > MAX_INPUT_BYTES:
        raise ValueError('Labels must be a UTF-8 JSON file of at most 10 MiB.')
    with tempfile.TemporaryDirectory(prefix='detlab-web-') as directory:
        folder = Path(directory)
        events = folder / 'events.jsonl'
        import_summary = None
        if kind == 'evtx':
            event_id = payload.get('event_id', 1)
            if type(event_id) is not int or event_id not in (1, 10):
                raise ValueError('Choose Sysmon Event 1 or 10 for EVTX import.')
            archive = folder / 'archive.evtx'
            archive.write_bytes(raw)
            import_summary = import_sysmon_evtx(archive, events, event_id=event_id)
        else:
            events.write_bytes(raw)
        label_path = None
        if labels.strip():
            label_data = _json_data(labels)
            # Accept the existing single-rule label contract when one rule is selected.
            if isinstance(label_data, dict) and label_data and all(
                    isinstance(value, dict) and 'expected_positive' in value for value in label_data.values()):
                if len(keys) != 1:
                    raise ValueError('Single-rule labels require exactly one selected rule. Use pack labels for multiple rules.')
                label_data = {rules[keys[0]]['id']: label_data}
            label_path = folder / 'labels.json'
            label_path.write_text(json.dumps(label_data), encoding='utf-8')
        report = build_pack([rules[key]['path'] for key in keys], events, label_path)
    return report, import_summary


class WorkspaceServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, project: Path, port: int):
        self.project = project.resolve()
        self.rules = catalog(self.project)
        self.token = secrets.token_urlsafe(32)
        self.processing = threading.Lock()
        self.latest = None
        super().__init__(('127.0.0.1', port), WorkspaceHandler)


class WorkspaceHandler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(90)

    def log_message(self, *_):
        # Uploaded evidence and filenames stay out of request logs.
        pass

    def reply(self, status, content, mime='application/json; charset=utf-8', download=False):
        if not isinstance(content, (str, bytes)):
            content = json.dumps(content, ensure_ascii=False, allow_nan=False)
        raw = content.encode('utf-8') if isinstance(content, str) else content
        self.send_response(status)
        self.send_header('Content-Type', mime)
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Frame-Options', 'SAMEORIGIN')
        if download:
            self.send_header('Content-Disposition', 'attachment; filename="report.json"')
        self.end_headers()
        self.wfile.write(raw)

    def allowed(self, mutation=False):
        host = f'127.0.0.1:{self.server.server_port}'
        origin = self.headers.get('Origin')
        if (self.headers.get('Host') != host
                or (origin is not None and origin != f'http://{host}')
                or (mutation and not secrets.compare_digest(self.headers.get('X-Detlab-Token', ''), self.server.token))):
            self.reply(403, {'error': 'Open this workspace at its local 127.0.0.1 address and retry.'})
            return False
        return True

    def do_GET(self):
        if not self.allowed():
            return
        path = urlsplit(self.path).path
        if path == '/':
            html = (ASSETS / 'workspace.html').read_text(encoding='utf-8')
            self.reply(200, html.replace('__TOKEN__', self.server.token).replace('__VERSION__', __version__), 'text/html; charset=utf-8')
        elif path in ('/workspace.css', '/workspace.js'):
            mime = 'text/css' if path.endswith('.css') else 'text/javascript'
            self.reply(200, (ASSETS / path[1:]).read_bytes(), mime + '; charset=utf-8')
        elif path == '/api/config':
            self.reply(200, {'rules': [{k: v for k, v in rule.items() if k != 'path'} for rule in self.server.rules.values()],
                             'evtx_supported': os.name == 'nt', 'version': __version__})
        elif path.startswith('/report/'):
            latest = self.server.latest
            if latest is None or not path.startswith(f'/report/{latest[0]}/'):
                self.reply(404, {'error': 'This report has expired. Run the evaluation again.'})
                return
            report = latest[1]
            tail = path.removeprefix(f'/report/{latest[0]}/')
            if tail == 'report.json':
                self.reply(200, report, download=True)
            elif tail == 'report.html':
                self.reply(200, render_pack_html(report), 'text/html; charset=utf-8')
            elif tail.startswith('rule-') and tail.endswith('.html') and tail[5:-5].isdigit():
                index = int(tail[5:-5])
                if index < len(report['rules']):
                    self.reply(200, render_html(report['rules'][index]['report']), 'text/html; charset=utf-8')
                else:
                    self.reply(404, {'error': 'Rule report not found.'})
            else:
                self.reply(404, {'error': 'Report not found.'})
        else:
            self.reply(404, {'error': 'Page not found.'})

    def do_POST(self):
        if not self.allowed(mutation=True):
            return
        path = urlsplit(self.path).path
        if path not in ('/api/evaluate', '/api/demo'):
            self.reply(404, {'error': 'Endpoint not found.'})
            return
        if not self.server.processing.acquire(blocking=False):
            self.reply(409, {'error': 'An evaluation is already running. Wait for it to finish.'})
            return
        try:
            length_text = self.headers.get('Content-Length', '')
            if not length_text.isascii() or not length_text.isdecimal() or self.headers.get('Transfer-Encoding'):
                raise ValueError('A valid upload size is required.')
            length = int(length_text)
            if not 0 < length <= MAX_REQUEST_BYTES:
                self.reply(413, {'error': 'Upload too large. JSONL and labels allow 10 MiB each, EVTX allows 64 MiB.'})
                return
            if self.headers.get_content_type() != 'application/json':
                raise ValueError('Expected a JSON upload request.')
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError('Upload interrupted. Choose the file again.')
            payload = _json_data(raw.decode('utf-8'))
            if not isinstance(payload, dict):
                raise ValueError('Upload request must be an object.')
            if path == '/api/demo':
                report = build_pack([self.server.rules[key]['path'] for key in ('powershell_encoded_v2', 'lsass_access')],
                                    self.server.project / 'samples/multi/events.jsonl',
                                    self.server.project / 'samples/multi/labels.json')
                import_summary = None
            else:
                report, import_summary = evaluate_upload(self.server.project, self.server.rules, payload)
            report_id = secrets.token_hex(16)
            prefix = f'/report/{report_id}'
            for index, entry in enumerate(report['rules']):
                entry['report_href'] = f'{prefix}/rule-{index}.html'
            self.server.latest = (report_id, report)
            self.reply(200, {'report': report, 'import_summary': import_summary,
                             'downloads': {'html': f'{prefix}/report.html', 'json': f'{prefix}/report.json'}})
        except (ValueError, UnicodeError) as error:
            self.reply(400, {'error': str(error)})
        except OSError:
            self.reply(500, {'error': 'The local reader could not complete this file. Check file permissions and retry.'})
        finally:
            self.server.processing.release()


def create_server(project: Path, port: int = 8765) -> WorkspaceServer:
    return WorkspaceServer(project, port)


def serve(project: Path, port: int, open_browser: bool = True) -> None:
    import webbrowser

    with create_server(project, port) as server:
        address = f'http://127.0.0.1:{server.server_port}'
        print(f'Detection Readiness Lab workspace: {address}', flush=True)
        print('Press Ctrl+C to stop. Download reports before closing this workspace.', flush=True)
        if open_browser:
            webbrowser.open(address)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
