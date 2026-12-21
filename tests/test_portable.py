import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from detlab import portable


class PortableUpdateTests(unittest.TestCase):
    def test_only_newer_official_assets_with_digest_are_accepted(self):
        asset = {'name': portable.ASSET, 'size': 4, 'digest': 'sha256:' + 'a' * 64,
                 'browser_download_url': f'https://github.com/{portable.REPOSITORY}/releases/download/v9.10.0/{portable.ASSET}'}
        release = {'tag_name': 'v9.10.0', 'draft': False, 'prerelease': False, 'assets': [asset]}
        self.assertEqual(portable.release_asset(release, '9.9.0')[0], '9.10.0')
        self.assertIsNone(portable.release_asset(release, '9.10.0'))
        self.assertIsNone(portable.release_asset({**release, 'prerelease': True}, '9.9.0'))
        for invalid in ({'digest': None}, {'size': portable.MAX_EXE + 1},
                        {'browser_download_url': 'https://example.test/update.exe'}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                portable.release_asset({**release, 'assets': [{**asset, **invalid}]}, '9.9.0')

    def test_corrupt_download_never_executes_or_changes_active_marker(self):
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory)
            marker = cache / 'latest.json'
            marker.write_text('previous', encoding='utf-8')
            with patch('detlab.portable.request', return_value=io.BytesIO(b'wrong')):
                with patch('detlab.portable.subprocess.run') as run:
                    with self.assertRaisesRegex(ValueError, 'SHA-256'):
                        portable.install_update(cache, '9.1.0', 'https://example.test', 5, 'a' * 64)
                    run.assert_not_called()
            self.assertEqual(marker.read_text(), 'previous')
            self.assertEqual(list(cache.iterdir()), [marker])

    def test_verified_update_is_probed_before_install_and_available_offline(self):
        content = b'verified fixture'
        sha = hashlib.sha256(content).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            cache = Path(directory)
            with patch('detlab.portable.request', return_value=io.BytesIO(content)):
                with patch('detlab.portable.subprocess.run') as run:
                    installed = portable.install_update(cache, '9.1.0', 'https://example.test', len(content), sha)
                    self.assertEqual(run.call_args.args[0][1:], ['--self-test', '--expect-version', '9.1.0'])
            self.assertEqual(installed.read_bytes(), content)
            self.assertEqual(json.loads((cache / 'latest.json').read_bytes())['sha256'], sha)
            with patch('detlab.portable.request', side_effect=OSError('Offline')):
                self.assertEqual(portable.update_candidate(cache), installed)
                installed.write_bytes(b'tampered')
                self.assertIsNone(portable.update_candidate(cache))
