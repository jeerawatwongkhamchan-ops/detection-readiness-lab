import subprocess
import tempfile
import unittest
from pathlib import Path

from detlab.launcher import OFFICIAL_REPOSITORY, update_checkout


def git(folder, *args):
    return subprocess.check_output(['git', '-C', str(folder), *args], text=True).strip()


class LauncherTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        folder = temporary.name
        self.upstream = Path(folder) / 'upstream'
        self.checkout = Path(folder) / 'checkout'
        self.upstream.mkdir()
        git(self.upstream, 'init', '-b', 'main')
        git(self.upstream, 'config', 'user.name', 'Test')
        git(self.upstream, 'config', 'user.email', 'test@example.invalid')
        self.publish('version.txt', 'before')
        git(Path(folder), 'clone', str(self.upstream), str(self.checkout))
        git(self.checkout, 'remote', 'set-url', 'origin', OFFICIAL_REPOSITORY)
        git(self.checkout, 'config', f'url.{self.upstream.as_uri()}.insteadOf', OFFICIAL_REPOSITORY)

    def publish(self, name, text):
        (self.upstream / name).write_text(text, encoding='utf-8')
        git(self.upstream, 'add', '--', name)
        git(self.upstream, 'commit', '-m', f'Update {name}')

    def test_updates_clean_main_and_keeps_untracked_files(self):
        note = self.checkout / 'notes.txt'
        note.write_text('local notes', encoding='utf-8')
        self.publish('version.txt', 'after')
        self.assertIn('Updated', update_checkout(self.checkout))
        self.assertEqual((self.checkout / 'version.txt').read_text(), 'after')
        self.assertEqual(note.read_text(), 'local notes')
        self.assertIn('up to date', update_checkout(self.checkout))

    def test_dirty_checkout_is_preserved(self):
        (self.checkout / 'version.txt').write_text('my edits', encoding='utf-8')
        self.publish('version.txt', 'after')
        self.assertIn('local changes', update_checkout(self.checkout))
        self.assertEqual((self.checkout / 'version.txt').read_text(), 'my edits')

    def test_unavailable_remote_keeps_current_checkout(self):
        location = self.upstream.with_name('missing-upstream').as_uri()
        git(self.checkout, 'config', '--unset', f'url.{self.upstream.as_uri()}.insteadOf')
        git(self.checkout, 'config', f'url.{location}.insteadOf', OFFICIAL_REPOSITORY)
        self.assertIn('unavailable', update_checkout(self.checkout))
        self.assertEqual((self.checkout / 'version.txt').read_text(), 'before')

    def test_dependency_change_waits_for_manual_install(self):
        self.publish('requirements.txt', 'example==1.0')
        self.assertIn('dependencies changed', update_checkout(self.checkout))
        self.assertFalse((self.checkout / 'requirements.txt').exists())

    def test_ignored_file_in_update_is_not_overwritten(self):
        self.publish('.gitignore', 'local.txt\n')
        self.assertIn('Updated', update_checkout(self.checkout))
        (self.checkout / 'local.txt').write_text('keep me', encoding='utf-8')
        (self.upstream / 'local.txt').write_text('shipped', encoding='utf-8')
        git(self.upstream, 'add', '-f', 'local.txt')
        git(self.upstream, 'commit', '-m', 'Add local.txt')
        self.assertIn('could not be applied', update_checkout(self.checkout))
        self.assertEqual((self.checkout / 'local.txt').read_text(), 'keep me')
