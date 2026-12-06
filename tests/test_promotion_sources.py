import subprocess
import tempfile
import unittest
import sys
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))
from unittest.mock import patch

from velokit import KitError
from velokit.promote import _verify_release_sources
from velokit.store import ingest_files


def git(repo, *arguments):
    return subprocess.check_output(["git", "-C", str(repo), *arguments], text=True).strip()


class PromotionSourcesTest(unittest.TestCase):
    def test_trial_ingest_and_promotion_require_both_main_histories(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ios = root / "nt01-ios"
            xnu = root / "nt01-xnu"
            for repo in (ios, xnu):
                repo.mkdir()
                git(repo, "init", "-q", "-b", "main")
                git(repo, "config", "user.name", "NT01 test")
                git(repo, "config", "user.email", "test@example.invalid")
                git(repo, "commit", "-q", "--allow-empty", "-m", "main")
                git(repo, "switch", "-qc", "trial")
                git(repo, "commit", "-q", "--allow-empty", "-m", "trial")

            kernel = root / "kernel.macho"
            kernel.write_bytes(b"trial kernel")
            ios_commit = git(ios, "rev-parse", "HEAD")
            xnu_commit = git(xnu, "rev-parse", "HEAD")
            manifest = ingest_files(ios, "kernel", "trial", {"kernel.macho": kernel},
                                    source_commit=ios_commit, xnu_commit=xnu_commit)
            self.assertEqual(manifest["xnu_commit"], xnu_commit)
            current = {"kernel": "manifest:kernel/previous"}
            merged = {"kernel": manifest["ref"]}

            def verify(candidate="refs/heads/main", kernel_manifest=manifest):
                _verify_release_sources(ios, current, merged, {"kernel": kernel_manifest}, candidate)

            with patch("velokit.promote.XNU_REMOTE", str(xnu)):
                with self.assertRaises(KitError) as missing_ios:
                    verify()
                self.assertEqual(missing_ios.exception.details["repository"], "nt01-ios")

                # The candidate can include an exact fast-forward of the iOS lane.
                with self.assertRaises(KitError) as missing_xnu:
                    verify(ios_commit)
                self.assertEqual(missing_xnu.exception.details["repository"], "nt01-xnu")

                without_xnu = {key: value for key, value in manifest.items() if key != "xnu_commit"}
                with self.assertRaises(KitError) as missing_provenance:
                    verify(ios_commit, without_xnu)
                self.assertEqual(missing_provenance.exception.code, "missing_release_source")

                for repo in (ios, xnu):
                    git(repo, "switch", "-q", "main")
                    git(repo, "merge", "-q", "--ff-only", "trial")
                verify()

    def test_unchanged_legacy_layers_need_no_new_provenance(self):
        layers = {"kernel": "manifest:kernel/legacy", "adt": "manifest:adt/legacy"}
        _verify_release_sources(Path("."), layers, layers, {}, "refs/heads/main")
