# contracts_test.py|tests/integration/native/contracts_test.py|rev 5.0.0
"""Exercise comparison and pin handling without invoking a generator."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("contracts", Path(__file__).with_name("contracts.py"))
contracts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(contracts)


class ContractComparison(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.folder = self.root / contracts.CLIENT
        self.folder.mkdir(parents=True)
        self.source = self.folder / "daemon.proto"
        self.source.write_bytes(b"input")
        self.initial = contracts.manifest(self.root)
        for filename in contracts.OUTPUTS[contracts.CLIENT]:
            (self.folder / filename).write_bytes(filename.encode())

    def compare(self):
        return contracts.generated_files(contracts.CLIENT, self.root, self.initial)

    def test_complete_review(self):
        inputs = {str(path): value for path, value in self.initial.items()}
        outputs = self.compare()
        pins = {**inputs, **{str(contracts.CLIENT / key): value for key, value in outputs.items()}}
        self.assertEqual(len(pins), 4)
        self.assertFalse(contracts.reviewed_family(contracts.CLIENT, inputs, outputs, pins))
        for path in pins:
            altered = dict(pins)
            altered[path] = "0" * 64
            self.assertEqual(set(contracts.reviewed_family(contracts.CLIENT, inputs, outputs, altered)), {path})

    def test_input_change(self):
        self.source.write_bytes(b"other")
        self.assertRaises(ValueError, self.compare)

    def test_unexpected_file(self):
        (self.root / "extra").touch()
        self.assertRaises(ValueError, self.compare)

    def test_missing_output(self):
        (self.folder / "daemon.pb.go").unlink()
        self.assertRaises(ValueError, self.compare)

    def test_symlink(self):
        (self.root / "link").symlink_to(self.source)
        self.assertRaises(ValueError, self.compare)


if __name__ == "__main__":
    unittest.main()
