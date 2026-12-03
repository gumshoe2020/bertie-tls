import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('verify_fstar', Path(__file__).parents[1] / 'verify-fstar.py')
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class CacheDependencies(unittest.TestCase):
    def test_dependencies_precede_consumers(self):
        deps = '/cache/B.checked: B.fst /cache/A.checked\n/cache/A.checked: A.fst\n'
        self.assertEqual(verify.dependency_levels(deps, Path('/cache')), [['A.fst'], ['B.fst']])

    def test_cycle_or_missing_dependency_fails_closed(self):
        for deps in ('/cache/A.checked: A.fst /cache/A.checked',
                     '/cache/A.checked: A.fst /cache/missing.checked'):
            with self.assertRaises(RuntimeError):
                verify.dependency_levels(deps, Path('/cache'))

    def test_dependency_analysis_failure_blocks_cache(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(verify, 'OUT', Path(directory)):
            with self.assertRaises(RuntimeError):
                verify.warm_cache(lambda args, log: 1, ['fresh'], Path('/cache'))

    def test_warmup_uses_digest_checked_cache_in_dependency_order(self):
        calls = []
        def launch(args, log):
            calls.append(args)
            if '--dep' in args:
                log.write_text('/cache/B.checked: B.fst /cache/A.checked\n/cache/A.checked: A.fst\n')
            return 0
        with tempfile.TemporaryDirectory() as directory, patch.object(verify, 'OUT', Path(directory)), patch.dict(verify.os.environ, {'FSTAR_JOBS': '1'}):
            verify.warm_cache(launch, ['fresh'], Path('/cache'))
        self.assertEqual([args[-1] for args in calls[1:]], ['A.fst', 'B.fst'])
        for args in calls:
            self.assertIn('--cache_checked_modules', args)
            self.assertIn('--cache_dir', args)
            self.assertNotIn('--lax', args)


class StrictSelection(unittest.TestCase):
    def exercise(self, selected):
        import json

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / 'target/ci-logs/fstar'
            for directory in ('proofs/fstar/extraction', 'proofs/fstar/libcrux-models',
                              'proofs/fstar/hacl-specs', 'core', 'rust_primitives', 'hax-lib'):
                (root / directory).mkdir(parents=True)
                (root / directory / 'Model.fst').touch()
            (root / 'Cargo.lock').touch()
            files = [str(p.relative_to(root)) for p in root.rglob('*') if p.is_file()]
            path = root / 'selected' if selected is not None else None
            if path:
                path.write_text(''.join(m + '\n' for m in selected))
            roots = []
            extracts = []
            def run(args, log, cwd):
                if args[0] == 'bash':
                    extracts.append(cwd)
                    for m in verify.MODULES:
                        (cwd / 'proofs/fstar/extraction' / Path(m).name).touch()
                elif '--dep' in args:
                    self.assertEqual(args[-len(verify.MODULES):], verify.MODULES)
                else:
                    roots.append(args[-1])
                log.write_text(args[-1] + '\n')
                return 0
            env = {'HAX_CORE_LIBS': str(root), 'HAX_LIB_PROOFS': str(root / 'hax-lib'),
                   'FSTAR_JOBS': '1'}
            with patch.dict(verify.os.environ, env, clear=True), patch.object(verify, 'ROOT', root), \
                    patch.object(verify, 'OUT', out), patch.object(verify, 'run', run), \
                    patch.object(verify, 'toolchain_identities', return_value={}), \
                    patch.object(verify.subprocess, 'check_output', return_value='\n'.join(files)):
                self.assertEqual(verify.main(modules_file=path), 0)
            wanted = verify.MODULES if path is None else selected
            self.assertEqual(len(extracts), 1)
            self.assertEqual(roots, wanted)
            self.assertEqual((out / 'fstar.log').read_bytes(),
                             b'\n'.join((r + '\n').encode() for r in wanted))
            receipt = json.loads((out / 'fstar.log.evidence.json').read_text())
            self.assertEqual([r['file'] for r in receipt['modules']], wanted)
            self.assertIn('Cargo.lock', receipt['files'])
            self.assertEqual(sorted(p.name for p in out.glob('*.fst.log')),
                             sorted(Path(r).name + '.log' for r in wanted))
            self.assertEqual((out / 'commands.json').exists(), path is not None)
            if path:
                self.assertEqual([r['file'] for r in json.loads((out / 'commands.json').read_text())],
                                 verify.MODULES)

    def test_empty(self):
        self.exercise([])

    def test_subset(self):
        self.exercise(verify.MODULES[3:5])

    def test_default(self):
        self.exercise(None)

    def test_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'roots'
            path.write_text('fresh/Unknown.fst\n')
            with self.assertRaisesRegex(ValueError, 'unknown'):
                verify.main(modules_file=path)
