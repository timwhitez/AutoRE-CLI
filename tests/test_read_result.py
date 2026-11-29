"""Read-only views preserve exact JSON evidence and bounded, hash-bound pages."""
from decimal import Decimal
import hashlib
import importlib.util
import json
import os
import stat
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

READER_SPEC = importlib.util.spec_from_file_location(
    'read_result_in_process', Path(__file__).resolve().parents[1] / 'skills/auto-re/scripts/read_result.py')
reader = importlib.util.module_from_spec(READER_SPEC)
READER_SPEC.loader.exec_module(reader)
subprocess_timeout = runpy.run_path(str(Path(__file__).with_name("subprocess_timeout.py")))["subprocess_timeout"]

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'skills/auto-re/scripts/read_result.py'


class ReadResultTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix='autore-read-result-')
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve()  # '..' cases need a canonical root (macOS /var alias)
        self.path = self.root / 'analysis.json'

    def write(self, value):
        data = json.dumps(value, ensure_ascii=False).encode('utf-8')
        self.path.write_bytes(data)
        return hashlib.sha256(data).hexdigest()

    def run_helper(self, pointer='', *args, ok=True):
        before = sorted(str(p.relative_to(self.root)) for p in self.root.rglob('*'))
        original = self.path.read_bytes() if self.path.exists() and stat.S_ISREG(self.path.lstat().st_mode) else None
        p = subprocess.run([sys.executable, '-B', str(SCRIPT), str(self.path), '--pointer', pointer, *args],
                           capture_output=True, cwd=self.root, timeout=subprocess_timeout(5))
        self.assertEqual(p.returncode, 0 if ok else 1, p.stderr.decode(errors='replace'))
        self.assertFalse(p.stderr if ok else p.stdout)
        stream = p.stdout if ok else p.stderr
        self.assertLessEqual(len(stream), 16 * 1024)
        result = json.loads(stream)
        self.assertEqual(result['ok'], ok)
        if not ok:
            self.assertNotIn('data', result)
        self.assertEqual(before, sorted(str(p.relative_to(self.root)) for p in self.root.rglob('*')))
        if original is not None:
            self.assertEqual(self.path.read_bytes(), original)
        return result

    def test_pointer_exact_values(self):
        self.write({'': None, 'a/b': {'~1': [1, 2]}, '中文': {'01': {}}, 'empty': []})
        for pointer, value in [('/', None), ('/a~1b/~01/0', 1), ('/中文/01', {}), ('/empty', [])]:
            with self.subTest(pointer=pointer):
                self.assertEqual(self.run_helper(pointer)['data'], value)
        for pointer in ['/missing', '/empty/01', '/empty/-', '/a~2b', '#/empty', '/empty/٠']:
            with self.subTest(pointer=pointer):
                self.run_helper(pointer, ok=False)

    def test_scalar_usage_and_bounds(self):
        digest = self.write({'n': None, 'items': [1, 2]})
        for pointer, args in [('/n', ['--limit', '2']), ('/n', ['--offset', '1', '--expected-sha256', digest]),
                              ('/items', ['--offset', '3', '--expected-sha256', digest]),
                              ('/items', ['--offset', '1']), ('', ['--offset', '-1']), ('', ['--limit', '257'])]:
            with self.subTest(pointer=pointer, args=args):
                self.run_helper(pointer, *args, ok=False)
        terminal = self.run_helper('/items', '--offset', '2', '--expected-sha256', digest)
        self.assertEqual(terminal['data'], [])
        self.assertFalse(terminal['selection']['has_more'])
        self.assertNotIn('next_offset', terminal['selection'])

    def test_pages_follow_actual_next_offset_without_gaps(self):
        items = [{'i': i, 'text': '证据' * 300} for i in range(40)]
        digest = self.write({'items': items, 'unrelated': 'x' * 100000})
        first = self.run_helper('/items', '--limit', '32')
        self.assertLess(first['selection']['returned_items'], 32)
        collected = first['data'][:]
        page = first
        while page['selection']['has_more']:
            offset = page['selection']['next_offset']
            self.assertEqual(offset, len(collected))
            page = self.run_helper('/items', '--offset', str(offset), '--expected-sha256', digest)
            collected.extend(page['data'])
        self.assertEqual(collected, items)
        self.assertEqual(page['analysis_completeness'], 'not_evaluated')
        self.assertNotIn('analysis_complete', page)

    def test_changed_source_same_size_rejects_continuation(self):
        digest = self.write({'items': [1, 2]})
        self.write({'items': [1, 3]})
        result = self.run_helper('/items', '--offset', '1', '--expected-sha256', digest, ok=False)
        self.assertEqual(result['error'], 'source_changed')
        self.run_helper('/items', '--expected-sha256', 'A' * 64, ok=False)

    def test_boundaries_capture_ancestors_and_summary_only(self):
        document = {'schema_version': '0.1.0', 'kind': 'unknown_wrapper', 'warnings': ['root'],
                    'summary': {'completion': {'truncated': True}, 'unrelated': 7},
                    'function': {'status': 'unresolved', 'budget': {'limit': 1},
                                 'items': [{'next_actions': [{'argv': ['never-run']}] }]},
                    'other': {'warnings': ['unrelated']}}
        self.write(document)
        result = self.run_helper('/function/items')
        self.assertEqual(result['kind'], 'auto_re_artifact_view')
        self.assertNotIn('schema_version', result)
        self.assertEqual(result['source']['schema_version'], '0.1.0')
        boundaries = {row['pointer']: row['value'] for row in result['source_boundaries']}
        self.assertEqual(boundaries, {'/warnings': ['root'], '/summary/completion': {'truncated': True},
                                      '/function/status': 'unresolved', '/function/budget': {'limit': 1}})
        self.assertTrue(result['boundary_capture_complete'])
        self.assertNotIn('next_actions', result)
        self.assertEqual(result['data'], document['function']['items'])

    def test_envelope_and_large_first_value_fail_without_skipping(self):
        for value, expected in [({'items': ['中' * 6000, 1]}, 'value_too_large'),
                                ({'items': [], 'warnings': ['中' * 6000]}, 'boundary_too_large'),
                                ({'items': 'x' * 20000}, 'value_too_large')]:
            self.write(value)
            result = self.run_helper('/items', ok=False)
            self.assertEqual(result['error'], expected)
            self.assertNotIn('next_offset', result)

    def terminal_budget_fixture(self, items, extra=0):
        source = {'path': '/retained.json', 'sha256': 'a' * 64, 'bytes': 0}
        document = {'warnings': [''], 'items': items}
        small = reader.build_view(document, source, '/items', ['items'], 0, reader.DEFAULT_LIMIT)
        document['warnings'][0] = 'x' * (reader.MAX_OUTPUT_BYTES - len(small) + extra)
        return document, source

    def test_single_terminal_item_uses_actual_envelope_budget(self):
        document, source = self.terminal_budget_fixture([0])
        encoded = reader.build_view(document, source, '/items', ['items'], 0, reader.DEFAULT_LIMIT)
        self.assertEqual(len(encoded), reader.MAX_OUTPUT_BYTES)
        page = json.loads(encoded)
        self.assertEqual(page['data'], [0])
        self.assertFalse(page['selection']['has_more'])
        self.assertNotIn('next_offset', page['selection'])

    def test_complete_terminal_page_can_fit_when_nonterminal_prefix_does_not(self):
        document, source = self.terminal_budget_fixture([0, 1], extra=-2)
        encoded = reader.build_view(document, source, '/items', ['items'], 0, reader.DEFAULT_LIMIT)
        self.assertEqual(json.loads(encoded)['data'], [0, 1])
        self.assertEqual(len(encoded), reader.MAX_OUTPUT_BYTES - 2)
        prefix = json.loads(encoded)
        prefix['data'] = [0]
        prefix['selection'].update(returned_items=1, has_more=True, next_offset=1)
        self.assertGreater(len(reader._encoded(prefix)), reader.MAX_OUTPUT_BYTES)
        # The full terminal suffix is ineligible when the caller requested one item.
        with self.assertRaises(reader.ViewError):
            reader.build_view(document, source, '/items', ['items'], 0, 1)

    def test_array_budget_rejects_one_byte_over_and_large_final_item(self):
        document, source = self.terminal_budget_fixture([0], extra=1)
        with self.assertRaises(reader.ViewError):
            reader.build_view(document, source, '/items', ['items'], 0, reader.DEFAULT_LIMIT)
        document = {'items': [0, 'x' * reader.MAX_OUTPUT_BYTES]}
        page = json.loads(reader.build_view(document, source, '/items', ['items'], 0, reader.DEFAULT_LIMIT))
        self.assertEqual(page['data'], [0])
        self.assertEqual(page['selection']['next_offset'], 1)

    def test_malformed_json_is_bounded_domain_error(self):
        for data in [b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}', b'{"a":1e999}',
                     b'{"a":"\\ud800"}', b'{"\\udfff":1}', b'{"a":' + b'9' * 5000 + b'}',
                     b'{"a":' + b'[' * 80 + b'0' + b']' * 80 + b'}', b'[]', b'\xff', b'{']:
            with self.subTest(data=data[:30]):
                self.path.write_bytes(data)
                self.run_helper('', ok=False)

    def test_missing_verified_copy_never_uses_source_path(self):
        self.write({'source_path': str(self.root / 'another.json')})
        self.path.unlink()
        self.run_helper('', ok=False)
        self.assertFalse((self.root / 'another.json').exists())

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlink fixture')
    def test_link_and_special_file_rejected(self):
        source = self.root / 'real.json'
        source.write_text('{}')
        self.path.symlink_to(source)
        self.run_helper('', ok=False)
        self.path.unlink()
        os.mkfifo(self.path)
        self.run_helper('', ok=False)

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlink fixture')
    def test_link_before_dotdot_is_not_normalized_to_another_source(self):
        self.write({'source': 'A'})
        (self.root / 'real/deep').mkdir(parents=True)
        (self.root / 'real/analysis.json').write_text('{"source":"B"}')
        (self.root / 'link').symlink_to(self.root / 'real/deep')
        for path, code in [(self.root / 'link/../analysis.json', 1),
                           (self.root / 'real/deep/../analysis.json', 0)]:
            p = subprocess.run([sys.executable, '-B', str(SCRIPT), str(path), '--pointer', '/source'],
                               capture_output=True, timeout=subprocess_timeout(5))
            self.assertEqual(p.returncode, code)
            if not code:
                self.assertEqual(json.loads(p.stdout)['data'], 'B')

    def read_path(self, path, *args):
        return subprocess.run([sys.executable, '-B', str(SCRIPT), str(path), '--pointer', '/source', *args],
                              capture_output=True, timeout=subprocess_timeout(5))

    def read_in_process(self, path, approved=()):
        """read_source with the system-alias predicate injected: only links named in `approved` are aliases."""
        approved = {Path(link) for link in approved}
        with patch.object(reader, 'is_system_alias', side_effect=lambda link, *_: Path(link) in approved):
            try:
                return reader.read_source(path, None)
            except reader.ViewError as error:
                return error.args[0]

    def alias_tree(self):
        (self.root / 'real/inner').mkdir(parents=True)
        (self.root / 'real/analysis.json').write_text('{"source":"B"}')
        (self.root / 'real/inner/analysis.json').write_text('{"source":"C"}')
        (self.root / 'alias').symlink_to('real', target_is_directory=True)  # relative, like macOS /var

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlink fixture')
    def test_system_alias_ancestor_is_followed_to_the_canonical_target(self):
        self.alias_tree()
        document, source = self.read_in_process(self.root / 'alias/analysis.json', [self.root / 'alias'])
        self.assertEqual(document['source'], 'B')
        self.assertEqual(source['path'], str(self.root / 'real/analysis.json'))

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlink fixture')
    def test_user_created_symlinked_ancestors_are_rejected(self):
        self.alias_tree()
        (self.root / 'tree').mkdir()
        (self.root / 'tree/results').symlink_to(self.root / 'real', target_is_directory=True)
        (self.root / 'real/creds.json').write_text('{"source":"private"}')
        for path in (self.root / 'tree/results/creds.json',  # link inside the tree
                     self.root / 'alias/analysis.json'):      # link above the tree
            with self.subTest(path=path):
                self.assertEqual(self.read_in_process(path), 'source_unavailable')

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlink fixture')
    def test_trusted_alias_does_not_hide_a_later_untrusted_link(self):
        self.alias_tree()
        (self.root / 'real/link').symlink_to(self.root / 'real/inner', target_is_directory=True)
        path = self.root / 'alias/link/analysis.json'
        self.assertEqual(self.read_in_process(path, [self.root / 'alias']), 'source_unavailable')
        document, _ = self.read_in_process(path, [self.root / 'alias', self.root / 'real/link'])
        self.assertEqual(document['source'], 'C')  # control: both links trusted

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlink fixture')
    def test_system_alias_ancestor_still_rejects_link_and_special_leaf(self):
        self.alias_tree()
        (self.root / 'real/leaf.json').symlink_to(self.root / 'real/analysis.json')
        os.mkfifo(self.root / 'real/fifo.json')
        for name in ('leaf.json', 'fifo.json', 'missing.json'):
            with self.subTest(name=name):
                self.assertEqual(self.read_in_process(self.root / 'alias' / name, [self.root / 'alias']),
                                 'source_unavailable')

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlink fixture')
    def test_alias_ancestor_change_after_read_is_source_changed(self):
        self.alias_tree()
        real, calls = reader.system_alias_root, []
        def moved(directory):
            calls.append(directory)
            return real(directory) if len(calls) == 1 else self.root / 'elsewhere'
        with patch.object(reader, 'is_system_alias', return_value=True), \
                patch.object(reader, 'system_alias_root', side_effect=moved):
            with self.assertRaises(reader.ViewError) as caught:
                reader.read_source(self.root / 'alias/analysis.json', None)
        self.assertEqual(caught.exception.args[0], 'source_changed')

    def test_system_alias_predicate_needs_root_link_in_root_owned_non_writable_directory(self):
        def meta(mode, uid):
            return os.stat_result((mode, 1, 1, 1, uid, 0, 0, 0, 0, 0))
        link = lambda uid: meta(stat.S_IFLNK | 0o755, uid)
        directory = lambda mode, uid: meta(stat.S_IFDIR | mode, uid)
        cases = [(link(0), directory(0o755, 0), True),
                 (link(0), directory(0o1777, 0), False),   # sticky world-writable /tmp-like parent
                 (link(0), directory(0o775, 0), False),
                 (link(0), directory(0o755, 501), False),  # user-owned parent
                 (link(501), directory(0o755, 0), False),  # user-created link
                 (meta(stat.S_IFREG | 0o644, 0), directory(0o755, 0), False)]
        for link_meta, parent_meta, expected in cases:
            with self.subTest(link_mode=oct(link_meta.st_mode), link_uid=link_meta.st_uid,
                              parent_mode=oct(parent_meta.st_mode), parent_uid=parent_meta.st_uid):
                self.assertEqual(reader.is_system_alias(Path('/x'), link_meta, parent_meta),
                                 expected and os.name == 'posix')
        # A root-owned link below the top level is not a system alias (a root-run host unpacks such links).
        self.assertFalse(reader.is_system_alias(Path('/tree/x'), link(0), directory(0o755, 0)))

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlink fixture')
    def test_verifier_receipt_paths_are_canonical_and_readable_under_aliased_tmpdir(self):
        real_tmp = self.root / 'real-tmp'
        real_tmp.mkdir()
        (self.root / 'alias-tmp').symlink_to(real_tmp, target_is_directory=True)
        payload = b'{"source":"verified"}'
        (self.root / 'payload.json').write_bytes(payload)
        manifest = self.root / 'manifest.json'
        manifest.write_text(json.dumps({
            'schema_version': '0.1.0', 'owner': 'auto-re-cli', 'kind': 'context_bundle',
            'files': [{'path': 'payload.json', 'ownership': 'command', 'bytes': len(payload),
                       'sha256': hashlib.sha256(payload).hexdigest()}], 'next_actions': []}))
        verifier = SCRIPT.with_name('verify_bundle.py')
        receipt = self.root / 'receipt.json'
        env = dict(os.environ, TMPDIR=str(self.root / 'alias-tmp'))
        done = subprocess.run([sys.executable, '-B', str(verifier), str(manifest), '--receipt', str(receipt)],
                              capture_output=True, env=env, timeout=subprocess_timeout(10))
        self.assertEqual(done.returncode, 0, done.stderr)
        data = json.loads(receipt.read_text())
        self.assertEqual(data['verified_root'], os.path.realpath(data['verified_root']))
        copy = data['files'][0]['path']
        self.assertEqual(copy, os.path.realpath(copy))
        self.assertTrue(copy.startswith(str(real_tmp)))
        p = self.read_path(copy, '--expected-sha256', data['files'][0]['sha256'])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)['data'], 'verified')
        cleaned = subprocess.run([sys.executable, '-B', str(verifier), '--cleanup-receipt', str(receipt)],
                                 capture_output=True, env=env, timeout=subprocess_timeout(10))
        self.assertEqual(cleaned.returncode, 0, cleaned.stderr)
        self.assertFalse(Path(data['verified_root']).exists())

    def test_input_limit_pointer_limit_and_bad_digest_before_open(self):
        self.write({})
        self.run_helper('/' + '中' * 400, ok=False)
        with self.path.open('wb') as handle:
            handle.truncate(64 * 1024 * 1024 + 1)
        p = subprocess.run([sys.executable, '-B', str(SCRIPT), str(self.path), '--pointer', ''], capture_output=True, timeout=subprocess_timeout(5))
        self.assertEqual(json.loads(p.stderr)['error'], 'input_too_large')
        self.path.unlink()
        self.assertEqual(self.run_helper('', '--expected-sha256', 'bad', ok=False)['error'], 'invalid_expected_sha256')

    def test_help_and_syntax_remain_argparse(self):
        for args, code in [(['--help'], 0), ([], 2), ([str(self.path)], 2),
                           ([str(self.path), '--pointer', '', '--output', 'new'], 2)]:
            p = subprocess.run([sys.executable, '-B', str(SCRIPT), *args], capture_output=True, cwd=self.root, timeout=subprocess_timeout(5))
            self.assertEqual(p.returncode, code)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_existing_serializer_fixture_and_continuation_rejection(self):
        document = json.loads((ROOT / 'tests/fixtures/data_xrefs_contract.json').read_text())
        self.write(document)
        result = self.run_helper('/records')
        self.assertEqual(result['data'], document['records'])
        runner_spec = importlib.util.spec_from_file_location('read_view_runner', SCRIPT.with_name('run_next_action.py'))
        runner = importlib.util.module_from_spec(runner_spec)
        runner_spec.loader.exec_module(runner)
        with self.assertRaises(runner.ActionError):
            runner.validate_result_contract(result)

    def test_source_change_during_read_and_handle_closed(self):
        spec = importlib.util.spec_from_file_location('read_view', SCRIPT)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        self.write({'items': [1]})
        original_read = helper.runner._read_bounded_control_bytes
        handles = []
        def mutate(handle, policy):
            handles.append(handle)
            data = original_read(handle, policy)
            self.path.write_bytes(data.replace(b'1', b'2'))
            os.utime(self.path, ns=(1, 1))
            return data
        with patch.object(helper.runner, '_read_bounded_control_bytes', side_effect=mutate):
            with self.assertRaises(helper.ViewError):
                helper.read_source(self.path, None)
        self.assertTrue(handles[0].closed)

    def test_local_modules_ignore_cwd_and_write_no_bytecode(self):
        self.write({'items': []})
        for module in ['verify_bundle', 'run_next_action', 'process_control']:
            (self.root / (module + '.py')).write_text('raise RuntimeError("CWD module injected")')
        self.run_helper('/items')
        self.assertFalse(any(self.root.rglob('*.pyc')))
        self.assertFalse(any(SCRIPT.parent.rglob('*.pyc')))

    def run_raw(self, raw, pointer, *args):
        self.path.write_bytes(raw)
        p = subprocess.run([sys.executable, '-B', str(SCRIPT), str(self.path), '--pointer', pointer,
                            '--expected-sha256', hashlib.sha256(raw).hexdigest(), *args],
                           capture_output=True, cwd=self.root, timeout=subprocess_timeout(5))
        self.assertEqual(self.path.read_bytes(), raw)
        return p

    def test_source_numerals_are_emitted_exactly(self):
        # Fixtures are raw numerals; Decimal is the oracle, never binary64 equality.
        numerals = ['1e-400', '9007199254740993.0', '1.0000000000000001', '-0.0', '0.1',
                    '1.5E+300', '12345678901234567890']
        raw = ('{"status":%s,"scalar":%s,"object":{"n":%s},"items":[%s]}' % (
            numerals[1], numerals[0], numerals[2], ','.join(numerals))).encode()
        for pointer, expected in [('/scalar', numerals[0]), ('/object', '{"n":%s}' % numerals[2]),
                                  ('/items', '[%s]' % ','.join(numerals))]:
            with self.subTest(pointer=pointer):
                p = self.run_raw(raw, pointer)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertIn(('"data":' + expected).encode(), p.stdout)
                view = json.loads(p.stdout, parse_float=Decimal)
                original = json.loads(raw, parse_float=Decimal)
                self.assertEqual(view['data'], original[pointer[1:]])
                self.assertEqual(view['source_boundaries'], [{'pointer': '/status', 'value': Decimal(numerals[1])}])
                self.assertIn(b'"value":9007199254740993.0', p.stdout)
        p = self.run_raw(raw, '/items')
        signed = json.loads(p.stdout, parse_float=Decimal)['data'][3]
        self.assertEqual(signed.as_tuple(), Decimal('-0.0').as_tuple())

    def test_integer_negative_zero_survives_every_view_surface(self):
        raw = b'{"status":-0,"scalar":-0,"object":{"n":-0},"items":[-0,0,-1]}'
        for pointer, expected in [('/scalar', b'-0'), ('/object', b'{"n":-0}'),
                                  ('/items', b'[-0,0,-1]')]:
            with self.subTest(pointer=pointer):
                result = self.run_raw(raw, pointer)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(b'"data":' + expected, result.stdout)
                self.assertIn(b'"value":-0', result.stdout)
                self.assertLessEqual(len(result.stdout), reader.MAX_OUTPUT_BYTES)
        result = self.run_raw(raw, '/items', '--limit', '1')
        page = json.loads(result.stdout)
        self.assertIn(b'"data":[-0]', result.stdout)
        self.assertEqual(page['selection']['next_offset'], 1)
        result = self.run_raw(raw, '/items', '--offset', '1', '--limit', '2')
        self.assertIn(b'"data":[0,-1]', result.stdout)

    def test_exact_numerals_count_toward_page_budget(self):
        numeral = '1.' + '0' * 1000 + '1'
        raw = ('{"items":[%s]}' % ','.join([numeral] * 40)).encode()
        p = self.run_raw(raw, '/items')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertLessEqual(len(p.stdout), 16 * 1024)
        first = json.loads(p.stdout, parse_float=Decimal)
        self.assertTrue(first['selection']['has_more'])
        returned = first['selection']['returned_items']
        self.assertEqual(first['data'], [Decimal(numeral)] * returned)
        p = self.run_raw(raw, '/items', '--offset', str(first['selection']['next_offset']))
        self.assertEqual(p.returncode, 0, p.stderr)
        second = json.loads(p.stdout, parse_float=Decimal)
        self.assertEqual(second['selection']['offset'], returned)
        self.assertEqual(second['data'][0], Decimal(numeral))
        for numeral in ('1e400', '-1e400'):
            with self.subTest(numeral=numeral):
                p = self.run_raw(('{"n":%s}' % numeral).encode(), '/n')
                self.assertEqual(p.returncode, 1)
                self.assertEqual(json.loads(p.stderr)['error'], 'invalid_json_or_structure')

    def test_terminal_array_page_uses_inclusive_complete_envelope_budget(self):
        def encoded(value):
            return json.dumps(value, separators=(',', ':')).encode() + b'\n'

        for delta in (-1, 0, 1):
            with self.subTest(bytes=16 * 1024 + delta):
                self.path.write_bytes(encoded({'items': ['a', 0]}))
                expected = self.run_helper('/items')
                length = 15800
                for _ in range(6):
                    expected['data'][0] = 'a' * length
                    raw = encoded({'items': expected['data']})
                    self.path.write_bytes(raw)
                    expected['source'].update(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
                    length += 16 * 1024 + delta - len(encoded(expected))
                self.assertEqual(len(encoded(expected)), 16 * 1024 + delta)
                result = self.run_helper('/items', ok=delta <= 0)
                if delta <= 0:
                    self.assertEqual(result, expected)
                    self.assertEqual(result['selection']['returned_items'], 2)
                    self.assertFalse(result['selection']['has_more'])
                    self.assertNotIn('next_offset', result['selection'])
                else:
                    self.assertEqual(result['error'], 'value_too_large')

    def test_integer_negative_zero_is_retained_in_scalars_objects_and_boundaries(self):
        raw = b'{"status":-0,"scalar":-0,"object":{"n":-0}}'
        for pointer, expected in (('/scalar', b'-0'), ('/object', b'{"n":-0}')):
            with self.subTest(pointer=pointer):
                result = self.run_raw(raw, pointer)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(b'"data":' + expected, result.stdout)
                self.assertIn(b'"pointer":"/status","value":-0', result.stdout)
