"""Lossless opt-in context projection; original evidence remains authoritative."""
import copy
from decimal import Decimal
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

subprocess_timeout = runpy.run_path(str(Path(__file__).with_name("subprocess_timeout.py")))["subprocess_timeout"]

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'skills/auto-re/scripts/compact_result.py'
spec = importlib.util.spec_from_file_location('compact_result', SCRIPT)
compact = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compact)


class CompactResultTests(unittest.TestCase):
    def result(self):
        fixture = json.loads((ROOT/'tests/fixtures/result_contract_0_1_10.json').read_bytes())
        full = copy.deepcopy(next(c['result'] for c in fixture['cases'] if c['command']=='report' and 'derived_from' not in c))
        full['functions'] = full['functions'] * 32
        full['summary']['function_count'] = len(full['functions'])
        return full

    def source(self, full):
        raw = compact.encoded(full)
        return {'path': 'full.json', 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

    def test_material_view_is_lossless_and_c1_rejects_it(self):
        full = self.result(); original = copy.deepcopy(full)
        view = compact.project(full, self.source(full))
        self.assertEqual(view['kind'], 'auto_re_compact_ai_view')
        self.assertEqual(view['compact_version'], 1)
        self.assertEqual(compact.expand_view(view), full)
        self.assertEqual(full, original)
        self.assertEqual(view['summary'], full['summary'])
        self.assertEqual(view['next_actions'], full['next_actions'])
        self.assertLessEqual(len(compact.encoded(view)), len(compact.encoded(full)) * .9)
        self.assertGreaterEqual(len(compact.encoded(full))-len(compact.encoded(view)), 1024)
        with self.assertRaisesRegex(compact.reader.runner.ActionError, '^unsupported_result_kind'):
            compact.reader.runner.validate_result_contract(view)

    def test_small_and_large_string_fallback_keep_every_field(self):
        full = self.result(); full['functions'] = full['functions'][:1]
        for text in ('small', 'é'*100000):
            full['functions'][0]['pseudo'] = text
            self.assertEqual(compact.project(full, self.source(full)), full)

    def test_summary_only_report_cli_preserves_null_functions(self):
        full = self.result()
        full.update(sections=['summary'], functions=None, binary=None,
                    inspections=None, flow=None, recovered_types=None)
        full['next_actions'] = []
        for kind in (None, 'report_ai'):
            candidate = copy.deepcopy(full)
            candidate.pop('kind', None)
            if kind is not None:
                candidate['kind'] = kind
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                raw = compact.encoded(candidate)
                result = self.run_cli(raw, directory)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, raw)
                self.assertIsNone(json.loads(result.stdout)['functions'])

    def test_nullable_report_does_not_weaken_root_admission(self):
        full = self.result()
        for changed in ({'functions': 0}, {'profile': 'full'},
                        {'kind': 'decompile_ai', 'functions': None}, {'kind': 'unknown'}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                candidate = {**full, **changed}
                compact.project(candidate, self.source(candidate))

    def test_nested_hint_uncertainty_and_unknown_pass_status_survive(self):
        full = self.result()
        states = [{'field': 'source_semantics', 'state': 'unresolved', 'unresolved_reason': 'hint_not_source_ast'}]*8
        for i, function in enumerate(full['functions']):
            function = copy.deepcopy(function); function['address'] += i
            function['variable_hints'] = {'abi': 'x86_64_win64', 'hints': [
                {'name': 'slot_'+str(i), 'source_addresses': [i], 'field_states': states}]}
            function['hlil_passes'].append({'name': 'future', 'status': 'future', 'note': 'unknown'})
            full['functions'][i] = function
        view = compact.project(full, self.source(full))
        self.assertEqual(compact.expand_view(view), full)
        pointer = compact.support_pointer(view, '/functions/1/variable_hints/hints/0/field_states/0/state')
        self.assertEqual(compact.reader.select_value(view, compact.reader.pointer_tokens(pointer))[0], 'unresolved')

    def test_reserved_fields_and_refs_fail_closed(self):
        full = self.result()
        for field in ('catalog', 'full_view', 'compact_version'):
            with self.assertRaisesRegex(ValueError, 'compact_field_collision'):
                compact.project({**full, field: []}, self.source(full))
        full['functions'][0]['semantic_summary'] = {'$agent_ref': 0}
        with self.assertRaisesRegex(ValueError, 'reserved_reference'):
            compact.project(full, self.source(full))

    def test_real_outputs_complete_round_trip(self):
        fixture = json.loads(gzip.decompress((ROOT/'tests/fixtures/compact_ai_v1.json.gz').read_bytes()))
        self.assertEqual(fixture['kind'], 'auto_re_compact_ai_fixtures')
        for case in fixture['cases']:
            with self.subTest(case=case['id']):
                full = case['result']
                self.assertEqual(hashlib.sha256(compact.encoded(full)).hexdigest(), case['normalized_sha256'])
                compact.reader.runner.validate_result_contract(full)
                exact = json.loads(compact.encoded(full), parse_float=compact.ExactFloat)
                view = compact.project(exact, self.source(full))
                self.assertEqual(view['kind'], compact.KIND)
                self.assertEqual(compact.expand_view(view), full)
                with self.assertRaisesRegex(compact.reader.runner.ActionError, '^unsupported_result_kind'):
                    compact.reader.runner.validate_result_contract(view)

    def test_versions_and_profiles_fail_closed(self):
        full = self.result()
        for changed in ({'schema_version': '0.2.0'}, {'profile': 'full'}, {'kind': 'future'}):
            with self.assertRaises(ValueError): compact.project({**full, **changed}, self.source(full))
        view = compact.project(full, self.source(full)); view['compact_version'] = 2
        with self.assertRaisesRegex(ValueError, 'unsupported_compact_version'): compact.expand_view(view)

    def run_cli(self, raw, directory):
        path = Path(directory)/'full.json'; path.write_bytes(raw)
        result = subprocess.run([sys.executable, '-B', str(SCRIPT), str(path),
                                 '--expected-sha256', hashlib.sha256(raw).hexdigest()],
                                capture_output=True, timeout=subprocess_timeout())
        self.assertEqual(path.read_bytes(), raw)
        return result

    def test_cli_exact_numbers_compact_and_fallback(self):
        numerals = ['9007199254740993.0', '1.0000000000000001', '1e-400', '-0.0', '1e300']
        for mode in ('compact', 'fallback'):
            full = self.result()
            if mode == 'fallback': full['functions'] = full['functions'][:1]
            full['exact_numbers'] = ['NUMERAL_'+str(i) for i in range(len(numerals))]
            for function in full['functions']:
                function['semantic_summary']['exact_numbers'] = full['exact_numbers']
            raw = compact.encoded(full)
            for i, numeral in enumerate(numerals):
                raw = raw.replace(('"NUMERAL_'+str(i)+'"').encode(), numeral.encode())
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                result = self.run_cli(raw, directory)
                self.assertEqual(result.returncode, 0, result.stderr)
                # Decimal parsing is independent of the helper's parser and encoder.
                original = json.loads(raw, parse_float=Decimal)
                view = json.loads(result.stdout, parse_float=Decimal)
                restored = compact.expand_view(view) if mode == 'compact' else view
                self.assertEqual(restored, original)
                self.assertEqual([v.as_tuple() for v in restored['exact_numbers']],
                                 [v.as_tuple() for v in original['exact_numbers']])
                for numeral in numerals: self.assertIn(numeral.encode(), result.stdout)
                output = Path(directory)/'view.json'; output.write_bytes(result.stdout)
                compact.reader.read_source(output, None)
                # The recommended follow-up read must not round the retained numerals.
                pointer = '/catalog' if mode == 'compact' else '/exact_numbers'
                read = subprocess.run([sys.executable, '-B', str(compact.reader.__file__), str(output),
                                       '--pointer', pointer], capture_output=True,
                                      timeout=subprocess_timeout())
                self.assertEqual(read.returncode, 0, read.stderr)
                for numeral in numerals: self.assertIn(numeral.encode(), read.stdout)

    def test_cli_integer_negative_zero_survives_compact_and_fallback(self):
        for mode in ('compact', 'fallback'):
            full = self.result()
            if mode == 'fallback':
                full['functions'] = full['functions'][:1]
            full['protection_playbook_count'] = 'NEGATIVE_ZERO'
            full['integer_evidence'] = ['NEGATIVE_ZERO', 0, -1]
            for function in full['functions']:
                function['semantic_summary']['integer_evidence'] = full['integer_evidence']
            raw = compact.encoded(full).replace(b'"NEGATIVE_ZERO"', b'-0')
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                result = self.run_cli(raw, directory)
                self.assertEqual(result.returncode, 0, result.stderr)
                view = json.loads(result.stdout, parse_int=compact.reader._bounded_int,
                                  parse_float=compact.ExactFloat)
                self.assertEqual(view.get('kind') == compact.KIND, mode == 'compact')
                restored = compact.expand_view(view) if mode == 'compact' else view
                encoded = compact.encoded(restored)
                self.assertIn(b'"protection_playbook_count":-0', encoded)
                self.assertIn(b'"integer_evidence":[-0,0,-1]', encoded)
                oracle = json.loads(encoded, parse_int=Decimal)
                self.assertEqual(oracle['protection_playbook_count'].as_tuple(), Decimal('-0').as_tuple())
        for invalid in (True, '-0'):
            full = self.result()
            full['protection_playbook_count'] = invalid
            with self.assertRaises(ValueError):
                compact.project(full, self.source(full))

    def test_cli_float_overflow_fails_closed(self):
        full = self.result(); full['number'] = 'OVERFLOW'
        for numeral in ('1e400', '-1e400', '1e999999999999999999999'):
            with self.subTest(numeral=numeral), tempfile.TemporaryDirectory() as directory:
                result = self.run_cli(compact.encoded(full).replace(b'"OVERFLOW"', numeral.encode()), directory)
                self.assertEqual(result.returncode, 1)
                self.assertFalse(result.stdout)
                self.assertEqual(json.loads(result.stderr)['error'], 'invalid_json_or_structure')

    def test_cli_reference_depth_boundaries(self):
        policy = compact.reader.runner.ACTION_RESULT_POLICY
        for depth in (policy.max_depth-1, policy.max_depth, policy.max_depth+1):
            full = self.result()
            for i, function in enumerate(full['functions']):
                function = copy.deepcopy(function)
                # Root/functions/function have depths 1/2/3; repeated scalar at depth N.
                nested = {'field_states': 'repeated uncertainty '*80}
                for _ in range(depth-5): nested = {'nested': nested}
                function['deep_evidence'] = nested
                full['functions'][i] = function
            with self.subTest(depth=depth), tempfile.TemporaryDirectory() as directory:
                result = self.run_cli(compact.encoded(full), directory)
                if depth > policy.max_depth:
                    self.assertEqual(result.returncode, 1)
                    self.assertFalse(result.stdout)
                    continue
                self.assertEqual(result.returncode, 0, result.stderr)
                view = json.loads(result.stdout)
                output = Path(directory)/'view.json'; output.write_bytes(result.stdout)
                compact.reader.runner._validate_json_shape(view, policy)
                compact.reader.read_source(output, None)
                if depth == policy.max_depth:
                    self.assertEqual(view, full)
                else:
                    self.assertEqual(view['kind'], compact.KIND)
                    read = subprocess.run([sys.executable, '-B', str(SCRIPT.with_name('read_result.py')),
                                           str(output), '--pointer', '/catalog/0'],
                                          capture_output=True, timeout=subprocess_timeout())
                    self.assertEqual(read.returncode, 0, read.stderr)
                    self.assertEqual(compact.expand_view(view), full)

    def test_cli_hash_binding_and_read_only_input(self):
        full = self.result()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'full.json'; raw=compact.encoded(full); path.write_bytes(raw)
            argv=[sys.executable, '-B', str(SCRIPT), str(path), '--expected-sha256', hashlib.sha256(raw).hexdigest()]
            result=subprocess.run(argv, capture_output=True, timeout=subprocess_timeout())
            self.assertEqual(result.returncode, 0, result.stderr)
            view=json.loads(result.stdout)
            self.assertEqual(view['full_view']['sha256'], hashlib.sha256(raw).hexdigest())
            self.assertEqual(compact.expand_view(view), full)
            self.assertEqual(path.read_bytes(),raw)
            wrong=subprocess.run([*argv[:-1], '0'*64], capture_output=True, timeout=subprocess_timeout())
            self.assertEqual(wrong.returncode, 1)
            self.assertEqual(json.loads(wrong.stderr)['error'], 'source_changed')
            self.assertFalse(wrong.stdout)

    @unittest.skipUnless(os.name == 'posix', 'POSIX symlink fixture')
    def test_reader_follows_only_trusted_system_alias_ancestors(self):
        raw = compact.encoded(self.result())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root/'real').mkdir(); (root/'alias').symlink_to('real', target_is_directory=True)
            (root/'real/full.json').write_bytes(raw); (root/'real/link.json').symlink_to(root/'real/full.json')
            def read(name, trusted):
                with patch.object(compact.reader, 'is_system_alias', side_effect=lambda link, *_: trusted(Path(link))):
                    return compact.reader.read_source(root/'alias'/name, None)
            self.assertEqual(read('full.json', lambda link: link == root/'alias')[1]['path'], str(root/'real/full.json'))
            for name, trusted in (('full.json', lambda link: False), ('link.json', lambda link: True)):
                with self.subTest(name=name), self.assertRaises(compact.reader.ViewError) as caught:
                    read(name, trusted)
                self.assertEqual(caught.exception.args[0], 'source_unavailable')

    def test_summary_only_reports_with_nullable_functions_use_full_fallback(self):
        for kind in (None, 'report_ai'):
            full = self.result()
            full['sections'] = ['summary']
            for field in ('binary', 'inspections', 'flow', 'recovered_types', 'functions'):
                full[field] = None
            if kind is not None:
                full['kind'] = kind
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                raw = compact.encoded(full)
                result = self.run_cli(raw, directory)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, raw)
                self.assertNotIn('compact_version', json.loads(result.stdout))

    def test_nullable_functions_do_not_admit_other_roots(self):
        fixture = json.loads((ROOT/'tests/fixtures/result_contract_0_1_10.json').read_bytes())
        full = copy.deepcopy(next(c['result'] for c in fixture['cases']
                                  if c['command'] == 'decompile' and 'derived_from' not in c))
        full['functions'] = None
        with self.assertRaisesRegex(ValueError, 'invalid_result_fields'):
            compact.project(full, self.source(full))


if __name__ == '__main__': unittest.main()
