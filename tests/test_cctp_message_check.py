import copy
import contextlib
import io
import json
import subprocess
import sys
import unittest
from unittest.mock import patch
from pathlib import Path

from cctp_message_check import finality_handler
from cctp_message_check import layout, schema
from cctp_message_check.cli import evaluate, main

ROOT = Path(__file__).resolve().parent.parent
DOMAINS = json.loads((ROOT / 'samples/domains.json').read_text())
BASE = json.loads((ROOT / 'samples/clean.jsonl').read_text())


def mutate(raw, start, size, value):
    data = bytearray.fromhex(raw)
    data[start:start + size] = value.to_bytes(size, 'big')
    return data.hex()


def findings(record):
    return evaluate(schema.record(copy.deepcopy(record)), schema.domains(copy.deepcopy(DOMAINS)))


def messages(record, phase=None, severity=None):
    return [m for p, s, m in findings(record) if (phase is None or p == phase) and (severity is None or s == severity)]


def changed(start, size, value, both=False):
    r = copy.deepcopy(BASE)
    r['attested_hex'] = mutate(r['attested_hex'], start, size, value)
    if both:
        r['emitted_hex'] = mutate(r['emitted_hex'], start, size, value)
    return r


def rejected(r):
    r['stated'] = {'accepted': False, 'minted': 0, 'fee': 0}
    return r


def cli(*args):
    return subprocess.run([sys.executable, '-B', '-m', 'cctp_message_check', *args], cwd=ROOT, capture_output=True, text=True)


class CheckerTests(unittest.TestCase):
    def test_lengths_228_and_376(self):
        r = schema.record(copy.deepcopy(BASE)); f = []
        raw = r['attested_hex']; self.assertEqual(len(raw), 376); self.assertEqual(len(raw[148:]), 228)
        h, b = layout.decode(raw, 'attested', r['context'], f)
        self.assertEqual(list(h.values()), [1, 0, 6, (1).to_bytes(32, 'big'), (1).to_bytes(32, 'big'), (2).to_bytes(32, 'big'), bytes(32), 1000, 1000])
        self.assertEqual(list(b.values()), [1, (3).to_bytes(32, 'big'), (4).to_bytes(32, 'big'), 10500000, (5).to_bytes(32, 'big'), 1260, 1050, 0, b''])
        self.assertEqual(f, [])

    def test_v1_layout_detected(self):
        r = rejected(copy.deepcopy(BASE)); r['emitted_hex'] = r['attested_hex'] = bytes(248).hex()
        self.assertTrue(any('V1-shaped' in m for m in messages(r, 'layout')))
        self.assertEqual(messages(r, 'receive-rules'), [])

    def test_only_four_fields_may_change(self):
        self.assertEqual(findings(BASE), [])
        for offset in (216, 376):
            r = copy.deepcopy(BASE)
            if offset == 376:
                r['emitted_hex'] += '00'; r['attested_hex'] += '01'
            else: r['attested_hex'] = mutate(r['attested_hex'], offset, 1, 1)
            self.assertTrue(messages(r, 'emitted-vs-attested'))

    def test_zero_nonce_never_receivable(self):
        r = rejected(changed(12, 32, 0))
        for phase in ('emitted-vs-attested', 'receive-rules'):
            self.assertTrue(any('nonce' in m for m in messages(r, phase)))

    def test_nonce_replay(self):
        r = rejected(copy.deepcopy(BASE)); r['context']['used_nonces'] = ['0x' + '00' * 31 + '01']
        self.assertTrue(any('used' in m for m in messages(r, 'receive-rules')))
        self.assertEqual(findings(BASE), [])
        r['attested_hex'] = mutate(r['attested_hex'], 12, 32, 10); r['context']['used_nonces'] = ['0x' + '00' * 31 + '0A']
        self.assertTrue(any('used' in m for m in messages(r, 'receive-rules')))
        replay = rejected(copy.deepcopy(BASE))
        replay['id'] = 'replay'
        replay['context']['used_nonces'] = ['0x' + '00' * 31 + '01']
        last = copy.deepcopy(BASE); last['id'] = 'last'
        records = '\n'.join(json.dumps(record) for record in (BASE, replay, last))
        def read(path, **kwargs):
            return json.dumps(DOMAINS) if str(path) == 'domains' else records
        with patch('pathlib.Path.read_text', read), patch.object(sys, 'argv', ['checker', '--domains', 'domains', 'records']), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(), 1)
        self.assertEqual(output.getvalue(), 'replay receive-rules error: nonce is already used\n')

    def test_destination_caller_rules(self):
        r = changed(108, 32, int('ab' * 20, 16), True)
        for sender in ('0x' + 'AB' * 20, '0x' + 'ab' * 20):
            r['context']['msg_sender'] = sender
            self.assertEqual(findings(r), [])
        r['context']['msg_sender'] = '0x' + '02' * 20
        self.assertTrue(any('caller' in m for m in messages(r, 'receive-rules')))
        self.assertEqual(findings(BASE), [])
        # Non-EVM local domain (Solana = 5) supports native 32-byte msg_sender.
        native = int('cd' * 32, 16)
        sol = changed(108, 32, native, True)
        sol['emitted_hex'] = mutate(sol['emitted_hex'], 8, 4, 5)
        sol['attested_hex'] = mutate(sol['attested_hex'], 8, 4, 5)
        sol['context']['local_domain'] = 5
        sol['context']['msg_sender'] = '0x' + 'CD' * 32
        self.assertEqual(findings(sol), [])
        sol['context']['msg_sender'] = '0x' + 'EF' * 32
        self.assertTrue(any('caller' in m for m in messages(sol, 'receive-rules')))
        # EVM local domain rejects 32-byte msg_sender fail-closed when domain data is supplied.
        evm_32 = copy.deepcopy(BASE)
        evm_32['context']['msg_sender'] = '0x' + 'CD' * 32
        with self.assertRaises(ValueError):
            schema.record(evm_32, schema.domains(copy.deepcopy(DOMAINS)))

    def test_attestation_length_and_signer_order(self):
        self.assertEqual(findings(BASE), [])
        for field, value, expected in [('attestation_len', 0, 'attestation length'), ('signature_threshold', 0, 'threshold'), ('signers', [], 'signer count'), ('signers', ['0x'+'02'*20], 'signer is not enabled'), ('enabled_attesters', ['0x'+'00'*20], 'zero')]:
            r = copy.deepcopy(BASE)
            (r if field == 'attestation_len' else r['context'])[field] = value
            self.assertTrue(any(expected in m for m in messages(r, 'receive-rules', 'error')), field)
        for signers in (['0x'+'02'*20, '0x'+'01'*20], ['0x'+'0A'*20, '0x'+'0a'*20]):
            r = rejected(copy.deepcopy(BASE))
            r['attestation_len'] = 130
            r['context'].update(signature_threshold=2, signers=signers, enabled_attesters=signers)
            self.assertEqual(messages(r, 'receive-rules', 'error'), ['signers must be strictly increasing and nonzero'])

    def test_finality_500_floor_and_1000_2000_info(self):
        for n, handler in [(499, None), (500, 'unfinalized'), (1500, 'unfinalized'), (1000, 'unfinalized'), (2000, 'finalized'), (2500, 'finalized')]:
            self.assertEqual(finality_handler(n), handler)
            r = changed(144, 4, n)
            f = findings(r)
            self.assertEqual(any(p == 'token-rules' and s == 'error' for p, s, m in f), n == 499)
            self.assertEqual(any(p == 'token-rules' and s == 'info' and handler in m for p, s, m in f), n in (500, 1500, 2500))

    def test_fee_rules_and_mint_amount(self):
        for fee, ok in [(0, True), (1050, True), (1260, True), (1261, False), (10500000, False)]:
            r = changed(312, 32, fee)
            r['stated'] = {'accepted': ok, 'minted': 10500000-fee if ok else 0, 'fee': fee if ok else 0}
            self.assertEqual(bool(messages(r, severity='error')), not ok)

    def test_expiration_block(self):
        for n, ok in [(0, True), (101, True), (100, False), (99, False)]:
            r = changed(344, 32, n)
            if not ok: rejected(r)
            self.assertEqual(bool(messages(r, 'token-rules', 'error')), not ok)

    def test_min_fee_floor(self):
        for amount, rate, floor in [(1000000, 1000, 100), (1000000, 1, 1), (2, 1000, 1)]:
            for max_fee in (floor, floor-1):
                r = changed(216, 32, amount, True); r['emitted_hex'] = mutate(r['emitted_hex'], 280, 32, max_fee); r['attested_hex'] = mutate(r['attested_hex'], 280, 32, max_fee); r['attested_hex'] = mutate(r['attested_hex'], 312, 32, 0); r['context']['min_fee'] = rate
                r['stated'] = {'accepted': max_fee == floor, 'minted': amount if max_fee == floor else 0, 'fee': 0}
                self.assertEqual(bool(messages(r, severity='error')), max_fee != floor)

    def test_high_bytes_truncation_warning(self):
        for offset in (108, 184):
            for domain in (6, 5):
                r = changed(offset, 32, 2**160 + 42, True)
                r['emitted_hex'] = mutate(r['emitted_hex'], 8, 4, domain); r['attested_hex'] = mutate(r['attested_hex'], 8, 4, domain); r['context']['local_domain'] = domain
                warnings = messages(r, 'token-rules', 'warn')
                self.assertEqual(bool(warnings), domain == 6)
                if warnings: self.assertIn('0x' + '00'*19 + '2a', warnings[0])

    def test_evm_mint_recipient_truncating_to_zero_is_error(self):
        r = changed(184, 32, 2**160, True)
        errs = messages(r, 'token-rules', 'error')
        self.assertTrue(any('mint recipient truncates to zero address 0x' + '00' * 20 in m for m in errs), errs)
        self.assertTrue(any('stated accepted differs from expected False' in m for m in errs), errs)
        self.assertEqual(messages(r, 'token-rules', 'warn'), [])
        rej = rejected(copy.deepcopy(r))
        rej_errs = messages(rej, 'token-rules', 'error')
        self.assertEqual(rej_errs, ['mint recipient truncates to zero address 0x' + '00' * 20])
        sol = changed(184, 32, 2**160, True)
        sol['emitted_hex'] = mutate(sol['emitted_hex'], 8, 4, 5)
        sol['attested_hex'] = mutate(sol['attested_hex'], 8, 4, 5)
        sol['context']['local_domain'] = 5
        self.assertEqual(findings(sol), [])

    def test_cli_clean_sample_exit_0(self):
        p = cli('--domains', 'samples/domains.json', 'samples/clean.jsonl'); self.assertEqual((p.returncode, p.stdout), (0, ''))

    def test_cli_bad_sample_exit_1(self):
        p = cli('--domains', 'samples/domains.json', 'samples/bad.jsonl'); self.assertEqual(p.returncode, 1); self.assertTrue(p.stdout)

    def test_cli_invalid_sample_and_missing_options_exit_2(self):
        for args in [('--domains', 'samples/domains.json', 'samples/invalid.jsonl'), ('samples/clean.jsonl',), ('--domains', 'samples/domains.json'), ('--flag',), ('--domains', 'samples/domains.json', 'samples/clean.jsonl', 'extra'), ('--domains', 'missing', 'samples/clean.jsonl')]:
            p = cli(*args); self.assertEqual(p.returncode, 2); self.assertTrue(p.stderr)

    def test_fail_closed_domains_and_records_exit_2(self):
        for text in ('{', '{"x":1,"x":2}', 'NaN', 'Infinity'):
            with self.assertRaises(ValueError): schema.parse(text)
        for change in ('date', 'overlap', 'unknown', 'duplicate', 'missing'):
            d = copy.deepcopy(DOMAINS)
            if change == 'date': d['as_of'] = '2026-02-30'
            if change == 'overlap': d['v1_only']['0'] = 'x'
            if change == 'unknown': d['evm'].append('999')
            if change == 'duplicate': d['evm'].append(d['evm'][0])
            if change == 'missing': del d['v2']
            with self.assertRaises(ValueError): schema.domains(d)
        for field, value in [('emitted_hex', 'a'), ('attested_hex', 'zz'), ('attestation_len', True), ('attestation_len', 1.0)]:
            r = copy.deepcopy(BASE); r[field] = value
            with self.assertRaises(ValueError): schema.record(r)
        for field, value in [('block_number', '01'), ('local_domain', False), ('msg_sender', '0x00'), ('used_nonces', ['0x00']), ('min_fee', 1.0)]:
            r = copy.deepcopy(BASE); r['context'][field] = value
            with self.assertRaises(ValueError): schema.record(r)
        r = copy.deepcopy(BASE); r['extra'] = 1
        with self.assertRaises(ValueError): schema.record(r)
        r = copy.deepcopy(BASE); r['stated']['minted'] = 1.5
        with self.assertRaises(ValueError): schema.record(r)
        # Exercise the CLI input boundary without creating files.
        domain_text = json.dumps(DOMAINS)
        valid = json.dumps(BASE)
        second = copy.deepcopy(BASE); second['id'] = 'second'
        for domain_input, records_input in [(domain_text, valid + '\n' + valid), (domain_text, valid + '\u2028' + json.dumps(second)), ('{', valid), (domain_text, '{"id":1,"id":2}'), (domain_text, 'NaN')]:
            def read(path, **kwargs):
                return domain_input if str(path) == 'domains' else records_input
            with patch('pathlib.Path.read_text', read), patch.object(sys, 'argv', ['checker', '--domains', 'domains', 'records']), contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(), 2)
        with patch('pathlib.Path.read_text', lambda path, **kwargs: domain_text if str(path) == 'domains' else '  \n\t\n'), patch.object(sys, 'argv', ['checker', '--domains', 'domains', 'records']), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(), 0)
            self.assertEqual(output.getvalue(), '')

        # Exercise unbounded >4300-digit integers and lone-surrogate record IDs at CLI output boundary.
        huge = '9' * 4500
        huge_body_rec = copy.deepcopy(BASE)
        huge_body_rec['context']['max_body_size'] = 12345
        parsed_huge_body = schema.record(schema.parse(json.dumps(huge_body_rec).replace('12345', huge)))
        self.assertEqual(evaluate(parsed_huge_body, schema.domains(copy.deepcopy(DOMAINS))), [])
        for field_snippet, target_text in (
            ('"attestation_len": 65', f'"attestation_len": {huge}'),
            ('"signature_threshold": 1', f'"signature_threshold": {huge}'),
        ):
            rec_obj = schema.record(schema.parse(json.dumps(BASE).replace(field_snippet, target_text)))
            self.assertTrue(any(p == 'receive-rules' and s == 'error' for p, s, _ in evaluate(rec_obj, schema.domains(copy.deepcopy(DOMAINS)))))
        with self.assertRaises(ValueError):
            schema.record(schema.parse(json.dumps(BASE).replace('"local_domain": 6', f'"local_domain": {huge}')))
        with self.assertRaises(ValueError):
            schema.record(schema.parse(json.dumps(BASE).replace('"block_number": 100', f'"block_number": "{huge}"')))
        surrogate_rec = copy.deepcopy(BASE)
        surrogate_rec['id'] = 'id-\ud800-bad'
        surrogate_rec['attestation_len'] = 0
        surrogate_line = json.dumps(surrogate_rec, ensure_ascii=True)
        buf = io.BytesIO()
        strict_stdout = io.TextIOWrapper(buf, encoding='utf-8', errors='strict')
        with patch('pathlib.Path.read_text', lambda path, **kwargs: domain_text if str(path) == 'domains' else surrogate_line), patch.object(sys, 'argv', ['checker', '--domains', 'domains', 'records']), contextlib.redirect_stdout(strict_stdout), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(), 1)
        strict_stdout.flush()
        out_text = buf.getvalue().decode('utf-8')
        self.assertIn('receive-rules error:', out_text)
        self.assertIn('\\ud800', out_text)

    def test_layout_short_version_and_max_body_size_errors(self):
        short_header = rejected(copy.deepcopy(BASE))
        short_header['attested_hex'] = '00000001' + '00' * 143
        self.assertTrue(any('header shorter than 148 bytes' in m for m in messages(short_header, 'layout')))
        short_body = rejected(copy.deepcopy(BASE))
        short_body['attested_hex'] = '00000001' + '00' * 144
        self.assertTrue(any('burn body shorter than 228 bytes' in m for m in messages(short_body, 'layout')))
        self.assertTrue(any('header version mismatch' in m for m in messages(changed(0, 4, 2), 'layout')))
        self.assertTrue(any('body version mismatch' in m for m in messages(changed(148, 4, 2), 'layout')))
        r = copy.deepcopy(BASE); r['context']['max_body_size'] = 227
        self.assertTrue(any('body exceeds maximum size' in m for m in messages(r, 'layout')))
        r = copy.deepcopy(BASE); r['attested_hex'] += '00'
        self.assertTrue(messages(r, 'emitted-vs-attested'))

    def test_emitted_nonzero_fields_and_domain_rules(self):
        for offset, size in [(12, 32), (144, 4), (312, 32), (344, 32)]:
            r = copy.deepcopy(BASE); r['emitted_hex'] = mutate(r['emitted_hex'], offset, size, 1)
            self.assertTrue(messages(r, 'emitted-vs-attested'))
        for offset, value in [(76, 0), (4, 6), (8, 5), (4, 999)]:
            self.assertTrue(messages(changed(offset, 32 if offset == 76 else 4, value, True), 'receive-rules', 'error'))
        self.assertTrue(messages(changed(4, 4, 4, True), 'receive-rules', 'warn'))
        self.assertEqual(cli('--domains', 'samples/domains.json', 'samples/clean.jsonl').returncode, 0)

    def test_source_lint_and_min_fee_amount_one(self):
        for offset in (216, 184):
            self.assertTrue(messages(changed(offset, 32, 0, True), 'token-rules', 'error'))
        self.assertTrue(messages(changed(280, 32, 10500000, True), 'token-rules', 'error'))
        r = copy.deepcopy(BASE); r['context']['min_fee'] = 10000000
        self.assertTrue(messages(r, 'token-rules', 'error'))
        r = rejected(changed(216, 32, 1, True)); r['context']['min_fee'] = 1
        r['emitted_hex'] = mutate(r['emitted_hex'], 280, 32, 0)
        r['attested_hex'] = mutate(r['attested_hex'], 280, 32, 0)
        r['attested_hex'] = mutate(r['attested_hex'], 312, 32, 0)
        self.assertEqual(messages(r, 'token-rules', 'error'), ['max fee is below minimum fee amount'])
        r['emitted_hex'] = mutate(r['emitted_hex'], 280, 32, 1)
        r['attested_hex'] = mutate(r['attested_hex'], 280, 32, 1)
        self.assertEqual(messages(r, 'token-rules', 'error'), ['max fee is at least amount'])

    def test_stated_reconciliation_accept_and_reject(self):
        for field, value in [('accepted', False), ('minted', 0), ('fee', 0)]:
            r = copy.deepcopy(BASE); r['stated'][field] = value
            self.assertTrue(any('stated '+field in m for m in messages(r, 'token-rules')))
        r = rejected(changed(144, 4, 499))
        self.assertFalse(any('stated' in m for m in messages(r, 'token-rules')))
        r['stated']['accepted'] = True
        self.assertTrue(any('stated accepted' in m for m in messages(r, 'token-rules')))


if __name__ == '__main__':
    unittest.main()
