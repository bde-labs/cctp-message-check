"""Command line entry point."""
import argparse
import sys
from typing import Any
from . import layout, receive, schema, token


def evaluate(record: dict[str, Any], domains: dict[str, Any]) -> list[layout.Finding]:
    findings: list[layout.Finding] = []
    ctx = record['context']
    eh, eb = layout.decode(record['emitted_hex'], 'emitted', ctx, findings)
    ah, ab = layout.decode(record['attested_hex'], 'attested', ctx, findings)
    layout.compare(record['emitted_hex'], record['attested_hex'], eh, eb, ah, ab, findings)
    receive.check(ctx, record['attestation_len'], ah, domains, findings)
    token.check(ctx, record['stated'], ah, ab, domains, findings)
    return findings


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.exit(2, f"input error: {message}\n")


def _write_line(stream: Any, line: str) -> None:
    try:
        stream.write(line + '\n')
    except UnicodeEncodeError:
        encoding = getattr(stream, 'encoding', None) or 'utf-8'
        safe = line.encode(encoding, errors='backslashreplace').decode(encoding)
        stream.write(safe + '\n')


def main() -> int:
    parser = Parser(allow_abbrev=False, description='Check synthetic CCTP V2 message pairs offline.')
    parser.add_argument('--domains', required=True)
    parser.add_argument('records')
    args = parser.parse_args()
    try:
        domains, records = schema.load((args.domains, args.records))
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        _write_line(sys.stderr, f'input error: {str(exc).splitlines()[0]}')
        return 2
    failed = False
    for record in records:
        for phase, severity, message in evaluate(record, domains):
            _write_line(sys.stdout, f"{record['id']} {phase} {severity}: {message}")
            failed |= severity == 'error'
    return int(failed)
