"""Token rules and stated outcome reconciliation."""
from typing import Any
from .layout import Finding


def finality_handler(finality_executed: int) -> str | None:
    if finality_executed < 500:
        return None
    return 'unfinalized' if finality_executed < 2000 else 'finalized'


def check(ctx: dict[str, Any], stated: dict[str, Any], header: dict[str, Any] | None, body: dict[str, Any] | None, domains: dict[str, Any], findings: list[Finding]) -> None:
    def add(severity: str, message: str) -> None:
        findings.append(('token-rules', severity, message))
    if header is not None and body is not None:
        fin = header['finality_threshold_executed']
        handler = finality_handler(fin)
        if handler is None:
            add('error', 'finality is below 500')
        elif fin not in (1000, 2000):
            add('info', f'finality routes to {handler}; docs list only 1000 and 2000')
        if body['expiration_block'] and body['expiration_block'] <= ctx['block_number']:
            add('error', 'message has expired')
        amount, fee, max_fee = body['amount'], body['fee_executed'], body['max_fee']
        if fee and fee >= amount:
            add('error', 'executed fee is at least amount')
        if fee > max_fee:
            add('error', 'executed fee exceeds max fee')
        if amount == 0:
            add('error', 'amount is zero')
        if body['mint_recipient'] == bytes(32):
            add('error', 'mint recipient is zero')
        if max_fee >= amount:
            add('error', 'max fee is at least amount')
        minimum = ctx['min_fee']
        if minimum >= 10_000_000:
            add('error', 'minimum fee rate is at least 100 percent')
        elif minimum > 0 and max_fee < max(1, amount * minimum // 10_000_000):
            add('error', 'max fee is below minimum fee amount')
        if str(header['destination_domain']) in domains['evm']:
            for name, value in (('mint recipient', body['mint_recipient']), ('destination caller', header['destination_caller'])):
                if value != bytes(32) and value[:12] != bytes(12):
                    if name == 'mint recipient' and value[12:] == bytes(20):
                        add('error', f'{name} truncates to zero address 0x{value[12:].hex()}')
                    else:
                        add('warn', f'{name} truncates to 0x{value[12:].hex()}')
    accepted = body is not None and not any(severity == 'error' for _, severity, _ in findings)
    expected = {'accepted': accepted, 'minted': body['amount'] - body['fee_executed'] if accepted else 0, 'fee': body['fee_executed'] if accepted else 0}
    for name in ('accepted', 'minted', 'fee'):
        if stated[name] != expected[name]:
            add('error', f'stated {name} differs from expected {expected[name]}')
