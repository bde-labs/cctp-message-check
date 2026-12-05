"""Receive-side message and attestation checks."""
from typing import Any
from .layout import Finding


def check(ctx: dict[str, Any], length: int, header: dict[str, Any] | None, domains: dict[str, Any], findings: list[Finding]) -> None:
    def add(severity: str, message: str) -> None:
        findings.append(('receive-rules', severity, message))
    threshold = ctx['signature_threshold']
    if threshold == 0:
        add('error', 'signature threshold is zero')
    if length != 65 * threshold:
        add('error', 'attestation length does not match threshold')
    enabled = set(ctx['enabled_attesters'])
    if bytes(20) in enabled:
        add('error', 'zero enabled attester')
    if len(ctx['signers']) != threshold:
        add('error', 'signer count does not match threshold')
    prev = bytes(20)
    for signer in ctx['signers']:
        if signer <= prev:
            add('error', 'signers must be strictly increasing and nonzero')
        else:
            prev = signer
        if signer not in enabled:
            add('error', 'signer is not enabled')
    if header is None:
        return
    if header['destination_domain'] != ctx['local_domain']:
        add('error', 'destination domain does not match local domain')
    caller = header['destination_caller']
    sender = ctx['msg_sender']
    if str(header['destination_domain']) in domains['evm']:
        if len(sender) != 20:
            add('error', 'EVM destination caller requires 20-byte msg_sender')
        elif caller != bytes(32) and caller != bytes(12) + sender:
            add('error', 'destination caller does not match sender')
    else:
        expected_caller = sender if len(sender) == 32 else bytes(12) + sender
        if caller != bytes(32) and caller != expected_caller:
            add('error', 'destination caller does not match sender')
    nonce = header['nonce']
    if nonce == bytes(32):
        add('error', 'nonce is zero')
    elif nonce in ctx['used_nonces']:
        add('error', 'nonce is already used')
    if header['recipient'] == bytes(32):
        add('error', 'recipient is zero')
    if header['source_domain'] == header['destination_domain']:
        add('error', 'source and destination domains are equal')
    for name in ('source_domain', 'destination_domain'):
        domain = str(header[name])
        if domain in domains['v2']:
            continue
        if domain in domains['v1_only']:
            add('warn', f'{name} {domain} is V1-only')
        else:
            add('error', f'{name} {domain} is unknown')
