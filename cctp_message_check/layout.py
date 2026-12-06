"""Decode packed V2 messages and compare relay fields."""
from typing import Any

Finding = tuple[str, str, str]
HEADER = [('version', 0, 4), ('source_domain', 4, 8), ('destination_domain', 8, 12), ('nonce', 12, 44), ('sender', 44, 76), ('recipient', 76, 108), ('destination_caller', 108, 140), ('min_finality_threshold', 140, 144), ('finality_threshold_executed', 144, 148)]
BODY = [('version', 148, 152), ('burn_token', 152, 184), ('mint_recipient', 184, 216), ('amount', 216, 248), ('message_sender', 248, 280), ('max_fee', 280, 312), ('fee_executed', 312, 344), ('expiration_block', 344, 376), ('hook_data', 376, None)]
BYTE_FIELDS = {'nonce', 'sender', 'recipient', 'destination_caller', 'burn_token', 'mint_recipient', 'message_sender', 'hook_data'}


def decode_fields(raw: bytes, fields: list[tuple[str, int, int | None]]) -> dict[str, Any]:
    return {name: raw[start:end] if name in BYTE_FIELDS else int.from_bytes(raw[start:end], 'big') for name, start, end in fields}


def decode(raw: bytes, side: str, ctx: dict[str, Any], findings: list[Finding]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    def error(message: str) -> None:
        findings.append(('layout', 'error', f'{side}: {message}'))
    if 116 <= len(raw) < 376 and int.from_bytes(raw[:4], 'big') == 0 and ctx['header_version'] != 0 and (len(raw) == 116 or len(raw) >= 120 and raw[116:120] == bytes(4)):
        error('V1-shaped 116-byte header layout')
        return None, None
    if len(raw) < 148:
        error('header shorter than 148 bytes')
        return None, None
    header = decode_fields(raw, HEADER)
    if header['version'] != ctx['header_version']:
        error('header version mismatch')
    if len(raw) - 148 > ctx['max_body_size']:
        error('body exceeds maximum size')
    if len(raw) < 376:
        error('burn body shorter than 228 bytes')
        return header, None
    body = decode_fields(raw, BODY)
    if body['version'] != ctx['body_version']:
        error('body version mismatch')
    return header, body


def compare(emitted: bytes, attested: bytes, eh: dict[str, Any] | None, eb: dict[str, Any] | None, ah: dict[str, Any] | None, ab: dict[str, Any] | None, findings: list[Finding]) -> None:
    def error(message: str) -> None:
        findings.append(('emitted-vs-attested', 'error', message))
    if len(emitted) != len(attested):
        error('message lengths differ')
    if eb is not None and eh is not None:
        for name, value in (('nonce', eh['nonce']), ('finality_threshold_executed', eh['finality_threshold_executed']), ('fee_executed', eb['fee_executed']), ('expiration_block', eb['expiration_block'])):
            if value != (bytes(32) if name == 'nonce' else 0):
                error(f'emitted {name} must be zero')
    if eb is not None and ab is not None and eh is not None and ah is not None:
        for name, start, end in HEADER + BODY:
            if name in ('nonce', 'finality_threshold_executed', 'fee_executed', 'expiration_block') or name == 'hook_data' and len(emitted) != len(attested):
                continue
            if emitted[start:end] != attested[start:end]:
                error(f'immutable {name} differs')
        if ah['nonce'] == bytes(32):
            error('attested nonce is zero')
