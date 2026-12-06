"""Strict input parsing for domain snapshots and JSONL records."""
import datetime
import json
import re
from pathlib import Path
from typing import Any

U32 = 2**32 - 1
U256 = 2**256 - 1
DEC = re.compile(r'(?:0|[1-9][0-9]*)\Z', re.ASCII)


def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def constant(value: str) -> None:
    raise ValueError('non-finite JSON constant')


def parse_unbounded_int(raw: str) -> int:
    if len(raw) <= 4300:
        return int(raw)
    neg = raw.startswith('-')
    digits = raw[1:] if neg else raw

    def convert(segment: str) -> int:
        if len(segment) <= 1000:
            return int(segment)
        mid = len(segment) // 2
        return convert(segment[:mid]) * (10 ** (len(segment) - mid)) + convert(segment[mid:])

    value = convert(digits)
    return -value if neg else value


def parse(text: str) -> Any:
    return json.loads(text, object_pairs_hook=pairs, parse_constant=constant, parse_int=parse_unbounded_int)


def keys(value: Any, required: set[str], optional: set[str] = frozenset()) -> None:
    if not isinstance(value, dict) or not required <= value.keys() or value.keys() - required - optional:
        raise ValueError('invalid object keys')


def integer(value: Any, maximum: int | None = None, strings: bool = False) -> int:
    if strings and isinstance(value, str) and DEC.fullmatch(value):
        if maximum is not None and len(value) > len(str(maximum)):
            raise ValueError('invalid unsigned integer')
        value = parse_unbounded_int(value)
    if type(value) is not int or value < 0 or (maximum is not None and value > maximum):
        raise ValueError('invalid unsigned integer')
    return value


def fixed(value: Any, size: int) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r'0x[0-9a-fA-F]{%d}' % (size * 2), value, re.ASCII):
        raise ValueError('invalid fixed-length hex')
    return bytes.fromhex(value[2:])


def domains(value: Any) -> dict[str, Any]:
    keys(value, {'as_of', 'v2', 'v1_only', 'evm'})
    date = value['as_of']
    if not isinstance(date, str) or not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', date):
        raise ValueError('invalid date')
    datetime.date.fromisoformat(date)
    for group in ('v2', 'v1_only'):
        if not isinstance(value[group], dict):
            raise ValueError('invalid domain mapping')
        for domain, name in value[group].items():
            if not DEC.fullmatch(domain) or integer(domain, U32, True) > U32 or not isinstance(name, str) or not name.strip():
                raise ValueError('invalid domain entry')
    if value['v2'].keys() & value['v1_only'].keys():
        raise ValueError('overlapping domains')
    evm = value['evm']
    if not isinstance(evm, list):
        raise ValueError('invalid EVM domains')
    seen: set[str] = set()
    for domain in evm:
        if not isinstance(domain, str) or not DEC.fullmatch(domain) or domain not in value['v2'] and domain not in value['v1_only'] or domain in seen:
            raise ValueError('invalid EVM domain')
        seen.add(domain)
    return value


def record(value: Any, domain_data: dict[str, Any] | None = None) -> dict[str, Any]:
    keys(value, {'id', 'emitted_hex', 'attested_hex', 'attestation_len', 'context', 'stated'})
    ident = value['id']
    if not isinstance(ident, str) or not re.fullmatch(r'[^\s\x00-\x1f\x7f]+', ident):
        raise ValueError('invalid record id')
    for name in ('emitted_hex', 'attested_hex'):
        raw = value[name]
        if not isinstance(raw, str) or not re.fullmatch(r'(?:0x)?(?:[0-9a-fA-F]{2})*', raw, re.ASCII):
            raise ValueError('invalid message hex')
        value[name] = bytes.fromhex(raw[2:] if raw.startswith('0x') else raw)
    value['attestation_len'] = integer(value['attestation_len'])
    ctx = value['context']
    keys(ctx, {'local_domain', 'msg_sender', 'block_number', 'used_nonces', 'signature_threshold', 'signers', 'enabled_attesters'}, {'header_version', 'body_version', 'min_fee', 'max_body_size'})
    for name, default in (('header_version', 1), ('body_version', 1), ('min_fee', '0'), ('max_body_size', 8192)):
        ctx.setdefault(name, default)
    for name in ('local_domain', 'header_version', 'body_version'):
        ctx[name] = integer(ctx[name], U32)
    for name in ('signature_threshold', 'max_body_size'):
        ctx[name] = integer(ctx[name])
    for name in ('block_number', 'min_fee'):
        ctx[name] = integer(ctx[name], U256, True)
    sender_raw = ctx['msg_sender']
    if isinstance(sender_raw, str) and re.fullmatch(r'0x[0-9a-fA-F]{40}', sender_raw, re.ASCII):
        ctx['msg_sender'] = bytes.fromhex(sender_raw[2:])
    elif isinstance(sender_raw, str) and re.fullmatch(r'0x[0-9a-fA-F]{64}', sender_raw, re.ASCII):
        if domain_data is not None and str(ctx['local_domain']) in domain_data['evm']:
            raise ValueError('EVM local_domain requires 20-byte msg_sender')
        ctx['msg_sender'] = bytes.fromhex(sender_raw[2:])
    else:
        raise ValueError('invalid fixed-length hex')
    for name, size in (('used_nonces', 32), ('signers', 20), ('enabled_attesters', 20)):
        if not isinstance(ctx[name], list):
            raise ValueError('invalid list')
        ctx[name] = [fixed(item, size) for item in ctx[name]]
    stated = value['stated']
    keys(stated, {'accepted', 'minted', 'fee'})
    if type(stated['accepted']) is not bool:
        raise ValueError('invalid accepted value')
    for name in ('minted', 'fee'):
        stated[name] = integer(stated[name], U256, True)
    return value


def load(paths: tuple[str, str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    domain_data = domains(parse(Path(paths[0]).read_text(encoding='utf-8')))
    records = []
    ids: set[str] = set()
    for line in Path(paths[1]).read_text(encoding='utf-8').split('\n'):
        if line.strip():
            item = record(parse(line), domain_data)
            if item['id'] in ids:
                raise ValueError('duplicate record id')
            ids.add(item['id'])
            records.append(item)
    return domain_data, records
