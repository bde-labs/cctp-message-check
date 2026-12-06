# cctp-message-check

Offline checker for synthetic CCTP V2 emitted and attested message pairs and receive contexts.

[![Checks](https://github.com/bde-labs/cctp-message-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/cctp-message-check/actions/workflows/checks.yml) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.10+, zero dependencies):

```sh
# Run without installing on your own domain snapshot and JSONL records
uvx --from git+https://github.com/bde-labs/cctp-message-check cctp-message-check --domains domains.json records.jsonl

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/cctp-message-check
cctp-message-check --domains domains.json records.jsonl

# Or clone the repository and run on the bundled samples
git clone https://github.com/bde-labs/cctp-message-check.git && cd cctp-message-check
python3 -B -m cctp_message_check --domains samples/domains.json samples/clean.jsonl
```

`samples/clean.jsonl` prints no errors and exits 0; running on `samples/bad.jsonl` reports findings and exits 1:

```text
bad emitted-vs-attested error: immutable amount differs
bad token-rules error: message has expired
bad token-rules error: executed fee is at least amount
bad token-rules error: max fee is at least amount
v1 layout error: emitted: V1-shaped 116-byte header layout
```

## Overview

This offline Python 3.10+ checker validates synthetic CCTP V2 emitted and attested message pairs and their receive contexts. It uses only the standard library. It does not verify cryptographic signatures; signer identities and attestation length are supplied by the caller.

Run from this directory:

```sh
python3 -B -m cctp_message_check --domains samples/domains.json samples/clean.jsonl
bash check
```

The domain snapshot is caller supplied. Each JSONL record contains a message pair, attestation length, receive context and stated outcome. Findings appear in record and check order. Exit 0 means no errors, 1 means validation errors, and 2 means invalid input or command arguments. Warnings and informational findings do not cause exit 1.

The rules follow `circlefin/evm-cctp-contracts@a92a2b4e7e6e` (Apache-2.0). Relevant Circle documentation: [technical guide](https://developers.circle.com/cctp/technical-guide), [fees](https://developers.circle.com/cctp/fees), [supported blockchains](https://developers.circle.com/cctp/cctp-supported-blockchains), and [migration from V1 to V2](https://developers.circle.com/cctp/migration-from-v1-to-v2).

The contract rejects an executed fee above maxFee, while documentation describes degradation to a different transfer path. The contract routes finality values starting at 500, while documentation lists 1000 and 2000. The supplied snapshot treats Sui and Aptos as V2 domains and Noble as V1-only; domain documentation and migration descriptions can differ. The caller should maintain the snapshot for its intended use.

Engineering use only: fixtures use synthetic addresses and amounts. This tool provides no token promotion, fee quotes, or trading or bridging advice. Fee parameters are caller inputs.

## Contributing

Bug reports and feature requests are welcome in [Issues](https://github.com/bde-labs/cctp-message-check/issues). Questions and general discussion belong in [Discussions](https://github.com/bde-labs/cctp-message-check/discussions).
