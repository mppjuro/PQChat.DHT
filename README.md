# PQChat.DHT

**Overview** · [Architecture](docs/architecture.md) · [Protocol](docs/PROTOCOL.md) · [Cryptographic security](docs/CRYPTOGRAPHIC_SECURITY.md) · [Message flows](docs/message_flows.md) · [Development](docs/development.md) · [Verification](docs/verification.md) · [Research](docs/research.md) · [License](LICENSE)

[![Commit Tests](https://github.com/mppjuro/PQChat.DHT/actions/workflows/commit_tests.yml/badge.svg)](https://github.com/mppjuro/PQChat.DHT/actions/workflows/commit_tests.yml)
[![Formal Verification](https://github.com/mppjuro/PQChat.DHT/actions/workflows/formal_verification.yml/badge.svg)](https://github.com/mppjuro/PQChat.DHT/actions/workflows/formal_verification.yml)
[![Documentation](https://github.com/mppjuro/PQChat.DHT/actions/workflows/docs.yml/badge.svg)](https://github.com/mppjuro/PQChat.DHT/actions/workflows/docs.yml)

PQChat.DHT is an experimental Android messenger for research into decentralized communication, post-quantum cryptography and traffic analysis. It uses public BitTorrent Mainline DHT nodes as a temporary store-and-forward service and supports libp2p as a second transport.

- Pair contacts out of band with QR or PNG-8 and confirm a shared authentication code. A hybrid ML-KEM-512 and X25519 exchange establishes the session, and direct text can carry an optional SQIsign signature.
- Send messages over rotating slots. The app can shape traffic with Poisson scheduling and decoy polling. Optional Tor routing supports standard circuits, obfs4 and Snowflake.
- Use encrypted local storage for direct and group chats, polls, attachments and voice notes.

> [!WARNING]
> This software is an academic research prototype. The formal models cover selected symbolic security properties. The Android implementation has yet to undergo an independent security audit.

## Getting started

Install an APK from [Releases](https://github.com/mppjuro/PQChat.DHT/releases) or build it locally using the [development guide](docs/development.md). Changes are tracked in the [changelog](CHANGELOG.md). The [verification guide](docs/verification.md) covers tests and proof artifacts, and the [research guide](docs/research.md) indexes measurements and tools.

## License and citation

The project is licensed under the [GNU General Public License v3.0](LICENSE). Use the following citation for academic work that uses the project or its formal models.

```bibtex
@mastersthesis{pqchat_dht_2026,
  author       = {Miłosz Piórkowski},
  title        = {Decentralized P2P Mobile Messenger Resistant to Traffic Analysis Based on DHT and Post-Quantum Cryptography},
  school       = {Nicolaus Copernicus University in Toruń (UMK)},
  year         = {2026},
  note         = {GitHub: https://github.com/mppjuro/PQChat.DHT}
}
```
