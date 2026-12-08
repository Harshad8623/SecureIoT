# SecureIoT

A local learning lab for simulated sensor telemetry using mutual TLS (mTLS), device enrollment, replay rejection, revocation and firmware signature verification. It uses HTTPS rather than MQTT; no physical ESP32 or production deployment is claimed.

## Setup and demo

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
python -m pytest -q
python -m secureiot.cli init
python -m secureiot.cli gateway
```

In another terminal (activate the same virtual environment):

```bash
python -m secureiot.cli send sensor-1 1 24 50
python -m secureiot.cli send sensor-1 2 48 50
python -m secureiot.cli send sensor-1 2 48 50 # rejected replay
python -m secureiot.cli send unregistered 1 24 50 # rejected device
python -m secureiot.cli revoke sensor-1
python -m secureiot.cli send sensor-1 3 24 50 # rejected revoked device
python -m secureiot.cli dashboard
```

Open http://127.0.0.1:8000. Use a separate fresh lab with `--lab new-lab` before the command to restart the demo. Keep that folder private too. Never publish keys, logs or databases. Stop servers with Ctrl+C.

## Architecture

```mermaid
flowchart LR
    A[Simulated sensor] -->|mTLS HTTPS| B[Local gateway]
    B --> C[Certificate fingerprint registry]
    C --> D[Sequence and range validation]
    D --> E[(SQLite)]
    E --> F[Local FastAPI dashboard]
    G[Ed25519 signed sample firmware] --> H[Independent verification test]
```

TLS authenticates both endpoints; the registry authorizes the client certificate fingerprint. Sequence checks and readings are committed together. Abnormal readings are simple threshold alerts, not intrusion classification. The C++ sensor emits example JSON to stdout; it does not connect to the gateway. The firmware module signs and verifies bytes, but does not install firmware.

## C++ sample

```bash
g++ -std=c++17 -Wall -Wextra -Werror native/sensor.cpp -o /tmp/sensor
/tmp/sensor
```

See [security assumptions](docs/security.md) and [video guide](docs/demo.md). This starter was made with AI coding assistance. Reproduce the results, implement improvements and accurately describe your contribution before presenting it.
