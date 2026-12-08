# SNI Visibility and Network Packet Delivery Experiment

Controlled Ubuntu-to-Ubuntu C++20 / OpenSSL 3.5+ experiment suite for investigating SNI visibility, certificate verification, `ClientHello` TCP fragmentation, and UDP/QUIC Initial packet inspection using `exp-primary.vsi.technology` and `exp-alt.vsi.technology` (`129.159.229.155`).

## 1. Prerequisites (Ubuntu)

Install build dependencies and `tshark` on both Ubuntu machines:

```bash
sudo apt update
sudo apt install -y libssl-dev tshark
```

On the public Ubuntu server (`129.159.229.155`), allow the test ports:

```bash
sudo ufw allow 8443/tcp
sudo ufw allow 8443/udp
```

## 2. Build & Unit Tests

```bash
cmake -B build
cmake --build build -j
ctest --test-dir build --output-on-failure
```

## 3. Generate Local CA & Server Certificates

```bash
./scripts/gen_certs.sh
```

Copy `certs/ca.crt` to your local Ubuntu client machine (do **not** copy `*.key` files to the client).

## 4. Run the Public Ubuntu Server

```bash
./build/sni_server --tcp-port 8443 --udp-port 8443
```

To monitor live arrivals from another PC over SSH:

```bash
tail -f logs/server.jsonl
```

The server **does not validate or reject SNI**: it logs whatever SNI the client sent, serves `certs/alt.crt` for `exp-alt.vsi.technology`, and defaults to `certs/primary.crt` for all other SNIs.

## 5. Run Experiments from the Local Ubuntu Client

### Capture packets (both sides)

```bash
./scripts/capture.sh exp1 client
# and on the server:
./scripts/capture.sh exp1 server
```

### Experiment 1: Normal TCP/TLS

```bash
./build/sni_client --ip 129.159.229.155 --port 8443 \
  --sni exp-primary.vsi.technology --verify-host exp-primary.vsi.technology \
  --mode tcp-tls --message "Experiment 1 baseline"
```

### Experiment 2: Custom SNI & Certificate Verification

```bash
# Interactive mode (prompt for custom SNI and message):
./build/sni_client --interactive

# Custom SNI with genuine server cert verification enabled:
./build/sni_client --ip 129.159.229.155 --port 8443 \
  --sni custom.vsi.technology --verify-host exp-primary.vsi.technology \
  --mode tcp-tls --message "Custom SNI test"

# Intentional mismatch (proves client cert verification rejects wrong host):
./build/sni_client --ip 129.159.229.155 --port 8443 \
  --sni exp-primary.vsi.technology --verify-host exp-alt.vsi.technology \
  --mode tcp-tls --message "Should abort"
```

### Experiment 3: Fragmented ClientHello

```bash
./build/sni_client --ip 129.159.229.155 --port 8443 \
  --sni exp-primary.vsi.technology --verify-host exp-primary.vsi.technology \
  --mode tcp-tls-frag --frag-bytes 16 --frag-delay-ms 5 \
  --message "Fragmented ClientHello test"
```

### Experiment 4: UDP/QUIC

```bash
./build/sni_client --ip 129.159.229.155 --port 8443 \
  --sni exp-primary.vsi.technology --verify-host exp-primary.vsi.technology \
  --mode udp-quic --message "QUIC test"
```

## 6. Correlate Logs & PCAP

```bash
python3 scripts/analyze.py --client-log logs/client.jsonl --server-log logs/server.jsonl --pcap captures/exp1_server.pcapng
```
