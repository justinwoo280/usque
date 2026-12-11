# Wire ClientHello and DATAGRAM negotiation audit

Date: 2026-12-01. This follows the [stream-capsule experiment](README.md).

## Finding

The normal Usque connection advertises QUIC DATAGRAM support in its actual
ClientHello. The capsule experiment's `off` mode omits that advertisement and
does not subsequently send QUIC DATAGRAM frames. There is no observed
advertisement/frame-use mismatch in these runs.

This was checked by capturing the physical interface's UDP packets, independently
decrypting QUIC Initial packets, and reassembling their CRYPTO data into TLS
ClientHellos. The decoded transport parameters were compared with the same
connection's qlog. Initial decryption needs only the public QUIC Initial salt
and destination connection ID. The inspector handles the observed QUIC Retry,
verifies its integrity tag, and updates the Initial keys for the Retry selected
by the client.

An additional capture ran the repository's existing
`TestE2E_DNSResolveThroughTunnel` through the unmodified `api.ConnectTunnel`
path. It resolved `cloudflare.com` successfully and produced the same relevant
ClientHello parameters as the probe's normal mode.

## Actual ClientHello

The following values appear in both ClientHellos captured from the unmodified
Usque core and in both ClientHellos from the probe's `full` mode:

```text
QUIC Initial packet
  CRYPTO frame (type 0x06)
    TLS ClientHello
      server_name (TLS extension 0x0000):
        consumer-masque.cloudflareclient.com
      ALPN (TLS extension 0x0010): h3
      supported_versions: TLS 1.3 (0x0304)
      quic_transport_parameters (TLS extension 0x0039):
        max_datagram_frame_size (parameter 0x20): 16383
        max_udp_payload_size (parameter 0x03): 1452
        initial_max_data: 3145728
        initial_max_stream_data_bidi_local: 2097152
        initial_max_stream_data_bidi_remote: 2097152
        initial_max_stream_data_uni: 2097152
        initial_max_streams_bidi: 100
        initial_max_streams_uni: 100
```

The exact transport-parameter bytes are:

```text
20 02 7f ff
|  |  +---- value, QUIC varint 16383
|  +------- value length = 2 bytes
+---------- parameter ID = 0x20
```

`off` mode omits that entire parameter in both ClientHellos. Other QUIC
transport parameters, including `max_udp_payload_size`, are still present.

The first ClientHello offers X25519MLKEM768 (`0x11ec`) and X25519 key shares.
The subsequent ClientHello carries a P-256 (`0x0017`) key share. The DATAGRAM
parameter is consistent across both messages. The complete extension lists,
parameter encodings, and binary handshake messages are in the artifacts below.

## H3 settings and subsequent frame usage

The fresh wire-audit runs each send one ICMP probe and one DNS probe:

| Audit case | ClientHello `max_datagram_frame_size` | Client H3 `0x33` / `0x276` | Sent QUIC DATAGRAM frames | Sent H3 DATA frames | Matching IP replies |
| --- | --- | --- | ---: | ---: | ---: |
| `full` | 16383 | 1 / 1 | 2 | 0 | 2 |
| `quic-only` | 16383 | absent / absent | 0 | 2 | 0 |
| `off` | absent (default 0) | absent / absent | 0 | 2 | 0 |

H3 DATA frames in the latter two cases contain RFC DATAGRAM capsules; they are
carried by QUIC STREAM, not by QUIC DATAGRAM. Neither case received any QUIC
DATAGRAM or H3 DATA frames in reply. All three CONNECT requests returned 200.

The server advertised, in all three runs:

- QUIC `max_datagram_frame_size = 65536` (recorded from the server's transport
  parameters, carried in TLS EncryptedExtensions).
- H3 `SETTINGS_H3_DATAGRAM = 1`, legacy `0x276 = 1`, and
  `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`.
- `initial_max_stream_data_bidi_remote = 1000000`, allowing far more request
  stream data than these small probes use.

The original experiment qlogs agree: `baseline` has 6 sent QUIC DATAGRAM frames;
`rfc-off`, `warp-off`, `rfc-off-endpoint1`, `rfc-quic-only`, and `warp-quic-only`
have zero. In `rfc-full` / `warp-full`, the four outgoing QUIC DATAGRAMs are
the explicitly labeled before/after controls, not the capsule probes.

## Meaning of the advertisements

- [RFC 9221 §3](https://www.rfc-editor.org/rfc/rfc9221.html#section-3) defines
  `max_datagram_frame_size` as a **receive capability and limit**. The client's
  value permits server-to-client DATAGRAMs; the server's value permits
  client-to-server DATAGRAMs. It does not declare that all application data in
  the connection must use DATAGRAM.
- [RFC 9297 §2.1.1](https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1.1)
  additionally requires H3 DATAGRAM settings to have been sent and received as
  1 before using QUIC DATAGRAM for HTTP Datagrams (apart from its 0-RTT rules).
- QUIC STREAM remains available when DATAGRAM is enabled. DATAGRAM capability
  advertisements do not, on their own, forbid DATAGRAM capsules in request-stream
  DATA. Support for WARP's private `cf-connect-ip` application data path is a
  separate question from transport-layer negotiation.
- `max_udp_payload_size` is about the outer UDP packet size, not the switch for
  the QUIC DATAGRAM extension. ALPN `h3` likewise selects HTTP/3, not an exclusive
  datagram-only mode.
- H3 settings `0x33` and `0x276` are sent after the TLS handshake on the H3
  control stream, not inside ClientHello. TLS extension `0x0033` is KEY_SHARE
  and is a different registry from H3 setting `0x33`.

The stream experiment still cannot distinguish an explicit WARP application
check from a backend that does not read or implement these capsules. This
audit rules out a client accidentally sending DATAGRAMs after omitting the
relevant advertisements.

## Artifacts and reproduction

Artifacts: `/tmp/opencode/usque-h3capsule-20261201/clienthello-audit/`.

- `full.pcap`, `quic-only.pcap`, `off.pcap`, `usque-core.pcap`.
- `*-clienthello.json`: independently decoded ClientHellos.
- `*.pcap.clienthello-*.bin`: raw, reassembled TLS handshake messages.
- `*-qlog/*.sqlog`: per-connection QUIC/H3 trace for the three probe runs.
- `negotiation-audit.json`: correlated wire/qlog capability and frame counts.
- `usque-core-test.log`: the existing core DNS E2E test result.
- `manifest.json`: capture and inspector hashes plus decoder dependency versions.

`inspect_initial.py` uses `aioquic==1.3.0`. This run installed it into a venv
under the artifact directory. Capture requires Linux AF_PACKET permissions;
offline decoding does not. Run from the Usque repository root, using a fresh
capture filename:

```sh
audit=/tmp/opencode/usque-h3capsule-20261201/clienthello-audit
py="$audit/venv/bin/python"
probe=/tmp/opencode/usque-h3capsule-20261201/probe

QLOGDIR="$audit/recheck-off-qlog" "$py" \
  _docs/research/h3capsule/inspect_initial.py capture \
  --interface enp0s6 --endpoint 162.159.198.2 \
  --pcap "$audit/recheck-off.pcap" -- \
  "$probe" -config config.pmtu-test.json \
  -mode rfc-capsule -datagrams off -count 1 \
  > "$audit/recheck-off.jsonl"

"$py" _docs/research/h3capsule/inspect_initial.py decode \
  "$audit/recheck-off.pcap" > "$audit/recheck-off-clienthello.json"
```

The inspector supports the IPv4/Ethernet captures used here, including VLAN
tags, coalesced QUIC packets, and CRYPTO retransmission/reordering. QUIC payload
AEAD authentication, Retry integrity, CRYPTO overlap consistency, and TLS
message lengths are checked during decoding.
