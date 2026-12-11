# WARP HTTP/3 stream-capsule experiment

Follow-up: [wire ClientHello and DATAGRAM negotiation audit](CLIENTHELLO.md).

## Result (2026-12-01)

The WARP endpoints reached from this host accepted the `cf-connect-ip`
Extended CONNECT request, and acknowledged the subsequent QUIC STREAM bytes,
but produced **no IP responses for DATAGRAM capsules carried in HTTP/3 DATA**.
Ordinary QUIC DATAGRAM probes on the same connections worked before and after
the capsule probes.

| Delivery method | Matching replies / probes |
| --- | ---: |
| QUIC DATAGRAM, including before/after controls | 30 / 30 |
| H3 DATA, RFC DATAGRAM capsule containing `Context ID=0 + IP` | 0 / 34 |
| H3 DATA, WARP H2-style capsule containing just `IP` | 0 / 30 |

All **64/64** outgoing STREAM frame transmissions carrying those DATA frames
were acknowledged by the peer. No incoming H3 DATA frames were observed. The
accepted requests remained open during observation: there was no remote stream
reset or connection close. QUIC ACKs establish transport receipt, not that the
application read, understood, or forwarded the encapsulated packets.

This establishes that the tested H3 stream encodings did not provide a working
IP tunnel on these endpoints in this session. It does not expose whether the
backend ignored the DATA, left it unread, or rejected its contents internally.

## Environment and method

- Usque base commit: `f2bdd4ae3c30a476e3511d2b986c6a882ad086bc`.
- Go: `go1.26.10 linux/arm64`.
- Pinned quic-go: `github.com/apernet/quic-go`
  `v0.59.1-0.20260425001925-6c6cc9bcb716`.
- Outer endpoints: `162.159.198.2:443` and `162.159.198.1:443`, UDP/QUIC,
  negotiated ALPN `h3`. Two anycast addresses do not necessarily mean two
  independent backend deployments.
- Existing account: loaded from local `config.pmtu-test.json`.
- Authentication: Usque certificate generation and endpoint key pinning.
- SNI: `consumer-masque.cloudflareclient.com`.
- CONNECT: `:authority=cloudflareaccess.com`, `:path=/`, `:scheme=https`,
  `:protocol=cf-connect-ip`, `capsule-protocol: ?1`.
- Inner probes: IPv4 ICMP echo to `1.1.1.1` and UDP DNS A queries for
  `example.com.` to `1.1.1.1:53`. Every probe has a distinct identifier.
- ICMP reply matching includes source/destination, ID, sequence, and payload.
  DNS reply matching includes source/destination, ports, transaction ID, response
  bit, and question name.
- IP packets are 48 bytes (ICMP) and 57 bytes (DNS), well below the tunnel MTU.
- Both the request stream and incoming HTTP Datagrams are observed, so a response
  using a different delivery method from the request would also be recognized.
- Default per-probe wait: 2 seconds. Fresh sessions that sent only capsules were
  also tested with 5-second waits. Successful controls usually took 1–6 ms.

The probe uses `http3.RequestStream.Write`, which adds HTTP/3 DATA framing.
It does not confuse raw QUIC stream writes with H3 DATA. Ordinary DATAGRAM
controls use `RequestStream.SendDatagram` and the same IP packet generator.

For a 48-byte ICMP request, the actual serialized stream bytes are:

```text
RFC format:
00 33  00 31  00  45 ...
|  |   |  |   |   +-- 48-byte IPv4 packet
|  |   |  |   +------ Context ID = 0
|  |   |  +---------- Capsule length = 49
|  |   +------------- DATAGRAM capsule type = 0
|  +---------------- H3 DATA payload length = 51
+------------------- H3 DATA type = 0

WARP H2-style format, transported over H3 for this experiment:
00 32  00 30  45 ...
       |  |   +------ 48-byte IPv4 packet, no Context ID
       |  +---------- Capsule length = 48
       +------------- DATAGRAM capsule type = 0
```

## Matrix

`full` advertises QUIC DATAGRAM support, H3 `0x33=1`, and legacy H3 `0x276=1`.
`quic` advertises only QUIC DATAGRAM support, omitting both H3 settings.
`off` advertises none of those three capabilities.

Every accepted row below uses H3, including the rows with H2-style headers or
payloads. Actual HTTP/2 transport is not part of this matrix.

| Case / JSONL filename stem | Endpoint suffix | Mode | Negotiation | Probe replies | Same-session control replies |
| --- | --- | --- | --- | ---: | ---: |
| `baseline` | `.2` | DATAGRAM | full | 6/6 | — |
| `rfc-full` | `.2` | RFC capsule | full | 0/6 | 2/2 before, 2/2 after |
| `warp-full` | `.2` | H2-style capsule | full | 0/6 | 2/2 before, 2/2 after |
| `rfc-off` | `.2` | RFC capsule | off | 0/6 | — |
| `warp-off` | `.2` | H2-style capsule | off | 0/6 | — |
| `rfc-full-endpoint1` | `.1` | RFC capsule | full | 0/6 | 2/2 before, 2/2 after |
| `warp-full-endpoint1` | `.1` | H2-style capsule | full | 0/6 | 2/2 before, 2/2 after |
| `rfc-off-endpoint1` | `.1` | RFC capsule | off | 0/6 | — |
| `rfc-full-pure` | `.2` | RFC capsule | full | 0/4, 5 s waits | — |
| `warp-full-pure` | `.2` | H2-style capsule | full | 0/4, 5 s waits | — |
| `rfc-quic-only` | `.2` | RFC capsule | quic | 0/4 | — |
| `warp-quic-only` | `.2` | H2-style capsule | quic | 0/4 | — |
| `warp-h2-headers` | `.2` | H2-style capsule + H2 headers | full | 0/4 | 2/2 before, 2/2 after |
| `verify-flush` | `.2` | RFC capsule | full | 0/2 | 2/2 before, 2/2 after |

Additional request-dispatch checks:

- `standard-token`: replacing only `cf-connect-ip` with `connect-ip` at the
  same authority/path returned **403 Forbidden**. `verify-flush-rejected`
  repeated this result. This does not test other CONNECT-IP URI templates.
- `warp-normal-connect`: ordinary H3 CONNECT with
  `:authority=cloudflareaccess.com:443`, `cf-connect-proto: cf-connect-ip`, and
  `pq-enabled: false` returned **400 Bad Request**.
- `warp-h2-headers`: adding the latter two regular headers while retaining
  Extended CONNECT returned 200 but did not make capsules work.

The currently observed server SETTINGS included `EnableExtendedConnect=true`,
`EnableDatagrams=true`, and `0x276=1`. This differs from the older observation
that WARP omitted the Extended CONNECT setting. The successful 200 responses
omitted `capsule-protocol`; that omission alone is not used as evidence of
whether capsules are supported.

## Evidence

Local run artifacts: `/tmp/opencode/usque-h3capsule-20261201/`.

- `*.jsonl`: sends (including capsule hex), response matching, timeouts,
  SETTINGS, HTTP status, and summaries.
- `*-qlog/*.sqlog`: QUIC and HTTP/3 qlog events.
- `summary.json`: generated per-case counts and ACK verification.
- `manifest.json`: current reproduction-source and binary hashes.

For example, `rfc-full` sent request HEADERS at stream 0 offset 0, length 58.
Its six subsequent DATA frames occupied stream ranges starting at offsets
58, 111, 173, 226, 288, and 341, carried by 1-RTT packet numbers
12, 20, 21, 22, 23, and 24. Peer ACK ranges cover all six packet numbers.
The following ordinary DATAGRAM controls received matching ICMP and DNS replies.

Two early logs (`standard-token` and `warp-quic-only`) have a truncated final
shutdown record. The summarizer marks this explicitly; all four capsule
transmissions and their peer ACKs in `warp-quic-only` precede that record and
are intact. The probe now waits for qlog producers to finish; the two
`verify-flush*` runs validate complete trace shutdown for both 200 and 403.

## Reproduce

From the Usque repository root:

```sh
results=$(mktemp -d /tmp/opencode/h3capsule.XXXXXX)
go build -o "$results/probe" ./_docs/research/h3capsule

# Baseline: three pairs of ICMP and DNS probes.
QLOGDIR="$results/baseline-qlog" "$results/probe" \
  -config config.pmtu-test.json -mode datagram \
  > "$results/baseline.jsonl"

# Standard capsules, bracketed by DATAGRAM controls on the same connection.
QLOGDIR="$results/rfc-full-qlog" "$results/probe" \
  -config config.pmtu-test.json -mode rfc-capsule \
  > "$results/rfc-full.jsonl"

# Fresh connection with all DATAGRAM capability advertisements removed.
QLOGDIR="$results/rfc-off-qlog" "$results/probe" \
  -config config.pmtu-test.json -mode rfc-capsule -datagrams off \
  > "$results/rfc-off.jsonl"

python3 _docs/research/h3capsule/summarize.py "$results"
```

Other useful flags:

```text
-mode warp-capsule                  H2-style IP-only capsule value
-endpoint 162.159.198.1:443          alternate outer endpoint
-controls=false -count 2 -wait 5s   capsules first, longer observation
-datagrams quic                     keep QUIC support, omit H3 DATAGRAM settings
-h2-headers                         add cf-connect-proto and pq-enabled
-protocol connect-ip                test the standard protocol token
-protocol '' -h2-headers             ordinary CONNECT with H2-style headers
```

A zero exit status means the observation completed, not that the tunnel
worked: consult `summary.stats` for matching replies. Setup or HTTP status
failures exit nonzero. `go vet ./_docs/research/h3capsule` also passes.

Protocol references: [RFC 9297 §3.5](https://www.rfc-editor.org/rfc/rfc9297.html#section-3.5)
defines DATAGRAM capsules; [RFC 9484 §6](https://www.rfc-editor.org/rfc/rfc9484.html#section-6)
defines the CONNECT-IP Context ID. Those standard encodings do not establish
what WARP's private `cf-connect-ip` service actually implements.
