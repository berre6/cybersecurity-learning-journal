# TCP Connection and TLS Traffic Analysis

**Date:** 2026-12-22  
**Tool:** Wireshark  
**Capture interface:** Wi-Fi  
**Scope:** Analysis of TCP traffic in the locally captured network trace.

## Objective

Inspect TCP traffic, isolate one TCP stream, and identify the TLS record type visible in that stream. This is a limited packet-capture observation, not a complete reconstruction of the connection lifecycle.

## Observations

### TCP traffic overview

Display filters and observed results:

| Display filter | Result |
|---|---:|
| `tcp` | 79 packets |
| `tcp.flags.syn == 1` | 0 packets |
| `tcp.flags.ack == 1` | 79 packets |
| `tcp.len > 0` | 43 packets |

The capture contained TCP traffic and packets with data. No packets with the SYN flag set were present in this capture.

### Selected TCP stream

A packet carrying data was inspected. Its observed endpoint information has been anonymized for public sharing:

| Field | Observed value |
|---|---|
| Source IP | `PRIVATE_IP` |
| Destination IP | `REMOTE_IP` |
| Source port | `64277` |
| Destination port | `443` |
| TCP stream index | `3` |

The stream was isolated with `tcp.stream eq 3`, which displayed 28 packets.

### Connection termination checks

| Display filter | Result |
|---|---:|
| `tcp.stream eq 3 && tcp.flags.fin == 1` | 0 packets |
| `tcp.stream eq 3 && tcp.flags.reset == 1` | 0 packets |

No FIN or RST packets for this stream were observed in the available capture. This does not establish that the connection remained open; its termination may have occurred outside the capture window.

### TLS observations

| Display filter | Result |
|---|---:|
| `tcp.stream eq 3 && tls` | 15 packets |
| `tcp.stream eq 3 && tls.handshake` | 0 packets |
| `tcp.stream eq 3 && tls.record.content_type == 23` | 15 packets |

The inspected TLS record showed **Application Data (23)**. All 15 packets identified by the TLS filter in this stream matched record content type 23.

Application Data records carry encrypted application-layer content. Without the relevant session secrets, the application payload cannot normally be read from this capture.

## Assessment

The selected stream contains TCP traffic to destination port 443 and TLS Application Data records. The capture does not contain the stream's SYN packets, TLS handshake messages, FIN packets, or RST packets. Therefore, the beginning and end of the connection could not be verified, and the TLS session setup could not be reconstructed from this trace.

These observations alone do not indicate malicious activity. The anonymized endpoint values are placeholders; the original IP addresses are intentionally not published.

## Limitations

- The analysis is limited to packets present in this capture.
- No complete TCP three-way handshake was verified.
- No TLS handshake was observed for stream 3.
- No connection-termination sequence was observed for stream 3.
- Encrypted application data was not decrypted.
- The PCAP was not saved as part of this exercise.

## Reproduction

Useful Wireshark display filters:

```text
tcp
tcp.flags.syn == 1
tcp.flags.ack == 1
tcp.len > 0
tcp.stream eq 3
tcp.stream eq 3 && tcp.flags.fin == 1
tcp.stream eq 3 && tcp.flags.reset == 1
tcp.stream eq 3 && tls
tcp.stream eq 3 && tls.handshake
tcp.stream eq 3 && tls.record.content_type == 23
```

## Key takeaway

Packet analysis requires distinguishing what the capture proves from what it does not show. Seeing TLS Application Data confirms encrypted records in the selected stream, but missing handshake and termination packets prevent a complete account of the connection lifecycle.
