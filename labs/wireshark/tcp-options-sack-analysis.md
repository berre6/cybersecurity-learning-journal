# TCP Options and SACK Analysis

## Overview

A Wireshark lab examining TCP connection options and selected SACK / retransmission observations in TCP stream 14.

- Capture interface: Wi-Fi
- Capture date: 2026-12-24
- Tool: Wireshark
- Transport: TCP over port 443
- Stream: 14
- The stream filter displayed 17 packets during the inspection.
- Private/local and remote IP addresses are intentionally omitted.
- The PCAP file is not published.

## 1. TCP options negotiated during connection setup

The initial SYN and corresponding SYN-ACK were inspected under **Transmission Control Protocol → Options**.

| Option | Initial SYN (client) | SYN-ACK (server) |
|---|---:|---:|
| MSS | 1460 bytes | 1400 bytes |
| Window Scale | 8 (factor 256) | 13 (factor 8192) |
| SACK Permitted | Present | Present |

### Interpretation

- MSS advertised in a SYN describes the maximum TCP payload the sender is prepared to receive in a segment.
- MSS values can differ by direction. The two advertised values do not, by themselves, indicate a fault.
- Window Scale is negotiated independently by each endpoint. The advertised shift counts correspond to factors of 2^8 = 256 and 2^13 = 8192.
- Both endpoints advertised SACK support, so the connection was eligible to use Selective Acknowledgment.

## 2. SACK observations

Display filter:

```text
tcp.stream eq 14 && tcp.options.sack
```

The filter returned 2 packets. The inspected SACK blocks were:

| Observation | Left Edge (relative) | Right Edge (relative) | Block length |
|---|---:|---:|---:|
| SACK block 1 | 557 | 1957 | 1400 bytes |
| SACK block 2 | 4201 | 5293 | 1092 bytes |

SACK block boundaries use a left-inclusive, right-exclusive interval. These blocks report selectively received sequence ranges; they are not, on their own, proof of packet loss or malicious activity.

## 3. Duplicate ACK observation

One inspected packet was displayed as:

```text
[TCP Dup ACK 184#1] 55281 → 443 [ACK]
Seq=2021 Ack=5293 Win=65280 Len=0 SLE=4201 SRE=5293
```

The packet contained a SACK block with left edge 4201 and right edge 5293. Wireshark classified it as a duplicate ACK. A duplicate ACK can occur when data arrives beyond a gap in the byte stream, but the label alone does not establish the cause.

## 4. Retransmission-related observations

Filters used:

```text
tcp.stream eq 14 && tcp.analysis.fast_retransmission
tcp.stream eq 14 && tcp.analysis.retransmission
```

- The Fast Retransmission filter returned no packets.
- The general retransmission filter returned 2 packets.
- Both returned packets were labeled **TCP Spurious Retransmission** by Wireshark.

Inspected packet details:

| Wireshark label | Direction | Relative Seq | TCP Segment Len |
|---|---|---:|---:|
| TCP Spurious Retransmission | Client → server | 557 | 1400 |
| TCP Spurious Retransmission | Server → client | 4201 | 1092 |

The observed sequence ranges correspond in size and boundaries to the two SACK blocks listed above. Wireshark's spurious-retransmission label is an analysis heuristic based on the packet history visible to the capture. It does not, by itself, prove why the retransmission occurred or establish a network fault.

## 5. Assessment and limitations

This capture demonstrates:
- Different MSS and Window Scale values advertised by the two endpoints.
- SACK support advertised by both endpoints.
- Two SACK blocks observed in the stream.
- A duplicate ACK and two packets labeled by Wireshark as spurious retransmissions.
- No packet classified by Wireshark as Fast Retransmission in the inspected stream.

The available observations are insufficient to determine the underlying cause of the duplicate ACKs or spurious-retransmission classifications. Possible explanations such as delayed acknowledgments, packet reordering, or capture limitations would require broader packet-timeline analysis and should not be asserted as findings.

No conclusion of an attack, confirmed packet loss, or endpoint malfunction is drawn from this lab.

## 6. Reproduction filters

```text
tcp.stream eq 14
tcp.stream eq 14 && tcp.flags.syn == 1
tcp.stream eq 14 && tcp.flags.syn == 1 && tcp.flags.ack == 1
tcp.stream eq 14 && tcp.options.sack
tcp.stream eq 14 && tcp.analysis.fast_retransmission
tcp.stream eq 14 && tcp.analysis.retransmission
```

## Privacy

IP addresses and the raw capture file are not included. The report records selected protocol fields only; no PCAP was uploaded.
