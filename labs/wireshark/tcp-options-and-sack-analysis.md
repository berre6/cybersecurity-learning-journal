# TCP Options and SACK Analysis

## Overview

- Tool: Wireshark
- Interface: Wi-Fi
- TCP stream: 14
- Destination service port: 443
- Capture scope: the selected TCP stream contained 17 packets in the inspected capture.
- Purpose: inspect TCP negotiation options and observe SACK / retransmission analysis fields.

No PCAP file or IP addresses are included in this report.

## 1. TCP options negotiated during the handshake

The initial SYN and corresponding SYN-ACK were inspected under:

```text
tcp.stream eq 14 && tcp.flags.syn == 1
tcp.stream eq 14 && tcp.flags.syn == 1 && tcp.flags.ack == 1
```

| Option | Initial SYN | SYN-ACK |
|---|---:|---:|
| Maximum Segment Size (MSS) | 1460 bytes | 1400 bytes |
| Window Scale shift count | 8 (factor 256) | 13 (factor 8192) |
| SACK Permitted | Present | Present |

### Interpretation

- MSS is the maximum TCP payload size the sender of the SYN advertises that it can receive. The two directions can advertise different MSS values.
- Window Scale is negotiated during the handshake. Each endpoint advertises its own scale factor for interpreting the receive-window field in packets it sends. The observed shift counts correspond to factors of 2^8 = 256 and 2^13 = 8192.
- Both endpoints advertised SACK support with the SACK Permitted option. This confirms support was negotiated; it does not, by itself, prove SACK blocks were later used.

The MSS values are not inherently suspicious. Different advertised values can result from different path or endpoint configurations.

## 2. SACK observations

Display filter:

```text
tcp.stream eq 14 && tcp.options.sack
```

The filter returned 2 packets. Each inspected packet contained one SACK block.

| Observation | Left edge (relative) | Right edge (relative) | Block length |
|---|---:|---:|---:|
| SACK block 1 | 557 | 1957 | 1400 bytes |
| SACK block 2 | 4201 | 5293 | 1092 bytes |

SACK block edges describe received byte ranges; the right edge is exclusive. These observations show SACK information was present in the captured traffic.

A SACK block should be interpreted together with the cumulative ACK, packet direction, and surrounding packets. The block alone does not establish why a segment was sent again or prove packet loss.

## 3. Duplicate ACK and retransmission analysis

Observed Wireshark analysis results:

| Display filter | Result |
|---|---|
| `tcp.stream eq 14 && tcp.analysis.fast_retransmission` | No packets |
| `tcp.stream eq 14 && tcp.analysis.retransmission` | 2 packets |
| `tcp.stream eq 14 && tcp.options.sack` | 2 packets |

The two packets returned by the general retransmission filter were labelled **TCP Spurious Retransmission** by Wireshark:

| Direction | Relative sequence number | TCP segment length |
|---|---:|---:|
| Client to server | 557 | 1400 bytes |
| Server to client | 4201 | 1092 bytes |

The first retransmission's sequence range was [557, 1957), matching the first observed SACK block. The second retransmission's sequence range was [4201, 5293), matching the second observed SACK block.

A Duplicate ACK was also observed. One inspected packet showed:
- Relative ACK: 5293
- SACK left edge: 4201
- SACK right edge: 5293
- Wireshark Info: `TCP Dup ACK 184#1`

### Cautious interpretation

Wireshark classified the two segments as Spurious Retransmission. This is an analysis label based on the packet history visible to Wireshark; it is not, by itself, proof of the underlying cause. Possible explanations for retransmission-related observations include delayed acknowledgments, packet reordering, or packets missing from the capture.

No packet was labelled Fast Retransmission by the inspected filter. The available observations are insufficient to conclude that a specific network-loss event occurred, identify its cause, or infer malicious activity.

## 4. Limitations

- The analysis is limited to the packets visible in this capture and TCP stream.
- The PCAP was not saved or published.
- IP addresses are intentionally omitted.
- Wireshark analysis labels are useful indicators, but should be validated against packet direction, sequence/acknowledgment numbers, timestamps, and the completeness of the capture.
- No conclusion about an attack or confirmed network fault is made.

## 5. Reproduction filters

```text
tcp.stream eq 14
tcp.stream eq 14 && tcp.flags.syn == 1
tcp.stream eq 14 && tcp.flags.syn == 1 && tcp.flags.ack == 1
tcp.stream eq 14 && tcp.options.sack
tcp.stream eq 14 && tcp.analysis.fast_retransmission
tcp.stream eq 14 && tcp.analysis.retransmission
```

## Key learning

This exercise demonstrated how TCP MSS, Window Scale, and SACK Permitted are advertised during the handshake, and how SACK blocks, Duplicate ACKs, and Wireshark retransmission analysis labels can be examined together. The central lesson is to distinguish observed packet fields from conclusions about packet loss or malicious behavior.
