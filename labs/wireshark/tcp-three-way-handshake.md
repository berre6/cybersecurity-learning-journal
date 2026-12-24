# TCP Three-Way Handshake Analysis

**Date:** 2026-12-24  
**Tool:** Wireshark  
**Capture interface:** Wi-Fi  
**Scope:** Observation and verification of one TCP connection establishment sequence in a locally captured trace.

## Objective

Capture a new TCP connection from its beginning and verify the three-way handshake by matching the raw TCP sequence and acknowledgment numbers in the same TCP stream.

## Capture and filtering

A new Wi-Fi packet capture was started before opening a web page in the browser, then stopped after the page loaded.

The initial SYN filter was:

```text
tcp.flags.syn == 1 && tcp.flags.ack == 0
```

It returned 20 packets in the capture. These represent initial SYN packets observed in the trace; they do not necessarily represent 20 unique connections because retransmissions may occur.

One initial SYN packet was selected for closer inspection.

## Selected TCP stream

| Field | Observed value |
|---|---|
| TCP stream index | `14` |
| Client source port | `55281` |
| Server destination port | `443` |

The endpoint IP addresses are intentionally omitted from this public report.

## Three-way handshake verification

### 1. Client → Server: SYN

The selected initial SYN packet had:

| Field | Raw value |
|---|---:|
| Sequence Number | `2750397643` |

### 2. Server → Client: SYN-ACK

The packet was isolated with:

```text
tcp.stream eq 14 && tcp.flags.syn == 1 && tcp.flags.ack == 1
```

One packet matched. Its raw values were:

| Field | Raw value |
|---|---:|
| Sequence Number | `3417865170` |
| Acknowledgment Number | `2750397644` |

The server acknowledged the client's SYN by acknowledging the next expected sequence number:

```text
2750397643 + 1 = 2750397644
```

### 3. Client → Server: ACK

The candidate ACK packets were filtered with:

```text
tcp.stream eq 14 && tcp.flags.syn == 0 && tcp.flags.ack == 1 && tcp.len == 0
```

Eight packets matched this broad filter. The inspected packet had:

| Field | Raw value |
|---|---:|
| Sequence Number | `2750397644` |
| Acknowledgment Number | `3417865171` |

Both values match the expected next sequence numbers:

```text
2750397643 + 1 = 2750397644
3417865170 + 1 = 3417865171
```

This confirms that the selected ACK acknowledges the server's SYN-ACK and completes the three-way handshake for TCP stream 14.

## Assessment

The SYN, SYN-ACK, and final ACK were identified within the same TCP stream. Their raw sequence and acknowledgment numbers matched the expected TCP handshake behavior.

This is a successful observation of TCP connection establishment. It does not, by itself, indicate anything malicious or benign about the application traffic that follows.

## Limitations

- The report covers one selected TCP stream from the capture.
- The initial SYN filter returned 20 packets; this count is not interpreted as 20 unique connections.
- The broad final-ACK filter returned 8 packets. The selected handshake ACK was identified by matching its raw sequence and acknowledgment numbers to the preceding SYN and SYN-ACK.
- Endpoint IP addresses are omitted from this public report.
- The raw PCAP was not published.

## Key takeaway

A TCP three-way handshake can be verified by following one stream and checking the sequence-number relationship: each SYN consumes one sequence number, so the peer acknowledges the sender's initial sequence number plus one.
