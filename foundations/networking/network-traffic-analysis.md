# Network Traffic Analysis

## Overview

Network Traffic Analysis (NTA) is the process of examining network communications to understand how devices interact and to identify potentially suspicious activity.

It is an important skill in Blue Team operations, Security Operations Centers (SOC), and incident investigation.

## 1. What Can We Observe?

Network traffic analysis can involve examining:

- Source and destination IP addresses
- Source and destination ports
- Communication protocols
- Packet sizes and timestamps
- DNS queries and responses
- Connection patterns and traffic volume

These details help security analysts understand communication between systems.

## 2. Understanding Packets

A network packet contains information used to deliver data between devices.

Depending on the protocol and network layer, an analyst may inspect:

- Source IP address
- Destination IP address
- Protocol
- TTL (Time To Live)
- Transport-layer ports
- Payload

The payload may be encrypted. For example, HTTPS traffic generally does not expose application data in readable form without an appropriate decryption context.

## 3. TCP Three-Way Handshake

TCP establishes a connection using three steps:

1. SYN — The client requests a connection.
2. SYN-ACK — The server acknowledges the request.
3. ACK — The client acknowledges the response.

Understanding this process helps analysts investigate connection failures and unusual connection patterns.

## 4. Wireshark Display Filters

Wireshark is a network protocol analyzer used to inspect captured network traffic.

Some useful display filters:

| Filter | Purpose |
|---|---|
| `dns` | Display DNS traffic |
| `http` | Display HTTP traffic |
| `tcp` | Display TCP packets |
| `udp` | Display UDP packets |
| `icmp` | Display ICMP packets |
| `ip.addr == 192.168.1.10` | Filter traffic involving an IP |
| `tcp.port == 443` | Display TCP traffic using port 443 |
| `dns.qry.name` | Display packets containing DNS query names |

Display filters are applied to captured packets. They do not determine which packets are initially captured.

## 5. Potential Security Indicators

An analyst may investigate patterns such as:

- Unusual volumes of connection attempts
- Repeated failed connections
- Unexpected outbound communication
- Unusual DNS queries
- Possible port scanning activity
- Unexpected data transfers

A single indicator does not prove malicious activity. Context, timestamps, host information, and other evidence must be correlated.

## 6. SOC Perspective

Network traffic analysis can help security teams:

- Investigate suspicious connections
- Identify unusual communication patterns
- Understand possible command-and-control activity
- Investigate potential data exfiltration
- Support incident response

## Key Takeaways

- Network traffic analysis helps explain communication between systems.
- IP addresses, ports, protocols, and timestamps provide useful context.
- TCP uses a three-way handshake to establish connections.
- Wireshark helps analysts inspect packet captures.
- Suspicious indicators require investigation and correlation.

## Learning Status

This document records concepts studied during my networking fundamentals learning. Practical packet analysis and Wireshark investigations will be documented separately as hands-on lab exercises.
