# Wireshark Lab: DNS Traffic Analysis

**Date:** 2026-12-22  
**Tool:** Wireshark  
**Capture interface:** Wi-Fi  
**Activity type:** Hands-on packet capture and DNS inspection

## Objective

Inspect a short capture of DNS traffic, distinguish queries from responses, and look for observable indicators that can warrant further investigation for DNS tunneling or unusual DNS behavior.

## Capture and method

1. Opened Wireshark and selected the Wi-Fi interface.
2. Captured network traffic for a short period.
3. Stopped the capture and applied display filters to inspect DNS packets.
4. Matched one DNS query with its response using the Transaction ID and inspected the response sections.

The capture was a small, time-limited sample of the machine's own network traffic. It is not a comprehensive assessment of the device or network.

## Filters used and observations

| Display filter | Purpose | Observation |
|---|---|---|
| `dns` | Show DNS packets | 8 packets |
| `dns.flags.response == 0` | Show DNS queries | 4 packets |
| `dns.flags.response == 1` | Show DNS responses | 4 packets |
| `dns.qry.type == 16` | Show TXT queries | No matching packets |
| `dns.flags.rcode == 3` | Show NXDOMAIN responses | No matching packets |

The query and response counts were equal in this short capture. This alone does not establish that every query was successfully resolved; individual transactions need to be matched, for example by Transaction ID and query name.

## DNS query details inspected

Two query names were inspected manually:

| Query name | Query type | Class |
|---|---|---|
| `beacons4.gvt2.com` | HTTPS | IN |
| `ab.chatgpt.com` | HTTPS | IN |

The observed query type was **HTTPS** (DNS RR type 65), not the more familiar A or AAAA record type. The class **IN** means Internet. An HTTPS DNS record query is not itself proof that the subsequent application traffic used HTTPS.

## Transaction-level inspection: beacons4.gvt2.com

The query for `beacons4.gvt2.com` was inspected in more detail:

| Field | Observation |
|---|---|
| Transaction ID | `0x1eb5` |
| Query type | HTTPS (65) |
| Matching response packets | 1 |
| Reply code | NOERROR (0) |
| Answer RRs | 0 |
| Authority RRs | 1 |
| Authority record type | SOA |

The response was located with the display filter:

`dns.flags.response == 1 && dns.id == 0x1eb5`

The response had a NOERROR reply code, no answer records, and one SOA record in the Authority section. This structure is consistent with a **NODATA** response: the DNS name may exist, but the requested record type was not returned. This differs from NXDOMAIN, which indicates that the queried name does not exist. The SOA in the Authority section is relevant to negative-response handling and caching.

This is an interpretation of the observed DNS response structure, not evidence of malicious behavior.

## DNS tunneling indicators checked

- **TXT queries:** No matching packets were present for `dns.qry.type == 16`.
- **NXDOMAIN responses:** No packets matched `dns.flags.rcode == 3` in this capture.
- **Long or random-looking query names:** No obviously long, random-looking query names were noticed among the four observed queries.
- **Query volume:** Only four DNS queries were present in this short capture, too small a sample for meaningful frequency analysis.
- **Response inspection:** One HTTPS-type query was matched to its response by Transaction ID. The response was NOERROR with zero Answer RRs and one SOA Authority record.

## Preliminary assessment

No obvious DNS-tunneling indicator was observed in the small sample inspected. The matched `beacons4.gvt2.com` response had a NOERROR/NODATA-like structure; this is not, by itself, suspicious.

This is a limited observation, **not proof that DNS tunneling or other malicious DNS activity is absent**. DNS tunneling can use record types other than TXT, and a stronger assessment would require a longer capture, query-length and uniqueness statistics, query-frequency analysis, response-code analysis, and correlation with the originating process and endpoint context.

## What I learned

- How to capture traffic on the Wi-Fi interface in Wireshark.
- How to separate DNS queries and responses with display filters.
- Where to inspect the DNS query name, query type, and class in Packet Details.
- How to correlate a DNS query and response using the Transaction ID.
- The difference between NXDOMAIN and a NOERROR response with no answer records (NODATA-like response).
- Why a single unusual-looking domain or the absence of TXT/NXDOMAIN packets is not enough to declare traffic malicious or benign.
- How to write a cautious, evidence-based preliminary assessment.

## Reproduction notes

The capture was not saved as a PCAP file for this note. Packet counts and query names above reflect the live exercise performed during this session; they may differ in a later capture.
