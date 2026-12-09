"""Network-side features (per source IP / destination IP).

Naming convention:
  * source_ip view  -> unique_dst_ports / unique_dst_ips
  * destination view -> unique_src_ports / unique_src_ips
  * bytes_sent = entity ne bheje, bytes_recv = entity ne receive kiye
"""

from __future__ import annotations

import ipaddress
from typing import Iterable, Sequence


def _is_unicast(addr: str | None) -> bool:
    """Do not count multicast / broadcast / unspecified addresses as endpoints.

    In the lab every host keeps sending mDNS (224.0.0.251), LLMNR (224.0.0.252),
    SSDP (239.255.255.250) and IGMP (224.0.0.22) in the background. These used to
    be counted in `unique_dst_ips`, so conditions like `unique_dst_ips <= 2`
    (NS-EXFIL-001/002) practically never matched.
    """
    if not addr:
        return False
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if ip.is_multicast or ip.is_unspecified:
        return False
    return str(ip) != "255.255.255.255"


def _pct(numerator: float, denominator: float) -> float:
    return float(numerator) / float(denominator) if denominator else 0.0


def compute_network_features(
    observations: Sequence, entity_key: str, entity_type: str = "source_ip"
) -> dict[str, float]:
    obs = list(observations)
    packets = len(obs)
    features: dict[str, float] = {}

    if packets == 0:
        return {
            "packets": 0.0,
            "bytes": 0.0,
            "unique_dst_ports": 0.0,
            "unique_dst_ports_client": 0.0,
            "unique_dst_ips": 0.0,
            "unique_src_ports": 0.0,
            "unique_src_ips": 0.0,
            "syn_packets": 0.0,
            "syn_ratio": 0.0,
            "dns_queries": 0.0,
        }

    dst_ips = {o.dst_ip for o in obs if _is_unicast(o.dst_ip)}
    dst_ports = {o.dst_port for o in obs if o.dst_port}
    # Destination ports reached from an ephemeral source port only. A server that
    # answers (DNS on 53, a web server on 443) also touches many destination
    # ports, but from a well-known source port - that is a reply, not a sweep.
    client_dst_ports = {
        o.dst_port for o in obs if o.dst_port and (o.src_port or 0) > 1023
    }
    src_ips = {o.src_ip for o in obs if _is_unicast(o.src_ip)}
    src_ports = {o.src_port for o in obs if o.src_port}
    connections = {(o.dst_ip, o.dst_port, o.src_port) for o in obs}

    syn = sum(1 for o in obs if o.is_syn)
    ack = sum(1 for o in obs if o.is_ack)
    rst = sum(1 for o in obs if o.is_rst)
    fin = sum(1 for o in obs if o.is_fin)
    tcp = sum(1 for o in obs if o.proto == "TCP")
    udp = sum(1 for o in obs if o.proto == "UDP")
    icmp = sum(1 for o in obs if o.proto == "ICMP")

    total_bytes = sum(o.length for o in obs)
    bytes_sent = sum(o.length for o in obs if o.src_ip == entity_key)
    bytes_recv = sum(o.length for o in obs if o.dst_ip == entity_key)

    dns = [o for o in obs if o.dns_qname]
    dns_names = {o.dns_qname for o in dns}

    features.update(
        {
            "packets": float(packets),
            "bytes": float(total_bytes),
            "avg_bytes": round(total_bytes / packets, 2),
            "bytes_sent": float(bytes_sent),
            "bytes_recv": float(bytes_recv),
            "bytes_out": float(bytes_sent),
            "bytes_in": float(bytes_recv),
            "unique_dst_ips": float(len(dst_ips)),
            "unique_dst_ports": float(len(dst_ports)),
            "unique_dst_ports_client": float(len(client_dst_ports)),
            "unique_src_ips": float(len(src_ips)),
            "unique_src_ports": float(len(src_ports)),
            "connections": float(len(connections)),
            "syn_packets": float(syn),
            "ack_packets": float(ack),
            "rst_packets": float(rst),
            "fin_packets": float(fin),
            "syn_ratio": round(_pct(syn, packets), 3),
            "tcp_packets": float(tcp),
            "udp_packets": float(udp),
            "icmp_packets": float(icmp),
            "auth_service_attempts": float(sum(1 for o in obs if o.is_auth_port and o.is_syn)),
            "remote_admin_attempts": float(sum(1 for o in obs if o.is_admin_port and o.is_syn)),
            "dns_queries": float(len(dns)),
            "dns_unique_names": float(len(dns_names)),
            "dns_max_qname_len": float(max((len(n or "") for n in dns_names), default=0)),
            "ports_per_second": round(len(dst_ports) / max(1.0, (max(o.ts for o in obs) - min(o.ts for o in obs)) or 1.0), 2),
        }
    )

    # aliases for the destination view (rules can use either)
    if entity_type == "destination_ip":
        features["unique_dst_ips"] = float(len(dst_ips))
        features["unique_dst_ports"] = float(len(dst_ports))

    return features


def top_values(observations: Iterable, field: str, limit: int = 5) -> list[tuple[str, int]]:
    """For the evidence: the most frequent dst_port / dst_ip etc."""
    counts: dict[str, int] = {}
    for obs in observations:
        value = getattr(obs, field, None)
        if value in (None, "", 0):
            continue
        key = str(value)
        counts[key] = counts.get(key, 0) + 1
    return sorted(counts.items(), key=lambda item: item[1], reverse=True)[:limit]
