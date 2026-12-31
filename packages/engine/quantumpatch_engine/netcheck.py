"""Which addresses count as public: the same answer for TLS probes and organization-supplied AI servers."""

from __future__ import annotations

import ipaddress

_NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))


def is_public_ip(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    if isinstance(ip, ipaddress.IPv6Address):
        inner = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
        if inner is None and any(ip in net for net in _NAT64):
            inner = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if inner is not None and not is_public_ip(str(inner)):   # an IPv6 address that leads to a private IPv4 one
            return False
        if ip.ipv4_mapped:
            return True
        if ip.is_site_local:   # the old private range, fec0::/10
            return False
    return ip.is_global and not ip.is_multicast
