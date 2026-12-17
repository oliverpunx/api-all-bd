"""Validación de destino de red para prevenir SSRF (OWASP API7 / A10)."""
from __future__ import annotations

import ipaddress
import re
import socket

from app.core.config import get_settings
from app.core.errors import Unprocessable

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)
_METADATA_HOSTS = {"metadata.google.internal", "metadata", "instance-data"}


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def validate_host_syntax(host: str) -> str:
    host = host.strip().rstrip(".").lower()
    if not host or len(host) > 253:
        raise Unprocessable("Host inválido")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not (_is_ip(host) or _HOSTNAME_RE.match(host)):
        raise Unprocessable("Host inválido: use un hostname DNS o una IP")
    if host in _METADATA_HOSTS:
        raise Unprocessable("Host no permitido")
    return host


def _resolve(host: str, port: int) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    if _is_ip(host):
        return [ipaddress.ip_address(host)]
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise Unprocessable("No se pudo resolver el host") from exc
    return list({ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos})


def _ip_allowed(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    s = get_settings()
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    # Siempre prohibidos: metadata cloud (169.254.169.254), link-local, multicast, no especificada
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return False
    if ip.is_loopback:
        return s.allow_loopback
    if ip.is_global:
        return True
    # No global: sólo se admiten rangos privados RFC1918/ULA si la política lo permite. Rangos especiales
    # como 100.64.0.0/10 (CGNAT, metadata de Alibaba 100.100.100.200) no son ni privados ni globales.
    return ip.is_private and s.allow_private_networks


def validate_target(host: str, port: int) -> str:
    """Valida sintaxis, resolución DNS y política de red. Devuelve el host normalizado."""
    s = get_settings()
    host = validate_host_syntax(host)
    if not 1 <= port <= 65535:
        raise Unprocessable("Puerto inválido")
    ips = _resolve(host, port)
    if not ips:
        raise Unprocessable("No se pudo resolver el host")

    if s.db_host_allowlist:
        nets, names = [], set()
        for entry in s.db_host_allowlist:
            try:
                nets.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                names.add(entry.lower().rstrip("."))
        if host not in names and not all(any(ip in n for n in nets) for ip in ips):
            raise Unprocessable("El host destino no está en la lista de hosts permitidos")
        if host in names:  # los nombres explícitos aún deben resolver a IPs no prohibidas
            ips_ok = all(not (ip.is_link_local or ip.is_multicast or ip.is_unspecified) for ip in ips)
            if not ips_ok:
                raise Unprocessable("El host destino resuelve a una dirección prohibida")
            return host
        return host

    for ip in ips:
        if not _ip_allowed(ip):
            raise Unprocessable("El host destino resuelve a una dirección de red no permitida")
    return host
