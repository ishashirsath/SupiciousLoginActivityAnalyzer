"""Geographic centroid lookups, haversine distance, and IP/ASN/UA threat helpers."""

from __future__ import annotations

import ipaddress
import math

EARTH_RADIUS_KM = 6371.0

COUNTRY_CENTROIDS: dict[str, tuple[float, float]] = {
    "US": (39.8283, -98.5795),
    "USA": (39.8283, -98.5795),
    "CA": (56.1304, -106.3468),
    "GB": (55.3781, -3.4360),
    "UK": (55.3781, -3.4360),
    "DE": (51.1657, 10.4515),
    "FR": (46.2276, 2.2137),
    "NL": (52.1326, 5.2913),
    "RU": (61.5240, 105.3188),
    "CN": (35.8617, 104.1954),
    "JP": (36.2048, 138.2529),
    "KR": (35.9078, 127.7669),
    "AU": (-25.2744, 133.7751),
    "BR": (-14.2350, -51.9253),
    "IN": (20.5937, 78.9629),
    "SG": (1.3521, 103.8198),
    "UA": (48.3794, 31.1656),
    "RO": (45.9432, 24.9668),
    "PL": (51.9194, 19.1451),
    "SE": (60.1282, 18.6435),
    "CH": (46.8182, 8.2275),
    "IE": (53.4129, -8.2439),
    "ES": (40.4637, -3.7492),
    "IT": (41.8719, 12.5674),
    "MX": (23.6345, -102.5528),
    "ZA": (-30.5595, 22.9375),
    "AE": (23.4241, 53.8478),
    "TR": (38.9637, 35.2433),
    "IL": (31.0461, 34.8516),
    "TW": (23.6978, 120.9605),
    "HK": (22.3193, 114.1694),
    "VN": (14.0583, 108.2772),
    "TH": (15.8700, 100.9925),
    "ID": (-0.7893, 113.9213),
    "AR": (-38.4161, -63.6167),
    "CL": (-35.6751, -71.5430),
    "CO": (4.5709, -74.2973),
    "NO": (60.4720, 8.4689),
    "FI": (61.9241, 25.7482),
    "DK": (56.2639, 9.5018),
    "BE": (50.5039, 4.4699),
    "AT": (47.5162, 14.5501),
    "CZ": (49.8175, 15.4730),
    "PT": (39.3999, -8.2245),
    "GR": (39.0742, 21.8243),
    "NZ": (-40.9006, 174.8860),
    "NG": (9.0820, 8.6753),
    "EG": (26.8206, 30.8025),
    "SA": (23.8859, 45.0792),
    "KP": (40.3399, 127.5101),
    "IR": (32.4279, 53.6880),
}

CITY_CENTROIDS: dict[str, tuple[float, float]] = {
    "new york": (40.7128, -74.0060),
    "san francisco": (37.7749, -122.4194),
    "los angeles": (34.0522, -118.2437),
    "chicago": (41.8781, -87.6298),
    "seattle": (47.6062, -122.3321),
    "austin": (30.2672, -97.7431),
    "boston": (42.3601, -71.0589),
    "miami": (25.7617, -80.1918),
    "toronto": (43.6532, -79.3832),
    "vancouver": (49.2827, -123.1207),
    "london": (51.5074, -0.1278),
    "manchester": (53.4808, -2.2426),
    "dublin": (53.3498, -6.2603),
    "frankfurt": (50.1109, 8.6821),
    "berlin": (52.5200, 13.4050),
    "munich": (48.1351, 11.5820),
    "paris": (48.8566, 2.3522),
    "amsterdam": (52.3676, 4.9041),
    "zurich": (47.3769, 8.5417),
    "madrid": (40.4168, -3.7038),
    "rome": (41.9028, 12.4964),
    "stockholm": (59.3293, 18.0686),
    "bucharest": (44.4268, 26.1025),
    "kyiv": (50.4501, 30.5234),
    "moscow": (55.7558, 37.6173),
    "st petersburg": (59.9311, 30.3609),
    "istanbul": (41.0082, 28.9784),
    "dubai": (25.2048, 55.2708),
    "tel aviv": (32.0853, 34.7818),
    "bangalore": (12.9716, 77.5946),
    "bengaluru": (12.9716, 77.5946),
    "mumbai": (19.0760, 72.8777),
    "delhi": (28.7041, 77.1025),
    "singapore": (1.3521, 103.8198),
    "tokyo": (35.6762, 139.6503),
    "osaka": (34.6937, 135.5023),
    "seoul": (37.5665, 126.9780),
    "beijing": (39.9042, 116.4074),
    "shanghai": (31.2304, 121.4737),
    "hong kong": (22.3193, 114.1694),
    "taipei": (25.0330, 121.5654),
    "sydney": (-33.8688, 151.2093),
    "melbourne": (-37.8136, 144.9631),
    "sao paulo": (-23.5505, -46.6333),
    "mexico city": (19.4326, -99.1332),
    "johannesburg": (-26.2041, 28.0473),
}

TOR_EXIT_CIDRS = (
    ipaddress.ip_network("185.220.100.0/22"),
    ipaddress.ip_network("185.100.84.0/22"),
    ipaddress.ip_network("199.249.230.0/24"),
    ipaddress.ip_network("171.25.193.0/24"),
    ipaddress.ip_network("192.42.116.0/22"),
    ipaddress.ip_network("109.70.100.0/24"),
    ipaddress.ip_network("23.129.64.0/24"),
    ipaddress.ip_network("104.244.72.0/21"),
)

ATTACK_TOOL_UA_MARKERS = (
    "hydra",
    "sqlmap",
    "nikto",
    "masscan",
    "gobuster",
    "medusa",
    "nuclei",
    "ffuf",
    "zgrab",
    "patator",
    "nmap",
)

AUTOMATED_SCRIPT_UA_MARKERS = (
    "curl/",
    "python-requests",
    "python-urllib",
    "aiohttp",
    "httpx",
    "go-http-client",
    "wget/",
    "powershell",
)

NORMAL_BROWSER_UA_MARKERS = (
    "mozilla/5.0",
    "chrome/",
    "safari/",
    "firefox/",
    "edg/",
    "edge/",
)

ANONYMIZER_ASN_MARKERS = (
    "tor",
    "m247",
    "as9009",
    "frantech",
    "proxy",
    "vpn-exit",
)


def resolve_coordinates(
    latitude: float | None,
    longitude: float | None,
    country: str | None,
    city: str | None,
) -> tuple[float, float] | None:
    """Resolve explicit coordinates, else city centroid, else country centroid."""
    if latitude is not None and longitude is not None:
        return (latitude, longitude)
    if city:
        city_key = city.strip().lower()
        if city_key in CITY_CENTROIDS:
            return CITY_CENTROIDS[city_key]
    if country:
        country_key = country.strip().upper()
        if country_key in COUNTRY_CENTROIDS:
            return COUNTRY_CENTROIDS[country_key]
    return None


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in kilometers between two WGS84 coordinates."""
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)

    a = math.sin(dphi / 2.0) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2.0) ** 2
    c = 2.0 * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))
    return EARTH_RADIUS_KM * c


def is_tor_exit_ip(ip_str: str) -> bool:
    """Return True if the IP falls within a known Tor exit CIDR block."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip_obj in cidr for cidr in TOR_EXIT_CIDRS)


def classify_user_agent(user_agent: str | None) -> str:
    """Classify User-Agent as 'attack_tool', 'automated_script', 'browser', or 'unknown'."""
    if not user_agent:
        return "unknown"
    ua_lower = user_agent.strip().lower()
    if any(marker in ua_lower for marker in ATTACK_TOOL_UA_MARKERS):
        return "attack_tool"
    if any(marker in ua_lower for marker in AUTOMATED_SCRIPT_UA_MARKERS):
        return "automated_script"
    if any(marker in ua_lower for marker in NORMAL_BROWSER_UA_MARKERS):
        return "browser"
    return "unknown"


def has_anonymizer_asn(asn: str | None) -> bool:
    """Return True if the ASN string contains anonymizer/proxy/bulletproof hosting hints."""
    if not asn:
        return False
    asn_lower = asn.strip().lower()
    return any(marker in asn_lower for marker in ANONYMIZER_ASN_MARKERS)
