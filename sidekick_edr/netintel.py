"""Network intelligence: classify remote IPs as private / allowed / provider / unknown.

Sources, in order of precedence:
  1. Private, loopback, link-local, CGNAT and multicast ranges
  2. User allowlist (CIDRs and single IPs, from Settings)
  3. Allowed domains, matched through the Windows DNS client cache (IP -> host)
  4. AI provider ranges (Anthropic), always trusted
  5. Cloud/CDN provider ranges (static list + official feeds), if "trust cloud ranges" is on
Anything else is "Unknown".
"""
import ipaddress
import json
import ssl
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta

from . import winsys
from .protect import atomic_write_text, signed_dumps, signed_loads

PRIVATE_SUBNETS = [
    "0.0.0.0/8", "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "100.64.0.0/10", "224.0.0.0/4", "255.255.255.255/32",
    "::/128", "::1/128", "fe80::/10", "fc00::/7", "ff00::/8",
]

AI_PROVIDER_CIDRS = {
    "Anthropic": ["160.79.104.0/23", "2607:6bc0::/48"],
}

STATIC_PROVIDER_CIDRS = {
    "Google": ["142.250.0.0/15", "172.217.0.0/16", "209.85.128.0/17", "74.125.0.0/16",
               "64.233.160.0/19", "108.177.8.0/21", "173.194.0.0/16", "216.58.192.0/19",
               "34.0.0.0/10", "35.184.0.0/13", "35.192.0.0/14", "35.208.0.0/12",
               "199.36.154.0/23", "199.36.156.0/24",
               "2607:f8b0::/32", "2001:4860::/32", "2600:1900::/28"],
    "AWS": ["3.0.0.0/8", "18.0.0.0/8", "52.0.0.0/8", "54.0.0.0/8",
            "44.192.0.0/11", "34.192.0.0/12", "34.224.0.0/11",
            "2600:1f00::/24", "2620:107::/48"],
    # CloudFront (used by Hugging Face model downloads, among others)
    "AWS CloudFront": ["13.32.0.0/15", "13.35.0.0/16", "13.224.0.0/14", "13.249.0.0/16",
                       "18.64.0.0/14", "18.154.0.0/15", "18.160.0.0/15", "18.164.0.0/15",
                       "18.172.0.0/15", "18.238.0.0/15", "18.244.0.0/15", "52.84.0.0/15",
                       "54.182.0.0/16", "54.192.0.0/16", "54.230.0.0/16", "54.239.128.0/18",
                       "54.240.128.0/18", "64.252.64.0/18", "65.8.0.0/16", "65.9.0.0/17",
                       "70.132.0.0/18", "99.84.0.0/16", "99.86.0.0/16", "108.138.0.0/15",
                       "108.156.0.0/14", "130.176.0.0/17", "143.204.0.0/16", "144.220.0.0/16",
                       "204.246.164.0/22", "205.251.192.0/19", "216.137.32.0/19",
                       "2600:9000::/28"],
    "Azure": ["20.0.0.0/8", "40.64.0.0/10", "13.64.0.0/11", "13.104.0.0/14",
              "51.4.0.0/15", "104.208.0.0/13", "2603:1000::/24", "2620:1ec::/36"],
    "Cloudflare": ["1.1.1.0/24", "1.0.0.0/24", "104.16.0.0/13", "104.24.0.0/14",
                   "172.64.0.0/13", "162.158.0.0/15", "108.162.192.0/18", "141.101.64.0/18",
                   "188.114.96.0/20", "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
                   "2606:4700::/32", "2400:cb00::/32"],
    "Fastly": ["151.101.0.0/16", "199.232.0.0/16", "23.235.32.0/20", "172.111.64.0/18",
               "2a04:4e40::/32"],
    "GitHub": ["140.82.112.0/20", "185.199.108.0/22", "143.55.64.0/20", "192.30.252.0/22",
               "2606:50c0::/32"],
    "Akamai": ["23.32.0.0/11", "23.64.0.0/14", "104.64.0.0/10", "184.24.0.0/13",
               "2600:1400::/24"],
}

RANGE_FEEDS_MAX_AGE = timedelta(days=7)


class NetIndex:
    """Longest-prefix lookup: one dict per prefix length, keyed by the network bits."""

    def __init__(self):
        self._maps = {4: {}, 6: {}}
        self._plens = {4: [], 6: []}

    def add(self, cidr, label: str):
        try:
            net = ipaddress.ip_network(cidr, strict=False) if not isinstance(
                cidr, (ipaddress.IPv4Network, ipaddress.IPv6Network)) else cidr
        except ValueError:
            return False
        bits = net.max_prefixlen
        m = self._maps[net.version].setdefault(net.prefixlen, {})
        m.setdefault(int(net.network_address) >> (bits - net.prefixlen), label)
        self._plens[net.version] = sorted(self._maps[net.version], reverse=True)
        return True

    def lookup(self, addr):
        bits = addr.max_prefixlen
        ai = int(addr)
        for plen in self._plens[addr.version]:
            label = self._maps[addr.version][plen].get(ai >> (bits - plen))
            if label is not None:
                return label
        return None

    def __len__(self):
        return sum(len(m) for v in self._maps.values() for m in v.values())


_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def parse_ip(ip: str):
    """Parse an address, unwrapping IPv4 carried inside IPv6 (mapped, NAT64, 6to4)."""
    ip = (ip or "").split("%", 1)[0]
    a = ipaddress.ip_address(ip)
    if isinstance(a, ipaddress.IPv6Address):
        if a.ipv4_mapped is not None:
            return a.ipv4_mapped
        if a in _NAT64:
            return ipaddress.IPv4Address(int(a) & 0xFFFFFFFF)
        if a.sixtofour is not None:
            return a.sixtofour
    return a


def domain_matches(host: str, pattern: str) -> bool:
    host = host.lower().rstrip(".")
    pattern = pattern.lower().strip().rstrip(".")
    if not pattern:
        return False
    if pattern.startswith("*."):
        base = pattern[2:]
        return host == base or host.endswith("." + base)
    return host == pattern


class NetIntel:
    def __init__(self, config, ranges_path, sign_key: bytes, log=None):
        self.config = config
        self._ranges_path = ranges_path
        self._key = sign_key
        self._log = log or (lambda msg: None)
        self._lock = threading.RLock()
        self._cache: dict = {}
        self._dns: dict = {}           # ip -> (set(hosts), last_seen)
        self._dns_at = 0.0
        self._dns_lock = threading.Lock()
        self.fetched_ranges: dict = {}
        self.ranges_updated = None
        self.ranges_status = "static list only"
        self._load_ranges()
        self.rebuild()

    # ── Ranges ──
    def _load_ranges(self):
        try:
            if self._ranges_path.exists():
                obj, status = signed_loads(self._ranges_path.read_text(encoding="utf-8"), self._key)
                if status == "ok" and isinstance(obj, dict):
                    self.fetched_ranges = obj.get("providers", {})
                    self.ranges_updated = obj.get("fetched")
                    self.ranges_status = f"official feeds from {str(self.ranges_updated)[:16]}"
                elif status != "ok":
                    self.ranges_status = "range cache failed verification; using static list"
                    self._log("WARNING: provider range cache failed integrity check, ignored.")
        except Exception as e:
            self.ranges_status = f"range cache unreadable: {e}"

    def rebuild(self):
        cfg = self.config.snapshot()
        private, user, ai, prov = NetIndex(), NetIndex(), NetIndex(), NetIndex()
        for c in PRIVATE_SUBNETS:
            private.add(c, "private")
        for c in cfg.get("allowed_cidrs", []):
            user.add(c, "allowlist")
        for name, cidrs in AI_PROVIDER_CIDRS.items():
            for c in cidrs:
                ai.add(c, name)
        for name, cidrs in list(STATIC_PROVIDER_CIDRS.items()) + list(self.fetched_ranges.items()):
            for c in cidrs:
                prov.add(c, name)
        with self._lock:
            self._private, self._user, self._ai, self._prov = private, user, ai, prov
            self._domains = [d for d in cfg.get("allowed_domains", []) if d.strip()]
            self._trust_cloud = bool(cfg.get("trust_cloud_ranges", True))
            self._cache.clear()

    # ── Classification ──
    def classify(self, ip: str) -> tuple:
        """Return (is_safe, label, hostname)."""
        with self._lock:
            hit = self._cache.get(ip)
            if hit is not None:
                return hit
        res = self._classify(ip)
        with self._lock:
            if len(self._cache) > 20000:
                self._cache.clear()
            self._cache[ip] = res
        return res

    def _classify(self, ip: str) -> tuple:
        try:
            a = parse_ip(ip)
        except ValueError:
            return False, "Unparsed", ""
        if a.is_loopback or a.is_unspecified or a.is_multicast or self._private.lookup(a):
            return True, "private", ""
        host = self.hostname(ip)
        if self._user.lookup(a):
            return True, "allowlist", host
        if host and any(domain_matches(host, d) for d in self._domains):
            return True, "domain", host
        lbl = self._ai.lookup(a)
        if lbl:
            return True, lbl, host
        if self._trust_cloud:
            lbl = self._prov.lookup(a)
            if lbl:
                return True, lbl, host
        return False, "Unknown", host

    # ── DNS cache (IP -> hostname) ──
    def hostname(self, ip: str) -> str:
        with self._dns_lock:
            hit = self._dns.get(ip.split("%", 1)[0])
        if not hit:
            return ""
        return sorted(hit[0], key=len)[0]

    def refresh_dns(self, force: bool = False, min_interval: float = 5.0) -> bool:
        now = time.time()
        if not force and now - self._dns_at < 15:
            return False
        if now - self._dns_at < min_interval:
            return False
        self._dns_at = now
        pairs = winsys.dns_cache_entries()
        if pairs is None:
            return False
        changed = False
        with self._dns_lock:
            for host, ip in pairs:
                entry = self._dns.get(ip)
                if entry is None:
                    self._dns[ip] = ({host}, now)
                    changed = True
                else:
                    if host not in entry[0]:
                        entry[0].add(host)
                        changed = True
                    self._dns[ip] = (entry[0], now)
            cutoff = now - 3600
            for ip in [k for k, v in self._dns.items() if v[1] < cutoff]:
                del self._dns[ip]
        if changed:
            with self._lock:
                # Only previously-unknown answers can change with new DNS data.
                for k in [k for k, v in self._cache.items() if not v[0] or not v[2]]:
                    del self._cache[k]
        return changed

    def start_background(self):
        def loop():
            while True:
                try:
                    self.refresh_dns()
                except Exception:
                    pass
                time.sleep(20)
        threading.Thread(target=loop, daemon=True, name="dns-cache").start()
        if self.config.get("auto_update_ranges") and self._ranges_stale():
            threading.Thread(target=self.update_ranges, daemon=True, name="range-update").start()

    def _ranges_stale(self) -> bool:
        if not self.ranges_updated:
            return True
        try:
            return datetime.now() - datetime.fromisoformat(self.ranges_updated) > RANGE_FEEDS_MAX_AGE
        except ValueError:
            return True

    # ── Official provider feeds ──
    @staticmethod
    def _fetch_text(url: str, timeout=20) -> str:
        req = urllib.request.Request(url, headers={"User-Agent": "SidekickEDR-range-updater"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read().decode("utf-8")
        except urllib.error.URLError as e:
            # Some Windows certificate stores lack an intermediate; retry with certifi's bundle.
            if not isinstance(getattr(e, "reason", None), ssl.SSLError):
                raise
            try:
                import certifi
            except ImportError:
                raise e
            ctx = ssl.create_default_context(cafile=certifi.where())
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                return r.read().decode("utf-8")

    @classmethod
    def _fetch_json(cls, url: str, timeout=20):
        return json.loads(cls._fetch_text(url, timeout))

    def update_ranges(self) -> tuple:
        providers, errors = {}, []

        def collect(name, fn):
            try:
                cidrs = [c for c in fn() if c]
                nets = []
                for c in cidrs:
                    try:
                        nets.append(ipaddress.ip_network(c.strip(), strict=False))
                    except ValueError:
                        pass
                v4 = ipaddress.collapse_addresses([n for n in nets if n.version == 4])
                v6 = ipaddress.collapse_addresses([n for n in nets if n.version == 6])
                providers[name] = [str(n) for n in list(v4) + list(v6)]
            except Exception as e:
                errors.append(f"{name}: {e}")

        def aws():
            d = self._fetch_json("https://ip-ranges.amazonaws.com/ip-ranges.json")
            return [p["ip_prefix"] for p in d.get("prefixes", [])] + \
                   [p["ipv6_prefix"] for p in d.get("ipv6_prefixes", [])]

        def google():
            out = []
            for u in ("https://www.gstatic.com/ipranges/goog.json", "https://www.gstatic.com/ipranges/cloud.json"):
                d = self._fetch_json(u)
                out += [p.get("ipv4Prefix") or p.get("ipv6Prefix") for p in d.get("prefixes", [])]
            return out

        def cloudflare():
            return (self._fetch_text("https://www.cloudflare.com/ips-v4").split() +
                    self._fetch_text("https://www.cloudflare.com/ips-v6").split())

        def github():
            d = self._fetch_json("https://api.github.com/meta")
            out = []
            for k in ("web", "api", "git", "packages", "pages"):
                out += d.get(k, [])
            return out

        def fastly():
            d = self._fetch_json("https://api.fastly.com/public-ip-list")
            return d.get("addresses", []) + d.get("ipv6_addresses", [])

        for name, fn in (("AWS", aws), ("Google", google), ("Cloudflare", cloudflare),
                         ("GitHub", github), ("Fastly", fastly)):
            collect(name, fn)

        if not providers:
            msg = "Range update failed: " + "; ".join(errors)
            self._log(msg)
            return False, msg
        merged = dict(self.fetched_ranges)
        merged.update(providers)
        now = datetime.now().isoformat(timespec="seconds")
        try:
            atomic_write_text(self._ranges_path, signed_dumps({"fetched": now, "providers": merged}, self._key))
        except OSError as e:
            errors.append(f"save: {e}")
        self.fetched_ranges = merged
        self.ranges_updated = now
        self.ranges_status = f"official feeds from {now[:16]}"
        self.rebuild()
        total = sum(len(v) for v in providers.values())
        msg = f"Provider ranges updated: {total} prefixes from {', '.join(providers)}"
        if errors:
            msg += f" (failed: {'; '.join(errors)})"
        self._log(msg)
        return True, msg
