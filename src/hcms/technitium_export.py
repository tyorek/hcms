"""Technitium JSON export of settings and zone records (lab-automation-plan 0014).

Technitium stores dns.config, allowed/blocked lists and zones/*.zone in binary formats, so HCMS
diffs and baseline triage could only say "binary file changed". This module decodes those files
(DC v7 settings, AZ/BZ v1 lists, DZ v4 zones) into stable JSON under export/ so backups diff as
text and the 0016 DNS churn/protected-record rules can read the records. Secrets inside dns.config
(TLS certificate passwords, TSIG shared secrets, proxy passwords) are never written; DNSSEC private
keys are never exported (a zone holding them is left binary). Zone history and last-modified
timestamps are dropped.
"""

from __future__ import annotations

import json

import struct, io, ipaddress, json

TYPES = {1:"A",2:"NS",5:"CNAME",6:"SOA",12:"PTR",15:"MX",16:"TXT",28:"AAAA",33:"SRV",35:"NAPTR",39:"DNAME",43:"DS",44:"SSHFP",46:"RRSIG",47:"NSEC",48:"DNSKEY",50:"NSEC3",51:"NSEC3PARAM",52:"TLSA",64:"SVCB",65:"HTTPS",99:"SPF",257:"CAA"}
ZONE_TYPES = {0:"Unknown",1:"Primary",2:"Secondary",3:"Stub",4:"Forwarder",5:"SecondaryForwarder",6:"Catalog",7:"SecondaryCatalog"}

class R:
    def __init__(self, data): self.d = data; self.p = 0
    def take(self, n):
        if self.p + n > len(self.d): raise ValueError("truncated at %d" % self.p)
        b = self.d[self.p:self.p+n]; self.p += n; return b
    def u8(self): return self.take(1)[0]
    def bool(self): return self.u8() != 0
    def u16(self): return struct.unpack("<H", self.take(2))[0]
    def i32(self): return struct.unpack("<i", self.take(4))[0]
    def u32(self): return struct.unpack("<I", self.take(4))[0]
    def i64(self): return struct.unpack("<q", self.take(8))[0]
    def sstr(self): return self.take(self.u8()).decode("utf-8", "replace")
    def bstr(self):
        n = 0; shift = 0
        while True:
            b = self.u8(); n |= (b & 0x7f) << shift
            if b < 0x80: break
            shift += 7
        return self.take(n).decode("utf-8", "replace")
    def dt(self): return self.i64()
    def ip(self):
        f = self.u8()
        if f == 1: return str(ipaddress.IPv4Address(self.take(4)))
        if f == 2: return str(ipaddress.IPv6Address(self.take(16)))
        raise ValueError("ip family %d" % f)
    def net(self):
        a = self.ip(); return "%s/%d" % (a, self.u8())
    def nets(self): return [self.net() for _ in range(self.u8())]
    def acl(self): return [("deny " if self.bool() else "allow ") + self.net() for _ in range(self.u8())]
    def ips(self): return [self.ip() for _ in range(self.u8())]
    def ep(self):
        f = self.u8()
        if f == 1: return "%s:%d" % (ipaddress.IPv4Address(self.take(4)), self.u16())
        if f == 2: return "[%s]:%d" % (ipaddress.IPv6Address(self.take(16)), self.u16())
        if f == 3: return "%s:%d" % (self.sstr(), self.u16())
        if f == 4: a = ipaddress.IPv4Address(self.take(4)); p = self.u16(); return "%s:%d%%%s" % (a, p, self.sstr())
        if f == 5: a = ipaddress.IPv6Address(self.take(16)); p = self.u16(); return "[%s]:%d%%%s" % (a, p, self.sstr())
        raise ValueError("endpoint family %d" % f)
    def nsa(self):
        v = self.u8()
        if v == 1:
            out = []
            if self.bool(): out.append(self.sstr())
            if self.bool(): out.append(self.ep())
            if self.bool(): out.append(self.ep())
            return " ".join(out)
        if v == 2: return self.sstr()
        if v == 3:
            proto = self.u8(); return "%d:%s" % (proto, self.sstr())
        raise ValueError("nsa version %d" % v)
    def name(self, depth=0):
        labels = []
        while True:
            n = self.u8()
            if n == 0: break
            if n & 0xC0 == 0xC0:
                off = ((n << 8) | self.u8()) & 0x3FFF
                save = self.p; self.p = off
                labels.append(self.name(depth+1)); self.p = save
                break
            labels.append(self.take(n).decode("ascii", "replace"))
        return ".".join(l for l in labels if l) or "@"

def rdata(r, typ, start, length):
    end = start + length
    t = TYPES.get(typ, str(typ))
    if t == "A": v = str(ipaddress.IPv4Address(r.take(4)))
    elif t == "AAAA": v = str(ipaddress.IPv6Address(r.take(16)))
    elif t in ("NS","CNAME","PTR","DNAME"): v = r.name()
    elif t == "SOA":
        m = r.name(); rp = r.name(); serial, refresh, retry, expire, minimum = struct.unpack(">IIIII", r.take(20))
        v = {"primaryNameServer": m, "responsiblePerson": rp, "serial": serial, "refresh": refresh, "retry": retry, "expire": expire, "minimum": minimum}
    elif t == "MX": pref = struct.unpack(">H", r.take(2))[0]; v = "%d %s" % (pref, r.name())
    elif t == "SRV":
        pr, w, po = struct.unpack(">HHH", r.take(6)); v = "%d %d %d %s" % (pr, w, po, r.name())
    elif t in ("TXT","SPF"):
        parts = []
        while r.p < end:
            parts.append(r.take(r.u8()).decode("utf-8", "replace"))
        v = parts
    elif t == "CAA":
        fl = r.u8(); tag = r.take(r.u8()).decode(); v = '%d %s "%s"' % (fl, tag, r.d[r.p:end].decode("utf-8","replace"))
    else:
        v = "\\# %d %s" % (length, r.d[start:end].hex())
    r.p = end
    return v

def rr(r):
    name = r.name()
    typ, cls, ttl = struct.unpack(">HHI", r.take(8))
    ln = struct.unpack(">H", r.take(2))[0]
    start = r.p
    val = rdata(r, typ, start, ln)
    return {"name": name, "type": TYPES.get(typ, "TYPE%d" % typ), "class": cls, "ttl": ttl, "rData": val}

def rec_info(r, typ):
    outer = r.u8()
    info = {}
    if outer >= 9:
        v = r.u8()
        if v not in (1, 2): raise ValueError("record info version %d" % v)
        info["disabled"] = r.bool(); info["comments"] = r.sstr()
        if v >= 2:
            info["lastModified"] = r.dt(); info["expiryTtl"] = r.u32()
        if typ == "SOA":
            ev = r.u8()
            if ev == 1:
                info["primaryNameServers"] = [r.nsa() for _ in range(r.u8())]
                info["zoneTransferProtocol"] = r.u8(); info["tsigKeyName"] = r.sstr(); info["useSoaSerialDateScheme"] = r.bool()
            elif ev == 2:
                info["useSoaSerialDateScheme"] = r.bool()
            elif ev != 0: raise ValueError("soa ext %d" % ev)
        elif typ == "NS":
            ev = r.u8()
            if ev == 1: info["glue"] = [rr(r) for _ in range(r.u8())]
            elif ev != 0: raise ValueError("ns ext %d" % ev)
        elif typ in ("SVCB", "HTTPS"):
            ev = r.u8()
            if ev == 1: info["autoIpv4Hint"] = r.bool(); info["autoIpv6Hint"] = r.bool()
            elif ev != 0: raise ValueError("svcb ext %d" % ev)
        else:
            ev = r.u8()
            if ev != 0: raise ValueError("ext %d" % ev)
    else:
        raise ValueError("old record info version %d" % outer)
    return info

def tsig_names(r): return sorted(r.sstr() for _ in range(r.u8()))

def history(r):
    out = []
    for _ in range(r.i32()):
        rec = rr(r)
        if r.bool():
            outer = r.u8()
            # HistoryRecordInfo
            if outer >= 9:
                hv = r.u8()
                if hv != 1: raise ValueError("history version %d" % hv)
                r.dt()
            else:
                r.bool()
        out.append(rec)
    return out

def policies(r):
    out = {}
    for _ in range(r.i32()):
        key = r.sstr().lower(); m = {}
        for _ in range(r.u8()):
            dom = r.sstr().lower(); m[dom] = [struct.unpack("<H", r.take(2))[0] for _ in range(r.u8())]
        out[key] = m
    return out

def dnssec_keys(r):
    n = r.u8()
    if n: raise ValueError("dnssec private keys present (%d); skipped" % n)
    return n

def zone_info(r):
    v = r.u8(); info = {"infoVersion": v}
    if v < 12: raise ValueError("zone info version %d unsupported" % v)
    info["name"] = r.sstr(); t = r.u8(); info["type"] = ZONE_TYPES.get(t, str(t))
    info["_lastModified"] = r.dt(); info["disabled"] = r.bool()
    zt = info["type"]
    if zt in ("Primary","Secondary","Stub","Forwarder","SecondaryForwarder"):
        info["catalog"] = r.sstr()
    if zt in ("Primary","Forwarder"):
        info["overrideCatalogQueryAccess"] = r.bool(); info["overrideCatalogZoneTransfer"] = r.bool(); info["overrideCatalogNotify"] = r.bool()
    elif zt == "Secondary":
        info["overrideCatalogQueryAccess"] = r.bool(); info["overrideCatalogZoneTransfer"] = r.bool(); info["overrideCatalogPrimaryNameServers"] = r.bool()
    elif zt in ("Stub","SecondaryForwarder"):
        info["overrideCatalogQueryAccess"] = r.bool()
    if zt != "Unknown":
        info["queryAccess"] = r.u8(); info["queryAccessNetworkACL"] = r.acl()
    if zt in ("Primary","Secondary","Forwarder","Catalog","SecondaryCatalog"):
        info["zoneTransfer"] = r.u8(); info["zoneTransferNetworkACL"] = r.acl(); info["zoneTransferTsigKeyNames"] = tsig_names(r)
    if zt in ("Primary","Secondary","Forwarder","Catalog"):
        info["_historyCount"] = len(history(r))
    if zt in ("Primary","Secondary","Forwarder","Catalog","SecondaryCatalog"):
        info["notify"] = r.u8(); info["notifyNameServers"] = r.ips()
    if zt == "Catalog" and v >= 13:
        info["notifySecondaryCatalogNameServers"] = r.ips()
    if zt in ("Primary","Secondary","Forwarder","Stub","SecondaryForwarder") and zt != "Stub":
        info["update"] = r.u8(); info["updateNetworkACL"] = r.acl()
    if zt == "SecondaryForwarder":
        pass
    if zt in ("Primary","Forwarder"):
        info["updateSecurityPolicies"] = policies(r)
    if zt == "Primary" or (zt == "Secondary" and v >= 14):
        info["dnssecPrivateKeyCount"] = dnssec_keys(r)
    if zt in ("Secondary","Stub","SecondaryForwarder","SecondaryCatalog"):
        info["primaryNameServerAddresses"] = [r.nsa() for _ in range(r.u8())]
    if zt in ("Secondary","SecondaryForwarder","SecondaryCatalog"):
        info["primaryZoneTransferProtocol"] = r.u8(); info["primaryZoneTransferTsigKeyName"] = r.sstr()
    if zt in ("Secondary","Stub","SecondaryForwarder","SecondaryCatalog"):
        info["_expiry"] = r.dt()
    if zt == "Secondary":
        info["validateZone"] = r.bool(); info["_validationFailed"] = r.bool()
    if zt == "SecondaryCatalog":
        pass
    return info

def parse_zone(data):
    r = R(data)
    if r.take(2) != b"DZ": raise ValueError("not DZ")
    fv = r.u8()
    if fv != 4: raise ValueError("zone file version %d" % fv)
    info = zone_info(r)
    n = r.i32()
    recs = []
    for _ in range(n):
        rec = rr(r); rec["info"] = rec_info(r, rec["type"]); recs.append(rec)
    return info, recs, len(data) - r.p

RECURSION = {0:"Deny",1:"Allow",2:"AllowOnlyForPrivateNetworks",3:"UseSpecifiedNetworkACL"}
def parse_dc(data):
    r = R(data)
    if r.take(2) != b"DC": raise ValueError("not DC")
    v = r.u8(); s = {"configVersion": v}
    if v != 7: raise ValueError("DC version %d unsupported" % v)
    s["dnsServerDomain"] = r.sstr()
    s["dnsServerLocalEndPoints"] = [r.ep() for _ in range(r.u8())]
    s["dnsServerIPv4SourceAddresses"] = r.nets()
    s["dnsServerIPv6SourceAddresses"] = r.nets()
    s["defaultRecordTtl"] = r.u32(); s["defaultNsRecordTtl"] = r.u32(); s["defaultSoaRecordTtl"] = r.u32()
    s["defaultResponsiblePerson"] = r.bstr()
    s["useSoaSerialDateScheme"] = r.bool(); s["minSoaRefresh"] = r.u32(); s["minSoaRetry"] = r.u32()
    s["zoneTransferAllowedNetworks"] = r.nets(); s["notifyAllowedNetworks"] = r.nets()
    s["enableCheckForUpdate"] = r.bool(); s["enableAutomaticUpdate"] = r.bool()
    s["ipv6Mode"] = r.u8()
    s["enableUdpSocketPool"] = r.bool(); s["socketPoolExcludedPorts"] = [r.u16() for _ in range(r.u16())]
    s["udpPayloadSize"] = r.u16(); s["dnssecValidation"] = r.bool(); s["eDnsClientSubnet"] = r.bool()
    s["eDnsClientSubnetIPv4PrefixLength"] = r.u8(); s["eDnsClientSubnetIPv6PrefixLength"] = r.u8()
    s["eDnsClientSubnetIpv4Override"] = r.net() if r.bool() else None
    s["eDnsClientSubnetIpv6Override"] = r.net() if r.bool() else None
    s["qpmPrefixLimitsIPv4"] = [[r.i32(), r.i32(), r.i32()] for _ in range(r.u8())]
    s["qpmPrefixLimitsIPv6"] = [[r.i32(), r.i32(), r.i32()] for _ in range(r.u8())]
    s["qpmLimitSampleMinutes"] = r.i32(); s["qpmLimitUdpTruncationPercentage"] = r.i32(); s["qpmLimitBypassList"] = r.nets()
    for k in ("clientTimeout","tcpSendTimeout","tcpReceiveTimeout","quicIdleTimeout","quicMaxInboundStreams","listenBacklog","udpSendBufferSizeKB","udpReceiveBufferSizeKB"):
        s[k] = r.i32()
    s["maxConcurrentResolutionsPerCore"] = r.u16()
    s["enableEDnsClientSubnetSourceAddress"] = r.bool()
    for k in ("enableDnsOverUdpProxy","enableDnsOverTcpProxy","enableDnsOverHttp","enableDnsOverHttpUnixSocket","enableDnsOverHttpsUnixSocket","enableDnsOverTls","enableDnsOverHttps","enableDnsOverHttp3","enableDnsOverQuic","enableDnsOverHttpHelpRedirect"):
        s[k] = r.bool()
    for k in ("dnsOverUdpProxyPort","dnsOverTcpProxyPort","dnsOverHttpPort"):
        s[k] = r.i32()
    s["dnsOverHttpUnixSocket"] = r.sstr(); s["dnsOverHttpsUnixSocket"] = r.sstr()
    for k in ("dnsOverTlsPort","dnsOverHttpsPort","dnsOverQuicPort"):
        s[k] = r.i32()
    s["dnsReverseProxyNetworkACL"] = r.acl()
    s["dnsTlsCertificatePath"] = r.sstr()
    s["dnsTlsCertificatePassword"] = "[set]" if r.sstr() else ""
    s["dnsOverHttpRealIpHeader"] = r.sstr()
    keys = []
    for _ in range(r.u8()):
        kn = r.sstr(); sec = r.sstr(); alg = r.u8()
        keys.append({"keyName": kn, "algorithm": alg, "sharedSecret": "[redacted]" if sec else ""})
    s["tsigKeys"] = keys
    s["recursion"] = RECURSION.get(r.u8()); s["recursionNetworkACL"] = r.acl()
    s["randomizeName"] = r.bool(); s["qnameMinimization"] = r.bool(); s["locallyServedDnsZones"] = r.bool()
    for k in ("resolverRetries","resolverTimeout","resolverConcurrency","resolverMaxStackCount"):
        s[k] = r.i32()
    s["saveCacheToDisk"] = r.bool(); s["serveStale"] = r.bool()
    for k in ("serveStaleTtl","serveStaleAnswerTtl","serveStaleResetTtl"):
        s[k] = r.u32()
    s["serveStaleMaxWaitTime"] = r.i32(); s["cacheMaximumEntries"] = r.i64()
    for k in ("cacheMinimumRecordTtl","cacheMaximumRecordTtl","cacheNegativeRecordTtl","cacheFailureRecordTtl"):
        s[k] = r.u32()
    s["enableCachePrefetch"] = r.bool(); s["cachePrefetchEligibility"] = r.i32(); s["cachePrefetchTrigger"] = r.i32()
    s["enableBlocking"] = r.bool(); s["allowTxtBlockingReport"] = r.bool(); s["blockingBypassList"] = r.nets()
    s["blockingType"] = r.u8()
    s["customBlockingAddresses"] = [r.ip() for _ in range(r.u8())]
    s["blockingAnswerTtl"] = r.u32()
    pt = r.u8(); proxy = {"type": pt}
    if pt != 0:
        proxy["address"] = r.sstr(); proxy["port"] = r.i32()
        if r.bool():
            proxy["username"] = r.sstr(); r.sstr(); proxy["password"] = "[redacted]"
        proxy["bypassList"] = [r.sstr() for _ in range(r.u8())]
    s["proxy"] = proxy
    s["forwarders"] = [r.nsa() for _ in range(r.u8())]
    s["concurrentForwarding"] = r.bool()
    for k in ("forwarderRetries","forwarderTimeout","forwarderConcurrency"):
        s[k] = r.i32()
    s["ignoreResolverLogs"] = r.bool(); s["logQueries"] = r.bool(); s["enableInMemoryStats"] = r.bool(); s["maxStatFileDays"] = r.i32()
    return s, len(data) - r.p

def parse_list(data, magic):
    r = R(data)
    if r.take(2) != magic: raise ValueError("bad magic")
    v = r.u8()
    if v != 1: raise ValueError("version %d" % v)
    n = r.i32()
    return sorted(r.sstr() for _ in range(n)), len(data) - r.p



EXPORT_PREFIX = "export/"


def _json_bytes(obj) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def zone_export(data: bytes) -> bytes:
    """Decode a Technitium binary zone file (DZ v4) into stable, text JSON."""
    info, recs, left = parse_zone(data)
    if left:
        raise ValueError("trailing bytes in zone file: %d" % left)
    zone = {k: v for k, v in info.items() if not k.startswith("_") and k != "infoVersion"}
    records = []
    for rec in recs:
        item = {"name": rec["name"], "type": rec["type"], "ttl": rec["ttl"], "rData": rec["rData"]}
        meta = rec.get("info") or {}
        if meta.get("disabled"):
            item["disabled"] = True
        if meta.get("comments"):
            item["comments"] = meta["comments"]
        if meta.get("expiryTtl"):
            item["expiryTtl"] = meta["expiryTtl"]
        for key in ("primaryNameServers", "zoneTransferProtocol", "tsigKeyName", "useSoaSerialDateScheme",
                    "autoIpv4Hint", "autoIpv6Hint"):
            if key in meta:
                item[key] = meta[key]
        if meta.get("glue"):
            item["glue"] = [{"name": g["name"], "type": g["type"], "rData": g["rData"]} for g in meta["glue"]]
        records.append(item)
    records.sort(key=lambda x: (x["name"].lower(), x["type"], json.dumps(x["rData"], sort_keys=True)))
    zone["records"] = records
    return _json_bytes(zone)


def settings_export(data: bytes) -> bytes:
    settings, left = parse_dc(data)
    if left:
        raise ValueError("trailing bytes in dns.config: %d" % left)
    return _json_bytes(settings)


def list_export(data: bytes, magic: bytes) -> bytes:
    names, left = parse_list(data, magic)
    if left:
        raise ValueError("trailing bytes in list file: %d" % left)
    return _json_bytes({"domains": names})


def _zone_export_path(path: str) -> str:
    rel = path.replace("\\", "/")
    if rel.lower().startswith("zones/"):
        rel = rel[len("zones/"):]
    if rel.lower().endswith(".zone"):
        rel = rel[: -len(".zone")]
    return EXPORT_PREFIX + "zones/" + rel + ".json"


def technitium_json_export(files: dict[str, bytes]) -> tuple[dict[str, bytes], list[str]]:
    """Return ({export path: json bytes}, [warnings]) decoded from the binary Technitium backup files."""
    out: dict[str, bytes] = {}
    warnings: list[str] = []
    for path, data in sorted(files.items()):
        norm = path.replace("\\", "/")
        low = norm.lower()
        try:
            if low == "dns.config" and data[:2] == b"DC":
                out[EXPORT_PREFIX + "settings.json"] = settings_export(data)
            elif low == "allowed.config" and data[:2] == b"AZ":
                out[EXPORT_PREFIX + "allowed.json"] = list_export(data, b"AZ")
            elif low == "blocked.config" and data[:2] == b"BZ":
                out[EXPORT_PREFIX + "blocked.json"] = list_export(data, b"BZ")
            elif low.startswith("zones/") and low.endswith(".zone") and data[:2] == b"DZ":
                out[_zone_export_path(norm)] = zone_export(data)
        except Exception as exc:  # keep the binary file; never fail a backup over the export
            warnings.append(f"Technitium JSON export skipped {norm}: {exc}")
    return out, warnings


def _is_binary_source(path: str, data: bytes) -> bool:
    low = path.replace("\\", "/").lower()
    if low == "dns.config":
        return data[:2] == b"DC"
    if low == "allowed.config":
        return data[:2] == b"AZ"
    if low == "blocked.config":
        return data[:2] == b"BZ"
    if low.startswith("zones/") and low.endswith(".zone"):
        return data[:2] == b"DZ"
    return False


def readable_technitium_files(files: dict[str, bytes]) -> dict[str, bytes]:
    """View of a Technitium backup where binary settings/zone files are replaced by their JSON export.

    Stored export/ files are dropped and regenerated from the binary sources so old backups (taken
    before the export existed) and new backups compare on the same representation. A binary file
    that cannot be decoded is kept as-is, so an unreadable change is still reported.
    """
    exported, _warnings = technitium_json_export(files)
    if not exported and not any(p.replace("\\", "/").lower().startswith(EXPORT_PREFIX) for p in files):
        return files
    out: dict[str, bytes] = {}
    for path, data in files.items():
        low = path.replace("\\", "/").lower()
        if low.startswith(EXPORT_PREFIX):
            continue
        if _is_binary_source(path, data):
            target = {
                "dns.config": EXPORT_PREFIX + "settings.json",
                "allowed.config": EXPORT_PREFIX + "allowed.json",
                "blocked.config": EXPORT_PREFIX + "blocked.json",
            }.get(low) or _zone_export_path(path)
            if target in exported:
                continue
        out[path] = data
    out.update(exported)
    return out
