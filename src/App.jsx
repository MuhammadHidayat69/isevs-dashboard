import React, { useState, useMemo, useEffect, useRef } from "react";
import Papa from "papaparse";
import {
  ShieldAlert, AlertTriangle, AlertCircle, Info, UploadCloud, RefreshCw,
  ChevronDown, ChevronUp, Network, Globe, Activity, CheckCircle2, Search,
  Server, Clock, X, FileWarning,
} from "lucide-react";
import {
  ResponsiveContainer, BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip,
  PieChart, Pie, Cell,
} from "recharts";

/* ----------------------------- design tokens -----------------------------
   "Analyst's case file" direction: warm kraft paper, typewriter + rubber-stamp
   visual language, instead of a glowing dark dashboard. */
const C = {
  void: "#E6DCC2", panel: "#F3EBD6", panel2: "#EAE0C4", hair: "#C2B38C",
  fog: "#6C6147", fogDim: "#9C9070", paper: "#241F14",
  amber: "#8A4326", amberSoft: "rgba(138,67,38,0.13)",
  teal: "#4B7456", critical: "#9E3A2B", high: "#BD6B33", medium: "#AD8526", low: "#3D6A89",
};
const SEV_META = {
  critical: { color: C.critical, label: "Critical", Icon: ShieldAlert, weight: 70 },
  high: { color: C.high, label: "High", Icon: AlertTriangle, weight: 50 },
  medium: { color: C.medium, label: "Medium", Icon: AlertCircle, weight: 25 },
  low: { color: C.low, label: "Low", Icon: Info, weight: 10 },
};
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };
const CAT_META = {
  dns: { label: "DNS", Icon: Globe },
  recon: { label: "Reconnaissance", Icon: Search },
  connection: { label: "Connections", Icon: Network },
  ioc: { label: "Indicators of Compromise", Icon: ShieldAlert },
};

/* -------------------------------- helpers -------------------------------- */
const PORT_SCAN_THRESHOLD = 6;
const SWEEP_THRESHOLD = 6;
const ICMP_SWEEP_THRESHOLD = 4;
const DNS_GROUP_THRESHOLD = 5;
const LONG_DOMAIN_LEN = 35;
const BEACON_MIN_COUNT = 4;
const BEACON_CV_THRESHOLD = 0.2;
const EXFIL_BYTES_THRESHOLD = 300000;
const SUSPICIOUS_PORTS = {
  4444: "commonly associated with Metasploit and remote-access payloads",
  1337: "a port frequently reused by attacker tooling",
  31337: "a long-standing backdoor port from early intrusion tools",
  6667: "IRC, occasionally repurposed for legacy botnet command-and-control",
  12345: "historically associated with NetBus-style remote-access trojans",
  54321: "historically associated with backdoor trojans",
  9001: "sometimes used by Tor relays or custom command-and-control frameworks",
};
const BLOCKLIST_IPS = new Set(["203.0.113.99"]);

function normalizeKey(k) { return (k || "").toLowerCase().replace(/[^a-z0-9]/g, ""); }
const KEY_SYNONYMS = {
  time: ["time", "timestamp", "frametimerelative", "ts"],
  src: ["source", "src", "srcip", "ipsrc"],
  dst: ["destination", "dst", "dstip", "ipdst"],
  srcPort: ["srcport", "sport", "tcpsrcport", "udpsrcport"],
  dstPort: ["dstport", "dport", "tcpdstport", "udpdstport"],
  protocol: ["protocol", "proto"],
  length: ["length", "len", "bytes", "framelen"],
  info: ["info", "details", "description"],
};
function lookupCanonical(normKey) {
  for (const canon in KEY_SYNONYMS) if (KEY_SYNONYMS[canon].includes(normKey)) return canon;
  return null;
}
function parseTimeValue(raw) {
  if (raw === null || raw === undefined || raw === "") return null;
  const s = String(raw).trim();
  if (/^-?[0-9]+(\.[0-9]+)?$/.test(s)) return parseFloat(s);
  const ms = Date.parse(s);
  return isNaN(ms) ? null : ms / 1000;
}
function extractPortsFromInfo(info) {
  if (!info) return null;
  const m = info.match(/(\d{1,5})\s*(?:→|->|>)\s*(\d{1,5})/);
  return m ? { srcPort: parseInt(m[1], 10), dstPort: parseInt(m[2], 10) } : null;
}
function extractDomainFromInfo(info) {
  if (!info) return null;
  const m = info.match(/\b(?:A|AAAA|CNAME|TXT|MX|NS)\s+([a-z0-9][a-z0-9.-]*\.[a-z]{2,})/i)
    || info.match(/query\s+(?:0x[0-9a-f]+\s+)?[A-Z]+\s+([a-z0-9.-]+\.[a-z]{2,})/i);
  return m ? m[1].toLowerCase() : null;
}
function getBaseDomain(domain) {
  const parts = domain.split(".");
  return parts.length >= 2 ? parts.slice(-2).join(".") : domain;
}
function isPrivateIP(ip) {
  if (!ip) return true;
  if (/^10\./.test(ip)) return true;
  if (/^192\.168\./.test(ip)) return true;
  if (/^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(ip)) return true;
  if (/^127\./.test(ip)) return true;
  return false;
}
function normalizeRow(obj) {
  const row = { time: null, rawTime: "", src: "", dst: "", srcPort: null, dstPort: null, protocol: "", length: null, info: "", domain: null };
  for (const k in obj) {
    const canon = lookupCanonical(normalizeKey(k));
    if (!canon) continue;
    const val = obj[k];
    if (canon === "time") { row.rawTime = val; row.time = parseTimeValue(val); }
    else if (canon === "srcPort" || canon === "dstPort" || canon === "length") {
      const n = parseInt(val, 10); row[canon] = isNaN(n) ? null : n;
    } else row[canon] = (val || "").toString().trim();
  }
  if ((row.srcPort === null || row.dstPort === null) && row.info) {
    const p = extractPortsFromInfo(row.info);
    if (p) { row.srcPort = row.srcPort ?? p.srcPort; row.dstPort = row.dstPort ?? p.dstPort; }
  }
  if (row.protocol.toUpperCase() === "DNS" || row.dstPort === 53 || row.srcPort === 53) {
    row.domain = extractDomainFromInfo(row.info);
    if (!row.protocol) row.protocol = "DNS";
  }
  return row;
}
function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}
function formatDuration(s) {
  if (s < 60) return `${s.toFixed(0)}s`;
  return `${Math.floor(s / 60)}m ${Math.round(s % 60)}s`;
}
let idCounter = 0;
function nextId() { idCounter += 1; return `a${idCounter}`; }

/* deterministic tiny rotation so cards look hand-set, not jittery on re-render */
function microRotation(seed, spread = 1.6) {
  const s = String(seed);
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) % 1000;
  return ((h / 1000) * spread * 2 - spread).toFixed(2);
}

/* ----------------------------- demo data ----------------------------- */
function generateDemoData() {
  const rows = [];
  const rnd = (a, b) => Math.floor(Math.random() * (b - a + 1)) + a;
  const srcPort = () => rnd(1024, 65535);
  const internal = ["192.168.1.10", "192.168.1.15", "192.168.1.22", "192.168.1.30", "192.168.1.41", "192.168.1.55"];
  const externalBenign = ["203.0.113.10", "198.51.100.20", "198.51.100.21", "203.0.113.30", "192.0.2.40"];
  const domains = ["google.com", "github.com", "microsoft.com", "cloudflare.com", "wikipedia.org"];

  // background benign traffic
  for (let i = 0; i < 55; i++) {
    const t = Math.random() * 600;
    const s = internal[rnd(0, internal.length - 1)];
    const d = externalBenign[rnd(0, externalBenign.length - 1)];
    const port = Math.random() < 0.7 ? 443 : 80;
    const sp = srcPort();
    rows.push({ time: t, rawTime: t.toFixed(6), src: s, dst: d, srcPort: sp, dstPort: port,
      protocol: port === 443 ? "TLSv1.2" : "HTTP", length: rnd(60, 1500),
      info: `${sp} → ${port} [ACK] Seq=${rnd(1, 9000)} Win=64240 Len=${rnd(0, 800)}`, domain: null });
  }
  for (let i = 0; i < 16; i++) {
    const t = Math.random() * 600;
    const s = internal[rnd(0, internal.length - 1)];
    const dom = domains[rnd(0, domains.length - 1)];
    const sp = srcPort();
    rows.push({ time: t, rawTime: t.toFixed(6), src: s, dst: "192.168.1.1", srcPort: sp, dstPort: 53,
      protocol: "DNS", length: rnd(60, 90), info: `Standard query 0x${rnd(1000, 9999)} A ${dom}`, domain: dom });
  }

  // port scan: external attacker probing an internal host
  const scanPorts = [21, 22, 23, 25, 80, 110, 139, 443, 445, 3306, 3389, 8080];
  let scanT = 120;
  for (const p of scanPorts) {
    scanT += Math.random() * 0.8;
    const sp = srcPort();
    rows.push({ time: scanT, rawTime: scanT.toFixed(6), src: "198.51.100.77", dst: "192.168.1.20",
      srcPort: sp, dstPort: p, protocol: "TCP", length: 60,
      info: `${sp} → ${p} [SYN] Seq=0 Win=1024 Len=0`, domain: null });
  }

  // DNS tunneling: long random subdomains under one base domain
  let dnsT = 200;
  const hex = () => Array.from({ length: rnd(16, 24) }, () => "0123456789abcdef"[rnd(0, 15)]).join("");
  for (let i = 0; i < 18; i++) {
    dnsT += Math.random() * 3;
    const sub = hex();
    rows.push({ time: dnsT, rawTime: dnsT.toFixed(6), src: "192.168.1.41", dst: "192.168.1.1",
      srcPort: srcPort(), dstPort: 53, protocol: "DNS", length: rnd(95, 145),
      info: `Standard query 0x${rnd(1000, 9999)} A ${sub}.sync-relay.test`, domain: `${sub}.sync-relay.test` });
  }

  // beaconing / C2 to a flagged IoC address on a suspicious port, every ~60s
  for (let i = 0; i < 10; i++) {
    const t = 5 + i * 60 + (Math.random() * 2 - 1);
    const sp = srcPort();
    rows.push({ time: t, rawTime: t.toFixed(6), src: "192.168.1.55", dst: "203.0.113.99",
      srcPort: sp, dstPort: 4444, protocol: "TCP", length: rnd(70, 90),
      info: `${sp} → 4444 [PSH, ACK] Seq=${i * 24} Win=2048 Len=24`, domain: null });
  }

  // large outbound transfer (possible exfiltration)
  let exfilT = 300;
  for (let i = 0; i < 9; i++) {
    exfilT += Math.random() * 3;
    const sp = srcPort();
    rows.push({ time: exfilT, rawTime: exfilT.toFixed(6), src: "192.168.1.22", dst: "198.51.100.50",
      srcPort: sp, dstPort: 443, protocol: "TLSv1.2", length: 65000,
      info: `${sp} → 443 [PSH, ACK] Seq=${i * 65000} Win=64240 Len=65000`, domain: null });
  }

  rows.sort((a, b) => a.time - b.time);
  return rows;
}

/* ----------------------------- detection engine ----------------------------- */
function detectDNS(rows) {
  const alerts = [];
  const dnsRows = rows.filter((r) => r.protocol === "DNS" || r.dstPort === 53);
  const groups = {};
  for (const r of dnsRows) {
    if (!r.domain) continue;
    const base = getBaseDomain(r.domain);
    (groups[base] = groups[base] || []).push(r);
  }
  for (const base in groups) {
    const g = groups[base];
    const longOnes = g.filter((r) => r.domain.length > LONG_DOMAIN_LEN);
    const uniqueSub = new Set(g.map((r) => r.domain)).size;
    if (g.length >= DNS_GROUP_THRESHOLD && (longOnes.length >= 3 || uniqueSub >= DNS_GROUP_THRESHOLD)) {
      alerts.push({
        id: nextId(), category: "dns", severity: "high",
        title: `Unusual volume of DNS lookups under ${base}`,
        summary: `${g.length} DNS queries were made to ${uniqueSub} distinct, randomized-looking subdomains of ${base} in a short span. Real applications rarely generate this many unique lookups under one domain.`,
        why: "Attackers sometimes hide stolen data or commands inside DNS queries, since DNS traffic is often allowed through firewalls without close inspection. A burst of long, random-looking subdomain queries is a classic sign of this technique, known as DNS tunneling.",
        recommendation: `Investigate the device making these queries and consider blocking lookups to ${base} until you've confirmed it's legitimate.`,
        evidence: g.slice(0, 6),
      });
    }
  }
  const nonstandard = rows.filter((r) => r.protocol === "DNS" && r.dstPort && r.dstPort !== 53);
  if (nonstandard.length > 0) {
    alerts.push({
      id: nextId(), category: "dns", severity: "medium",
      title: "DNS-style traffic seen on a non-standard port",
      summary: `${nonstandard.length} packet(s) that look like DNS queries were sent to a port other than 53.`,
      why: "Legitimate DNS almost always uses port 53. Traffic that mimics DNS on another port can be an attempt to disguise other activity as routine name lookups.",
      recommendation: "Confirm what process is generating this traffic and whether the destination port is expected for your environment.",
      evidence: nonstandard.slice(0, 6),
    });
  }
  return alerts;
}

function detectRecon(rows) {
  const alerts = [];
  const connRows = rows.filter((r) => r.src && r.dst && r.protocol !== "DNS");
  const pairPorts = {};
  for (const r of connRows) {
    if (!r.dstPort) continue;
    const key = `${r.src}|${r.dst}`;
    (pairPorts[key] = pairPorts[key] || { ports: new Set(), rows: [] });
    pairPorts[key].ports.add(r.dstPort);
    pairPorts[key].rows.push(r);
  }
  for (const key in pairPorts) {
    const { ports, rows: evRows } = pairPorts[key];
    if (ports.size >= PORT_SCAN_THRESHOLD) {
      const [src, dst] = key.split("|");
      alerts.push({
        id: nextId(), category: "recon", severity: "high",
        title: `Port scan detected from ${src} against ${dst}`,
        summary: `${src} attempted connections to ${ports.size} different ports on ${dst} (including ${Array.from(ports).slice(0, 6).join(", ")}) in a short window.`,
        why: "Probing many ports on a single host in quick succession is how attackers map out which services are running before deciding how to break in. This pattern almost never happens during normal use.",
        recommendation: `Block or closely monitor traffic from ${src} and confirm whether ${dst} has any exposed services that shouldn't be public.`,
        evidence: evRows.slice(0, 6),
      });
    }
  }
  const srcPortIPs = {};
  for (const r of connRows) {
    if (!r.dstPort) continue;
    const key = `${r.src}|${r.dstPort}`;
    (srcPortIPs[key] = srcPortIPs[key] || { ips: new Set(), rows: [] });
    srcPortIPs[key].ips.add(r.dst);
    srcPortIPs[key].rows.push(r);
  }
  for (const key in srcPortIPs) {
    const { ips, rows: evRows } = srcPortIPs[key];
    if (ips.size >= SWEEP_THRESHOLD) {
      const [src, port] = key.split("|");
      alerts.push({
        id: nextId(), category: "recon", severity: "medium",
        title: `${src} swept port ${port} across ${ips.size} hosts`,
        summary: `${src} reached out to the same port (${port}) on ${ips.size} different destination addresses.`,
        why: "Checking one specific port across many machines is a common way to discover which hosts on a network are running a particular service, often a precursor to a targeted attack.",
        recommendation: `Verify whether ${src} is an authorized scanner (such as an internal vulnerability scanner) or an unexpected device.`,
        evidence: evRows.slice(0, 6),
      });
    }
  }
  const icmpRows = rows.filter((r) => r.protocol === "ICMP" && r.src && r.dst);
  const icmpBySrc = {};
  for (const r of icmpRows) (icmpBySrc[r.src] = icmpBySrc[r.src] || { ips: new Set(), rows: [] }), icmpBySrc[r.src].ips.add(r.dst), icmpBySrc[r.src].rows.push(r);
  for (const src in icmpBySrc) {
    const { ips, rows: evRows } = icmpBySrc[src];
    if (ips.size >= ICMP_SWEEP_THRESHOLD) {
      alerts.push({
        id: nextId(), category: "recon", severity: "low",
        title: `Ping sweep from ${src}`,
        summary: `${src} sent ICMP echo requests to ${ips.size} different addresses.`,
        why: "Pinging a range of addresses is a quick way to discover which hosts are alive on a network before further probing.",
        recommendation: `Confirm whether ${src} is a known monitoring tool; if not, watch for follow-up scanning from the same address.`,
        evidence: evRows.slice(0, 6),
      });
    }
  }
  return alerts;
}

function detectConnections(rows) {
  const alerts = [];
  const pairs = {};
  for (const r of rows) {
    if (!r.src || !r.dst || r.protocol === "DNS") continue;
    const key = `${r.src}|${r.dst}`;
    (pairs[key] = pairs[key] || []).push(r);
  }
  for (const key in pairs) {
    const evRows = pairs[key];
    const [src, dst] = key.split("|");
    const portHit = evRows.find((r) => r.dstPort && SUSPICIOUS_PORTS[r.dstPort]);
    if (portHit) {
      alerts.push({
        id: nextId(), category: "connection", severity: "medium",
        title: `Connection to commonly abused port ${portHit.dstPort}`,
        summary: `${src} connected to ${dst} on port ${portHit.dstPort}, ${SUSPICIOUS_PORTS[portHit.dstPort]}.`,
        why: "While not proof of compromise on its own, this port is rarely used for legitimate business traffic, so it's worth a closer look.",
        recommendation: `Check what process on ${src} opened this connection and whether ${dst} is a recognized, trusted destination.`,
        evidence: evRows.slice(0, 6),
      });
    }
    const withTime = evRows.filter((r) => r.time !== null).sort((a, b) => a.time - b.time);
    if (withTime.length >= BEACON_MIN_COUNT) {
      const diffs = [];
      for (let i = 1; i < withTime.length; i++) diffs.push(withTime[i].time - withTime[i - 1].time);
      const mean = diffs.reduce((a, b) => a + b, 0) / diffs.length;
      const variance = diffs.reduce((a, b) => a + (b - mean) ** 2, 0) / diffs.length;
      const cv = Math.sqrt(variance) / mean;
      if (mean > 5 && cv < BEACON_CV_THRESHOLD) {
        alerts.push({
          id: nextId(), category: "connection", severity: "critical",
          title: `Regular periodic connections between ${src} and ${dst}`,
          summary: `${src} connected to ${dst} ${withTime.length} times at very regular intervals of roughly ${formatDuration(mean)}.`,
          why: "Malware that 'checks in' with a remote command-and-control server tends to do so on a fixed schedule. Such a steady, machine-like rhythm is unusual for human-driven traffic.",
          recommendation: `Treat ${src} as potentially compromised: isolate it from sensitive resources and inspect what process is initiating these connections.`,
          evidence: withTime.slice(0, 6),
        });
      }
    }
    const total = evRows.reduce((s, r) => s + (r.length || 0), 0);
    if (!isPrivateIP(dst) && total >= EXFIL_BYTES_THRESHOLD) {
      alerts.push({
        id: nextId(), category: "connection", severity: "high",
        title: `Large outbound transfer from ${src} to ${dst}`,
        summary: `${src} sent ${formatBytes(total)} to the external address ${dst} across ${evRows.length} packets.`,
        why: "A sudden, large volume of outbound data to an external host can indicate sensitive data being copied out of the network.",
        recommendation: `Confirm whether this transfer was authorized (e.g. a backup or known service) and review what data ${src} had access to.`,
        evidence: evRows.slice(0, 6),
      });
    }
  }
  return alerts;
}

function detectIoC(rows) {
  const alerts = [];
  const hitsByIp = {};
  for (const r of rows) {
    const flagged = BLOCKLIST_IPS.has(r.src) ? r.src : BLOCKLIST_IPS.has(r.dst) ? r.dst : null;
    if (flagged) (hitsByIp[flagged] = hitsByIp[flagged] || []).push(r);
  }
  for (const ip in hitsByIp) {
    const evRows = hitsByIp[ip];
    alerts.push({
      id: nextId(), category: "ioc", severity: "critical",
      title: `Communication with known indicator of compromise ${ip}`,
      summary: `${evRows.length} packet(s) were exchanged with ${ip}, which matches an entry in this prototype's bundled demo watchlist.`,
      why: "This address matches a sample indicator-of-compromise list included with this prototype for demonstration purposes, not a live threat-intelligence feed. In production, this list would be a continuously updated feed of addresses tied to known malicious infrastructure.",
      recommendation: `Isolate any internal host talking to ${ip} and treat it as likely compromised pending investigation.`,
      evidence: evRows.slice(0, 6),
    });
  }
  return alerts;
}

function analyze(rows) {
  idCounter = 0;
  const alerts = [
    ...detectDNS(rows), ...detectRecon(rows), ...detectConnections(rows), ...detectIoC(rows),
  ].sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity]);

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  alerts.forEach((a) => counts[a.severity]++);
  const topWeight = alerts.reduce((m, a) => Math.max(m, SEV_META[a.severity].weight), 0);
  const bonus = Math.min(30, Math.max(0, alerts.length - 1) * 4);
  const score = alerts.length ? Math.min(100, Math.round(topWeight + bonus)) : 0;

  const times = rows.map((r) => r.time).filter((t) => t !== null);
  const minT = times.length ? Math.min(...times) : 0;
  const maxT = times.length ? Math.max(...times) : 1;
  const span = Math.max(1, maxT - minT);
  const buckets = Array.from({ length: 10 }, (_, i) => ({
    label: `+${Math.round(minT + (span * i) / 10)}s`, critical: 0, high: 0, medium: 0, low: 0,
  }));
  for (const a of alerts) {
    const t = a.evidence.length && a.evidence[0].time !== null ? a.evidence[0].time : minT;
    let idx = Math.floor(((t - minT) / span) * 10);
    idx = Math.max(0, Math.min(9, idx));
    buckets[idx][a.severity]++;
  }

  const protoCounts = {};
  rows.forEach((r) => { const p = r.protocol || "Unknown"; protoCounts[p] = (protoCounts[p] || 0) + 1; });
  const protocolData = Object.entries(protoCounts).sort((a, b) => b[1] - a[1]).slice(0, 6)
    .map(([name, value]) => ({ name, value }));

  const portCounts = {};
  rows.forEach((r) => { if (r.dstPort) portCounts[r.dstPort] = (portCounts[r.dstPort] || 0) + 1; });
  const portData = Object.entries(portCounts).sort((a, b) => b[1] - a[1]).slice(0, 8)
    .map(([port, count]) => ({ port: `:${port}`, count }));

  const talkerCounts = {};
  rows.forEach((r) => { if (r.src) talkerCounts[r.src] = (talkerCounts[r.src] || 0) + 1; });
  const talkerData = Object.entries(talkerCounts).sort((a, b) => b[1] - a[1]).slice(0, 8)
    .map(([ip, count]) => ({ ip, count }));

  const recommendations = [];
  const seen = new Set();
  for (const a of alerts) if (!seen.has(a.recommendation)) { seen.add(a.recommendation); recommendations.push(a.recommendation); }

  return { alerts, counts, score, timeline: buckets, protocolData, portData, talkerData, recommendations: recommendations.slice(0, 6) };
}

/* -------------------------------- UI bits -------------------------------- */
function RiskGauge({ score }) {
  const [display, setDisplay] = useState(0);
  useEffect(() => { const t = setTimeout(() => setDisplay(score), 150); return () => clearTimeout(t); }, [score]);
  const rotation = (display / 100) * 180 - 90;
  const zone = score >= 80 ? C.critical : score >= 55 ? C.high : score >= 30 ? C.medium : score > 0 ? C.low : C.teal;
  const label = score >= 80 ? "CRITICAL" : score >= 55 ? "HIGH" : score >= 30 ? "ELEVATED" : score > 0 ? "LOW" : "ALL CLEAR";
  return (
    <div className="isevs-gauge">
      <div className="isevs-gauge-eyebrow">risk dial</div>
      <svg viewBox="0 0 200 124" width="178" height="110">
        <defs>
          <filter id="isevs-wobble" x="-20%" y="-20%" width="140%" height="140%">
            <feTurbulence type="fractalNoise" baseFrequency="0.03 0.09" numOctaves="2" seed="7" result="n" />
            <feDisplacementMap in="SourceGraphic" in2="n" scale="2.3" />
          </filter>
        </defs>
        <path d="M18,104 A82,82 0 0 1 182,104" fill="none" stroke={C.hair} strokeWidth="9" strokeLinecap="round" filter="url(#isevs-wobble)" />
        <path d="M18,104 A82,82 0 0 1 182,104" fill="none" stroke={zone} strokeWidth="9" strokeLinecap="round" filter="url(#isevs-wobble)"
          pathLength="100" strokeDasharray={`${display} 100`} style={{ transition: "stroke-dasharray 1.1s cubic-bezier(.2,.8,.2,1), stroke 0.6s" }} />
        <g style={{ transform: `rotate(${rotation}deg)`, transformOrigin: "100px 104px", transition: "transform 1.2s cubic-bezier(.2,.8,.2,1)" }}>
          <line x1="100" y1="104" x2="100" y2="40" stroke={C.paper} strokeWidth="2" strokeLinecap="round" filter="url(#isevs-wobble)" />
          <line x1="100" y1="104" x2="100" y2="40" stroke={C.paper} strokeWidth="2" strokeLinecap="round" opacity="0.5" transform="rotate(1 100 104)" />
        </g>
        {/* paper-fastener pivot */}
        <circle cx="100" cy="104" r="6.5" fill="none" stroke={C.fog} strokeWidth="1.4" />
        <circle cx="100" cy="104" r="2.6" fill={C.fog} />
        <line x1="96.5" y1="100.5" x2="103.5" y2="107.5" stroke={C.void} strokeWidth="1.1" />
        <line x1="103.5" y1="100.5" x2="96.5" y2="107.5" stroke={C.void} strokeWidth="1.1" />
      </svg>
      <div className="isevs-gauge-score" style={{ color: zone }}>{display}<span className="isevs-gauge-max">/100</span></div>
      <span className="isevs-stamp" style={{ color: zone, borderColor: zone, transform: `rotate(${microRotation("gauge" + label, 2.4)}deg)` }}>{label}</span>
    </div>
  );
}

function IdleScope() {
  return (
    <svg viewBox="0 0 200 160" width="168" height="134" className="isevs-idle-scope" aria-hidden="true">
      <defs>
        <filter id="isevs-wobble2" x="-30%" y="-30%" width="160%" height="160%">
          <feTurbulence type="fractalNoise" baseFrequency="0.045 0.06" numOctaves="2" seed="3" result="n" />
          <feDisplacementMap in="SourceGraphic" in2="n" scale="2.6" />
        </filter>
      </defs>
      <g filter="url(#isevs-wobble2)" stroke={C.hair} strokeWidth="1.6" fill="none">
        <rect x="46" y="78" width="74" height="52" rx="2" transform="rotate(-4 83 104)" fill={C.panel2} />
        <rect x="54" y="70" width="74" height="52" rx="2" transform="rotate(3 91 96)" fill={C.panel} />
        <line x1="64" y1="84" x2="108" y2="84" transform="rotate(3 91 96)" />
        <line x1="64" y1="93" x2="100" y2="93" transform="rotate(3 91 96)" />
        <line x1="64" y1="102" x2="104" y2="102" transform="rotate(3 91 96)" />
      </g>
      <g filter="url(#isevs-wobble2)">
        <circle cx="118" cy="58" r="30" fill={C.panel} stroke={C.fog} strokeWidth="2.4" />
        <circle cx="118" cy="58" r="30" fill="none" stroke={C.amber} strokeWidth="0.8" opacity="0.5" />
        <line x1="140" y1="80" x2="160" y2="100" stroke={C.fog} strokeWidth="5" strokeLinecap="round" />
      </g>
    </svg>
  );
}



function SeverityBadge({ severity }) {
  const meta = SEV_META[severity];
  const Icon = meta.Icon;
  return (
    <span className="isevs-sevbadge isevs-stamp" style={{ color: meta.color, borderColor: meta.color, transform: `rotate(${microRotation("sev" + severity, 2.6)}deg)` }}>
      <Icon size={12} strokeWidth={2.6} /> {meta.label}
    </span>
  );
}

function StatChip({ label, value, sub }) {
  return (
    <div className="isevs-statchip">
      <div className="isevs-statchip-value">{value}</div>
      <div className="isevs-statchip-label">{label}</div>
      {sub && <div className="isevs-statchip-sub">{sub}</div>}
    </div>
  );
}

function AlertCard({ alert, expanded, onToggle }) {
  const meta = SEV_META[alert.severity];
  const CatIcon = CAT_META[alert.category].Icon;
  const rot = microRotation(alert.id, 0.8);
  return (
    <div className="isevs-alert" style={{ borderLeftColor: meta.color, transform: `rotate(${rot}deg)` }}>
      <svg className="isevs-paperclip" viewBox="0 0 20 40" width="14" height="28" aria-hidden="true">
        <path d="M10,2 a6,6 0 0 1 6,6 v20 a4,4 0 0 1 -8,0 v-16" fill="none" stroke={C.fogDim} strokeWidth="2.4" strokeLinecap="round" />
      </svg>
      <div className="isevs-alert-head">
        <div className="isevs-alert-headline">
          <CatIcon size={14} className="isevs-alert-caticon" />
          <span className="isevs-alert-title">{alert.title}</span>
        </div>
        <SeverityBadge severity={alert.severity} />
      </div>
      <p className="isevs-alert-summary">{alert.summary}</p>
      <div className="isevs-alert-row"><span className="isevs-alert-tag">Why it matters</span>{alert.why}</div>
      <div className="isevs-alert-row"><span className="isevs-alert-tag" style={{ color: C.amber }}>Recommended action</span>{alert.recommendation}</div>
      <button className="isevs-evidence-toggle" onClick={() => onToggle(alert.id)}>
        {expanded ? <ChevronUp size={14} /> : <ChevronDown size={14} />} {expanded ? "Close" : "Pull"} exhibit — {alert.evidence.length} packets
      </button>
      {expanded && (
        <div className="isevs-evidence-wrap">
          <table className="isevs-evidence-table">
            <thead><tr><th>Time</th><th>Source</th><th>Destination</th><th>Proto</th><th>Info</th></tr></thead>
            <tbody>
              {alert.evidence.map((r, i) => (
                <tr key={i}>
                  <td>{r.time !== null ? `${r.time.toFixed(3)}s` : "—"}</td>
                  <td>{r.src}{r.srcPort ? `:${r.srcPort}` : ""}</td>
                  <td>{r.dst}{r.dstPort ? `:${r.dstPort}` : ""}</td>
                  <td>{r.protocol || "—"}</td>
                  <td className="isevs-evidence-info">{r.info || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

const PIE_COLORS = [C.amber, C.teal, C.low, C.medium, C.high, C.critical];
function ChartsPanel({ data }) {
  return (
    <>
      <div className="isevs-panel">
        <div className="isevs-panel-title"><Activity size={14} /> <span className="isevs-exhibit">Exhibit A</span> — Alerts over time</div>
        <ResponsiveContainer width="100%" height={170}>
          <BarChart data={data.timeline} barCategoryGap={3}>
            <CartesianGrid stroke={C.hair} strokeDasharray="2 4" vertical={false} />
            <XAxis dataKey="label" tick={{ fill: C.fogDim, fontSize: 10 }} axisLine={{ stroke: C.hair }} tickLine={false} interval={1} />
            <YAxis tick={{ fill: C.fogDim, fontSize: 10 }} axisLine={false} tickLine={false} width={24} allowDecimals={false} />
            <Tooltip contentStyle={{ background: C.panel2, border: `1px solid ${C.hair}`, borderRadius: 8, fontSize: 12 }} labelStyle={{ color: C.paper }} />
            <Bar dataKey="critical" stackId="s" fill={C.critical} radius={[2, 2, 0, 0]} />
            <Bar dataKey="high" stackId="s" fill={C.high} />
            <Bar dataKey="medium" stackId="s" fill={C.medium} />
            <Bar dataKey="low" stackId="s" fill={C.low} radius={[0, 0, 2, 2]} />
          </BarChart>
        </ResponsiveContainer>
      </div>
      <div className="isevs-panel">
        <div className="isevs-panel-title"><Server size={14} /> <span className="isevs-exhibit">Exhibit B</span> — Top destination ports</div>
        <ResponsiveContainer width="100%" height={150}>
          <BarChart data={data.portData} layout="vertical" margin={{ left: 4 }}>
            <CartesianGrid stroke={C.hair} strokeDasharray="2 4" horizontal={false} />
            <XAxis type="number" hide />
            <YAxis dataKey="port" type="category" tick={{ fill: C.fog, fontSize: 11 }} axisLine={false} tickLine={false} width={48} />
            <Tooltip contentStyle={{ background: C.panel2, border: `1px solid ${C.hair}`, borderRadius: 8, fontSize: 12 }} />
            <Bar dataKey="count" fill={C.amber} radius={[0, 3, 3, 0]} barSize={11} />
          </BarChart>
        </ResponsiveContainer>
      </div>
      <div className="isevs-panel">
        <div className="isevs-panel-title"><Network size={14} /> <span className="isevs-exhibit">Exhibit C</span> — Top talkers</div>
        <ResponsiveContainer width="100%" height={150}>
          <BarChart data={data.talkerData} layout="vertical" margin={{ left: 4 }}>
            <CartesianGrid stroke={C.hair} strokeDasharray="2 4" horizontal={false} />
            <XAxis type="number" hide />
            <YAxis dataKey="ip" type="category" tick={{ fill: C.fog, fontSize: 10 }} axisLine={false} tickLine={false} width={88} />
            <Tooltip contentStyle={{ background: C.panel2, border: `1px solid ${C.hair}`, borderRadius: 8, fontSize: 12 }} />
            <Bar dataKey="count" fill={C.teal} radius={[0, 3, 3, 0]} barSize={11} />
          </BarChart>
        </ResponsiveContainer>
      </div>
      <div className="isevs-panel">
        <div className="isevs-panel-title"><Globe size={14} /> <span className="isevs-exhibit">Exhibit D</span> — Protocol mix</div>
        <ResponsiveContainer width="100%" height={170}>
          <PieChart>
            <Pie data={data.protocolData} dataKey="value" nameKey="name" innerRadius={42} outerRadius={64} paddingAngle={2}>
              {data.protocolData.map((_, i) => <Cell key={i} fill={PIE_COLORS[i % PIE_COLORS.length]} stroke={C.panel} />)}
            </Pie>
            <Tooltip contentStyle={{ background: C.panel2, border: `1px solid ${C.hair}`, borderRadius: 8, fontSize: 12 }} />
          </PieChart>
        </ResponsiveContainer>
        <div className="isevs-legend">
          {data.protocolData.map((d, i) => (
            <span key={i} className="isevs-legend-item"><i style={{ background: PIE_COLORS[i % PIE_COLORS.length] }} />{d.name}</span>
          ))}
        </div>
      </div>
    </>
  );
}

function FiltersBar({ selSev, setSelSev, selCat, setSelCat, counts }) {
  const sevs = ["all", "critical", "high", "medium", "low"];
  const cats = ["all", "dns", "recon", "connection", "ioc"];
  return (
    <div className="isevs-filters">
      <div className="isevs-filter-group">
        {sevs.map((s) => (
          <button key={s} className={`isevs-chip ${selSev === s ? "isevs-chip-active" : ""}`} onClick={() => setSelSev(s)}
            style={selSev === s && s !== "all" ? { borderColor: SEV_META[s].color, color: SEV_META[s].color } : undefined}>
            {s === "all" ? "All severities" : `${SEV_META[s].label} (${counts[s] || 0})`}
          </button>
        ))}
      </div>
      <div className="isevs-filter-group">
        {cats.map((c) => (
          <button key={c} className={`isevs-chip ${selCat === c ? "isevs-chip-active" : ""}`} onClick={() => setSelCat(c)}>
            {c === "all" ? "All categories" : CAT_META[c].label}
          </button>
        ))}
      </div>
    </div>
  );
}

/* ---------------------------------- App ---------------------------------- */
export default function App() {
  const [rawRows, setRawRows] = useState(null);
  const [parseError, setParseError] = useState(null);
  const [loading, setLoading] = useState(false);
  const [selSev, setSelSev] = useState("all");
  const [selCat, setSelCat] = useState("all");
  const [expanded, setExpanded] = useState(new Set());
  const fileInputRef = useRef(null);
  const caseNo = useRef(`ISEVS-${new Date().toISOString().slice(0, 10).replace(/-/g, "")}-${String(Math.floor(Math.random() * 90 + 10))}`).current;

  const result = useMemo(() => (rawRows ? analyze(rawRows) : null), [rawRows]);

  function toggleEvidence(id) {
    setExpanded((prev) => { const next = new Set(prev); next.has(id) ? next.delete(id) : next.add(id); return next; });
  }

  function loadDemo() {
    setParseError(null);
    setLoading(true);
    setTimeout(() => { setRawRows(generateDemoData()); setLoading(false); }, 350);
  }

  function handleFile(e) {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    setParseError(null);
    setLoading(true);
    const reader = new FileReader();
    reader.onload = (ev) => {
      Papa.parse(ev.target.result, {
        header: true, skipEmptyLines: true,
        complete: (res) => {
          const rows = (res.data || []).map(normalizeRow);
          const usable = rows.filter((r) => r.src && r.dst);
          if (usable.length < Math.max(3, rows.length * 0.1)) {
            setParseError("Couldn't find recognizable source/destination columns. Try exporting from Wireshark via File → Export Packet Dissections → As CSV, or use a log with src/dst IP columns.");
            setLoading(false);
            return;
          }
          setRawRows(rows);
          setLoading(false);
        },
        error: () => { setParseError("This file couldn't be parsed as CSV."); setLoading(false); },
      });
    };
    reader.readAsText(file);
    e.target.value = "";
  }

  function reset() {
    setRawRows(null); setParseError(null); setSelSev("all"); setSelCat("all"); setExpanded(new Set());
  }

  const filteredAlerts = useMemo(() => {
    if (!result) return [];
    return result.alerts.filter((a) => (selSev === "all" || a.severity === selSev) && (selCat === "all" || a.category === selCat));
  }, [result, selSev, selCat]);

  return (
    <div className="isevs-root">
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Special+Elite&family=Libre+Franklin:wght@400;500;600;700&family=IBM+Plex+Mono:wght@400;500;600;700&family=Caveat:wght@600;700&display=swap');
        .isevs-root { background-color: ${C.void};
          background-image: url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='100' height='100'><filter id='n'><feTurbulence type='fractalNoise' baseFrequency='0.85' numOctaves='2' stitchTiles='stitch'/><feColorMatrix type='matrix' values='0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0.05 0'/></filter><rect width='100' height='100' filter='url(%23n)'/></svg>");
          background-size: 140px 140px; color: ${C.paper};
          font-family: 'Libre Franklin', -apple-system, sans-serif; min-height: 100%; padding: 30px 20px 48px; box-sizing: border-box; }
        .isevs-root * { box-sizing: border-box; }
        .isevs-root :focus-visible { outline: 2px solid ${C.amber}; outline-offset: 2px; }
        .isevs-header { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; max-width: 1180px; margin: 0 auto 22px; flex-wrap: wrap; }
        .isevs-title-wrap { display: flex; flex-direction: column; gap: 5px; }
        .isevs-case-no { font-family: 'IBM Plex Mono', monospace; font-size: 10.5px; color: ${C.fogDim}; letter-spacing: 0.5px; }
        .isevs-title { font-family: 'Special Elite', monospace; font-size: 25px; letter-spacing: 0.5px; font-weight: 400; margin: 0; display:flex; align-items:center; gap:10px; }
        .isevs-title::after { content: ''; display: inline-block; width: 5px; height: 5px; border-radius: 50%; background: ${C.teal}; opacity: 0.7; margin-left: 2px; }
        .isevs-subtitle { color: ${C.fog}; font-size: 13.5px; max-width: 560px; line-height: 1.55; margin: 0; }
        .isevs-badge { font-family: 'IBM Plex Mono', monospace; font-size: 10px; letter-spacing: 1.2px; color: ${C.amber}; background: ${C.amberSoft}; border: 1.5px dashed ${C.amber}; padding: 4px 9px; border-radius: 3px; white-space: nowrap; transform: rotate(-1.4deg); display: inline-block; }
        .isevs-empty { position: relative; max-width: 1180px; margin: 36px auto; display: flex; flex-direction: column; align-items: center; gap: 16px; text-align: center; padding: 44px 20px 38px; border: 1px solid ${C.hair}; border-radius: 4px; background: ${C.panel}; box-shadow: 0 1px 0 ${C.hair}, 0 14px 26px -18px rgba(40,30,10,0.35); }
        .isevs-empty::before { content: ''; position: absolute; top: -9px; left: 50%; margin-left: -28px; width: 56px; height: 17px; background: rgba(138,67,38,0.22); border: 1px solid rgba(138,67,38,0.18); transform: rotate(-2deg); }
        .isevs-empty-illustration { position: relative; }
        .isevs-margin-note { position: absolute; top: 14px; right: -86px; font-family: 'Caveat', cursive; font-size: 19px; color: ${C.amber}; transform: rotate(4deg); white-space: nowrap; }
        .isevs-empty-title { font-family: 'Special Elite', monospace; font-size: 16px; color: ${C.fog}; }
        .isevs-empty-sub { color: ${C.fogDim}; font-size: 13px; max-width: 430px; line-height: 1.5; }
        .isevs-actions { display: flex; gap: 12px; flex-wrap: wrap; justify-content: center; }
        .isevs-btn { font-family: 'Libre Franklin', sans-serif; font-size: 13.5px; font-weight: 600; padding: 10px 18px; border-radius: 3px; border: 1.5px solid ${C.fog}; background: ${C.panel2}; color: ${C.paper}; cursor: pointer; display: inline-flex; align-items: center; gap: 8px; box-shadow: 2px 2px 0 ${C.hair}; transition: transform .12s, box-shadow .12s; }
        .isevs-btn:hover { transform: translate(1px,1px); box-shadow: 1px 1px 0 ${C.hair}; }
        .isevs-btn:active { transform: translate(2px,2px); box-shadow: none; }
        .isevs-btn-primary { background: ${C.amber}; color: #FBF3E4; border-color: ${C.amber}; }
        .isevs-error { color: ${C.critical}; font-size: 12.5px; max-width: 420px; display:flex; gap:8px; align-items:flex-start; }
        .isevs-topbar { position: relative; max-width: 1180px; margin: 0 auto 18px; display: flex; align-items: center; gap: 26px; flex-wrap: wrap; background: ${C.panel}; border: 1px solid ${C.hair}; border-radius: 4px; padding: 16px 22px; box-shadow: 0 1px 0 ${C.hair}, 0 10px 20px -16px rgba(40,30,10,0.3); }
        .isevs-gauge { display: flex; flex-direction: column; align-items: center; min-width: 150px; }
        .isevs-gauge-eyebrow { font-family: 'IBM Plex Mono', monospace; font-size: 9.5px; letter-spacing: 1.5px; text-transform: uppercase; color: ${C.fogDim}; margin-bottom: 2px; }
        .isevs-gauge-score { font-family: 'IBM Plex Mono', monospace; font-size: 26px; font-weight: 700; margin-top: -32px; }
        .isevs-gauge-max { font-size: 12px; color: ${C.fogDim}; font-weight: 500; }
        .isevs-statrow { display: flex; gap: 22px; flex-wrap: wrap; flex: 1; }
        .isevs-statchip { min-width: 84px; border-left: 1px dashed ${C.hair}; padding-left: 14px; }
        .isevs-statchip:first-child { border-left: none; padding-left: 0; }
        .isevs-statchip-value { font-family: 'IBM Plex Mono', monospace; font-size: 21px; font-weight: 700; }
        .isevs-statchip-label { font-size: 10.5px; color: ${C.fog}; margin-top: 1px; text-transform: uppercase; letter-spacing: 0.4px; }
        .isevs-filters { max-width: 1180px; margin: 0 auto 16px; display: flex; justify-content: space-between; gap: 14px; flex-wrap: wrap; }
        .isevs-filter-group { display: flex; gap: 6px; flex-wrap: wrap; }
        .isevs-chip { font-family: 'IBM Plex Mono', monospace; font-size: 11px; padding: 6px 12px; border-radius: 3px; border: 1px solid ${C.hair}; background: ${C.panel}; color: ${C.fog}; cursor: pointer; }
        .isevs-chip-active { background: ${C.panel2}; color: ${C.paper}; border-color: ${C.fog}; box-shadow: 1.5px 1.5px 0 ${C.hair}; }
        .isevs-grid { max-width: 1180px; margin: 0 auto; display: grid; grid-template-columns: 1.6fr 1fr; gap: 20px; align-items: start; }
        @media (max-width: 940px) { .isevs-grid { grid-template-columns: 1fr; } .isevs-margin-note { display: none; } }
        .isevs-feed { display: flex; flex-direction: column; gap: 16px; }
        .isevs-panel { position: relative; background: ${C.panel}; border: 1px solid ${C.hair}; border-radius: 3px; padding: 16px 16px 4px; box-shadow: 0 1px 0 ${C.hair}, 0 8px 16px -14px rgba(40,30,10,0.3); }
        .isevs-panel::before { content: ''; position: absolute; top: -7px; left: 22px; width: 42px; height: 14px; background: rgba(138,67,38,0.22); border: 1px solid rgba(138,67,38,0.16); transform: rotate(-3deg); }
        .isevs-sidebar .isevs-panel:nth-of-type(2n)::before { left: auto; right: 22px; background: rgba(63,106,137,0.2); border-color: rgba(63,106,137,0.16); transform: rotate(3deg); }
        .isevs-panel-title { font-family: 'IBM Plex Mono', monospace; font-size: 11px; color: ${C.fog}; display: flex; align-items: center; gap: 6px; margin-bottom: 6px; letter-spacing: 0.2px; }
        .isevs-exhibit { color: ${C.fogDim}; font-style: italic; }
        .isevs-sidebar { display: flex; flex-direction: column; gap: 16px; }
        .isevs-alert { position: relative; background: ${C.panel}; border: 1px solid ${C.hair}; border-left: 3px solid; border-radius: 3px; padding: 16px 18px 14px 22px; box-shadow: 1px 2px 0 ${C.hair}, 0 10px 18px -16px rgba(40,30,10,0.3); }
        .isevs-paperclip { position: absolute; top: -10px; left: 14px; opacity: 0.85; }
        .isevs-alert-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; }
        .isevs-alert-headline { display: flex; align-items: center; gap: 7px; }
        .isevs-alert-caticon { color: ${C.fogDim}; flex-shrink: 0; }
        .isevs-alert-title { font-weight: 650; font-size: 14.5px; }
        .isevs-stamp { font-family: 'IBM Plex Mono', monospace; text-transform: uppercase; letter-spacing: 0.8px; border: 2px solid; border-radius: 3px; padding: 2px 9px; display: inline-block; }
        .isevs-sevbadge { font-size: 10px; display: inline-flex; align-items: center; gap: 4px; white-space: nowrap; background: rgba(255,252,240,0.4); }
        .isevs-alert-summary { font-size: 13px; color: ${C.fog}; line-height: 1.55; margin: 9px 0 7px; }
        .isevs-alert-row { font-size: 12.5px; color: ${C.fog}; line-height: 1.5; margin-bottom: 5px; }
        .isevs-alert-tag { font-family: 'IBM Plex Mono', monospace; font-size: 10px; color: ${C.fogDim}; display: block; letter-spacing: 0.3px; margin-bottom: 1px; text-transform: uppercase; }
        .isevs-evidence-toggle { background: none; border: none; border-top: 1px dashed ${C.hair}; color: ${C.amber}; font-size: 11.5px; font-family: 'IBM Plex Mono', monospace; cursor: pointer; display: flex; align-items: center; gap: 4px; padding: 9px 0 2px; margin-top: 4px; width: 100%; }
        .isevs-evidence-wrap { overflow-x: auto; margin-top: 4px; }
        .isevs-evidence-table { width: 100%; border-collapse: collapse; font-size: 11.5px; font-family: 'IBM Plex Mono', monospace; }
        .isevs-evidence-table th { text-align: left; color: ${C.fogDim}; font-weight: 500; padding: 5px 8px; border-bottom: 1px dotted ${C.hair}; white-space: nowrap; }
        .isevs-evidence-table td { padding: 5px 8px; border-bottom: 1px dotted ${C.hair}; color: ${C.fog}; white-space: nowrap; }
        .isevs-evidence-info { color: ${C.fogDim} !important; max-width: 260px; overflow: hidden; text-overflow: ellipsis; }
        .isevs-legend { display: flex; flex-wrap: wrap; gap: 10px; justify-content: center; padding: 0 0 10px; font-size: 11px; color: ${C.fog}; }
        .isevs-legend-item { display: flex; align-items: center; gap: 5px; }
        .isevs-legend-item i { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }
        .isevs-reco { position: relative; background: ${C.panel}; border: 1px solid ${C.hair}; border-radius: 3px; padding: 16px 18px; box-shadow: 0 1px 0 ${C.hair}, 0 8px 16px -14px rgba(40,30,10,0.3); }
        .isevs-reco::before { content: ''; position: absolute; top: -7px; left: 22px; width: 42px; height: 14px; background: rgba(76,116,86,0.22); border: 1px solid rgba(76,116,86,0.18); transform: rotate(2deg); }
        .isevs-reco-item { display: flex; gap: 8px; font-size: 12.5px; color: ${C.fog}; padding: 7px 0; border-bottom: 1px dashed ${C.hair}; line-height: 1.45; }
        .isevs-reco-item:last-child { border-bottom: none; }
        .isevs-reco-item svg { color: ${C.teal}; flex-shrink: 0; margin-top: 1px; }
        .isevs-footer-note { max-width: 1180px; margin: 24px auto 0; padding-top: 12px; border-top: 1px dashed ${C.hair}; font-family: 'IBM Plex Mono', monospace; font-size: 10.5px; color: ${C.fogDim}; display: flex; gap: 8px; align-items: flex-start; }
        .isevs-clean { background: ${C.panel}; border: 1px solid ${C.hair}; border-radius: 3px; padding: 32px; text-align: center; color: ${C.fog}; font-size: 13.5px; }
        @media (prefers-reduced-motion: reduce) { .isevs-idle-scope * { animation: none !important; } }
      `}</style>

      <div className="isevs-header">
        <div className="isevs-title-wrap">
          <span className="isevs-case-no">CASE NO. {caseNo} · OPENED {new Date().toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" })}</span>
          <h1 className="isevs-title"><ShieldAlert size={19} color={C.amber} /> ISEVS</h1>
          <p className="isevs-subtitle">Intelligent Security Event Visualization System — reads a packet capture and writes up what looks off in plain English, so you don't have to already be a SOC analyst to follow along.</p>
        </div>
        <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
          <span className="isevs-badge">WORKING COPY</span>
          {rawRows && <button className="isevs-btn" onClick={reset}><RefreshCw size={14} /> Start a new case</button>}
        </div>
      </div>

      {!rawRows && (
        <div className="isevs-empty">
          <div className="isevs-empty-illustration">
            <IdleScope />
            <span className="isevs-margin-note">quiet so far →</span>
          </div>
          <div className="isevs-empty-title">{loading ? "Reading through the capture…" : "Nothing on the desk yet"}</div>
          <p className="isevs-empty-sub">Drop in a CSV exported from Wireshark (File → Export Packet Dissections → As CSV) or any connection log with source/destination IP columns — or grab the sample case below, which has a few things planted in it on purpose.</p>
          <div className="isevs-actions">
            <button className="isevs-btn isevs-btn-primary" onClick={() => fileInputRef.current.click()} disabled={loading}>
              <UploadCloud size={15} /> Upload a capture (.csv)
            </button>
            <button className="isevs-btn" onClick={loadDemo} disabled={loading}><Activity size={15} /> Open the sample case</button>
            <input ref={fileInputRef} type="file" accept=".csv,.txt" hidden onChange={handleFile} />
          </div>
          {parseError && <div className="isevs-error"><FileWarning size={15} /> {parseError}</div>}
        </div>
      )}

      {rawRows && result && (
        <>
          <div className="isevs-topbar">
            <RiskGauge score={result.score} />
            <div className="isevs-statrow">
              <StatChip label="Packets analyzed" value={rawRows.length} />
              <StatChip label="Alerts raised" value={result.alerts.length} />
              <StatChip label="Critical" value={result.counts.critical} />
              <StatChip label="High" value={result.counts.high} />
              <StatChip label="Medium" value={result.counts.medium} />
              <StatChip label="Low" value={result.counts.low} />
            </div>
          </div>

          <FiltersBar selSev={selSev} setSelSev={setSelSev} selCat={selCat} setSelCat={setSelCat} counts={result.counts} />

          <div className="isevs-grid">
            <div className="isevs-feed">
              {filteredAlerts.length === 0 && (
                <div className="isevs-clean">
                  <CheckCircle2 size={22} color={C.teal} style={{ marginBottom: 8 }} /><br />
                  {result.alerts.length === 0 ? "No suspicious patterns were found in this capture." : "No alerts match the current filters."}
                </div>
              )}
              {filteredAlerts.map((a) => (
                <AlertCard key={a.id} alert={a} expanded={expanded.has(a.id)} onToggle={toggleEvidence} />
              ))}
            </div>
            <div className="isevs-sidebar">
              <ChartsPanel data={result} />
              {result.recommendations.length > 0 && (
                <div className="isevs-reco">
                  <div className="isevs-panel-title" style={{ marginBottom: 8 }}><CheckCircle2 size={14} /> Field notes — what to do next</div>
                  {result.recommendations.map((r, i) => (
                    <div className="isevs-reco-item" key={i}><CheckCircle2 size={14} /> {r}</div>
                  ))}
                </div>
              )}
            </div>
          </div>

          <div className="isevs-footer-note">
            <Clock size={13} style={{ flexShrink: 0, marginTop: 1 }} />
            Working prototype for learning and triage, not a production detector — the watchlist above is a static demo sample, not a live feed, so have a qualified analyst sign off before anyone acts on it.
          </div>
        </>
      )}
    </div>
  );
}
