"""Python mirror of the in-browser Level-1 engine. Reads the SAME shared/knowledge.json and is verified against
shared/golden.json (tests/test_backend.py), so the two implementations cannot silently drift."""
from __future__ import annotations
import json, math, re, unicodedata, pathlib
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
KB: dict = json.loads((ROOT / "shared" / "knowledge.json").read_text(encoding="utf-8"))
SEED: list = json.loads((ROOT / "shared" / "incidents.json").read_text(encoding="utf-8"))
VERSION = KB["version"]; MAX_INPUT = 10000; MASK = "\u0001"
F = re.I | re.A
def rx(p: str) -> re.Pattern: return re.compile(p, F)
def jsround(x: float) -> int: return math.floor(x + 0.5)
def tofixed(x: float, n: int = 2) -> float: return math.floor(x * 10 ** n + 0.5) / 10 ** n

SHORTENERS = set(KB["shorteners"]); FREEMAIL = set(KB["free_mail"]); SUSP_TLD = set(KB["suspicious_tlds"]); SECOND = set(KB["second_level"])
ORGS = KB["orgs"]; ORG_BY_ID = {o["id"]: o for o in ORGS}
CLS = dict(phone="contact", email="contact", upi="financial", bank_account="financial", ifsc="financial", domain="web", url="web", short_url="web", ip="web", org="impersonated")

def registrable(h: str) -> str:
    l = h.split(".")
    if len(l) <= 2: return h
    return ".".join(l[-3:]) if ".".join(l[-2:]) in SECOND else ".".join(l[-2:])
def tld_of(h: str) -> str: return h.split(".")[-1]
def is_official(host: str, o: dict) -> bool:
    reg = registrable(host)
    if any(host == d or host.endswith("." + d) or reg == d for d in o["domains"]): return True
    if o["gov"] and not o["domains"]: return bool(re.search(r"\.(gov|nic)\.in$", host))
    return False
def defang(s: str) -> str:
    s = re.sub(r"https?://", lambda m: re.sub("t", "x", m.group(0), flags=re.I), s, flags=re.I)
    return s.replace(".", "[.]").replace("@", "[@]")

def normalize_text(inp: str):
    s = inp[:MAX_INPUT]; truncated = len(inp) > MAX_INPUT
    obf = len(re.findall("[！-～\U0001D400-\U0001D7FF①-⓿]", s))
    zw = len(re.findall("[​-‏‪-‮⁠﻿­]", s)); s = re.sub("[​-‏‪-‮⁠﻿­]", "", s)
    nf = unicodedata.normalize("NFKC", s); changed = nf != s; s = re.sub(r"\r\n?", "\n", nf)
    ref = 0
    def r1(m):
        nonlocal ref; ref += 1; return f"http{m.group(1)}://"
    s = re.sub(r"\bhxxp(s?)(:\/\/|\[:\]\/\/)", r1, s, flags=re.I)
    def r2(m):
        nonlocal ref; ref += 1; return "."
    s = re.sub(r"\[\.\]|\(\.\)|\[dot\]|\(dot\)", r2, s, flags=re.I)
    def r3(m):
        nonlocal ref; ref += 1; return "@"
    s = re.sub(r"\[@\]|\[at\]|\(at\)", r3, s, flags=re.I)
    return s, dict(zeroWidthRemoved=zw, obfuscatedChars=obf, nfkcChanged=changed, refanged=ref, truncated=truncated, originalLength=len(inp))

def luhn(d: str) -> bool:
    t = 0; alt = False
    for ch in reversed(d):
        n = int(ch)
        if alt:
            n *= 2
            if n > 9: n -= 9
        t += n; alt = not alt
    return t % 10 == 0
def private_ip(ip: str) -> bool:
    a, b = [int(x) for x in ip.split(".")[:2]]
    return a in (10, 127, 0) or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168) or (a == 169 and b == 254)
def fmt_mobile(d: str) -> str: return f"+91 {d[:5]} {d[5:]}"
def tld_alt(l): return "|".join(sorted(l, key=lambda x: -len(x)))

R = dict(
 email=rx(r"(?<![\w.%+-])[a-z0-9][a-z0-9._%+-]{0,63}@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w-])"),
 url_scheme=rx(r"(?:https?:\/\/|www\.)[^\s<>\"'\x60\u0001]+"),
 upi=rx(r"(?<![\w.%+-])[a-z0-9][a-z0-9._-]{1,60}@[a-z][a-z0-9]{1,24}(?![\w@-])(?!\.[a-z])"),
 bare=rx(r"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:" + tld_alt(KB["bare_tlds"]) + r")(?![\w-])(?!\.[a-z0-9])(?:\/[^\s<>\"'\x60\u0001]*)?"),
 ifsc=rx(r"(?<![A-Za-z0-9])[A-Za-z]{4}0[A-Za-z0-9]{6}(?![A-Za-z0-9])"),
 phone_in=rx(r"(?<![\d.])(?:(?:\+|00)\s?91[\s.-]?|\(\+?91\)[\s.-]?|91[\s.-]?)0?[6-9]\d{4}[\s.-]?\d{5}(?!\d)"),
 phone_in2=rx(r"(?<![\d.])0?[6-9]\d{4}[\s.-]?\d{5}(?!\d)"),
 phone_in3=rx(r"(?<![\d.])[6-9]\d{2}[\s.-]\d{3}[\s.-]\d{4}(?!\d)"),
 toll=rx(r"(?<![\d.])1(?:800|860)[\s-]?\d{3,4}(?:[\s-]?\d{3,4})?(?!\d)"),
 intl=rx(r"(?<![\w])\+(?!91)\d{1,3}[\s.-]?(?:\(?\d{1,4}\)?[\s.-]?){1,4}\d(?!\d)"),
 account=rx(r"(?<![\d.])\d{9,18}(?!\d)"),
 ip=rx(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d)(?!\.\d)(?:\/[^\s<>\"'\x60\u0001]*)?"),
)
ACCOUNT_CTX = re.compile(r"(?:a\/c|\bac\b|\bacc\b|acct|account|beneficiary|\bbank\b|ifsc|deposit|transfer to|payee|a\/c no)", F)
REF_CTX = re.compile(r"(?:ref|reference|utr|txn|transaction|rrn|order|awb|tracking|consignment|cust|otp|invoice|bill no|id)\W{0,8}(?:no\.?|number|#|:)?\W{0,4}$", F)

def trim_url(u: str) -> str:
    while True:
        n = re.sub(r"[.,;:!?)\]}>'\"।]+$", "", u)
        if n == u: return u
        u = n

def parse_url(raw: str):
    m = re.match(r"^(?:(https?):\/\/)?([^\/?#]*)([\/?#].*)?$", raw, F)
    if not m: return None
    auth = m.group(2); scheme = (m.group(1) or "").lower(); userinfo = "@" in auth
    if userinfo: auth = auth[auth.rindex("@") + 1:]
    port = ""; pm = re.search(r":(\d{1,5})$", auth)
    if pm: port = pm.group(1); auth = auth[:-len(pm.group(0))]
    host = re.sub(r"^www\.", "", re.sub(r"\.+$", "", auth.lower()))
    if not host or "." not in host: return None
    path = re.sub(r"#.*$", "", m.group(3) or "")
    if path == "/": path = ""
    return dict(host=host, path=path, scheme=scheme, userinfo=userinfo, port=port)

class Acc(dict):
    def add(self, typ, value, raw, span, conf, display=None, notes=(), meta=None):
        k = f"{typ}:{value}"
        if k in self:
            e = self[k]; e["count"] += 1; e["spans"].append(list(span)); e["confidence"] = max(e["confidence"], conf)
            for n in notes:
                if n not in e["notes"]: e["notes"].append(n)
            return e
        e = dict(id=k, type=typ, cls=CLS[typ], value=value, display=display if display is not None else value, raw=raw, spans=[list(span)], count=1, confidence=conf, notes=list(notes), meta=meta or {})
        self[k] = e; return e

def extract(inp: str) -> dict:
    text, report = normalize_text(inp); acc = Acc(); amb: list = []; work = [text]
    def mask(s, e): work[0] = work[0][:s] + MASK * (e - s) + work[0][e:]
    def scan(rg, cb):
        src = work[0]
        for m in rg.finditer(src):
            if not m.group(0): continue
            s, e = m.start(), m.end()
            if cb(m, s, e) is not False: mask(s, e)
    # 1 email
    def f_email(m, s, e):
        addr = m.group(0).lower(); dom = addr.split("@")[1]; free = dom in FREEMAIL
        acc.add("email", addr, m.group(0), (s, e), 0.97, defang(addr), ["Free-mail provider"] if free else ["Custom / non-free-mail domain"])
        if not free: acc.add("domain", registrable(dom), dom, (s, e), 0.8, defang(registrable(dom)), ["Seen as e-mail sender domain"], {"host": dom})
    scan(R["email"], f_email)
    cands: list = []
    def f_url(m, s, e):
        raw = trim_url(m.group(0)); cands.append((raw, s, s + len(raw), True)); mask(s, s + len(raw)); return False
    scan(R["url_scheme"], f_url)
    def f_upi(m, s, e):
        full = m.group(0).lower(); local, handle = full.split("@"); known = KB["upi_handles"].get(handle)
        if not known:
            amb.append(dict(raw=m.group(0), guess="upi", reason=f'Looks like a UPI ID but "@{handle}" is not a recognised PSP handle', span=[s, e], confidence=0.55)); return True
        acc.add("upi", full, m.group(0), (s, e), 0.97, None, [f"PSP handle @{handle} → {known}"])
        if re.fullmatch(r"[6-9]\d{9}", local): acc.add("phone", "+91" + local, local, (s, e), 0.85, fmt_mobile(local), ["Derived from UPI ID (phone-number VPA)"])
    scan(R["upi"], f_upi)
    def f_bare(m, s, e):
        raw = trim_url(m.group(0)); cands.append((raw, s, s + len(raw), False)); mask(s, s + len(raw)); return False
    scan(R["bare"], f_bare)
    for raw, s, e, scheme in sorted(cands, key=lambda c: c[1]):
        p = parse_url(raw)
        if not p: continue
        span = (s, e); host = p["host"]; is_ip = bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host))
        canon = host + (":" + p["port"] if p["port"] and p["port"] not in ("80", "443") else "") + p["path"]; notes = []
        if p["userinfo"]: notes.append("Contains user-info (@) before host — classic URL-obfuscation trick")
        if p["scheme"] == "http": notes.append("Unencrypted http://")
        if "xn--" in host: notes.append("Punycode host (possible homoglyph look-alike)")
        if is_ip:
            acc.add("ip", host, host, span, 0.95, defang(host), ["Private / reserved range"] if private_ip(host) else ["Raw IP used as link host"])
            acc.add("url", canon, raw, span, 0.97, defang(canon), notes); continue
        if host in SHORTENERS:
            msg = host in KB["messaging_hosts"]
            acc.add("short_url", canon, raw, span, 0.98, defang(canon), ["Messaging-app invite / contact link" if msg else "URL shortener — real destination hidden"] + notes, {"host": host})
            if host == "wa.me":
                d = re.match(r"^\/\+?(\d{10,13})", p["path"])
                if d:
                    n = d.group(1)[-10:]
                    if re.match(r"[6-9]", n): acc.add("phone", "+91" + n, n, span, 0.85, fmt_mobile(n), ["Derived from wa.me link"])
            continue
        reg = registrable(host)
        if scheme or p["path"]: acc.add("url", canon, raw, span, 0.97 if scheme else 0.88, defang(canon), notes, {"host": host})
        acc.add("domain", reg, host, span, 0.97 if scheme else 0.88, defang(reg), [f"Host: {defang(host)}"] if host != reg else [], {"host": host})
    # ifsc
    def f_ifsc(m, s, e):
        code = m.group(0).upper(); bank = KB["ifsc_banks"].get(code[:4])
        if not bank and m.group(0) != code: return False
        acc.add("ifsc", code, m.group(0), (s, e), 0.97 if bank else 0.7, None, [f"Bank code {code[:4]} → {bank}" if bank else "Unrecognised bank code"])
    scan(R["ifsc"], f_ifsc)
    def phone(rg, kind):
        def cb(m, s, e):
            d = re.sub(r"\D", "", m.group(0))
            if kind == "toll":
                if len(d) < 8 or len(d) > 11: return False
                acc.add("phone", d, m.group(0), (s, e), 0.85, d, ["Toll-free number (1800/1860)"]); return
            if kind == "intl":
                if len(d) < 8 or len(d) > 15: return False
                acc.add("phone", "+" + d, m.group(0), (s, e), 0.8, "+" + d, ["International number"]); return
            n = d[2:] if d.startswith("00") else d
            if len(n) == 12 and n.startswith("91"): n = n[2:]
            elif len(n) == 11 and n.startswith("0"): n = n[1:]
            if not re.fullmatch(r"[6-9]\d{9}", n): return False
            acc.add("phone", "+91" + n, m.group(0), (s, e), 0.95, fmt_mobile(n), ["Indian mobile number (+91)"])
        scan(rg, cb)
    phone(R["phone_in"], "in"); phone(R["toll"], "toll"); phone(R["phone_in2"], "in"); phone(R["phone_in3"], "in"); phone(R["intl"], "intl")
    def f_acct(m, s, e):
        d = m.group(0); w = work[0]; before = w[max(0, s - 18):s]; win = w[max(0, s - 45):e + 25]
        if REF_CTX.search(before): return False
        if len(d) == 16 and luhn(d) and not ACCOUNT_CTX.search(win): return True
        if ACCOUNT_CTX.search(win):
            acc.add("bank_account", d, d, (s, e), 0.9, re.sub(r"(.{4})", r"\1 ", d).strip(), ["Account-number keyword in context"]); return
        if len(d) >= 11: amb.append(dict(raw=d, guess="numeric_id", reason="Long number with no account/beneficiary context — could be an account, reference or ID", span=[s, e], confidence=0.35))
        return False
    scan(R["account"], f_acct)
    def f_ip(m, s, e):
        full = trim_url(m.group(0)); ip = full.split("/")[0]; path = re.sub(r"^/$", "", full[len(ip):]); span = (s, s + len(full))
        acc.add("ip", ip, ip, span, 0.9, defang(ip), ["Private / reserved range"] if private_ip(ip) else ["Raw IP address"])
        if path: acc.add("url", ip + path, full, span, 0.9, defang(ip + path), ["Link using a raw IP address"], {"host": ip})
    scan(R["ip"], f_ip)
    # orgs
    aliases = sorted([(a, o["id"]) for o in ORGS for a in o["aliases"]], key=lambda x: -len(x[0])); ow = work[0]
    for alias, oid in aliases:
        rg = rx(r"(?<![\w-])" + re.escape(alias).replace("\\ ", r"\s+").replace(" ", r"\s+") + r"(?![\w-])")
        pos = 0
        while True:
            m = rg.search(ow, pos)
            if not m: break
            s, e = m.start(), m.end(); o = ORG_BY_ID[oid]
            acc.add("org", o["name"], m.group(0), (s, e), 0.9, None, [f"Category: {o['cat']}"], {"orgId": o["id"], "cat": o["cat"]})
            ow = ow[:s] + MASK * (e - s) + ow[e:]; pos = 0
    for e in [x for x in list(acc.values()) if x["type"] == "domain"]:
        host = e["meta"].get("host") or e["value"]; tokens = [t for t in re.split(r"[^a-z]+", host) if t]; label = registrable(host).split(".")[0]
        for o in ORGS:
            if is_official(host, o): continue
            hit = next((t for t in o["tokens"] if t in tokens or (len(t) >= 5 and t in label)), None)
            if hit:
                note = f'Brand token "{hit}" appears in unofficial domain {defang(registrable(host))}'
                ex = acc.get(f"org:{o['name']}")
                if ex:
                    if not any(n.startswith("Brand token") for n in ex["notes"]): ex["notes"].append(note)
                else: acc.add("org", o["name"], hit, tuple(e["spans"][0]), 0.8, None, [f"Category: {o['cat']}", note], {"orgId": o["id"], "cat": o["cat"], "via": "domain"})
    allx = list(acc.values()); ents = [e for e in allx if e["confidence"] >= 0.6]
    for e in allx:
        if e["confidence"] < 0.6: amb.append(dict(raw=e["raw"], guess=e["type"], reason="Low extractor confidence", span=e["spans"][0], confidence=e["confidence"]))
    order = ["phone", "email", "upi", "bank_account", "ifsc", "url", "short_url", "domain", "ip", "org"]
    ents.sort(key=lambda e: (order.index(e["type"]), e["spans"][0][0]))
    return dict(text=text, entities=ents, ambiguous=amb, normalization=report)

# ---------------------------------------------------------------- indicators / score
GROUPS = ["Urgency", "Pressure & Threat", "Payment Demand", "Credential Theft", "Malicious Delivery", "Lure & Reward", "Social Engineering", "Impersonation"]
def snip(s: str) -> str:
    t = re.sub(r"\s+", " ", s).strip(); return t[:87] + "…" if len(t) > 90 else t
def detect(ex: dict):
    text = ex["text"]; ents = ex["entities"]; hits: list = []; otp_warn = False; neutral = text
    for p in KB["neutralizers"]:
        def blank(m):
            nonlocal otp_warn; otp_warn = True; return " " * len(m.group(0))
        neutral = rx(p).sub(blank, neutral)
    for r in KB["rules"]:
        hay = neutral if r.get("neutralize") else text; ev: list = []; spans: list = []
        for p in r["patterns"]:
            for m in rx(p).finditer(hay):
                if not m.group(0): continue
                s = snip(text[m.start():m.end()])
                if s not in ev and len(ev) < 3: ev.append(s)
                if len(spans) < 4: spans.append([m.start(), m.end()])
        if ev: hits.append(dict(id=r["id"], label=r["label"], group=r["group"], cat=r["cat"], points=r["weight"], evidence=ev, why=r["why"], spans=spans, source="rule"))
    has = lambda i: any(h["id"] == i for h in hits); of = lambda t: [e for e in ents if e["type"] == t]
    shorts = of("short_url")
    if shorts:
        real = any(e["meta"].get("host") not in KB["messaging_hosts"] for e in shorts)
        hits.append(dict(id="SHORT_LINK", label="Shortened URL hides destination" if real else "Messaging-app contact link", group="Malicious Delivery", cat=None, points=12 if real else 6, evidence=[e["display"] for e in shorts][:3], spans=[], source="entity", why=""))
    orgs = of("org"); org_objs = [ORG_BY_ID[o["meta"]["orgId"]] for o in orgs if o["meta"].get("orgId") in ORG_BY_ID]
    dom_cap = 22
    for d in of("domain"):
        host = d["meta"].get("host") or d["value"]; reg = d["value"]; pts = 0
        if any(is_official(host, o) for o in org_objs): continue
        tokens = [t for t in re.split(r"[^a-z]+", host) if t]; label = reg.split(".")[0]
        brand = next((o for o in ORGS if not is_official(host, o) and any(t in tokens or (len(t) >= 5 and t in label) for t in o["tokens"])), None)
        if brand: pts += 14
        if tld_of(host) in SUSP_TLD: pts += 6
        if "xn--" in host: pts += 8
        if label.count("-") >= 2: pts += 4
        if len(host.split(".")) >= 5: pts += 4
        lure = [t for t in tokens if t in KB["lure_domain_tokens"]]
        if len(set(lure)) >= 2 and not brand: pts += 4
        if pts > 0:
            take = min(pts, dom_cap); dom_cap -= take
            hits.append(dict(id="DOMAIN_RISK", label="Suspicious link target", group="Malicious Delivery", cat=None, points=take, evidence=[defang(reg)], spans=[], source="entity", why=""))
    for u in of("url"):
        if u["meta"].get("host") and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", re.split(r"[/:]", u["value"])[0]): hits.append(dict(id="IP_LINK", label="Link points to a raw IP address", group="Malicious Delivery", cat=None, points=14, evidence=[u["display"]], spans=[], source="entity", why=""))
    for u in of("url") + of("ip"):
        if any(n.startswith("Contains user-info") for n in u["notes"]): hits.append(dict(id="URL_USERINFO", label='URL obfuscation with "@"', group="Malicious Delivery", cat=None, points=10, evidence=[u["display"]], spans=[], source="entity", why="")); break
    rule_pts = sum(h["points"] for h in hits if h["source"] == "rule" and h["id"] not in ("CLICK_LINK", "UPI_PAYMENT_REQUEST", "CHAT_REDIRECT"))
    threat_orgs = [o for o in orgs if o["meta"].get("cat") in ("bank", "government", "courier", "utility", "financial", "telecom", "ecommerce")]
    if threat_orgs and rule_pts >= 14:
        hits.append(dict(id="IMPERSONATION", label="Impersonates a trusted organisation", group="Impersonation", cat=None, points=8, evidence=[o["value"] for o in threat_orgs][:4], spans=[], source="entity", why=""))
        dom = [d for d in of("domain") if not any(is_official(d["meta"].get("host") or d["value"], o) for o in org_objs)]
        if dom and any(o["domains"] or o["gov"] for o in org_objs): hits.append(dict(id="ORG_DOMAIN_MISMATCH", label="Link domain ≠ organisation's official domain", group="Impersonation", cat=None, points=12, evidence=[], spans=[], source="entity", why=""))
    if (of("upi") or of("bank_account")) and (has("UPI_PAYMENT_REQUEST") or has("ADVANCE_FEE")): hits.append(dict(id="PAYMENT_TO_HANDLE", label="Payment routed to an ID quoted in the message", group="Payment Demand", cat=None, points=10, evidence=[], spans=[], source="entity", why=""))
    n = ex["normalization"]
    if n["zeroWidthRemoved"] > 0 or n["obfuscatedChars"] > 0: hits.append(dict(id="OBFUSCATION", label="Text obfuscation (hidden / look-alike characters)", group="Social Engineering", cat=None, points=6, evidence=[], spans=[], source="entity", why=""))
    letters = re.sub(r"[^A-Za-z]", "", text)
    if (len(letters) >= 30 and len(re.sub(r"[^A-Z]", "", letters)) / len(letters) >= 0.6) or re.search(r"!{3,}", text): hits.append(dict(id="SHOUTING", label="Shouting / alarmist formatting", group="Social Engineering", cat=None, points=4, evidence=[], spans=[], source="entity", why=""))
    return hits, otp_warn

def compress(x: float) -> float:
    T = KB["thresholds"]
    return x if x <= T["compress_above"] else T["compress_above"] + (100 - T["compress_above"]) * (1 - math.exp(-(x - T["compress_above"]) / T["compress_scale"]))
def severity(t: int) -> str: return "HIGH" if t >= KB["thresholds"]["high"] else "MEDIUM" if t >= KB["thresholds"]["medium"] else "LOW"

def score(ex: dict, hits: list, otp_warn: bool, matches: list | None = None) -> dict:
    matches = matches or []; has = lambda i: any(h["id"] == i for h in hits)
    factors = [dict(label=h["label"], points=h["points"], kind="indicator" if h["source"] == "rule" else "entity", ref=h["id"]) for h in hits]
    pay = has("UPI_PAYMENT_REQUEST") or has("ADVANCE_FEE"); cred = has("OTP_REQUEST") or has("CREDENTIAL_PROMPT") or has("REMOTE_ACCESS")
    lure = any(has(i) for i in ["LOTTERY_PRIZE", "INVESTMENT_RETURNS", "JOB_TASK", "REFUND_CASHBACK", "COURIER_CUSTOMS"])
    link = any(e["type"] in ("url", "short_url", "domain") for e in ex["entities"])
    def syn(c, label, pts):
        if c: factors.append(dict(label=label, points=pts, kind="synergy"))
    syn(has("URGENCY") and pay, "Synergy: urgency + payment demand", 8); syn(has("IMPERSONATION") and link, "Synergy: impersonation + link", 6)
    syn(cred and has("URGENCY"), "Synergy: credential request + urgency", 6); syn(lure and pay, "Synergy: lure + payment/fee demand", 8)
    L = KB["legit"]
    if otp_warn: factors.append(dict(label=L["otp_warning"]["label"], points=L["otp_warning"]["points"], kind="legit"))
    threat = any(h["id"] in ("UPI_PAYMENT_REQUEST", "OTP_REQUEST", "CLICK_LINK", "CREDENTIAL_PROMPT", "KYC_UPDATE", "ACCOUNT_SUSPENSION") for h in hits) or link
    if not threat and rx(L["passive_txn"]["pattern"]).search(ex["text"]): factors.append(dict(label=L["passive_txn"]["label"], points=L["passive_txn"]["points"], kind="legit"))
    org_objs = [ORG_BY_ID[e["meta"]["orgId"]] for e in ex["entities"] if e["type"] == "org" and e["meta"].get("orgId") in ORG_BY_ID]
    if any(e["type"] == "domain" and any(is_official(e["meta"].get("host") or e["value"], o) for o in org_objs) for e in ex["entities"]): factors.append(dict(label=L["official_domain"]["label"], points=L["official_domain"]["points"], kind="legit"))
    idm = [m for m in matches if m["kind"] == "identifier" and any(not s["generic"] for s in m["shared"])]
    content_raw = sum(f["points"] for f in factors)
    if idm and content_raw >= 15: factors.append(dict(label=f"Case-DB corroboration: {len(idm)} related incident(s) share identifiers (demo data)", points=min(15, len(idm) * 5), kind="intel"))
    raw = max(0, sum(f["points"] for f in factors)); total = jsround(min(100, compress(raw))); floor = None
    floors = [(has("OTP_REQUEST") and (has("IMPERSONATION") or link or has("URGENCY")), "Floor: OTP/PIN request combined with impersonation, link or urgency"), (has("REMOTE_ACCESS"), "Floor: remote-access tool request"),
              (has("APK_FILE") and (has("IMPERSONATION") or link or has("URGENCY")), "Floor: APK install instruction with impersonation, link or urgency"), (has("GOVT_LEGAL_THREAT") and pay, "Floor: legal/arrest threat combined with payment demand")]
    for c, l in floors:
        if c and total < KB["thresholds"]["high"]:
            total = KB["thresholds"]["high"]; floor = l; factors.append(dict(label=l, points=0, kind="floor")); break
    bd = {g: 0 for g in GROUPS}
    for h in hits: bd[h["group"]] = bd.get(h["group"], 0) + h["points"]
    g = len([v for v in bd.values() if v > 0]); conf = 0.85 if g == 0 else min(0.97, 0.2 + 0.14 * g)
    return dict(raw=jsround(raw), total=total, severity=severity(total), factors=factors, breakdown=[dict(group=k, points=v) for k, v in bd.items()], floorApplied=floor, confidence=tofixed(conf))

def classify(ex: dict, hits: list, total: int) -> dict:
    votes: dict = {}
    for h in hits:
        if h["cat"]: votes[h["cat"]] = votes.get(h["cat"], 0) + h["points"]
    for o in [e for e in ex["entities"] if e["type"] == "org"]:
        c = o["meta"].get("cat")
        if c == "utility": votes["electricity"] = votes.get("electricity", 0) + 10
        elif c == "courier": votes["courier"] = votes.get("courier", 0) + 10
        elif c == "government": votes["govt_impersonation"] = votes.get("govt_impersonation", 0) + 6
        elif c in ("bank", "financial"): votes["banking_kyc"] = votes.get("banking_kyc", 0) + 6
    if votes.get("apk_malware"): votes["apk_malware"] *= 1.5
    if votes.get("remote_access"): votes["remote_access"] *= 1.5
    if votes.get("upi_payment") and len(votes) > 1: votes["upi_payment"] *= 0.6
    entries = sorted([(k, v) for k, v in votes.items() if v > 0], key=lambda kv: -kv[1])
    if not entries: entries = [("phishing", 1)] if total >= KB["thresholds"]["medium"] else [("none", 1)]
    elif entries[0][1] < 24 and total < KB["thresholds"]["medium"]: entries = [("none", 1)]
    return dict(id=entries[0][0], label=KB["categories"][entries[0][0]]["label"])

# ---------------------------------------------------------------- DNA / matching
def fnv1a(s: str) -> int:
    h = 0x811C9DC5
    for ch in s: h ^= ord(ch); h = (h * 0x01000193) & 0xFFFFFFFF
    return h
def build_dna(hits: list, ents: list, cat: str) -> dict:
    has = lambda i: any(h["id"] == i for h in hits); t = lambda x: any(e["type"] == x for e in ents)
    pressure = "LEGAL-THREAT" if has("GOVT_LEGAL_THREAT") else "SERVICE-CUTOFF" if has("ELECTRICITY_DISCONNECTION") or has("ACCOUNT_SUSPENSION") else "TIME-PRESSURE" if has("URGENCY") else "NONE"
    payment = "UPI-TRANSFER" if t("upi") and (has("UPI_PAYMENT_REQUEST") or has("ADVANCE_FEE")) else "BANK-TRANSFER" if t("bank_account") else "REMOTE-CONTROL" if has("REMOTE_ACCESS") else "OTP-HARVEST" if has("OTP_REQUEST") else "UPI-TRANSFER" if has("UPI_PAYMENT_REQUEST") else "NONE"
    delivery = "APK-SIDELOAD" if has("APK_FILE") else "SHORT-LINK" if t("short_url") else "WEB-LINK" if t("url") or t("domain") else "CALLBACK" if t("phone") and has("FAKE_SUPPORT") else "EMAIL-CHANNEL" if t("email") else "NONE"
    imp = "+".join(sorted({e["meta"]["cat"].upper() for e in ents if e["type"] == "org"})) or "NONE"
    vals = [KB["categories"][cat]["short"], pressure, payment, delivery, imp]
    h = format(fnv1a("|".join(vals)), "08X"); return dict(code=f"SDNA-{h[:4]}-{h[4:]}", genes=vals)

def shingles(text: str, ents: list) -> set:
    t = text; spans = sorted([(s, e["type"]) for e in ents for s in e["spans"]], key=lambda x: -x[0][0])
    for s, tag in spans: t = t[:s[0]] + f" <{tag}> " + t[s[1]:]
    t = re.sub(r"\d[\d,.]*", " <n> ", t.lower()); t = re.sub(r"[^a-z<>\s]", " ", t); toks = t.split()
    return {" ".join(toks[i:i + 3]) for i in range(len(toks) - 2)}
def jaccard(a: set, b: set) -> float:
    if not a or not b: return 0
    i = len(a & b); return i / (len(a) + len(b) - i)
_SH: dict = {}
def inc_shingles(inc: dict) -> set:
    k = inc["id"] + "|" + str(len(inc["message"]))
    if k not in _SH: ex = extract(inc["message"]); _SH[k] = shingles(ex["text"], ex["entities"])
    return _SH[k]
MATCH_TYPES = ["phone", "email", "upi", "bank_account", "ifsc", "url", "short_url", "domain", "ip"]
TYPE_LABEL = dict(phone="phone number", email="email address", upi="UPI handle", bank_account="bank account number", ifsc="IFSC code", domain="domain", url="URL", short_url="shortened URL", ip="IP address", org="impersonated organisation")
noun = lambda c: KB["categories"][c].get("noun", c)
def norm_msg(s: str) -> str: return re.sub(r"\s+", " ", s.lower()).strip()

def match_db(ex: dict, hits: list, cat: str, dna: dict, db: list):
    cur = [e for e in ex["entities"] if e["type"] in MATCH_TYPES]; my = shingles(ex["text"], ex["entities"]); myind = {h["id"] for h in hits}; W = KB["match_weights"]; matches = []
    for inc in db:
        shared = [dict(type=e["type"], value=e["value"], display=e["display"], weight=W.get(e["type"], 0.4), generic=e["type"] == "ifsc" or (e["type"] == "domain" and e["value"] in FREEMAIL)) for e in cur if e["value"] in (inc["entities"].get(e["type"]) or [])]
        tpl = jaccard(my, inc_shingles(inc)); ov = jaccard(myind, set(inc["indicators"])); same_cat = inc["category"] == cat and cat != "none"; same_dna = inc["dna"]["code"] == dna["code"]
        bd = [dict(label=f"Shared {TYPE_LABEL[s['type']]}: {s['display']}", weight=min(s["weight"], 0.1) if s["generic"] else s["weight"]) for s in shared]
        if tpl >= 0.25: bd.append(dict(label="tpl", weight=tofixed(0.55 * tpl)))
        if same_dna and same_cat: bd.append(dict(label="dna", weight=0.2))
        if same_cat and ov > 0: bd.append(dict(label="cat", weight=tofixed(0.1 + 0.15 * ov)))
        elif not same_cat and ov >= 0.6: bd.append(dict(label="ovl", weight=0.08))
        miss = 1.0
        for b in bd: miss *= 1 - b["weight"]
        conf = min(0.99, tofixed(1 - miss))
        keep = any(not s["generic"] for s in shared) or (shared and conf >= 0.3) or tpl >= 0.35 or conf >= 0.45
        if not keep or conf < 0.3: continue
        matches.append(dict(incident=inc, confidence=conf, kind="identifier" if shared else "pattern", shared=shared, breakdown=bd))
    matches.sort(key=lambda m: (0 if m["kind"] == "identifier" else 1, -m["confidence"]))
    hist = []; warnings = []
    for e in cur:
        if e["type"] == "ifsc": continue
        inc = [i for i in db if e["value"] in (i["entities"].get(e["type"]) or [])]
        if not inc: continue
        cats = list(dict.fromkeys(i["category"] for i in inc)); n = len(inc)
        what = f"{noun(cats[0])} report{'s' if n > 1 else ''}" if len(cats) == 1 else f"reports across {len(cats)} categories ({', '.join(noun(c) for c in cats)})"
        w = f"Warning: This {TYPE_LABEL[e['type']]} appeared in {n} previous {what}."
        hist.append(dict(entity=e["id"], incidents=[i["id"] for i in inc], warning=w)); warnings.append(w)
    return matches, hist, warnings

def keys_of(ents: list) -> dict:
    o: dict = {}
    for e in ents: o.setdefault(e["type"], []).append(e["value"])
    return o

def analyze(text: str, db: list | None = None) -> dict:
    db = SEED if db is None else db
    ex = extract(text); hits, ow = detect(ex); sc = score(ex, hits, ow); cat = classify(ex, hits, sc["total"]); dna = build_dna(hits, ex["entities"], cat["id"])
    ms, hist, warns = match_db(ex, hits, cat["id"], dna, db); sc = score(ex, hits, ow, ms); cat2 = classify(ex, hits, sc["total"])
    if cat2["id"] != cat["id"]:
        cat = cat2; dna = build_dna(hits, ex["entities"], cat["id"]); ms, hist, warns = match_db(ex, hits, cat["id"], dna, db); sc = score(ex, hits, ow, ms)
    else: cat = cat2
    return dict(engine=dict(name="SENTINEL deterministic engine", version=VERSION, mode="deterministic-server"), text=ex["text"], entities=ex["entities"], ambiguous=ex["ambiguous"], indicators=hits, score=sc, category=cat, dna=dna,
                matches=[dict(id=m["incident"]["id"], kind=m["kind"], confidence=m["confidence"], category=m["incident"]["category"], shared=m["shared"], breakdown=m["breakdown"]) for m in ms], entityHistory=hist, matchWarnings=warns,
                duplicateOf=next((i["id"] for i in db if norm_msg(i["message"]) == norm_msg(ex["text"])), None))

def make_record(id: str, message: str, date: str, origin: str = "analyst") -> dict:
    ex = extract(message); hits, ow = detect(ex); sc = score(ex, hits, ow); cat = classify(ex, hits, sc["total"])
    return dict(id=id, category=cat["id"], date=date, severity=sc["severity"], message=ex["text"], entities=keys_of(ex["entities"]), indicators=[h["id"] for h in hits],
                dna=build_dna(hits, ex["entities"], cat["id"]), origin=origin, score=sc["total"])
