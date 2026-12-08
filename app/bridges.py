"""Мосты: промежуточные серверы из поля «Адрес» хостов Remnawave, на которых нет ноды (xray).

Синхронизируются вместе с нодами источника (sources.sync_source — кнопка «Синхронизировать» и плановая
синхронизация; «Синхронизировать ноду» у моста — то же самое для его источника):
  1. GET /api/hosts источника, из поля «Адрес» берутся домены (normalize, IP пропускаются);
  2. каждый домен резолвится (A-записи, как dig A);
  3. ни один IPv4 не совпал с адресами нод источника (основной адрес — домен тоже резолвится — и доп. IP) →
     домен — мост; совпал — это просто нода по домену, мостом не считается.
Мост — синтетическая нода источника: source_nodes.bridge=1, external_id «bridge:домен», адрес — сам домен
(чекер резолвит его при каждой проверке, смена IP моста ничего не ломает), имя — сам домен, флаг — страна
первого IP по GeoIP. Проверка (SSH-проба; порта прокси у моста нет), инциденты и алерты — как у обычной ноды.
Домена больше нет в хостах или он стал указывать на ноду — мост удаляется (цель и инцидент закрываются).
DNS не ответил — мост остаётся как был: если домен действительно пропал, чекеры покажут DNS FAIL и придёт алерт.
Нет прав на хосты (401/403) или панель не ответила — мосты источника не трогаются.
"""

import ipaddress
import json
import re
import socket
import time
import urllib.error
import urllib.parse

from . import addresses, db, geoip, nodes, sources

PREFIX = "bridge:"
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def normalize(value):
    """Значение из поля «Адрес» → (домен, None) или (None, причина). IP, wildcard, порт, схема, путь — не домен."""
    v = str(value or "").strip().lower().rstrip(".")
    if not v:
        return None, "пусто"
    if "*" in v:
        return None, "wildcard"
    if "://" in v or "/" in v or ":" in v:
        return None, "не домен: схема, порт или путь"
    try:
        ipaddress.ip_address(v)
        return None, "IP-адрес, не домен"
    except ValueError:
        pass
    try:
        v = v.encode("idna").decode("ascii")  # кириллица → punycode
    except UnicodeError:
        return None, "некорректный домен"
    labels = v.split(".")
    if len(v) > 253 or len(labels) < 2 or not all(_LABEL.match(x) for x in labels):
        return None, "некорректный домен"
    if labels[-1].isdigit():
        return None, "некорректный домен"
    if urllib.parse.urlsplit(f"https://{v}/").hostname != v:
        return None, "некорректный домен"
    return v, None


def _split(raw):
    """Несколько значений в поле — через запятую/пробел."""
    return [p for p in re.split(r"[,\s]+", str(raw or "")) if p]


def fetch_hosts(src):
    """GET {url}/api/hosts источника Remnawave → список хостов (dict)."""
    base = (src["url"] or "").rstrip("/")
    if not base or not src["token"]:
        raise RuntimeError("не заданы URL или токен")
    data = sources._get_json(f"{base}/api/hosts", src["token"])
    items = data.get("response") if isinstance(data, dict) else data
    if isinstance(items, dict):
        items = items.get("hosts")
    return [h for h in items or [] if isinstance(h, dict)]


def resolve_a(domain):
    """A-записи домена: отсортированные IPv4 или None — DNS не ответил / домена нет."""
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_INET, socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return None
    return sorted({i[4][0] for i in infos}) or None


def _canon_ip(value):
    try:
        return str(ipaddress.ip_address(str(value).strip().strip("[]")))
    except ValueError:
        return None


def _node_ips(source_id):
    """IP всех обычных нод источника: основной адрес (домен — резолвится) и доп. IP."""
    out = set()
    for r in db.q("SELECT address, ips FROM source_nodes WHERE source_id=? AND bridge=0", (source_id,)):
        addr = (r["address"] or "").strip().lower()
        ip = _canon_ip(addr)
        if ip:
            out.add(ip)
        elif addr:
            out.update(resolve_a(addr) or [])
        try:
            extra = json.loads(r["ips"] or "[]")
        except ValueError:
            extra = []
        for x in extra if isinstance(extra, list) else []:
            ip = _canon_ip(x.get("ip") if isinstance(x, dict) else x)
            if ip:
                out.add(ip)
    return out


def _display(domain):
    try:
        return domain.encode("ascii").decode("idna")
    except UnicodeError:
        return domain


def address_domains(hosts):
    """Домен из поля «Адрес» → хосты с ним."""
    out: dict = {}
    for h in hosts:
        for raw in _split(h.get("address")):
            domain, _ = normalize(raw)
            if domain:
                out.setdefault(domain, []).append(h)
    return out


def sync_source(src, now=None):
    """Привести мосты источника к его хостам. Возвращает (сообщение, id целей для внеочередной проверки)."""
    if src["type"] != "remnawave":
        return "", []
    now = now or int(time.time())
    try:
        hosts = fetch_hosts(src)
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            return "мосты не обновлены: у ключа нет прав на хосты", []
        return f"мосты не обновлены: HTTP {e.code}", []
    except Exception as e:
        return f"мосты не обновлены: {str(e)[:80]}", []

    existing = {
        r["external_id"][len(PREFIX) :]: dict(r)
        for r in db.q("SELECT * FROM source_nodes WHERE source_id=? AND bridge=1", (src["id"],))
    }
    node_ips = _node_ips(src["id"])
    want = {}  # домен → (item для sources._upsert, A-записи или None — DNS не ответил, оставить прежние)
    for domain, hs in address_domains(hosts).items():
        ips = resolve_a(domain)
        old = existing.get(domain)
        if ips is None and not old:
            continue  # новый домен, который не резолвится, — неизвестно, мост ли это
        if ips is not None and set(ips) & node_ips:
            continue  # указывает на ноду источника — это нода по домену, а не мост
        geo = geoip.lookup(ips[0]) if ips else None  # флаг — страна, где стоит сервер домена
        want[domain] = (
            {
                "external_id": PREFIX + domain,
                "name": _display(domain)[:100],  # имя моста — его домен (пример.рф, а не xn--…)
                "address": domain,
                "flags": "",
                "country": (geo or {}).get("country") or (old["country"] if old else ""),
                "fresh_port": None,
                "is_active": 1 if any(not h.get("isDisabled") for h in hs) else 0,
                "ips": "[]",
            },
            ips,
        )

    added, removed, moved, urgent = [], [], [], []
    with nodes.lock:
        for domain, (item, ips) in want.items():
            node_id = sources._upsert(src["id"], item, now)
            old = existing.get(domain)
            if ips is not None:
                db.x(
                    "UPDATE source_nodes SET bridge=1, resolved=?, resolved_at=? WHERE source_id=? AND external_id=?",
                    (json.dumps(ips), now, src["id"], item["external_id"]),
                )
                # время жизни моста — по IP из A-записи; DNS не ответил — журнал не трогаем
                sn_id = db.q1(
                    "SELECT id FROM source_nodes WHERE source_id=? AND external_id=?", (src["id"], item["external_id"])
                )["id"]
                addresses.track(
                    sn_id,
                    src["id"],
                    node_id,
                    item["name"],
                    ", ".join(ips),
                    now,
                    new=not old,
                    country=item["country"],
                    domain=domain,
                )
            else:
                db.x(
                    "UPDATE source_nodes SET bridge=1 WHERE source_id=? AND external_id=?",
                    (src["id"], item["external_id"]),
                )
            if not old:
                added.append(domain)
            elif ips is not None and json.loads(old["resolved"] or "[]") != ips:
                moved.append(f"{domain}: {', '.join(json.loads(old['resolved'] or '[]')) or '—'} → {', '.join(ips)}")
                urgent.append(node_id)  # IP сменился — проверить сразу, не ждать интервала
            if nodes.recompute(node_id)["changed"]:
                urgent.append(node_id)
        for domain, r in existing.items():
            if domain not in want:
                db.x("DELETE FROM source_nodes WHERE id=?", (r["id"],))
                addresses.close(r["id"], now)
                nodes.recompute(r["node_id"])  # последняя нода цели — цель удаляется, инцидент закрывается
                removed.append(domain)

    msg = f"мостов: {len(want)}"
    if added:
        msg += ", новые: " + ", ".join(added)
    if removed:
        msg += ", удалены: " + ", ".join(removed)
    if moved:
        msg += ", сменили IP: " + "; ".join(moved)
    return msg, list(dict.fromkeys(urgent))
