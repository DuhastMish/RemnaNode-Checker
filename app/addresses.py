"""Время жизни адресов нод: с какого момента адрес у ноды источника и когда его сменили или ноду удалили.

Журнал address_history ведёт синхронизация (sources._upsert → track, удаление ноды → close): одна запись на
адрес ноды источника, у текущего ended_at пусто. Мосты не учитываются (их адрес — домен, он не меняется).

Для баз, где журнала ещё не было, — разовое заполнение backfill() по истории проверок (results, она хранится
retention_days): по каждой цели — какие адреса и с какого по какое время проверялись. Если адрес проверялся
уже в самом начале этой истории, настоящее начало неизвестно — approx=1, время жизни показывается как «≥».
"""

import threading
import time

from . import db, geoip

BACKFILL_KEY = "address_history_backfilled"
EDGE_SEC = 86400  # адрес виден в первые сутки истории проверок — считаем, что он появился раньше
_lock = threading.Lock()


def country_of(address, fallback=""):
    """Страна адреса для флага: GeoIP по IP (локальная база, без сети); домен, частный адрес или нет в базе —
    страна ноды из источника."""
    geo = geoip.lookup(address)
    return (geo or {}).get("country") or fallback or ""


def track(sn_id, source_id, name, address, now, new=False, country=""):
    """Адрес ноды источника после синхронизации. new — нода только что появилась в источнике;
    country — страна ноды из источника (запасной вариант для флага)."""
    address = (address or "").strip()
    with _lock:
        cur = db.q1("SELECT id, address FROM address_history WHERE sn_id=? AND ended_at IS NULL", (sn_id,))
        if cur and cur["address"] == address:
            return
        if cur:
            db.x("UPDATE address_history SET ended_at=?, end_reason='replaced' WHERE id=?", (now, cur["id"]))
        if address:
            # первая запись у ноды, которая уже была до появления журнала, — начало неизвестно
            approx = 0 if new or cur else 1
            db.x(
                "INSERT INTO address_history(sn_id, source_id, name, address, country, started_at, approx) "
                "VALUES(?,?,?,?,?,?,?)",
                (sn_id, source_id, name, address, country_of(address, country), now, approx),
            )


def close(sn_id, now=None, reason="removed"):
    """Нода удалена из источника — её текущий адрес больше не живёт."""
    with _lock:
        db.x(
            "UPDATE address_history SET ended_at=?, end_reason=? WHERE sn_id=? AND ended_at IS NULL",
            (now or int(time.time()), reason, sn_id),
        )


def forget_source(source_id):
    with _lock:
        db.x("DELETE FROM address_history WHERE source_id=?", (source_id,))


def recent(limit=20):
    """Последние сменившиеся адреса (новые сверху) с источником и тем, на что сменили."""
    return [
        dict(r)
        for r in db.q(
            "SELECT h.*, s.name AS source, h.ended_at - h.started_at AS lifetime, "
            "(SELECT n.address FROM address_history n WHERE n.sn_id = h.sn_id AND n.started_at >= h.ended_at "
            " ORDER BY n.started_at LIMIT 1) AS next_address "
            "FROM address_history h JOIN sources s ON s.id = h.source_id "
            "WHERE h.ended_at IS NOT NULL ORDER BY h.ended_at DESC, h.id DESC LIMIT ?",
            (limit,),
        )
    ]


def average(days=30):
    """Среднее время жизни адресов, сменившихся за days дней (только с известным началом): (сек, сколько)."""
    r = db.q1(
        "SELECT AVG(ended_at - started_at) AS avg, COUNT(*) AS n FROM address_history "
        "WHERE ended_at >= ? AND approx = 0",
        (int(time.time()) - days * 86400,),
    )
    return (round(r["avg"]) if r["avg"] is not None else None), r["n"]


def fmt(seconds):
    """Длительность «1 мес 3 дн 4 ч», «2 ч 15 мин», «5 мин»: до трёх старших единиц, месяц — 30 дней."""
    if seconds is None:
        return "—"
    m = max(0, int(seconds)) // 60
    parts = []
    for size, unit in ((30 * 1440, "мес"), (1440, "дн"), (60, "ч"), (1, "мин")):
        if m >= size:
            parts.append(f"{m // size} {unit}")
            m %= size
    return " ".join(parts[:3]) or "< 1 мин"


# ---------- разовое заполнение по истории проверок ----------


def backfill():
    """Журнал по results для нод, у которых ещё нет закрытых записей. Один раз (флаг в kv), по одной цели —
    без долгой транзакции на всю таблицу results."""
    if db.kv_get(BACKFILL_KEY):
        return
    first = db.q1("SELECT ts FROM results ORDER BY id LIMIT 1")
    if first:
        edge = first["ts"] + EDGE_SEC
        for sn in db.q("SELECT id, source_id, name, address, country, node_id FROM source_nodes WHERE bridge=0"):
            _backfill_one(dict(sn), edge)
            time.sleep(0.01)  # не мешать страницам и приёму результатов
    db.kv_set(BACKFILL_KEY, int(time.time()))


def _backfill_one(sn, edge):
    segs = [
        dict(r)
        for r in db.q(
            "SELECT target_address AS address, MIN(ts) AS since, MAX(ts) AS till FROM results "
            "WHERE node_id=? AND target_address IS NOT NULL AND target_address != '' GROUP BY target_address "
            "ORDER BY since",
            (sn["node_id"],),
        )
    ]
    if not segs:
        return
    current = (sn["address"] or "").strip()

    def country(seg):
        return country_of(seg["address"], sn["country"])

    with _lock:
        if db.q1("SELECT 1 FROM address_history WHERE sn_id=? AND ended_at IS NOT NULL", (sn["id"],)):
            return  # журнал по этой ноде уже ведётся по-настоящему
        for i, s in enumerate(segs):
            approx = 1 if s["since"] <= edge else 0
            if s["address"] == current:
                cur = db.q1(
                    "SELECT id, started_at FROM address_history WHERE sn_id=? AND ended_at IS NULL", (sn["id"],)
                )
                if cur and s["since"] < cur["started_at"]:
                    db.x(
                        "UPDATE address_history SET started_at=?, approx=? WHERE id=?", (s["since"], approx, cur["id"])
                    )
                elif not cur:
                    db.x(
                        "INSERT INTO address_history(sn_id, source_id, name, address, country, started_at, approx) "
                        "VALUES(?,?,?,?,?,?,?)",
                        (sn["id"], sn["source_id"], sn["name"], s["address"], country(s), s["since"], approx),
                    )
                continue
            # прошлый адрес: жил до начала следующего (или до последней проверки, если следующего нет)
            ended = segs[i + 1]["since"] if i + 1 < len(segs) else s["till"]
            db.x(
                "INSERT INTO address_history(sn_id, source_id, name, address, country, started_at, ended_at, "
                "end_reason, approx) VALUES(?,?,?,?,?,?,?,'replaced',?)",
                (sn["id"], sn["source_id"], sn["name"], s["address"], country(s), s["since"], ended, approx),
            )
