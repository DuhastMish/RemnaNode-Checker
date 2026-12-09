"""Время жизни адресов нод: с какого момента адрес у ноды источника и когда его сменили или ноду удалили.

Журнал address_history ведёт синхронизация (sources._upsert → track, удаление ноды → close): одна запись на
адрес ноды источника, у текущего ended_at пусто. У моста адрес — IP из A-записи его домена (bridges.sync_source):
домен постоянный, меняется IP; зелёные интервалы считаются по проверкам домена, пока он указывал на этот IP.

Время жизни — не «от смены до смены», а сколько адрес реально работал: при закрытии записи (settle) по
results цели берутся интервалы плановой проверки, в которых все ответившие чекеры видели этот адрес green
(как зелёная палочка на карточке); жизнь — от первого такого интервала до последнего. Сменили через сутки после
смерти — эти сутки не считаются. Ни одного зелёного интервала — адрес мёртвый (dead): на главной не
показывается и в «→ на что сменили» пропускается. Проверок не было вовсе — unknown, тоже не показывается.

Для баз, где журнала ещё не было, — разовое заполнение backfill() по истории проверок (results, она хранится
retention_days): по каждой цели — какие адреса и с какого по какое время проверялись. Если адрес проверялся
уже в самом начале этой истории, настоящее начало неизвестно — approx=1, время жизни показывается как «≥».
Закрытые записи без alive_state (после заполнения или обновления панели) пересчитываются в фоне при старте.
"""

import threading
import time

from . import db, geoip, settings

BACKFILL_KEY = "address_history_backfilled"
EDGE_SEC = 86400  # адрес виден в первые сутки истории проверок — считаем, что он появился раньше
_lock = threading.Lock()


def country_of(address, fallback=""):
    """Страна адреса для флага: GeoIP по IP (локальная база, без сети); домен, частный адрес или нет в базе —
    страна ноды из источника."""
    geo = geoip.lookup(address)
    return (geo or {}).get("country") or fallback or ""


def track(sn_id, source_id, node_id, name, address, now, new=False, country="", domain=None):
    """Адрес ноды источника после синхронизации. node_id — её цель проверки; new — нода только что появилась
    в источнике; country — страна ноды из источника (запасной вариант для флага); domain — у моста: его домен,
    address — IP из A-записи."""
    address = (address or "").strip()
    with _lock:
        cur = db.q1("SELECT id, address FROM address_history WHERE sn_id=? AND ended_at IS NULL", (sn_id,))
        if cur and cur["address"] == address:
            return
        if cur:
            db.x("UPDATE address_history SET ended_at=?, end_reason='replaced' WHERE id=?", (now, cur["id"]))
            settle(cur["id"])
        if address:
            # первая запись у ноды, которая уже была до появления журнала, — начало неизвестно
            approx = 0 if new or cur else 1
            db.x(
                "INSERT INTO address_history(sn_id, source_id, node_id, name, address, country, started_at, approx, "
                "bridge, domain) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    sn_id,
                    source_id,
                    node_id,
                    name,
                    address,
                    country_of(address.split(",")[0], country),
                    now,
                    approx,
                    1 if domain else 0,
                    domain,
                ),
            )


def close(sn_id, now=None, reason="removed"):
    """Нода удалена из источника — её текущий адрес больше не живёт."""
    with _lock:
        cur = db.q1("SELECT id FROM address_history WHERE sn_id=? AND ended_at IS NULL", (sn_id,))
        if cur:
            db.x(
                "UPDATE address_history SET ended_at=?, end_reason=? WHERE id=?",
                (now or int(time.time()), reason, cur["id"]),
            )
            settle(cur["id"])


def alive_window(node_ids, address, start, end, step):
    """По results целей: (alive|dead|unknown, первый и последний ts интервалов, где все чекеры видели адрес green).
    Интервал — шаг плановой проверки; зелёный — все результаты в нём green, как палочка полосы на карточке."""
    node_ids = [n for n in dict.fromkeys(node_ids) if n]
    if not node_ids:
        return "unknown", None, None
    # адрес мог уйти в доп. цели вместе со своей историей (основной ↔ доп. поменялись местами)
    marks = ",".join("?" * len(node_ids))
    node_ids += [r["id"] for r in db.q(f"SELECT id FROM nodes WHERE parent_id IN ({marks})", node_ids)]
    marks = ",".join("?" * len(node_ids))
    buckets: dict = {}
    for r in db.q(
        f"SELECT ts, state FROM results WHERE node_id IN ({marks}) AND ts >= ? AND ts <= ? AND target_address = ?",
        (*node_ids, start, end, address),
    ):
        buckets.setdefault(r["ts"] // step, []).append(r)
    if not buckets:
        return "unknown", None, None
    green = [b for b in buckets.values() if all(r["state"] == "green" for r in b)]
    if not green:
        return "dead", None, None
    return "alive", min(r["ts"] for b in green for r in b), max(r["ts"] for b in green for r in b)


def settle(rec_id):
    """Посчитать, сколько закрытый адрес был зелёным."""
    h = db.q1(
        "SELECT h.*, sn.node_id AS sn_node_id FROM address_history h "
        "LEFT JOIN source_nodes sn ON sn.id = h.sn_id WHERE h.id=?",
        (rec_id,),
    )
    if not h or h["ended_at"] is None:
        return
    step = max(1, settings.get("check_interval_min")) * 60
    # результаты прежнего адреса могут прийти чуть позже смены — проверка уже шла
    checked = h["domain"] if h["bridge"] else h["address"]  # мост чекеры проверяют по домену
    state, a, b = alive_window([h["node_id"], h["sn_node_id"]], checked, h["started_at"], h["ended_at"] + step, step)
    db.x("UPDATE address_history SET alive_state=?, alive_from=?, alive_to=? WHERE id=?", (state, a, b, rec_id))


def settle_pending():
    """Закрытые записи без alive_state — после backfill или обновления панели. По одной, с паузой."""
    for r in db.q("SELECT id FROM address_history WHERE ended_at IS NOT NULL AND alive_state IS NULL ORDER BY id"):
        with _lock:
            settle(r["id"])
        time.sleep(0.01)


def startup():
    backfill()
    repair()
    settle_pending()


def repair():
    """Убрать ложные «смены» от прежней версии backfill: у связанной ноды с другим адресом история цели (её
    проверяют по адресу основной ноды) принималась за прошлые адреса этой ноды. Признак: запись закрыта как
    replaced, после неё у ноды нет ни одной записи, а её адрес — тот, по которому цель проверяется сейчас."""
    with _lock:
        cur = db.conn().execute(
            "DELETE FROM address_history WHERE id IN ("
            " SELECT h.id FROM address_history h"
            " JOIN source_nodes sn ON sn.id = h.sn_id JOIN nodes n ON n.id = sn.node_id"
            " WHERE h.ended_at IS NOT NULL AND h.end_reason = 'replaced' AND h.bridge = 0 AND h.address = n.address"
            " AND NOT EXISTS (SELECT 1 FROM address_history x WHERE x.sn_id = h.sn_id AND x.id != h.id"
            "  AND x.started_at >= h.ended_at))"
        )
        db.conn().commit()
    return cur.rowcount


def forget_source(source_id):
    with _lock:
        db.x("DELETE FROM address_history WHERE source_id=?", (source_id,))


def recent(limit=20):
    """Последние сменившиеся адреса, которые реально работали (новые сверху), с источником и тем, на какой
    рабочий адрес сменили: мёртвые попытки между ними пропускаются."""
    return [
        dict(r)
        for r in db.q(
            "SELECT h.*, s.name AS source, h.alive_to - h.alive_from AS lifetime, "
            "(SELECT n.address FROM address_history n WHERE n.sn_id = h.sn_id AND n.started_at >= h.ended_at "
            " AND (n.ended_at IS NULL OR n.alive_state = 'alive') ORDER BY n.started_at LIMIT 1) AS next_address "
            "FROM address_history h JOIN sources s ON s.id = h.source_id "
            "WHERE h.alive_state = 'alive' ORDER BY h.ended_at DESC, h.id DESC LIMIT ?",
            (limit,),
        )
    ]


def for_node(node_id, limit=50):
    """История адресов цели для её карточки: все записи её нод источников (и связанных), новые сверху, мёртвые
    тоже. У текущего адреса время жизни считается на лету — по зелёным интервалам с его появления до сейчас."""
    sn_ids = [r["id"] for r in db.q("SELECT id FROM source_nodes WHERE node_id=?", (node_id,))]
    marks = ",".join("?" * len(sn_ids)) or "NULL"
    rows = [
        dict(r)
        for r in db.q(
            "SELECT h.*, s.name AS source, h.alive_to - h.alive_from AS lifetime, "
            "(SELECT n.address FROM address_history n WHERE n.sn_id = h.sn_id AND n.started_at >= h.ended_at "
            " AND (n.ended_at IS NULL OR n.alive_state = 'alive') ORDER BY n.started_at LIMIT 1) AS next_address "
            "FROM address_history h JOIN sources s ON s.id = h.source_id "
            f"WHERE h.sn_id IN ({marks}) OR h.node_id = ? ORDER BY h.ended_at IS NOT NULL, h.started_at DESC, h.id DESC "
            "LIMIT ?",
            (*sn_ids, node_id, limit),
        )
    ]
    step = max(1, settings.get("check_interval_min")) * 60
    now = int(time.time())
    for h in rows:
        if h["ended_at"] is None:
            checked = h["domain"] if h["bridge"] else h["address"]
            state, a, b = alive_window([h["node_id"], node_id], checked, h["started_at"], now + step, step)
            h.update(alive_state=state, alive_from=a, alive_to=b, lifetime=(b - a) if a is not None else None)
    return rows


def node_average(rows):
    """Среднее по сменившимся рабочим адресам из for_node (с известным началом): (сек, сколько)."""
    lives = [h["lifetime"] for h in rows if h["ended_at"] and h["alive_state"] == "alive" and not h["approx"]]
    return (round(sum(lives) / len(lives)) if lives else None), len(lives)


def average(days=30):
    """Среднее время жизни (по зелёным интервалам) адресов, сменившихся за days дней, только с известным
    началом: (сек, сколько)."""
    r = db.q1(
        "SELECT AVG(alive_to - alive_from) AS avg, COUNT(*) AS n FROM address_history "
        "WHERE ended_at >= ? AND approx = 0 AND alive_state = 'alive'",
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
        for sn in db.q(
            "SELECT sn.id, sn.source_id, sn.name, sn.address, sn.country, sn.node_id, n.address AS target_address "
            "FROM source_nodes sn JOIN nodes n ON n.id = sn.node_id WHERE sn.bridge=0"
        ):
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
    if current != (sn["target_address"] or "").strip():
        # связанная нода с другим адресом: цель проверяется по адресу основной — это не история этой ноды
        return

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
                        "INSERT INTO address_history(sn_id, source_id, node_id, name, address, country, started_at, "
                        "approx) VALUES(?,?,?,?,?,?,?,?)",
                        (
                            sn["id"],
                            sn["source_id"],
                            sn["node_id"],
                            sn["name"],
                            s["address"],
                            country(s),
                            s["since"],
                            approx,
                        ),
                    )
                continue
            # прошлый адрес: жил до начала следующего (или до последней проверки, если следующего нет)
            ended = segs[i + 1]["since"] if i + 1 < len(segs) else s["till"]
            db.x(
                "INSERT INTO address_history(sn_id, source_id, node_id, name, address, country, started_at, "
                "ended_at, end_reason, approx) VALUES(?,?,?,?,?,?,?,?,'replaced',?)",
                (
                    sn["id"],
                    sn["source_id"],
                    sn["node_id"],
                    sn["name"],
                    s["address"],
                    country(s),
                    s["since"],
                    ended,
                    approx,
                ),
            )
