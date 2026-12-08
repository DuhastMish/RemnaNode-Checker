"""Общее для роутов: шаблоны, выборка нод с текущим состоянием, фильтры."""

import json
import os
import time

from fastapi.templating import Jinja2Templates

from . import addresses, auth, checkers, db, nodes, settings, state, traffic

templates = Jinja2Templates(directory=os.path.join(os.path.dirname(__file__), "templates"))

# цвета агрегата (плитка); yellow встречается только в отдельных результатах чекеров
COLORS = ("green", "orange", "red", "grey")
COLOR_LABEL = {
    "green": "работает",
    "orange": "недоступна у части чекеров",
    "red": "недоступна",
    "grey": "нет данных",
    "yellow": "жив, прокси нет",
}


def ago(ts):
    if not ts:
        return "—"
    d = int(time.time() - ts)
    if d < 0:
        d = 0
    if d < 60:
        return f"{d} с назад"
    if d < 3600:
        return f"{d // 60} мин назад"
    if d < 86400:
        return f"{d // 3600} ч назад"
    return f"{d // 86400} дн назад"


def until(ts):
    if not ts:
        return "—"
    d = int(ts - time.time())
    if d <= 0:
        return "сейчас"
    if d < 60:
        return f"через {d} с"
    if d < 3600:
        return f"через {d // 60} мин"
    return f"через {d // 3600} ч"


def flag(code):
    """DE → 🇩🇪: две буквы кода страны → региональные символы Unicode. Пусто/мусор → ''."""
    code = str(code or "").upper()
    if len(code) != 2 or not code.isascii() or not code.isalpha():
        return ""
    return "".join(chr(0x1F1E6 + ord(ch) - ord("A")) for ch in code)


def duration(ts):
    """Сколько прошло с ts: «5 мин», «2 ч 10 мин», «3 дн»."""
    if not ts:
        return "—"
    d = max(0, int(time.time() - ts))
    if d < 60:
        return f"{d} с"
    if d < 3600:
        return f"{d // 60} мин"
    if d < 86400:
        return f"{d // 3600} ч {d % 3600 // 60} мин"
    return f"{d // 86400} дн"


def dt(ts):
    if not ts:
        return "—"
    return time.strftime("%d.%m %H:%M:%S", time.localtime(ts))


def human_bytes(n):
    n = n or 0
    for unit in ("Б", "КБ", "МБ", "ГБ"):
        if n < 1024:
            return f"{n:.0f} {unit}"
        n /= 1024
    return f"{n:.1f} ТБ"


templates.env.filters.update(
    ago=ago, until=until, dt=dt, hbytes=human_bytes, duration=duration, flag=flag, lifetime=addresses.fmt
)
templates.env.globals.update(
    COLORS=COLORS, COLOR_LABEL=COLOR_LABEL, nodes_url=lambda source_id=None: nodes_url(source_id)
)


def render(request, name, **ctx):
    ctx.setdefault("title", "nodecheck")
    ctx.update(request=request, mode=auth.mode(request), msg=request.query_params.get("msg"))
    return templates.TemplateResponse(request, name, ctx)


def nodes_with_state(source_id=None):
    """Ноды источников (плитки) с агрегированным состоянием их цели проверки."""
    sql = (
        "SELECT sn.id AS sn_id, sn.source_id, sn.external_id, sn.name, sn.address, sn.flags, sn.country, sn.is_active, "
        "sn.is_primary, sn.bridge, sn.resolved, sn.disabled, n.id AS node_id, n.address AS target_address, n.fresh_port, n.rev, "
        "COALESCE(ns.color, 'grey') AS color, COALESCE(ns.probe_color, 'grey') AS probe_color, "
        "COALESCE(ns.ok_streak, 0) AS ok_streak, ns.ok_since, "
        "n.is_active AS target_active, ns.updated_at AS checked_at, ns.up_count, ns.down_count, "
        "(SELECT opened_at FROM incidents i WHERE i.id = ns.incident_id AND i.closed_at IS NULL) AS incident_since, "
        "(SELECT drop_at FROM traffic_state t WHERE t.sn_id = sn.id) AS traffic_drop_at, "
        "(SELECT COUNT(*) FROM source_nodes x WHERE x.node_id = n.id) AS linked_count "
        "FROM source_nodes sn JOIN nodes n ON n.id = sn.node_id "
        "LEFT JOIN node_state ns ON ns.node_id = n.id"
    )
    args = ()
    if source_id is not None:
        sql += " WHERE sn.source_id = ?"
        args = (source_id,)
    sql += " ORDER BY sn.bridge DESC, sn.name, sn.address"  # мосты — первыми
    rows = [dict(r) for r in db.q(sql, args)]
    dups = nodes.duplicate_addresses()
    extra = extras_summary()
    hist = history([r["node_id"] for r in rows])
    for r in rows:
        r["dup"] = r["address"] in dups
        r["mismatch"] = r["linked_count"] > 1 and r["address"] != r["target_address"]
        r.update(hist.get(r["node_id"]) or EMPTY_HISTORY)
        r["view"] = view_state(r)
        r["revivable"] = revivable(r)
        r["extra_total"], r["extra_up"] = extra.get(r["node_id"], (0, []))
        r["kind"] = "bridge" if r["bridge"] else "node"
        r["resolved"] = json.loads(r["resolved"] or "[]") if r["bridge"] else []
    return rows


def extras_summary():
    """node_id основной цели → (сколько доп. адресов проверяется, [доступные: все online-чекеры видят их green
    extra_ok_streak проверок подряд])."""
    need = max(1, settings.get("extra_ok_streak"))
    out: dict = {}
    for r in db.q(
        "SELECT n.parent_id, n.address, ns.probe_color, ns.ok_streak FROM nodes n "
        "LEFT JOIN node_state ns ON ns.node_id = n.id WHERE n.parent_id IS NOT NULL ORDER BY ns.ok_since, n.address"
    ):
        total, up = out.setdefault(r["parent_id"], (0, []))
        if r["probe_color"] == "green" and (r["ok_streak"] or 0) >= need:
            up.append(r["address"])
        out[r["parent_id"]] = (total + 1, up)
    return out


# ---------- история для полосы на карточке ----------

BARS = 30  # палочек в полосе; одна палочка — один интервал плановой проверки
EMPTY_HISTORY = {"bars": [], "uptime": None, "latency": None}


def revivable(r):
    """Неактивная нода, которую все online-чекеры видят рабочей revive_ok_streak проверок подряд."""
    need = settings.get("revive_ok_streak")
    return bool(
        need > 0
        and not r.get("target_active", 1)
        and r.get("probe_color") == "green"
        and (r.get("ok_streak") or 0) >= need
    )


def view_state(r):
    """Для фильтра на странице: up | down | inactive | unknown. Выключенная в панели — как неактивная."""
    if not r.get("target_active", 1) or r.get("disabled"):
        return "inactive"
    return {"green": "up", "orange": "down", "red": "down"}.get(r["color"], "unknown")


def _bar(states):
    if not states:
        return "grey"
    ok = sum(1 for s in states if s == "green")
    bad = sum(1 for s in states if s == "red")
    if ok == len(states):
        return "green"
    if bad == len(states):
        return "red"
    if ok == 0 and bad == 0:
        return "yellow"  # SSH есть, прокси нет — у всех чекеров
    return "orange"


def _pct(part, total):
    """99.4 / 100 — без «.0» у целых."""
    v = round(100 * part / total, 1)
    return int(v) if v == int(v) else v


def history(node_ids, now=None):
    """node_id → {bars: [{color, ts, n, ok}], uptime: % ok результатов, latency: средняя задержка прокси, мс}.

    Окно — BARS интервалов плановой проверки; результаты по устаревшей ревизии не учитываются.
    """
    if not node_ids:
        return {}
    start, step = history_window(now)
    by_node = {}
    ids = list(dict.fromkeys(node_ids))
    for i in range(0, len(ids), 500):
        chunk = ids[i : i + 500]
        marks = ",".join("?" * len(chunk))
        for r in db.q(
            f"SELECT node_id, ts, state, latency_ms FROM results WHERE node_id IN ({marks}) AND ts > ? AND stale = 0",
            (*chunk, start),
        ):
            by_node.setdefault(r["node_id"], []).append(r)
    return {node_id: summarize(res, start, step) for node_id, res in by_node.items()}


def history_window(now=None):
    """(начало окна, шаг) полосы: BARS интервалов плановой проверки до now."""
    now = int(now or time.time())
    step = max(1, settings.get("check_interval_min")) * 60
    return now - BARS * step, step


def summarize(res, start, step):
    """Результаты одной цели ({ts, state, latency_ms}) → {bars, uptime, latency}."""
    buckets = [[] for _ in range(BARS)]
    for r in res:
        buckets[min(BARS - 1, max(0, (r["ts"] - start) // step))].append(r["state"])
    lat = [r["latency_ms"] for r in res if r["latency_ms"] is not None and r["state"] == "green"]
    return {
        "bars": [
            {"color": _bar(b), "ts": start + k * step, "n": len(b), "ok": sum(1 for s in b if s == "green")}
            for k, b in enumerate(buckets)
        ],
        "uptime": _pct(sum(1 for r in res if r["state"] == "green"), len(res)),
        "latency": round(sum(lat) / len(lat)) if lat else None,
    }


# ---------- «Все системы» и «Активные оповещения» ----------


def stats(rows):
    """Счётчики для плиток «Все системы»: по нодам источника (связанные считаются в каждом своём источнике)."""
    st = {"total": len(rows), "up": 0, "down": 0, "inactive": 0, "unknown": 0}
    for r in rows:
        st[r["view"]] += 1
    lat = [r["latency"] for r in rows if r.get("latency") is not None]
    st["latency"] = round(sum(lat) / len(lat)) if lat else None
    return st


def checker_stats():
    rows = [c for c in checkers.all_checkers() if c["enabled"]]
    return {"online": sum(1 for c in rows if c["is_online"]), "total": len(rows)}


SEVERITY = {"red": 3, "orange": 2, "grey": 1, "green": 0}


def _node_names(node_id, source_id):
    """(заголовок, флаг, другие источники) ноды: имена — из выбранного источника, если он задан."""
    names = state._node_label(node_id)
    here = [n for n in names if source_id is None or n["source_id"] == source_id] or names
    title = ", ".join(dict.fromkeys(n["name"] or n["external_id"] for n in here))
    country = next((n["country"] for n in here if n.get("country")), "")
    others = [n["source"] for n in names if source_id is not None and n["source_id"] != source_id]
    sources = ", ".join(dict.fromkeys(others if source_id is not None else [n["source"] for n in names]))
    return title, country, ("также: " + sources if source_id is not None and sources else sources)


def active_alerts(source_id=None):
    """Блок «Активные оповещения» на главной.

    Проблемы — открытые инциденты и обрывы трафика активных нод; чекеры — одной записью и только если
    на связи нет ни одного (пропажа части видна в счётчике чекеров и в алертах вебхука); хорошие новости
    (positive) — неактивные ноды, которые все чекеры видят рабочими N проверок подряд.
    source_id — вкладка: ноды только этого источника; чекеры общие и показываются на всех вкладках.
    Одна запись на ноду: инцидент и обрывы трафика сводятся в неё строками (lines), цвет — худший,
    since — самое раннее начало.
    """
    # нода есть в этом источнике (или в любом) и там не выключена в панели — иначе её оповещения скрыты
    in_source = " AND EXISTS (SELECT 1 FROM source_nodes x WHERE x.node_id = n.id AND x.disabled = 0" + (
        ")" if source_id is None else " AND x.source_id = ?)"
    )
    args = () if source_id is None else (source_id,)
    by_node: dict = {}

    def node_alert(node_id, address, color, line, since):
        a = by_node.get(node_id)
        if not a:
            title, country, sources = _node_names(node_id, source_id)
            a = by_node[node_id] = {
                "kind": "node",
                "color": color,
                "title": title or address,
                "country": country,
                "sources": sources,
                "address": address,
                "lines": [],
                "since": since,
                "href": f"/node/{node_id}",
            }
        if SEVERITY.get(color, 0) > SEVERITY.get(a["color"], 0):
            a["color"] = color
        if since and (not a["since"] or since < a["since"]):
            a["since"] = since
        a["lines"].append(line)

    for r in db.q(
        "SELECT i.id AS incident_id, i.opened_at, n.id AS node_id, n.address, ns.color, ns.up_count, ns.down_count "
        "FROM incidents i JOIN nodes n ON n.id = i.node_id LEFT JOIN node_state ns ON ns.node_id = n.id "
        "WHERE i.closed_at IS NULL AND n.is_active = 1" + in_source + " ORDER BY i.opened_at DESC",
        args,
    ):
        up, down = r["up_count"] or 0, r["down_count"] or 0
        text = f"не видят {down} из {up + down} чекеров" if up + down else "нет свежих данных"
        node_alert(r["node_id"], r["address"], r["color"] or "red", text, r["opened_at"])
        avail = [a["address"] for a in state.available_extras(r["node_id"])]
        if avail:
            if len(avail) == 1:
                text = f"доступен доп. адрес {avail[0]} — можно поднять ноду на нём"
            else:
                text = f"доступны доп. адреса {', '.join(avail)} — можно поднять ноду на любом"
            node_alert(r["node_id"], r["address"], "green", {"text": text, "cls": "ok"}, r["opened_at"])
    drops = [d for d in traffic.open_drops() if source_id is None or d["source_id"] == source_id]
    multi = {
        r["node_id"]
        for r in db.q(
            "SELECT node_id FROM source_nodes"
            + ("" if source_id is None else " WHERE source_id = ?")
            + " GROUP BY node_id HAVING COUNT(*) > 1",
            args,
        )
    }
    for d in drops:
        rate, base = traffic.mbps(d["rate_bps"]), traffic.mbps(d["drop_base_bps"])
        drop = round(100 - 100 * (d["rate_bps"] or 0) / d["drop_base_bps"]) if d["drop_base_bps"] else 0
        users = f" · онлайн {d['users_online']}" if d["users_online"] is not None else ""
        text = f"обрыв трафика: {base} → {rate} Мбит/с (−{drop}%){users}"
        # у цели несколько нод в этом источнике — уточняем, у какой обрыв
        if d["node_id"] in multi:
            text = f"{d['name'] or d['external_id']}: {text}"
        node_alert(d["node_id"], d["address"], "orange", text, d["drop_at"])
    out = sorted(by_node.values(), key=lambda a: (-SEVERITY.get(a["color"], 0), -(a["since"] or 0)))

    # чекеры: только если на связи не осталось ни одного включённого — тогда ноды не проверяются вовсе
    enabled = [c for c in checkers.all_checkers() if c["enabled"]]
    if enabled and not any(c["is_online"] for c in enabled):
        seen = [c["last_seen_at"] for c in enabled if c["last_seen_at"]]
        out.append(
            {
                "kind": "checker",
                "color": "red",
                "title": "Нет ни одного чекера на связи",
                "country": "",
                "sources": "",
                "address": "",
                "lines": ["ноды не проверяются"] + [f"«{c['name']}»: {checkers.offline_reason(c)}" for c in enabled],
                "since": max(seen) if seen else None,
                "href": "/checkers",
            }
        )
    need = settings.get("revive_ok_streak")
    if need > 0:
        for r in db.q(
            "SELECT n.id AS node_id, n.address, ns.ok_streak, ns.ok_since, ns.up_count FROM nodes n "
            "JOIN node_state ns ON ns.node_id = n.id "
            "WHERE n.is_active = 0 AND n.parent_id IS NULL AND ns.probe_color = 'green' AND ns.ok_streak >= ?"
            + in_source
            + " ORDER BY ns.ok_since",
            (need, *args),
        ):
            title, country, sources = _node_names(r["node_id"], source_id)
            out.append(
                {
                    "kind": "revive",
                    "positive": True,
                    "color": "green",
                    "title": title or r["address"],
                    "country": country,
                    "sources": sources,
                    "address": r["address"],
                    "lines": [
                        f"выключена в источнике, но все чекеры ({r['up_count']}) видят её рабочей "
                        f"{r['ok_streak']} проверок подряд — можно вернуть в работу"
                    ],
                    "since": r["ok_since"],
                    "href": f"/node/{r['node_id']}",
                }
            )
    return out


def public_alerts(source_id=None):
    """«Активные оповещения» для status-страницы: те же записи, что в админке, без админских деталей.

    Зелёные (можно вернуть ноду, доступен доп. адрес) показываем как есть; убираем имена чекеров
    и ссылки (страницы нод и чекеров публике закрыты).
    """
    out = []
    for a in active_alerts(source_id):
        lines = a["lines"][:1] if a["kind"] == "checker" else a["lines"]
        out.append({**a, "lines": lines, "href": None})
    return out


def counts(rows):
    c = {k: 0 for k in COLORS}
    for r in rows:
        c[r["color"]] = c.get(r["color"], 0) + 1
    c["total"] = len(rows)
    return c


def source_ids():
    """id источников по порядку: номер вкладки в ?source= — позиция в этом списке с 1, а не id в БД."""
    return [r["id"] for r in db.q("SELECT id FROM sources ORDER BY id")]


def nodes_url(source_id=None):
    """Ссылка на вкладку «Ноды» источника (по номеру); без источника или неизвестный — на первую."""
    ids = source_ids()
    return f"/nodes?source={ids.index(source_id) + 1}" if source_id in ids else "/nodes"


def tabs():
    """Вкладки источников со счётчиками по цветам; только цвета — без истории и прочего из nodes_with_state."""
    colors: dict = {}
    for r in db.q(
        "SELECT sn.source_id, COALESCE(ns.color, 'grey') AS color FROM source_nodes sn "
        "LEFT JOIN node_state ns ON ns.node_id = sn.node_id"
    ):
        colors.setdefault(r["source_id"], []).append(r)
    out = []
    for n, s in enumerate(db.q("SELECT id, name FROM sources ORDER BY id"), 1):
        out.append({"key": n, "id": s["id"], "label": s["name"], "counts": counts(colors.get(s["id"], []))})
    return out


def current_tab(request, tabs_list):
    """id выбранного источника по номеру вкладки из ?source= (1, 2, 3…), по умолчанию — первый."""
    try:
        num = int(request.query_params.get("source", ""))
    except ValueError:
        num = None
    for t in tabs_list:
        if t["key"] == num:
            return t["id"]
    return tabs_list[0]["id"] if tabs_list else None
