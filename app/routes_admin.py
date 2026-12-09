"""Логин, admin-режим: плитки по источникам, карточка ноды и связывание, задания, терминал.
`/` и `/check` диспетчеризуются по режиму."""

import ipaddress
import json

from fastapi import APIRouter, Form, Request
from fastapi.responses import JSONResponse, RedirectResponse

from . import addresses, auth, bridges, db, geoip, jobs, nodes, routes_status, settings, sources, state, traffic, views

router = APIRouter()


# ---------- логин ----------


@router.get("/login")
def login_page(request: Request):
    return views.render(request, "login.html", title="Вход")


@router.post("/login")
def login_post(request: Request, credential: str = Form(""), next: str = Form("/")):
    if not auth.login_limit.allow(auth.client_ip(request)):
        return views.render(request, "login.html", error="Слишком много попыток, подожди минуту", title="Вход")
    role = "status" if auth.mode(request) == "status" else "admin"
    if not auth.check_credential(role, credential.strip()):
        return views.render(request, "login.html", error="Неверно", title="Вход")
    if not next.startswith("/") or next.startswith("//"):
        next = "/"
    resp = RedirectResponse(next, status_code=303)
    resp.set_cookie(
        auth.COOKIE, auth.cookie_value(role), max_age=settings.get("cookie_days") * 86400, httponly=True, samesite="lax"
    )
    return resp


@router.get("/logout")
def logout(request: Request):
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(auth.COOKIE)
    return resp


# ---------- главная (диспетчер по режиму) ----------


@router.get("/")
def index(request: Request):
    if auth.mode(request) == "status":
        return routes_status.index(request)
    auth.require_admin(request)
    if "source" in request.query_params:  # старые ссылки /?source=N — на вкладку «Ноды»
        return RedirectResponse(f"/nodes?{request.url.query}", status_code=303)
    all_rows = views.nodes_with_state()  # один запрос на все источники, история — один раз
    seen = {r["node_id"]: r for r in all_rows}  # связанная нода в общем итоге — один раз
    cards = [
        _source_card(n, s, [r for r in all_rows if r["source_id"] == s["id"]])
        for n, s in enumerate(sources.all_sources(), 1)
    ]
    return views.render(
        request,
        "home.html",
        cards=cards,
        types=sources.TYPES,
        stats=views.stats(list(seen.values())),
        checkers=views.checker_stats(),
        changes=addresses.recent(20),
        avg_life=addresses.average(30),
        title="Главная",
    )


def _source_card(num, source, rows):
    """Плитка источника на главной: активные ноды по цвету, неактивные отдельно, цвет плитки — худший."""
    active = [r for r in rows if r["view"] != "inactive"]
    health = {c: sum(1 for r in active if r["color"] == c) for c in views.COLORS}
    color = next((c for c in ("red", "orange", "green") if health[c]), "grey")
    return {
        "num": num,
        "source": source,
        "health": health,
        "active": len(active),
        "inactive": len(rows) - len(active),
        "bridges": sum(1 for r in rows if r["bridge"]),
        "color": color,
    }


@router.get("/nodes")
def nodes_page(request: Request):
    auth.require_admin(request)
    tabs = views.tabs()
    source_id = views.current_tab(request, tabs)
    rows = views.nodes_with_state(source_id) if source_id is not None else []
    return views.render(
        request,
        "admin.html",
        source=sources.get(source_id) if source_id else None,
        rows=rows,
        stats=views.stats(rows),
        checkers=views.checker_stats(),
        alerts=views.active_alerts(source_id),
        traffic_warning=traffic.access_warning(source_id) if source_id else None,
        tabs=tabs,
        title="Ноды",
    )


@router.get("/check")
def check_get(request: Request):
    if auth.mode(request) == "status":
        return routes_status.check_page(request)
    return RedirectResponse("/", status_code=303)


@router.post("/check")
def check_post(request: Request, source_id: str = Form(""), node_id: str = Form(""), target: str = Form("")):
    if auth.mode(request) == "status":
        return routes_status.check_post(request, target)
    auth.require_admin(request)
    if target.strip():
        t = jobs.target_from_text(target)
        if not t:
            sid = int(source_id) if source_id.isdigit() else None
            return RedirectResponse(_nodes_msg(sid, "Введи домен, IP или IP:порт"), status_code=303)
        targets = [t]
    elif node_id:
        targets = _with_extras([node_id])
    elif source_id:
        ids = [
            r["node_id"]
            for r in db.q(
                "SELECT DISTINCT n.id AS node_id FROM source_nodes sn JOIN nodes n ON n.id = sn.node_id "
                "WHERE sn.source_id=? AND n.off = 0",
                (source_id,),
            )
        ]
        targets = _with_extras(ids)
    else:
        targets = []
    job_id = jobs.create(targets, "admin")
    if not job_id:
        return RedirectResponse("/?msg=Нет нод для проверки", status_code=303)
    return RedirectResponse(f"/checks?job={job_id}", status_code=303)


def _nodes_msg(source_id, msg):
    """Вкладка «Ноды» источника с сообщением."""
    url = views.nodes_url(source_id)
    return f"{url}{'&' if '?' in url else '?'}msg={msg}"


def _with_extras(node_ids):
    """Цели ручной проверки: ноды вместе с их доп. адресами."""
    out = []
    for node_id in node_ids:
        out.append(jobs.target_for_node(node_id))
        out += [jobs.target_for_node(r["id"]) for r in db.q("SELECT id FROM nodes WHERE parent_id=?", (node_id,))]
    return out


@router.get("/check/json")
def check_json(request: Request, job: int):
    if auth.mode(request) == "status":
        return routes_status.check_json(request, job)
    auth.require_admin(request)
    return job_json(request, job)


# ---------- admin: синхронизация ----------


@router.post("/sync")
def sync(request: Request, source_id: int = Form(...)):
    auth.require_admin(request)
    ok, msg, _changed = sources.sync_source(source_id)
    return RedirectResponse(
        _nodes_msg(source_id, f"Синхронизация: {msg if ok else 'ошибка — ' + msg}"), status_code=303
    )


@router.post("/sn/{sn_id}/sync")
def sync_one(request: Request, sn_id: int):
    auth.require_admin(request)
    sn = db.q1("SELECT node_id FROM source_nodes WHERE id=?", (sn_id,))
    ok, msg, _changed = sources.sync_node(sn_id)
    still = db.q1("SELECT node_id FROM source_nodes WHERE id=?", (sn_id,))
    target = f"/node/{still['node_id']}" if still else "/"
    return RedirectResponse(
        f"{target}?msg=Синхронизация ноды: {msg if ok else 'ошибка — ' + msg}" if sn else "/?msg=Нода не найдена",
        status_code=303,
    )


# ---------- admin: карточка цели проверки и связывание ----------


def _traffic_charts(node_id):
    """Графики трафика за сутки — по каждой ноде Remnawave в этой цели."""
    out = []
    for sn in nodes.linked(node_id):
        if sn["source_type"] != "remnawave":
            continue
        ch = traffic.chart(sn["id"])
        if ch:
            out.append({"sn": sn, "chart": ch, "svg": traffic.svg_paths(ch)})
    return out


def _addresses(node, linked):
    """Блок «Адреса VPS»: основной, доп. с состоянием, и доп., которые отдельно не проверяются."""
    extras = nodes.extras(node["id"])
    _, skipped = nodes.extra_addresses(linked, node["address"])
    if not extras and not skipped:
        return None
    order = [a["id"] for a in state.available_extras(node["id"])]  # первым — дольше всех рабочий
    for e in extras:
        e["available"] = e["id"] in order
    available = sorted((e for e in extras if e["available"]), key=lambda e: order.index(e["id"]))
    return {"extras": extras, "skipped": skipped, "available": available}


@router.get("/node/{node_id}")
def node_page(request: Request, node_id: str, addr: str = ""):
    auth.require_admin(request)
    parent = db.q1("SELECT parent_id FROM nodes WHERE id=?", (node_id,))
    if parent and parent["parent_id"]:
        return RedirectResponse(f"/node/{parent['parent_id']}", status_code=303)
    node = db.q1(
        "SELECT n.*, COALESCE(ns.color, 'grey') AS color, COALESCE(ns.probe_color, 'grey') AS probe_color, "
        "COALESCE(ns.ok_streak, 0) AS ok_streak, ns.ok_since, "
        "ns.updated_at AS checked_at, "
        "ns.up_count, ns.down_count FROM nodes n LEFT JOIN node_state ns ON ns.node_id = n.id "
        "WHERE n.id=?",
        (node_id,),
    )
    if not node:
        return RedirectResponse("/?msg=Нода не найдена", status_code=303)
    node = dict(node, target_active=node["is_active"])
    node["revivable"] = views.revivable(node)
    linked = nodes.linked(node_id)
    # имена в шапку: основная первой; у связанной — с источником, чтобы было видно, где меняется адрес
    names = [
        {"name": sn["name"], "source": sn["source_name"], "country": sn["country"], "bridge": sn["bridge"]}
        for sn in linked
    ]
    lifetimes = addresses.for_node(node_id)
    addrs = _addresses(node, linked)
    bridge = None
    bsn = next((sn for sn in linked if sn["bridge"]), None)
    if bsn:
        resolved = json.loads(bsn["resolved"] or "[]")
        geo = geoip.lookup(resolved[0]) if resolved else None
        bridge = {"resolved": resolved, "resolved_at": bsn["resolved_at"], "geo": geo}
    # история: основной и доп. адреса вместе, ?addr= — только один адрес
    family = [node_id] + [e["id"] for e in (addrs["extras"] if addrs else [])]
    marks = ",".join("?" * len(family))
    where, args = f"r.node_id IN ({marks})", list(family)
    if addr:
        where += " AND r.target_address = ?"
        args.append(addr)
    hist = [
        dict(r)
        for r in db.q(
            "SELECT r.*, c.name AS checker_name FROM results r LEFT JOIN checkers c ON c.id = r.checker_id "
            f"WHERE {where} ORDER BY r.id DESC LIMIT 50",
            args,
        )
    ]
    return views.render(
        request,
        "node.html",
        node=node,
        addresses=addrs,
        bridge=bridge,
        hist_addr=addr,
        linked=linked,
        charts=_traffic_charts(node_id),
        hist=hist,
        mismatch=nodes.address_mismatch(node_id),
        same=nodes.same_address_targets(node_id),
        candidates=nodes.link_candidates(node_id),
        incidents=[
            dict(r) for r in db.q("SELECT * FROM incidents WHERE node_id=? ORDER BY id DESC LIMIT 10", (node_id,))
        ],
        names=names,
        lifetimes=lifetimes,
        life_avg=addresses.node_average(lifetimes),
        title=" · ".join(dict.fromkeys(n["name"] for n in names if n["name"])) or node["address"] or node_id[:8],
    )


@router.post("/node/{node_id}/link")
def node_link(request: Request, node_id: str, other: str = Form("")):
    auth.require_admin(request)
    ok = nodes.link(node_id, other)
    return RedirectResponse(f"/node/{node_id}?msg={'Связано' if ok else 'Не удалось связать'}", status_code=303)


@router.post("/sn/{sn_id}/disable")
def sn_disable(request: Request, sn_id: int):
    """Кнопка на плитке: выключить/включить ноду (мост) в панели — без проверок, оповещений и вебхуков,
    её открытые оповещения скрываются. Включили — сразу внеочередная проверка."""
    auth.require_admin(request)
    sn = db.q1("SELECT disabled FROM source_nodes WHERE id=?", (sn_id,))
    if not sn:
        return JSONResponse({"error": "not found"}, status_code=404)
    disabled = not sn["disabled"]
    node_id = nodes.set_disabled(sn_id, disabled)
    if not disabled and node_id:
        sources.urgent_check([node_id])
    return {"disabled": disabled}


@router.post("/sn/{sn_id}/unlink")
def sn_unlink(request: Request, sn_id: int):
    auth.require_admin(request)
    sn = db.q1("SELECT node_id FROM source_nodes WHERE id=?", (sn_id,))
    if not sn:
        return RedirectResponse("/?msg=Нода не найдена", status_code=303)
    nodes.unlink(sn_id)
    return RedirectResponse(f"/node/{sn['node_id']}?msg=Связь разорвана", status_code=303)


@router.post("/sn/{sn_id}/primary")
def sn_primary(request: Request, sn_id: int):
    auth.require_admin(request)
    node_id = nodes.set_primary(sn_id)
    if not node_id:
        return RedirectResponse("/?msg=Нода не найдена", status_code=303)
    return RedirectResponse(f"/node/{node_id}?msg=Основная нода изменена", status_code=303)


# ---------- admin: задания ----------


@router.get("/jobs/{job_id}")
def job_page(request: Request, job_id: int):
    auth.require_admin(request)
    return RedirectResponse(f"/checks?job={job_id}", status_code=303)  # всё про ручные проверки — на одной вкладке


@router.get("/checks")
def checks_page(request: Request, job: int = 0):
    """«Ручные проверки»: поле проверки домена/IP, выбранное задание (живой прогресс) и история ручных заданий."""
    auth.require_admin(request)
    j = jobs.get(job) if job else None
    resolved = {}
    if j:
        # домен: на какие IP указывает A-запись (DNS панели; чекер резолвит у себя сам) — не больше 3 доменов
        domains = [t["address"] for t in j["targets"] if not t.get("node_id") and not _is_ip(t["address"])][:3]
        resolved = {d: bridges.resolve_a(d) for d in domains}
    return views.render(
        request,
        "checks.html",
        job=j,
        resolved=resolved,
        history=jobs.history(100),
        labels=jobs.REQUESTED_LABEL,
        title="Ручные проверки",
    )


@router.post("/checks")
def checks_post(request: Request, target: str = Form("")):
    """Поле «Проверить адрес» на главной и на «Ручных проверках»: домен (A-запись резолвит чекер) или IP[:порт]."""
    auth.require_admin(request)
    t = jobs.target_from_text(target)
    if not t:
        return RedirectResponse("/checks?msg=Введи домен или IP, можно с портом: 1.2.3.4:443", status_code=303)
    job_id = jobs.create([t], "admin")
    return RedirectResponse(f"/checks?job={job_id}", status_code=303)


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


@router.get("/jobs/{job_id}/json")
def job_json(request: Request, job_id: int):
    auth.require_admin(request)
    j = jobs.get(job_id)
    if not j:
        return JSONResponse({"error": "not found"}, status_code=404)
    return JSONResponse({"status": j["status"], **jobs.progress(job_id), "targets": jobs.summary(j)})


@router.get("/terminal")
def terminal(request: Request):
    auth.require_admin(request)
    return views.render(request, "terminal.html", ttyd_url=settings.get("ttyd_url"), title="Терминал")
