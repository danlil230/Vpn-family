import base64
import hashlib
import json
import re
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW_FILE = ROOT / "sources" / "raw_configs.txt"
MANUAL_TRAFFIC_FILE = ROOT / "stats" / "manual_traffic_mb.json"
TRAFFIC_JSON = ROOT / "stats" / "traffic.json"
TRAFFIC_MD = ROOT / "stats" / "traffic.md"
OUT_DIR = ROOT / "dist"

CONFIG_SCHEMES = (
    "vless://",
    "vmess://",
    "trojan://",
    "ss://",
    "ssr://",
    "hysteria2://",
    "hy2://",
    "tuic://",
    "wireguard://",
    "http://",
    "https://",
)

CONFIG_URI_RE = re.compile(
    r"(?:vless|vmess|trojan|ss|ssr|hysteria2|hy2|tuic|wireguard|https?)://[^\s\"'<>\\]+",
    re.IGNORECASE,
)

# Максимально допустимая задержка HTTP GET в мс (можно менять под себя)
MAX_PING_MS = 2500.0
HTTP_TIMEOUT_SEC = 4.0

REGION_RULES = [
    (
        "Азия",
        "🌏",
        (
            "asia", "sg", "jp", "hk", "kr", "tw", "ae", "tr", "kz", "in", "th", "vn", "id",
            "ази", "сингап", "япон", "гонконг", "коре", "турц", "оаэ", "инди", "таил", "вьетн",
            "tokyo", "osaka", "singapore", "seoul", "hongkong", "dubai", "istanbul", "almaty",
        ),
    ),
    (
        "Европа",
        "🇪🇺",
        (
            "eu", "europe", "de", "nl", "fi", "fr", "gb", "uk", "pl", "se", "at", "ch", "it", "es", "no", "cz",
            "европ", "герм", "нидерл", "финл", "франц", "польш", "швец", "швейц", "итал", "испан", "норв", "чехи",
            "frankfurt", "amsterdam", "helsinki", "warsaw", "london", "paris", "stockholm", "zurich", "milan",
        ),
    ),
    (
        "США",
        "🇺🇸",
        ("us", "usa", "america", "сша", "америк", "newyork", "dallas", "losangeles", "seattle", "chicago"),
    ),
]


def load_sources(path: Path) -> list[str]:
    if not path.exists():
        return []
    items = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        items.append(line)
    return items


def fetch_url_text(url: str, timeout: float = 10.0) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (compatible; CodeVPN-Sync/2.1)"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def try_decode_base64_blob(text: str) -> str:
    cleaned = "".join(text.strip().split())
    if len(cleaned) < 24:
        return ""
    padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
    try:
        decoded = base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore")
        if any(s in decoded.lower() for s in CONFIG_SCHEMES):
            return decoded
    except Exception:
        pass
    return ""


def extract_configs_from_text(text: str) -> list[str]:
    found = []
    for match in CONFIG_URI_RE.findall(text):
        found.append(match.strip().rstrip(",;]")
    decoded_b64 = try_decode_base64_blob(text)
    if decoded_b64:
        for match in CONFIG_URI_RE.findall(decoded_b64):
            found.append(match.strip().rstrip(",;]")
    return found


def parse_host_port_and_label(uri: str) -> tuple[str, int | None, str, str]:
    """Возвращает (host, port, old_label, probe_url)."""
    low = uri.lower()
    if low.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(uri)
        host = parsed.hostname or ""
        port = parsed.port
        label = urllib.parse.unquote(parsed.fragment or parsed.path.rsplit("/", 1)[-1] or host)
        return host, port, label, uri

    # Для vless://, trojan://, hysteria2:// и др.
    parsed = urllib.parse.urlparse(uri)
    host = parsed.hostname or ""
    port = parsed.port
    label = urllib.parse.unquote(parsed.fragment or "")

    # Если vmess://... в base64-формате
    if low.startswith("vmess://") and not host:
        b64_part = uri[8:].split("?", 1)[0].split("#", 1)[0]
        padded = b64_part + ("=" * ((4 - len(b64_part) % 4) % 4))
        try:
            obj = json.loads(base64.b64decode(padded).decode("utf-8", errors="ignore"))
            host = str(obj.get("add") or obj.get("host") or "").strip()
            port_raw = obj.get("port")
            port = int(port_raw) if port_raw is not None and str(port_raw).isdigit() else None
            label = str(obj.get("ps") or label or "").strip()
        except Exception:
            pass

    probe_host = host
    if ":" in probe_host and not probe_host.startswith("["):
        probe_host = f"[{probe_host}]"
    probe_url = f"http://{probe_host}:{port}/" if port else f"http://{probe_host}/"
    return host, port, label, probe_url


def measure_http_get_ms(probe_url: str, timeout: float = HTTP_TIMEOUT_SEC) -> float | None:
    """Делает HTTP GET и возвращает время ответа в мс или None при ошибке/таймауте."""
    if not probe_url or probe_url.endswith(":///") or probe_url == "http:///":
        return None
    req = urllib.request.Request(
        probe_url,
        method="GET",
        headers={"User-Agent": "Mozilla/5.0 (compatible; CodeVPN-Probe/2.1)"},
    )
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp.read(64)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return round(elapsed_ms, 1)
    except urllib.error.HTTPError:
        # Сервер ответил HTTP-кодом (например 400/404/403) — значит хост жив и HTTP-стек отвечает
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return round(elapsed_ms, 1)
    except Exception:
        return None


def detect_region(text_blob: str) -> tuple[str, str]:
    low = text_blob.lower()
    for region_name, flag, tags in REGION_RULES:
        if any(tag in low for tag in tags):
            return region_name, flag
    return "Глобал", "🌐"


def rename_uri(uri: str, new_name: str) -> str:
    encoded_name = urllib.parse.quote(new_name, safe="")
    if "#" in uri:
        base = uri.split("#", 1)[0]
        return f"{base}#{encoded_name}"
    return f"{uri}#{encoded_name}"


def collect_and_rank_configs(sources: list[str]) -> tuple[list[dict], int, int, int]:
    raw_candidates = []
    url_ok = 0
    url_fail = 0

    for item in sources:
        low = item.lower()
        if low.startswith(("http://", "https://")):
            try:
                content = fetch_url_text(item)
                extracted = extract_configs_from_text(content)
                raw_candidates.extend(extracted)
                url_ok += 1
                print(f"[OK] {item} -> найдено кандидатов: {len(extracted)}")
            except Exception as exc:
                url_fail += 1
                print(f"[ERR] {item} -> {exc}")
        elif low.startswith(CONFIG_SCHEMES):
            raw_candidates.append(item)
        else:
            raw_candidates.extend(extract_configs_from_text(item))

    # 1. Выкидываем дубли (по полному хэшу и по связке host:port + протокол)
    seen_full = set()
    seen_endpoints = set()
    deduped = []
    duplicates_dropped = 0

    for uri in raw_candidates:
        uri = uri.strip()
        if not uri.lower().startswith(CONFIG_SCHEMES):
            continue
        full_hash = hashlib.sha256(uri.encode("utf-8")).hexdigest()
        if full_hash in seen_full:
            duplicates_dropped += 1
            continue
        seen_full.add(full_hash)

        host, port, old_label, probe_url = parse_host_port_and_label(uri)
        scheme = uri.split("://", 1)[0].lower()
        endpoint_key = f"{scheme}://{host.lower()}:{port or ''}" if host else full_hash

        if host and endpoint_key in seen_endpoints:
            duplicates_dropped += 1
            continue
        if host:
            seen_endpoints.add(endpoint_key)

        deduped.append(
            {
                "uri": uri,
                "host": host,
                "port": port,
                "old_label": old_label,
                "probe_url": probe_url,
            }
        )

    # 2. Замеряем HTTP GET и отбираем живые/быстрые
    ranked = []
    for item in deduped:
        ping_ms = measure_http_get_ms(item["probe_url"])
        if ping_ms is None or ping_ms > MAX_PING_MS:
            continue
        region_name, flag = detect_region(f"{item['old_label']} {item['host']} {item['uri']}")
        ranked.append(
            {
                **item,
                "ping_ms": ping_ms,
                "region": region_name,
                "flag": flag,
            }
        )

    # Сортируем от самого низкого пинга к более высокому
    ranked.sort(key=lambda x: x["ping_ms"])

    # 3. Красиво переименовываем: "🇪🇺 Европа #1 (45ms)"
    region_counters: dict[str, int] = {}
    for idx, node in enumerate(ranked, start=1):
        reg = node["region"]
        region_counters[reg] = region_counters.get(reg, 0) + 1
        r_num = region_counters[reg]
        clean_title = f"{node['flag']} {reg} #{r_num} ({int(round(node['ping_ms']))}ms)"
        node["title"] = clean_title
        node["renamed_uri"] = rename_uri(node["uri"], clean_title)
        node["rank"] = idx

    return ranked, url_ok, url_fail, duplicates_dropped


def build_client_bundles(ranked_nodes: list[dict]) -> dict[str, str]:
    renamed_uris = [n["renamed_uri"] for n in ranked_nodes]
    auto_all = renamed_uris[:8]
    auto_eu = [n["renamed_uri"] for n in ranked_nodes if n["region"] == "Европа"][:5] or auto_all[:5]
    auto_asia = [n["renamed_uri"] for n in ranked_nodes if n["region"] == "Азия"][:5] or auto_all[:5]

    txt_sections = [
        "# === AUTO-SELECT BY PING (FASTEST) ===",
        *auto_all,
        "# === 🇪🇺 ЕВРОПА (AUTO) ===",
        *auto_eu,
        "# === 🌏 АЗИЯ (AUTO) ===",
        *auto_asia,
        "# === ALL RANKED SERVERS ===",
        *renamed_uris,
    ]
    txt_payload = "\n".join(txt_sections).strip() + "\n"

    b64_payload = base64.b64encode("\n".join(renamed_uris).encode("utf-8")).decode("ascii") + "\n"

    clash_lines = [
        "mixed-port: 7890",
        "allow-lan: false",
        "mode: rule",
        "log-level: info",
        "proxy-groups:",
        "  - name: ⚡ AUTO-PING",
        "    type: url-test",
        "    url: http://www.gstatic.com/generate_204",
        "    interval: 300",
        "    tolerance: 80",
        "  - name: 🇪🇺 Европа",
        "    type: url-test",
        "    url: http://www.gstatic.com/generate_204",
        "    interval: 300",
        "    tolerance: 80",
        "  - name: 🌏 Азия",
        "    type: url-test",
        "    url: http://www.gstatic.com/generate_204",
        "    interval: 300",
        "    tolerance: 80",
        "# Ranked servers count: " + str(len(renamed_uris)),
    ]
    clash_payload = "\n".join(clash_lines) + "\n"

    modern_manifest = {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "total_configs": len(renamed_uris),
        "autoselect_groups": {
            "fast_ping": auto_all,
            "europe": auto_eu,
            "asia": auto_asia,
        },
        "servers": [
            {
                "rank": n["rank"],
                "title": n["title"],
                "region": n["region"],
                "ping_ms": n["ping_ms"],
                "uri": n["renamed_uri"],
            }
            for n in ranked_nodes
        ],
    }
    modern_payload = json.dumps(modern_manifest, ensure_ascii=False, indent=2) + "\n"

    return {
        "sub_plain.txt": txt_payload,
        "sub_base64.txt": b64_payload,
        "mihomo_autoselect.yaml": clash_payload,
        "karing_autoselect.json": modern_payload,
    }


def update_traffic(
    ranked_nodes: list[dict],
    bundles: dict[str, str],
    url_ok: int,
    url_fail: int,
    duplicates_dropped: int,
) -> dict:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    TRAFFIC_JSON.parent.mkdir(parents=True, exist_ok=True)

    prev = {}
    if TRAFFIC_JSON.exists():
        try:
            prev = json.loads(TRAFFIC_JSON.read_text(encoding="utf-8"))
        except Exception:
            prev = {}

    manual_mb = 0.0
    if MANUAL_TRAFFIC_FILE.exists():
        try:
            m_data = json.loads(MANUAL_TRAFFIC_FILE.read_text(encoding="utf-8"))
            manual_mb = float(m_data.get("traffic_mb", 0.0))
        except Exception:
            manual_mb = 0.0

    generated_bytes = sum(len(content.encode("utf-8")) for content in bundles.values())
    generated_mb = round(generated_bytes / (1024 * 1024), 4)

    prev_runs = int(prev.get("runs_count", 0))
    prev_gen_mb = float(prev.get("cumulative_generated_mb", 0.0))

    best_ping = ranked_nodes[0]["ping_ms"] if ranked_nodes else None
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    state = {
        "last_update": now_iso,
        "runs_count": prev_runs + 1,
        "sources_fetched_ok": url_ok,
        "sources_fetched_fail": url_fail,
        "duplicates_dropped": duplicates_dropped,
        "active_configs_count": len(ranked_nodes),
        "best_ping_ms": best_ping,
        "last_run_generated_mb": generated_mb,
        "cumulative_generated_mb": round(prev_gen_mb + generated_mb, 4),
        "external_traffic_mb": round(manual_mb, 2),
        "total_tracked_mb": round(prev_gen_mb + generated_mb + manual_mb, 2),
    }

    TRAFFIC_JSON.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    md_lines = [
        "# Статистика конфигураций и трафика",
        "",
        f"- **Последнее обновление:** {state['last_update']}",
        f"- **Запусков скрипта:** {state['runs_count']}",
        f"- **Успешно опрошено ссылок:** {state['sources_fetched_ok']}",
        f"- **Ошибок при опросе ссылок:** {state['sources_fetched_fail']}",
        f"- **Удалено дублей:** {state['duplicates_dropped']}",
        f"- **Отобрано серверов по HTTP GET:** {state['active_configs_count']}",
        f"- **Лучший HTTP-отклик:** {best_ping} мс" if best_ping is not None else "- **Лучший HTTP-отклик:** —",
        f"- **Сгенерировано данных за запуск:** {state['last_run_generated_mb']} МБ",
        f"- **Накоплено по генерации подписок:** {state['cumulative_generated_mb']} МБ",
        f"- **Внешний/ручной трафик (из JSON):** {state['external_traffic_mb']} МБ",
        f"- **Итого учтено:** {state['total_tracked_mb']} МБ",
        "",
    ]
    TRAFFIC_MD.write_text("\n".join(md_lines), encoding="utf-8")
    return state


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    sources = load_sources(RAW_FILE)
    ranked_nodes, url_ok, url_fail, duplicates_dropped = collect_and_rank_configs(sources)
    bundles = build_client_bundles(ranked_nodes)

    for filename, content in bundles.items():
        (OUT_DIR / filename).write_text(content, encoding="utf-8")

    stats = update_traffic(ranked_nodes, bundles, url_ok, url_fail, duplicates_dropped)
    print(
        f"Готово. Серверов: {stats['active_configs_count']}, "
        f"дублей выкинуто: {duplicates_dropped}, лучший пинг: {stats['best_ping_ms']} мс"
    )


if __name__ == "__main__":
    main()
