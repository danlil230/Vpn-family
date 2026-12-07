import base64
import hashlib
import json
import re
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
)

# Регулярка вытаскивает ссылки на конфиги даже из HTML/JSON/смешанного текста
CONFIG_URI_RE = re.compile(
    r"(?:vless|vmess|trojan|ss|ssr|hysteria2|hy2|tuic|wireguard)://[^\s\"'<>\\]+",
    re.IGNORECASE,
)

EU_TAGS = (
    "eu", "europe", "de", "nl", "fi", "fr", "gb", "uk", "pl", "se", "at", "ch",
    "европ", "герм", "нидерл", "финл", "франц", "польш",
)
ASIA_TAGS = (
    "asia", "sg", "jp", "hk", "kr", "tw", "ae", "tr", "kz",
    "ази", "сингап", "япон", "гонконг", "коре", "турц", "оаэ",
)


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


def fetch_url_text(url: str, timeout: int = 12) -> str:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (compatible; CodeVPN-Sync/2.0)",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read()
    return data.decode("utf-8", errors="ignore")


def try_decode_base64_blob(text: str) -> str:
    cleaned = "".join(text.strip().split())
    if len(cleaned) < 24:
        return ""
    # Добавляем паддинг '=' при необходимости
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

    # 1. Ищем прямые URI вида vless://..., hysteria2://... и т.д.
    for match in CONFIG_URI_RE.findall(text):
        uri = match.strip().rstrip(",;]")
        found.append(uri)

    # 2. Проверяем, не является ли текст Base64-подпиской
    decoded_b64 = try_decode_base64_blob(text)
    if decoded_b64:
        for match in CONFIG_URI_RE.findall(decoded_b64):
            uri = match.strip().rstrip(",;]")
            found.append(uri)

    return found


def collect_configs(sources: list[str]) -> tuple[list[str], int, int]:
    all_candidates = []
    url_ok = 0
    url_fail = 0

    for item in sources:
        lower = item.lower()
        if lower.startswith(("http://", "https://")):
            try:
                content = fetch_url_text(item)
                extracted = extract_configs_from_text(content)
                all_candidates.extend(extracted)
                url_ok += 1
                print(f"[OK] {item} -> найдено конфигов: {len(extracted)}")
            except Exception as exc:
                url_fail += 1
                print(f"[ERR] {item} -> {exc}")
        elif lower.startswith(CONFIG_SCHEMES):
            all_candidates.append(item)
        else:
            all_candidates.extend(extract_configs_from_text(item))

    # Фильтруем и убираем дубли
    seen = set()
    unique_configs = []
    for cfg in all_candidates:
        if not cfg.lower().startswith(CONFIG_SCHEMES):
            continue
        digest = hashlib.sha256(cfg.encode("utf-8")).hexdigest()
        if digest in seen:
            continue
        seen.add(digest)
        unique_configs.append(cfg)

    return unique_configs, url_ok, url_fail


def pick_region(configs: list[str], tags: tuple[str, ...], limit: int = 5) -> list[str]:
    matched = []
    for cfg in configs:
        low = cfg.lower()
        if any(tag in low for tag in tags):
            matched.append(cfg)
        if len(matched) >= limit:
            break
    return matched if matched else configs[:limit]


def build_client_bundles(configs: list[str]) -> dict[str, str]:
    auto_all = configs[:8]
    auto_eu = pick_region(configs, EU_TAGS, limit=5)
    auto_asia = pick_region(configs, ASIA_TAGS, limit=5)

    txt_sections = [
        "# === AUTO-SELECT ALL ===",
        *auto_all,
        "# === AUTO-SELECT EUROPE ===",
        *auto_eu,
        "# === AUTO-SELECT ASIA ===",
        *auto_asia,
        "# === ALL EXTRACTED CONFIGS ===",
        *configs,
    ]
    txt_payload = "\n".join(txt_sections).strip() + "\n"

    b64_payload = base64.b64encode("\n".join(configs).encode("utf-8")).decode("ascii") + "\n"

    clash_lines = [
        "mixed-port: 7890",
        "allow-lan: false",
        "mode: rule",
        "log-level: info",
        "proxy-groups:",
        "  - name: AUTO-ALL",
        "    type: url-test",
        "    url: http://www.gstatic.com/generate_204",
        "    interval: 300",
        "    tolerance: 80",
        "  - name: AUTO-EUROPE",
        "    type: url-test",
        "    url: http://www.gstatic.com/generate_204",
        "    interval: 300",
        "    tolerance: 80",
        "  - name: AUTO-ASIA",
        "    type: url-test",
        "    url: http://www.gstatic.com/generate_204",
        "    interval: 300",
        "    tolerance: 80",
        "# Extracted URIs count: " + str(len(configs)),
    ]
    clash_payload = "\n".join(clash_lines) + "\n"

    modern_manifest = {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "total_configs": len(configs),
        "autoselect_groups": {
            "all": auto_all,
            "europe": auto_eu,
            "asia": auto_asia,
        },
        "configs": configs,
    }
    modern_payload = json.dumps(modern_manifest, ensure_ascii=False, indent=2) + "\n"

    return {
        "sub_plain.txt": txt_payload,
        "sub_base64.txt": b64_payload,
        "mihomo_autoselect.yaml": clash_payload,
        "karing_autoselect.json": modern_payload,
    }


def update_traffic(configs: list[str], bundles: dict[str, str], url_ok: int, url_fail: int) -> dict:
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

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    state = {
        "last_update": now_iso,
        "runs_count": prev_runs + 1,
        "sources_fetched_ok": url_ok,
        "sources_fetched_fail": url_fail,
        "active_configs_count": len(configs),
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
        f"- **Отобрано уникальных конфигов:** {state['active_configs_count']}",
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
    configs, url_ok, url_fail = collect_configs(sources)
    bundles = build_client_bundles(configs)

    for filename, content in bundles.items():
        (OUT_DIR / filename).write_text(content, encoding="utf-8")

    stats = update_traffic(configs, bundles, url_ok, url_fail)
    print(
        f"Готово. Ссылок ОК: {url_ok}, ошибок: {url_fail}, "
        f"конфигов: {stats['active_configs_count']}, трафик: {stats['total_tracked_mb']} МБ"
    )


if __name__ == "__main__":
    main()
