"""Owner device inventory (e.g. the Home Assistant device registry): a JSON file pushed by a private exporter."""

from . import directory


def load(cfg: dict) -> list[dict]:
    return directory.load({"directory": cfg.get("inventory") or {}}, key="devices")


def by_mac(cfg: dict, mac: str | None) -> dict | None:
    mac = (mac or "").upper()
    return next((e for e in load(cfg) if mac and e["mac"] == mac), None)


def label(e: dict) -> str:
    """'Sonoff BASICR2 «Pump» (HA: Garage)': maker, model, the owner's name for it, HA area."""
    maker = (e.get("manufacturer") or "").split()[:1]
    model = " ".join(maker + [e.get("model") or ""]).strip() or "пристрій"
    area = f" (HA: {e['area']})" if e.get("area") else ""
    return f"{model} «{e.get('name', '')}»{area}"
