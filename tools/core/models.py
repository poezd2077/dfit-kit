import json
from datetime import datetime, timezone
from pathlib import Path
from pydantic import BaseModel, Field


class EvidenceItem(BaseModel):
    filename: str
    filepath: str
    sha256: str
    size_bytes: int
    exif_info: dict[str, str] = Field(default_factory=dict)
    ingested_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class EvidenceManifest(BaseModel):
    case_id: str
    items: list[EvidenceItem]


class IndicatorItem(BaseModel):
    kind: str          # phone_kz, card, iban_kz, crypto_evm, crypto_tron, url, tg_handle
    masked_value: str  # Маскированное значение для отчёта (например, +7707***4433)
    hash_id: str       # HMAC-SHA256 для поиска совпадений в графе без хранения открытых ПДн


class IndicatorReport(BaseModel):
    case_id: str
    indicators: list[IndicatorItem]


class SharedIndicator(BaseModel):
    kind: str
    masked_value: str
    hash_id: str
    linked_case_count: int


class ClusterReport(BaseModel):
    target_case: str
    is_serial: bool
    linked_cases: list[str]
    shared_indicators: list[SharedIndicator]


def export_schemas(schemas_dir: Path = Path("schemas")) -> None:
    schemas_dir.mkdir(parents=True, exist_ok=True)
    mapping = {
        "evidence.schema.json": EvidenceManifest,
        "indicators.schema.json": IndicatorReport,
        "cluster.schema.json": ClusterReport,
    }
    for filename, model in mapping.items():
        (schemas_dir / filename).write_text(
            json.dumps(model.model_json_schema(), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )


if __name__ == "__main__":
    export_schemas()
    print("JSON-схемы обновлены в папке schemas/")