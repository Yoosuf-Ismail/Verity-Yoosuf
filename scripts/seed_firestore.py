import csv
import json
from pathlib import Path
from typing import Any

from openpyxl import load_workbook

from app.services.database_service import init_firebase, get_db
from app.utils.logger import get_logger

logger = get_logger(__name__)

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"


# ---------------------------------------------------------------------------
# Existing datasets — unchanged from original
# ---------------------------------------------------------------------------
DATASETS = {
    "charities.json":              "charities",
    "charity_crisis_events.json":  "charity_crisis_events",
    "charity_phones.json":         "charity_phones",
    "countries.json":              "countries",
    "scam_wallets.json":           "scam_wallets",
    "crisis_events.json":          "crisis_events",
}

# ---------------------------------------------------------------------------
# Config documents — each JSON file seeds ONE document into the "config"
# collection. The file must contain a "document_id" field that becomes the
# Firestore document ID. All other fields are stored as document fields.
#
# WHY SEPARATE FILES?
# Following the same pattern as crisis_events.json, countries.json etc. —
# each logical dataset lives in its own file in data/. This makes it easy to:
#   - Review changes in version control (one file = one concern)
#   - Update a single config without touching others
#   - Add new config documents without modifying the seeding script
#
# These configs replace previously hardcoded lists in service files so that
# admins can update detection rules (new TLDs, new scam phrases, new brands
# being impersonated) without a code deployment.
# ---------------------------------------------------------------------------
CONFIG_FILES = [
    "config_suspicious_tlds.json",
    "config_title_brand_checks.json",
    "config_urgency_phrases.json",
    "config_transparency_terms.json",
    "config_hosting_platforms.json",
    "config_suspicious_registrars.json",
    "config_suspicious_hosting_providers.json",
]


BOOLEAN_FIELDS = {
    "verified",
    "is_primary",
    "is_active",
    "known_scam",
    "show_charities",
    "scan_complete",
    "partial_results",
}

INTEGER_FIELDS = {
    "registration_number",
    "donation_scam_count",
    "reported_count",
    "score",
    "upvotes",
    "rating",
    "risk_contribution",
    "total_reports",
}

FLOAT_FIELDS = {
    "latitude",
    "longitude",
    "similarity_percent",
    "ml_scam_probability",
}

ARRAY_FIELDS = {
    "crisis_types",
    "affected_countries",
    "keywords",
    "flags",
    "reasons",
    "detected_phrases",
}

ID_FIELD_BY_COLLECTION = {
    "charities":              "charity_id",
    "charity_crisis_events":  "id",
    "charity_phones":         "id",
    "countries":              "country_id",
    "user_accounts":          "user_id",
    "community_reports":      "report_id",
    "scan_results":           "scan_id",
    "scam_wallets":           "wallet_id",
    "crisis_events":          "crisis_id",
    "community_votes":        "vote_id",
    "verified_scam_urls":     "url_id",
    "new_crisis_events":      "id",
}


def normalise_value(key: str, value: Any) -> Any:
    if value is None:
        return None

    if isinstance(value, str):
        value = value.strip()

        if value == "":
            return None

        if key in BOOLEAN_FIELDS:
            lower = value.lower()
            if lower in {"true", "1", "yes"}:
                return True
            if lower in {"false", "0", "no"}:
                return False

        if key in ARRAY_FIELDS:
            if value.startswith("[") and value.endswith("]"):
                try:
                    parsed = json.loads(value)
                    if isinstance(parsed, list):
                        return [str(v).strip() for v in parsed if str(v).strip()]
                except Exception:
                    pass

            if "," in value:
                return [part.strip() for part in value.split(",") if part.strip()]

        if key in INTEGER_FIELDS:
            try:
                return int(float(value))
            except ValueError:
                return value

        if key in FLOAT_FIELDS:
            try:
                return float(value)
            except ValueError:
                return value

        lower = value.lower()
        if lower == "true":
            return True
        if lower == "false":
            return False

    return value


def clean_record(record: dict[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key, value in record.items():
        if key is None:
            continue
        key = str(key).strip()
        if not key:
            continue
        cleaned[key] = normalise_value(key, value)
    return cleaned


def load_csv(path: Path) -> list[dict[str, Any]]:
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        return [clean_record(row) for row in reader]


def load_json(path: Path) -> list[dict[str, Any]]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, list):
        raise ValueError(f"{path.name} must contain a JSON list")

    return [clean_record(row) for row in data if isinstance(row, dict)]


def load_json_object(path: Path) -> dict[str, Any]:
    """Loads a JSON file that contains a single object (not a list)."""
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError(f"{path.name} must contain a JSON object")
    return data


def load_excel(path: Path) -> list[dict[str, Any]]:
    wb = load_workbook(path, data_only=True)
    ws = wb.active

    if ws is None:
        logger.warning("Excel file %s has no active sheet — skipping", path)
        return []

    rows = list(ws.iter_rows(values_only=True))
    if not rows:
        return []

    headers = [str(h).strip() if h is not None else "" for h in rows[0]]
    records: list[dict[str, Any]] = []

    for row in rows[1:]:
        raw = {}
        for i, header in enumerate(headers):
            if not header:
                continue
            raw[header] = row[i] if i < len(row) else None
        records.append(clean_record(raw))

    return records


def load_records(path: Path) -> list[dict[str, Any]]:
    suffix = path.suffix.lower()
    if suffix == ".csv":
        return load_csv(path)
    if suffix == ".json":
        return load_json(path)
    if suffix in {".xlsx", ".xlsm"}:
        return load_excel(path)
    raise ValueError(f"Unsupported file type: {suffix}")


def seed_collection(collection_name: str, records: list[dict[str, Any]]) -> int:
    db = get_db()
    if not db:
        raise RuntimeError("Database not connected")

    id_field = ID_FIELD_BY_COLLECTION.get(collection_name)
    inserted = 0

    for record in records:
        if not record:
            continue

        doc_id = record.get(id_field) if id_field else None
        if doc_id:
            db.collection(collection_name).document(str(doc_id)).set(record, merge=True)
        else:
            db.collection(collection_name).add(record)

        inserted += 1

    return inserted


def seed_config_document(file_name: str) -> bool:
    """
    Seeds a single config document into the Firestore 'config' collection.

    Config JSON files are single objects (not arrays) with a required
    'document_id' field that becomes the Firestore document ID.
    The 'document_id' field itself is stored in the document for traceability.

    Returns True on success, False on failure.
    """
    path = DATA_DIR / file_name
    if not path.exists():
        logger.warning("Skipped missing config file: %s", path)
        return False

    try:
        data = load_json_object(path)
    except Exception as exc:
        logger.error("Failed to load config file %s: %s", file_name, exc)
        return False

    document_id = data.get("document_id")
    if not document_id:
        logger.error(
            "Config file %s is missing required 'document_id' field — skipping",
            file_name,
        )
        return False

    db = get_db()
    if not db:
        raise RuntimeError("Database not connected")

    # Use set() with no merge so the document is fully replaced.
    # This ensures deleted items are actually removed when the file is updated.
    db.collection("config").document(str(document_id)).set(data)
    logger.info("Seeded config/%s from %s", document_id, file_name)
    return True


def seed_one_file(file_name: str, collection_name: str) -> int:
    path = DATA_DIR / file_name
    if not path.exists():
        logger.warning("Skipped missing file: %s", path)
        return 0

    records = load_records(path)
    logger.info("Loaded %d records from %s", len(records), file_name)

    inserted = seed_collection(collection_name, records)
    logger.info("Seeded %d records into %s", inserted, collection_name)
    return inserted


def main() -> None:
    init_firebase()

    print("\n── Seeding data collections ──────────────────────────────────")
    total = 0
    for file_name, collection_name in DATASETS.items():
        try:
            count = seed_one_file(file_name, collection_name)
            total += count
            print(f"  ✓ {file_name:40s} → {collection_name} ({count} records)")
        except Exception as exc:
            logger.error("Failed seeding %s -> %s: %s", file_name, collection_name, exc)
            print(f"  ✗ {file_name:40s} → {collection_name} (FAILED: {exc})")

    print(f"\n── Seeding config documents ───────────────────────────────────")
    config_ok = 0
    for file_name in CONFIG_FILES:
        try:
            if seed_config_document(file_name):
                doc_id = file_name.replace("config_", "").replace(".json", "")
                print(f"  ✓ {file_name:40s} → config/{doc_id}")
                config_ok += 1
            else:
                print(f"  ✗ {file_name:40s} → skipped (missing or invalid)")
        except Exception as exc:
            logger.error("Failed seeding config from %s: %s", file_name, exc)
            print(f"  ✗ {file_name:40s} → FAILED: {exc}")

    print(f"\nSeeding complete.")
    print(f"  Data records : {total}")
    print(f"  Config docs  : {config_ok}/{len(CONFIG_FILES)}")
    print(
        "\nConfig documents are cached for 1 hour in running services.\n"
        "Restart the server or wait up to 1 hour for changes to take effect."
    )


if __name__ == "__main__":
    main()