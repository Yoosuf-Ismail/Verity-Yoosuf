import json
import os
from datetime import datetime, timezone
from pathlib import Path

from app.utils.logger import get_logger

logger = get_logger(__name__)

# Configuration
# Default backup directory
BACKUP_DIR = os.getenv("BACKUP_STORAGE_PATH", "backups")

#Collections to back up
COLLECTIONS_TO_BACKUP = [
    "scan_results",
    "community_reports",
    "crisis_events",
    "charities",
    "scam_wallets",
    "user_accounts",
    "scan_feedback",
    "countries",
    "charity_crisis_events",
    "charity_phones",
]

#Keep this many daily backups before rotating old ones
MAX_BACKUPS_TO_KEEP = 7


def _ensure_backup_dir() -> Path:
    #Creates the backup directory if it does not exist.
    path = Path(BACKUP_DIR)
    path.mkdir(parents=True, exist_ok=True)
    return path

def _resolve_backup_file_path(backup_file_path: str) -> Path:
    """
    Resolves a backup file path safely inside BACKUP_DIR only.
    Accepts either a bare filename or a path inside the backup directory.
    """
    backup_dir = _ensure_backup_dir().resolve()
    requested = Path(backup_file_path)

    if not requested.is_absolute():
        requested = backup_dir / requested

    resolved = requested.resolve()

    if backup_dir not in resolved.parents and resolved != backup_dir:
        raise ValueError("Backup file must be inside the configured backup directory")

    return resolved

def _export_collection(db, collection_name: str) -> list[dict]:
    #Exports all documents from a Firestore collection.

    try:
        docs = db.collection(collection_name).stream()
        return [{"_id": doc.id, **doc.to_dict()} for doc in docs]
    except Exception as exc:
        logger.error("Backup failed for collection %s: %s", collection_name, exc)
        return []


def run_backup() -> dict:
    #Exports all configured Firestore collections to a timestamped JSON file.

    from app.services.database_service import get_db

    db = get_db()
    if not db:
        logger.error("Backup failed — Firebase not connected")
        return {"error": "Firebase not connected", "success": False}

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H-%M-%SZ")
    backup_dir = _ensure_backup_dir()
    backup_file = backup_dir / f"verity_backup_{timestamp}.json"

    backup_data = {
        "backup_timestamp": datetime.now(timezone.utc).isoformat(),
        "collections":      {},
        "total_documents":  0,
    }

    for collection in COLLECTIONS_TO_BACKUP:
        logger.info("Backing up collection: %s", collection)
        docs = _export_collection(db, collection)
        backup_data["collections"][collection] = docs
        backup_data["total_documents"] += len(docs)
        logger.info("  → %d documents exported", len(docs))

    # Write backup file
    try:
        with open(backup_file, "w", encoding="utf-8") as f:
            json.dump(backup_data, f, indent=2, default=str)
        logger.info(
            "Backup complete: %s (%d total documents)",
            backup_file, backup_data["total_documents"],
        )
    except Exception as exc:
        logger.error("Failed to write backup file: %s", exc)
        return {"error": str(exc), "success": False}

    # Rotate old backups — keep only the last MAX_BACKUPS_TO_KEEP files
    _rotate_old_backups(backup_dir)

    return {
        "success":               True,
        "backup_file":           str(backup_file),
        "timestamp":             backup_data["backup_timestamp"],
        "collections_backed_up": list(backup_data["collections"].keys()),
        "total_documents":       backup_data["total_documents"],
    }


def _rotate_old_backups(backup_dir: Path) -> None:
    #Deletes old backup files keeping only the most recent MAX_BACKUPS_TO_KEEP.

    backups = sorted(backup_dir.glob("verity_backup_*.json"), reverse=True)
    for old_backup in backups[MAX_BACKUPS_TO_KEEP:]:
        try:
            old_backup.unlink()
            logger.info("Rotated old backup: %s", old_backup.name)
        except Exception as exc:
            logger.warning("Could not delete old backup %s: %s", old_backup, exc)


def restore_from_backup(backup_file_path: str, collection: str | None = None) -> dict:
    #Restores Firestore data from a backup JSON file.

    from app.services.database_service import get_db

    db = get_db()
    if not db:
        return {"error": "Firebase not connected", "success": False}

    try:
        safe_path = _resolve_backup_file_path(backup_file_path)
        with open(safe_path, "r", encoding="utf-8") as f:
            backup_data = json.load(f)
    except ValueError as exc:
        return {"error": str(exc), "success": False}
    except Exception as exc:
        return {"error": f"Could not read backup file: {exc}", "success": False}

    collections = backup_data.get("collections", {})
    if collection:
        collections = {collection: collections.get(collection, [])}

    restored = 0
    for coll_name, docs in collections.items():
        logger.info("Restoring collection: %s (%d docs)", coll_name, len(docs))
        for doc in docs:
            doc_id = doc.pop("_id", None)
            try:
                if doc_id:
                    db.collection(coll_name).document(doc_id).set(doc)
                else:
                    db.collection(coll_name).add(doc)
                restored += 1
            except Exception as exc:
                logger.warning("Failed to restore doc %s: %s", doc_id, exc)

    logger.info("Restore complete: %d documents restored", restored)
    return {
        "success":                True,
        "restored_collections":   list(collections.keys()),
        "total_documents_restored": restored,
    }


# Admin route for backup

def get_backup_status() -> dict:
    #Returns info about the most recent backup file.
 
    backup_dir = Path(BACKUP_DIR)
    if not backup_dir.exists():
        return {"last_backup": None, "backup_count": 0}

    backups = sorted(backup_dir.glob("verity_backup_*.json"), reverse=True)
    if not backups:
        return {"last_backup": None, "backup_count": 0}

    latest = backups[0]
    stat   = latest.stat()
    return {
        "last_backup":     latest.name,
        "last_backup_size_kb": round(stat.st_size / 1024, 1),
        "backup_count":    len(backups),
        "backup_files":    [b.name for b in backups],
    }

#Entry point for scheduled/manual run
if __name__ == "__main__":
    import sys
    sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

    from app import create_app
    app = create_app()
    with app.app_context():
        result = run_backup()
        if result.get("success"):
            print(f"Backup complete: {result['backup_file']}")
            print(f"Collections: {len(result['collections_backed_up'])}")
            print(f"Documents:   {result['total_documents']}")
        else:
            print(f"Backup failed: {result.get('error')}")
            sys.exit(1)