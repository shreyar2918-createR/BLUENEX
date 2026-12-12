"""Non-destructive migration for Super Admin authorization code hashes in backend/.env.

Preserves all existing Super Admin emails, passwords, API keys, Dual-Boss codes,
SESSION_SECRET, MASTER_KEK_SECRET, and user database records. Never echoes secrets.
"""

from __future__ import annotations

import argparse
import getpass
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.core.session_auth import hash_password, is_valid_scrypt_hash, verify_password  # noqa: E402


@dataclass
class SlotMigrationResult:
    slot: int
    action: str  # noop | migrated_from_env | migrated_via_masked_input | skipped
    status: str  # CONFIGURED | INVALID | NOT CONFIGURED


def _parse_env_map(lines: list[str]) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip()
    return values


def _upsert_env_line(lines: list[str], key: str, value: str) -> list[str]:
    prefix = f"{key}="
    replaced = False
    updated: list[str] = []
    for line in lines:
        if line.lstrip().startswith(prefix) and not line.lstrip().startswith("#"):
            updated.append(f"{key}={value}")
            replaced = True
        else:
            updated.append(line)
    if not replaced:
        updated.append(f"{key}={value}")
    return updated


def migrate_env_admin_code_hashes(
    env_path: Path,
    *,
    apply: bool = False,
    interactive: bool = False,
    secret_prompt: Callable[[str], str] = getpass.getpass,
    db_hashes_by_slot: dict[int, str] | None = None,
) -> list[SlotMigrationResult]:
    """Migrate non-scrypt or raw Super Admin codes in env_path to salt_hex:digest_hex hashes."""
    if not env_path.is_file():
        raise FileNotFoundError(f"Environment file not found: {env_path}")

    raw_text = env_path.read_text(encoding="utf-8")
    had_trailing_newline = raw_text.endswith("\n")
    lines = raw_text.splitlines()
    env_map = _parse_env_map(lines)

    boss_codes = {
        v
        for v in (env_map.get("BOSS_1_CODE", ""), env_map.get("BOSS_2_CODE", ""))
        if v
    }

    results: list[SlotMigrationResult] = []
    new_hashes: dict[int, str] = {}
    clear_plain_keys: list[str] = []
    chosen_raw_codes: dict[int, str] = {}

    for slot in (1, 2):
        hash_key = f"SUPER_ADMIN_{slot}_CODE_HASH"
        code_key = f"SUPER_ADMIN_{slot}_CODE"
        current_hash = env_map.get(hash_key, "")
        current_plain = env_map.get(code_key, "")
        other_slot = 2 if slot == 1 else 1
        other_existing = chosen_raw_codes.get(other_slot) or env_map.get(
            f"SUPER_ADMIN_{other_slot}_CODE_HASH", ""
        )

        if is_valid_scrypt_hash(current_hash) and current_hash not in boss_codes:
            results.append(SlotMigrationResult(slot=slot, action="noop", status="CONFIGURED"))
            continue

        candidate_raw: str | None = None
        action_taken = "skipped"

        # Case 1: unhashed raw code stored in *_CODE or non-colon *_CODE_HASH
        raw_source = current_plain or (current_hash if ":" not in current_hash else "")
        if raw_source:
            if raw_source in boss_codes or raw_source == other_existing:
                raise ValueError(
                    f"SUPER_ADMIN_{slot}_CODE must be distinct from Dual-Boss codes and the other admin."
                )
            existing_db_hash = (db_hashes_by_slot or {}).get(slot)
            if existing_db_hash and is_valid_scrypt_hash(existing_db_hash):
                if not verify_password(raw_source, existing_db_hash):
                    raw_source = ""
            if raw_source:
                candidate_raw = raw_source
                action_taken = "migrated_from_env"

        # Case 2: prompt admin cleanly via masked input if no recoverable raw code was present
        if candidate_raw is None and interactive:
            entered = secret_prompt(
                f"Enter existing Super Admin {slot} authorization code (hidden): "
            ).strip()
            if not entered:
                results.append(
                    SlotMigrationResult(slot=slot, action="skipped", status="NOT CONFIGURED")
                )
                continue
            if entered in boss_codes or entered == other_existing:
                raise ValueError(
                    f"SUPER_ADMIN_{slot}_CODE must be distinct from Dual-Boss codes and the other admin."
                )
            existing_db_hash = (db_hashes_by_slot or {}).get(slot)
            if existing_db_hash and is_valid_scrypt_hash(existing_db_hash):
                if not verify_password(entered, existing_db_hash):
                    raise ValueError(
                        f"Entered code does not match existing Super Admin {slot} database record."
                    )
            candidate_raw = entered
            action_taken = "migrated_via_masked_input"

        if candidate_raw is not None:
            chosen_raw_codes[slot] = candidate_raw
            derived = hash_password(candidate_raw)
            assert is_valid_scrypt_hash(derived)
            new_hashes[slot] = derived
            if code_key in env_map and env_map[code_key]:
                clear_plain_keys.append(code_key)
            results.append(SlotMigrationResult(slot=slot, action=action_taken, status="CONFIGURED"))
        else:
            results.append(SlotMigrationResult(slot=slot, action="skipped", status="INVALID"))

    if apply and new_hashes:
        updated_lines = list(lines)
        for slot, hashed in new_hashes.items():
            updated_lines = _upsert_env_line(updated_lines, f"SUPER_ADMIN_{slot}_CODE_HASH", hashed)
        for plain_key in clear_plain_keys:
            updated_lines = _upsert_env_line(updated_lines, plain_key, "")
        final_text = "\n".join(updated_lines) + ("\n" if had_trailing_newline else "")
        tmp_path = env_path.with_name(f"{env_path.name}.tmp")
        tmp_path.write_text(final_text, encoding="utf-8")
        tmp_path.replace(env_path)

    return results


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Safely migrate CIPHERVAULT Super Admin authorization codes to salted scrypt hashes."
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=BACKEND_ROOT / ".env",
        help="Target .env file path (defaults to GHOST-PAPER/backend/.env)",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Write updated SUPER_ADMIN_*_CODE_HASH entries in-place (defaults to dry-run).",
    )
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="Prompt with masked input for any slot whose code cannot be migrated non-interactively.",
    )
    args = parser.parse_args()

    from app.core.config import Settings
    from app.core.database import get_db
    from app.core.session_auth import get_auth_store

    db_hashes: dict[int, str] = {}
    try:
        settings = Settings(_env_file=str(args.env_file))
        get_db().configure(settings)
        get_auth_store().reload_from_db()
        for user in get_auth_store().list_users():
            if user.admin_slot in (1, 2) and user.admin_code_hash:
                db_hashes[user.admin_slot] = user.admin_code_hash
    except Exception:
        pass

    outcomes = migrate_env_admin_code_hashes(
        args.env_file,
        apply=args.apply,
        interactive=args.interactive,
        db_hashes_by_slot=db_hashes,
    )
    mode = "APPLIED" if args.apply else "DRY-RUN"
    print(f"CIPHERVAULT Super Admin Hash Migration ({mode})")
    for item in outcomes:
        print(f"  SUPER_ADMIN_{item.slot}_CODE: action={item.action} status={item.status}")


if __name__ == "__main__":
    main()
