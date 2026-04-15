from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class User:
    # Represents a user account stored in the Firestore user_accounts collection.

    username: str
    password_hash: str
    role: str = "user"
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    user_id: str | None = None

    @staticmethod
    def from_dict(data: dict) -> "User":
        # Creates a User from a raw Firestore document dictionary.

        return User(
            username=data.get("username", ""),
            password_hash=data.get("password_hash", ""),
            role=data.get("role", "user"),
            created_at=data.get("created_at", ""),
            user_id=data.get("id"),
        )

    def to_dict(self) -> dict:
        # Serialises this User to a dictionary for Firestore storage.

        return {
            "username": self.username,
            "password_hash": self.password_hash,
            "role": self.role,
            "created_at": self.created_at,
        }