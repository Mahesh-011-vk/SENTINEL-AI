import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional, Dict
import bcrypt
import jwt
from sqlalchemy.orm import Session
from app.config import settings
from app.models.user import TokenRevocation

JWT_ISSUER = "sentinelai"
JWT_AUDIENCE = "sentinelai-api"


def hash_password(password: str) -> str:
    """Hash password using direct bcrypt with salt."""
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify raw password against bcrypt hash."""
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False


def _create_token(
    subject: str,
    tenant_id: str,
    role: str,
    token_type: str,
    expires_delta: timedelta,
) -> str:
    now = datetime.now(timezone.utc)
    expire = now + expires_delta
    to_encode: Dict[str, Any] = {
        "sub": subject,
        "tenant_id": tenant_id,
        "role": role,
        "type": token_type,
        "jti": str(uuid.uuid4()),
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "exp": expire,
        "iat": now,
    }
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def create_access_token(
    subject: str,
    tenant_id: str,
    role: str,
    expires_delta: Optional[timedelta] = None
) -> str:
    """Create signed HS256 JWT access token with tenant context, role, and jti."""
    delta = expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    return _create_token(subject, tenant_id, role, "access", delta)


def create_refresh_token(
    subject: str,
    tenant_id: str,
    role: str,
    expires_delta: Optional[timedelta] = None
) -> str:
    """Create signed HS256 JWT refresh token with jti for rotation."""
    delta = expires_delta or timedelta(minutes=settings.REFRESH_TOKEN_EXPIRE_MINUTES)
    return _create_token(subject, tenant_id, role, "refresh", delta)


def decode_token(token: str, expected_type: Optional[str] = "access") -> Optional[Dict[str, Any]]:
    """Decode and validate JWT token including issuer, audience, and token type."""
    try:
        payload = jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=[settings.ALGORITHM],
            audience=JWT_AUDIENCE,
            issuer=JWT_ISSUER,
        )
        if expected_type and payload.get("type") != expected_type:
            return None
        return payload
    except jwt.PyJWTError:
        return None


def revoke_token(
    db: Session,
    jti: str,
    user_id: str,
    token_type: str,
    expires_at: datetime,
) -> None:
    """Persist a revoked token identifier until natural expiration."""
    existing = db.query(TokenRevocation).filter(TokenRevocation.jti == jti).first()
    if existing:
        return
    db.add(
        TokenRevocation(
            jti=jti,
            user_id=user_id,
            token_type=token_type,
            expires_at=expires_at,
        )
    )
    db.commit()


def is_token_revoked(db: Session, jti: Optional[str]) -> bool:
    """Check whether a JWT jti has been revoked."""
    if not jti:
        return True
    return db.query(TokenRevocation).filter(TokenRevocation.jti == jti).first() is not None
