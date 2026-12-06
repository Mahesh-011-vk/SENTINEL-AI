import re
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status, Request, Body
from sqlalchemy.orm import Session
from app.config import settings
from app.api.deps import (
    get_db,
    get_current_user,
    get_current_token_payload,
    get_client_ip,
    get_user_agent,
    require_roles,
)
from app.models.tenant import Tenant
from app.models.user import User, UserRole
from app.schemas.auth import (
    UserRegister,
    UserProvisionRequest,
    UserLogin,
    RefreshTokenRequest,
    LogoutRequest,
    TokenResponse,
    UserResponse,
)
from app.core.security import (
    hash_password,
    verify_password,
    create_access_token,
    create_refresh_token,
    decode_token,
    revoke_token,
    is_token_revoked,
)
from app.core.permissions import verify_tenant_isolation
from app.services.audit_service import AuditService

router = APIRouter()


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register(
    payload: UserRegister,
    request: Request,
    db: Session = Depends(get_db)
):
    """
    Register a new user with a new isolated tenant organization.
    Public registration cannot join existing tenants or assign SUPERADMIN privileges.
    """
    if payload.tenant_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Joining an existing organization requires an administrator invitation"
        )

    if payload.role == UserRole.SUPERADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="SUPERADMIN role cannot be self-assigned"
        )

    existing_user = db.query(User).filter(User.email == payload.email.lower()).first()
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this email address already exists"
        )

    tenant_name = payload.tenant_name or f"{payload.full_name}'s Organization"
    slug = re.sub(r"[^a-zA-Z0-9-]", "-", tenant_name.lower().strip()) or "org"

    base_slug = slug
    counter = 1
    while db.query(Tenant).filter(Tenant.slug == slug).first():
        slug = f"{base_slug}-{counter}"
        counter += 1

    tenant = Tenant(name=tenant_name, slug=slug)
    db.add(tenant)
    db.commit()
    db.refresh(tenant)

    assigned_role = payload.role if payload.role in (UserRole.SECURITY_ADMIN, UserRole.ENGINEER) else UserRole.SECURITY_ADMIN
    hashed_pw = hash_password(payload.password)

    user = User(
        tenant_id=tenant.id,
        email=payload.email.lower(),
        hashed_password=hashed_pw,
        full_name=payload.full_name,
        role=assigned_role,
        is_active=True
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    AuditService.log_event(
        db=db,
        tenant_id=tenant.id,
        actor=user,
        action="USER_REGISTERED",
        resource_type="USER",
        resource_id=user.id,
        client_ip=get_client_ip(request),
        user_agent=get_user_agent(request),
        details={"email": user.email, "role": user.role.value}
    )

    return user


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def provision_tenant_user(
    payload: UserProvisionRequest,
    request: Request,
    current_user: User = Depends(require_roles([UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN])),
    db: Session = Depends(get_db)
):
    """Provision a new user inside the administrator's tenant (or specified tenant for SUPERADMIN)."""
    target_tenant_id = payload.tenant_id or current_user.tenant_id
    verify_tenant_isolation(current_user, target_tenant_id)

    if payload.role == UserRole.SUPERADMIN and current_user.role != UserRole.SUPERADMIN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only SUPERADMIN may provision SUPERADMIN accounts"
        )

    tenant = db.query(Tenant).filter(Tenant.id == target_tenant_id).first()
    if not tenant:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tenant not found")

    existing_user = db.query(User).filter(User.email == payload.email.lower()).first()
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this email address already exists"
        )

    user = User(
        tenant_id=target_tenant_id,
        email=payload.email.lower(),
        hashed_password=hash_password(payload.password),
        full_name=payload.full_name,
        role=payload.role,
        is_active=True
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    AuditService.log_event(
        db=db,
        tenant_id=target_tenant_id,
        actor=current_user,
        action="USER_PROVISIONED",
        resource_type="USER",
        resource_id=user.id,
        client_ip=get_client_ip(request),
        user_agent=get_user_agent(request),
        details={"email": user.email, "role": user.role.value}
    )

    return user


@router.post("/login", response_model=TokenResponse)
def login(
    payload: UserLogin,
    request: Request,
    db: Session = Depends(get_db)
):
    """Authenticate with email and password, issuing short-lived access and refresh JWTs."""
    user = db.query(User).filter(User.email == payload.email.lower()).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        if user:
            AuditService.log_event(
                db=db,
                tenant_id=user.tenant_id,
                action="AUTH_LOGIN_FAILED",
                resource_type="USER",
                resource_id=user.id,
                client_ip=get_client_ip(request),
                user_agent=get_user_agent(request),
                details={"reason": "Invalid password"}
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is deactivated"
        )

    access_token = create_access_token(
        subject=user.id,
        tenant_id=user.tenant_id,
        role=user.role.value
    )
    refresh_token = create_refresh_token(
        subject=user.id,
        tenant_id=user.tenant_id,
        role=user.role.value
    )

    AuditService.log_event(
        db=db,
        tenant_id=user.tenant_id,
        actor=user,
        action="AUTH_LOGIN_SUCCESS",
        resource_type="USER",
        resource_id=user.id,
        client_ip=get_client_ip(request),
        user_agent=get_user_agent(request)
    )

    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user_id=user.id,
        email=user.email,
        role=user.role,
        tenant_id=user.tenant_id
    )


@router.post("/refresh", response_model=TokenResponse)
def refresh_session(
    payload: RefreshTokenRequest,
    db: Session = Depends(get_db)
):
    """Rotate refresh token and issue a fresh access/refresh token pair."""
    decoded = decode_token(payload.refresh_token, expected_type="refresh")
    if not decoded or is_token_revoked(db, decoded.get("jti")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or revoked refresh token"
        )

    user = db.query(User).filter(User.id == decoded.get("sub")).first()
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account unavailable"
        )

    # Rotate: revoke consumed refresh token
    exp_ts = decoded.get("exp")
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else datetime.now(timezone.utc)
    revoke_token(db, decoded["jti"], user.id, "refresh", expires_at)

    new_access = create_access_token(subject=user.id, tenant_id=user.tenant_id, role=user.role.value)
    new_refresh = create_refresh_token(subject=user.id, tenant_id=user.tenant_id, role=user.role.value)

    return TokenResponse(
        access_token=new_access,
        refresh_token=new_refresh,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user_id=user.id,
        email=user.email,
        role=user.role,
        tenant_id=user.tenant_id
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request,
    payload: LogoutRequest = Body(default=LogoutRequest()),
    token_payload: dict = Depends(get_current_token_payload),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Revoke current access token (and optional refresh token)."""
    exp_ts = token_payload.get("exp")
    expires_at = datetime.fromtimestamp(exp_ts, tz=timezone.utc) if exp_ts else datetime.now(timezone.utc)
    if token_payload.get("jti"):
        revoke_token(db, token_payload["jti"], current_user.id, "access", expires_at)

    if payload and payload.refresh_token:
        ref_decoded = decode_token(payload.refresh_token, expected_type="refresh")
        if ref_decoded and ref_decoded.get("sub") == current_user.id and ref_decoded.get("jti"):
            ref_exp = ref_decoded.get("exp")
            ref_expires_at = datetime.fromtimestamp(ref_exp, tz=timezone.utc) if ref_exp else datetime.now(timezone.utc)
            revoke_token(db, ref_decoded["jti"], current_user.id, "refresh", ref_expires_at)

    AuditService.log_event(
        db=db,
        tenant_id=current_user.tenant_id,
        actor=current_user,
        action="AUTH_LOGOUT",
        resource_type="USER",
        resource_id=current_user.id,
        client_ip=get_client_ip(request),
        user_agent=get_user_agent(request),
    )


@router.get("/me", response_model=UserResponse)
def get_current_user_profile(
    current_user: User = Depends(get_current_user)
):
    """Retrieve profile of currently authenticated user."""
    return current_user
