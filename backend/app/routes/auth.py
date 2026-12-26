from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..config.database import get_db
from ..controllers import auth_controller
from ..middleware.auth import current_user
from ..middleware.rate_limit import limit_auth
from ..models.entities import User
from ..models.schemas import LoginIn, RegisterIn, TokenOut, UserOut

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/register", response_model=TokenOut, status_code=201, dependencies=[Depends(limit_auth)])
def register(data: RegisterIn, db: Session = Depends(get_db)):
    return auth_controller.register(db, data)


@router.post("/login", response_model=TokenOut, dependencies=[Depends(limit_auth)])
def login(data: LoginIn, db: Session = Depends(get_db)):
    return auth_controller.login(db, data)


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(current_user)):
    return user
