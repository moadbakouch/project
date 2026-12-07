"""Connexion a la banque en ligne : mots de passe haches (bcrypt), sessions JWT courtes,
verrouillage apres plusieurs echecs, roles (client / analyste).

- le mot de passe n'est jamais stocke : seulement son hachage bcrypt (sale, lent) ;
- reponse identique que l'utilisateur existe ou non (pas d'enumeration des comptes) ;
- 5 echecs en 5 minutes verrouillent le compte 2 minutes ;
- le jeton de session est signe (HS256) avec un secret tire au demarrage et expire vite.
"""

from __future__ import annotations

import secrets
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable

import bcrypt
import jwt

SESSION_MINUTES = 30
MAX_FAILURES, FAILURE_WINDOW, LOCK_SECONDS = 5, 300, 120
BCRYPT_ROUNDS = 10


@dataclass(frozen=True)
class User:
    username: str
    name: str
    role: str
    password_hash: bytes


class AuthError(Exception):
    def __init__(self, message: str, status: int = 401, retry_after: int | None = None):
        super().__init__(message)
        self.status, self.retry_after = status, retry_after


class AuthService:
    def __init__(self, on_security: Callable[..., None] | None = None,
                 clock: Callable[[], float] = time.time):
        self._secret = secrets.token_bytes(32)
        self._users: dict[str, User] = {}
        self._failures: dict[str, deque] = {}
        self._locked_until: dict[str, float] = {}
        self._dummy = bcrypt.hashpw(b"not-a-real-password", bcrypt.gensalt(BCRYPT_ROUNDS))
        self.on_security = on_security
        self.clock = clock
        # Extension (appareils de confiance) : claims -> False si la session a ete revoquee.
        self.session_guard: Callable[[dict], bool] | None = None

    def add_user(self, username: str, name: str, role: str, password: str) -> None:
        digest = bcrypt.hashpw(password.encode(), bcrypt.gensalt(BCRYPT_ROUNDS))
        self._users[username] = User(username, name, role, digest)

    def user(self, username: str) -> User | None:
        return self._users.get(username)

    def reset_lockouts(self) -> None:
        self._failures.clear()
        self._locked_until.clear()

    def login(self, username: str, password: str) -> tuple[str, User]:
        username = username.strip().lower()[:64]
        now = self.clock()
        locked = self._locked_until.get(username, 0)
        if locked > now:
            raise AuthError("Trop de tentatives. Réessayez dans un instant.", 429, int(locked - now) + 1)

        user = self._users.get(username)
        # bcrypt est toujours execute : le temps de reponse ne revele pas si le compte existe.
        valid = bcrypt.checkpw(password.encode()[:72], user.password_hash if user else self._dummy)
        if not (user and valid):
            self._fail(username, now)
            raise AuthError("Identifiant ou mot de passe incorrect.")
        self._failures.pop(username, None)
        return self.issue(user), user

    def _fail(self, username: str, now: float) -> None:
        hits = self._failures.setdefault(username, deque())
        hits.append(now)
        while hits and now - hits[0] > FAILURE_WINDOW:
            hits.popleft()
        if self.on_security:
            self.on_security(reason="LOGIN_FAILED", user=username,
                             detail=f"{len(hits)} échec{'s' if len(hits) > 1 else ''} de connexion en "
                                    f"{FAILURE_WINDOW // 60} min")
        if len(hits) >= MAX_FAILURES:
            self._locked_until[username] = now + LOCK_SECONDS
            hits.clear()
            if self.on_security:
                self.on_security(reason="LOGIN_LOCKED", user=username,
                                 detail=f"compte verrouillé pendant {LOCK_SECONDS} s")

    def issue(self, user: User, device: str | None = None) -> str:
        now = int(self.clock())
        claims = {"sub": user.username, "role": user.role, "iat": now,
                  "exp": now + SESSION_MINUTES * 60, "jti": secrets.token_hex(8)}
        if device:
            claims["did"] = device      # appareil qui a ouvert la session
        return jwt.encode(claims, self._secret, algorithm="HS256")

    def claims(self, token: str) -> dict:
        """Contenu d'un jeton de session valide ({} sinon)."""
        try:
            return jwt.decode(token, self._secret, algorithms=["HS256"])
        except jwt.InvalidTokenError:
            return {}

    def verify(self, token: str) -> User:
        try:
            claims = jwt.decode(token, self._secret, algorithms=["HS256"],
                                options={"require": ["exp", "sub"]})
        except jwt.ExpiredSignatureError:
            raise AuthError("Session expirée. Veuillez vous reconnecter.") from None
        except jwt.InvalidTokenError:
            raise AuthError("Session invalide.") from None
        user = self._users.get(claims["sub"])
        if user is None:
            raise AuthError("Session invalide.")
        if self.session_guard and not self.session_guard(claims):
            raise AuthError("Cette session a été fermée. Veuillez vous reconnecter.")
        return user

    def check_password(self, user: User, password: str) -> bool:
        """Re-authentification avant une action sensible (ex. deblocage du PIN)."""
        return bcrypt.checkpw(password.encode()[:72], user.password_hash)
