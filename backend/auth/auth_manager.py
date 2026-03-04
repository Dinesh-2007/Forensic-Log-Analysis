"""
Authentication Manager for WinSentinel
Implements JWT-based authentication with RBAC (Role-Based Access Control)
"""

import os
import re
import jwt
import sqlite3
import secrets
import logging
from datetime import datetime, timedelta
from passlib.context import CryptContext
from typing import Dict, Tuple
from jwt import ExpiredSignatureError, InvalidTokenError


logger = logging.getLogger(__name__)

class AuthManager:
    """Handles user authentication and authorization"""
    
    # Define roles and their permissions
    ROLES = {
        "admin": ["scrape", "analyze", "export", "manage_users", "manage_cases", "delete_evidence"],
        "lead_investigator": ["scrape", "analyze", "export", "manage_cases", "view_all_cases"],
        "investigator": ["scrape", "analyze", "export", "view_own_cases"],
        "analyst": ["analyze", "export", "view_own_cases"],
        "viewer": ["view"]
    }
    USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.@-]{3,64}$")
    INSECURE_SECRET_SENTINELS = {
        "",
        "CHANGE_THIS_IN_PRODUCTION_USE_RANDOM_STRING",
        "CHANGE_THIS_FOR_PRODUCTION",
    }
    
    def __init__(self):
        self.pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
        default_db_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "users_auth.db",
        )
        self.db_path = os.getenv("WINSENTINEL_AUTH_DB_PATH", default_db_path)
        self._ensure_db_dir()
        self.secret_file_path = os.getenv(
            "WINSENTINEL_JWT_SECRET_FILE",
            os.path.join(os.path.dirname(self.db_path), ".winsentinel_jwt_secret"),
        )
        self.bootstrap_password_file = os.getenv(
            "WINSENTINEL_BOOTSTRAP_ADMIN_PASSWORD_FILE",
            os.path.join(os.path.dirname(self.db_path), ".winsentinel_bootstrap_admin_password"),
        )
        self.SECRET_KEY = self._load_or_create_jwt_secret()
        self.ALGORITHM = "HS256"
        self.ACCESS_TOKEN_EXPIRE_MINUTES = 480  # 8 hours
        self.default_admin_password = str(os.getenv("WINSENTINEL_DEFAULT_ADMIN_PASSWORD", "") or "").strip()
        self._init_db()
        self._create_default_admin()

    def _ensure_db_dir(self) -> None:
        db_dir = os.path.dirname(os.path.abspath(self.db_path))
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)

    def _connect(self, row_factory: bool = False) -> sqlite3.Connection:
        self._ensure_db_dir()
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.execute("PRAGMA busy_timeout = 15000")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        if row_factory:
            conn.row_factory = sqlite3.Row
        return conn

    def _load_or_create_jwt_secret(self) -> str:
        env_secret = str(
            os.getenv("WINSENTINEL_JWT_SECRET_KEY")
            or os.getenv("JWT_SECRET_KEY")
            or ""
        ).strip()
        if env_secret and env_secret not in self.INSECURE_SECRET_SENTINELS:
            if len(env_secret) >= 32:
                return env_secret
            logger.warning("JWT secret from environment is too short; expected at least 32 characters")
        if env_secret in self.INSECURE_SECRET_SENTINELS and env_secret:
            logger.warning("Ignoring insecure JWT secret placeholder from environment")

        fallback_secret = secrets.token_urlsafe(64)
        secret_path = str(self.secret_file_path or "").strip()
        if not secret_path:
            logger.warning("WINSENTINEL_JWT_SECRET_FILE not set; using ephemeral JWT secret")
            return fallback_secret

        try:
            if os.path.isfile(secret_path):
                with open(secret_path, "r", encoding="utf-8") as fh:
                    existing = str(fh.read() or "").strip()
                if existing and existing not in self.INSECURE_SECRET_SENTINELS and len(existing) >= 32:
                    return existing
            secret_dir = os.path.dirname(secret_path)
            if secret_dir:
                os.makedirs(secret_dir, exist_ok=True)
            try:
                fd = os.open(secret_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(fallback_secret)
            except FileExistsError:
                with open(secret_path, "r", encoding="utf-8") as fh:
                    existing = str(fh.read() or "").strip()
                if existing and existing not in self.INSECURE_SECRET_SENTINELS and len(existing) >= 32:
                    return existing
                with open(secret_path, "w", encoding="utf-8") as fh:
                    fh.write(fallback_secret)
            logger.warning("Generated persistent JWT secret at %s", secret_path)
            return fallback_secret
        except Exception as exc:
            logger.warning("Failed to persist JWT secret (%s); using ephemeral fallback", exc)
            return fallback_secret

    @staticmethod
    def _generate_secure_password(length: int = 24) -> str:
        length = max(16, min(128, int(length or 24)))
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+"
        while True:
            password = "".join(secrets.choice(alphabet) for _ in range(length))
            ok, _ = AuthManager.validate_password_complexity(password)
            if ok:
                return password

    @staticmethod
    def validate_password_complexity(password: str) -> Tuple[bool, str]:
        raw = str(password or "")
        if len(raw) < 12:
            return False, "Password must be at least 12 characters"
        if not any(ch.isupper() for ch in raw):
            return False, "Password must include at least one uppercase letter"
        if not any(ch.islower() for ch in raw):
            return False, "Password must include at least one lowercase letter"
        if not any(ch.isdigit() for ch in raw):
            return False, "Password must include at least one digit"
        if not any(ch in "!@#$%^&*()-_=+" for ch in raw):
            return False, "Password must include at least one special character"
        return True, ""

    def _write_bootstrap_password_file(self, password: str) -> None:
        path = str(self.bootstrap_password_file or "").strip()
        if not path:
            return
        try:
            out_dir = os.path.dirname(path)
            if out_dir:
                os.makedirs(out_dir, exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(password)
            logger.warning(
                "Generated admin bootstrap password and wrote it to %s (delete after first login)",
                path,
            )
        except Exception as exc:
            logger.warning("Failed to write bootstrap admin password file: %s", exc)
    
    def _init_db(self):
        """Initialize user database"""
        with self._connect() as conn:
            c = conn.cursor()
            c.execute('''CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                full_name TEXT,
                email TEXT,
                department TEXT,
                badge_number TEXT,
                created_at TEXT NOT NULL,
                last_login TEXT,
                is_active INTEGER DEFAULT 1,
                failed_login_attempts INTEGER DEFAULT 0,
                locked_until TEXT
            )''')

            c.execute('''CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                ip_address TEXT,
                user_agent TEXT,
                is_active INTEGER DEFAULT 1,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )''')
    
    def _create_default_admin(self):
        """Create admin account once if missing; never reset existing credentials."""
        with self._connect() as conn:
            c = conn.cursor()
            c.execute("SELECT id FROM users WHERE username='admin' LIMIT 1")
            admin_row = c.fetchone()
            if admin_row:
                return

            admin_password = str(self.default_admin_password or "").strip()
            using_env_password = bool(admin_password)
            if admin_password:
                valid, message = self.validate_password_complexity(admin_password)
                if not valid:
                    logger.warning(
                        "WINSENTINEL_DEFAULT_ADMIN_PASSWORD does not meet complexity policy (%s); generating secure bootstrap password",
                        message,
                    )
                    admin_password = ""
                    using_env_password = False
            if not admin_password:
                admin_password = self._generate_secure_password()
                self._write_bootstrap_password_file(admin_password)

            password_hash = self.pwd_context.hash(admin_password)
            c.execute('''INSERT INTO users 
                         (username, password_hash, role, full_name, email, created_at)
                         VALUES (?, ?, ?, ?, ?, ?)''',
                     ("admin", password_hash, "admin", "System Administrator",
                      "admin@winssentinel.local", datetime.utcnow().isoformat()))
        if using_env_password:
            logger.info("Bootstrapped admin account using WINSENTINEL_DEFAULT_ADMIN_PASSWORD")
    
    def register_user(self, username: str, password: str, role: str, 
                     full_name: str, email: str = None, **kwargs) -> Dict:
        """Register new user (admin only)"""
        username = str(username or "").strip()
        if role not in self.ROLES:
            return {"error": f"Invalid role. Must be one of: {list(self.ROLES.keys())}"}
        if not self.USERNAME_PATTERN.fullmatch(username):
            return {"error": "Username must be 3-64 chars and contain only letters, numbers, . _ @ -"}
        valid_password, reason = self.validate_password_complexity(password)
        if not valid_password:
            return {"error": reason}
        
        try:
            with self._connect() as conn:
                c = conn.cursor()
                password_hash = self.pwd_context.hash(password)
                c.execute('''INSERT INTO users 
                             (username, password_hash, role, full_name, email, 
                              department, badge_number, created_at)
                             VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                         (username, password_hash, role, full_name, email,
                          kwargs.get('department'), kwargs.get('badge_number'),
                          datetime.utcnow().isoformat()))
                user_id = c.lastrowid
                return {
                    "status": "success",
                    "user_id": user_id,
                    "username": username,
                    "role": role
                }
        except sqlite3.IntegrityError:
            return {"error": "Username already exists"}
    
    def authenticate(self, username: str, password: str, 
                    ip_address: str = None, user_agent: str = None) -> Dict:
        """Authenticate user and return JWT token"""
        username = str(username or "").strip()
        if not username or not password:
            return {"error": "Invalid credentials"}
        with self._connect(row_factory=True) as conn:
            c = conn.cursor()
            c.execute("SELECT * FROM users WHERE username=? AND is_active=1", (username,))
            user = c.fetchone()
            if not user:
                return {"error": "Invalid credentials"}

            # Check if account is locked
            if user['locked_until']:
                try:
                    locked_until = datetime.fromisoformat(user['locked_until'])
                except Exception:
                    locked_until = datetime.utcnow()
                if datetime.utcnow() < locked_until:
                    return {"error": f"Account locked until {locked_until.isoformat()}"}

            # Verify password
            if not self.pwd_context.verify(password, user['password_hash']):
                failed_attempts = int(user['failed_login_attempts'] or 0) + 1
                if failed_attempts >= 2:
                    locked_until = datetime.utcnow() + timedelta(minutes=30)
                    c.execute('''UPDATE users 
                                 SET failed_login_attempts=?, locked_until=?
                                 WHERE id=?''',
                             (failed_attempts, locked_until.isoformat(), user['id']))
                else:
                    c.execute('''UPDATE users 
                                 SET failed_login_attempts=?
                                 WHERE id=?''',
                             (failed_attempts, user['id']))
                return {"error": "Invalid credentials"}

            # Successful login - reset failed attempts
            c.execute('''UPDATE users 
                         SET failed_login_attempts=0, locked_until=NULL, last_login=?
                         WHERE id=?''',
                     (datetime.utcnow().isoformat(), user['id']))

            token_data = {
                "user_id": user['id'],
                "username": user['username'],
                "role": user['role'],
                "full_name": user['full_name'],
                "permissions": self.ROLES[user['role']]
            }

            expires_delta = timedelta(minutes=self.ACCESS_TOKEN_EXPIRE_MINUTES)
            token = self.create_access_token(token_data, expires_delta)
            c.execute('''INSERT INTO sessions 
                         (user_id, token, created_at, expires_at, ip_address, user_agent)
                         VALUES (?, ?, ?, ?, ?, ?)''',
                     (user['id'], token, datetime.utcnow().isoformat(),
                      (datetime.utcnow() + expires_delta).isoformat(),
                      ip_address, user_agent))

            return {
                "status": "success",
                "access_token": token,
                "token_type": "bearer",
                "expires_in": self.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
                "user": {
                    "user_id": user['id'],
                    "username": user['username'],
                    "role": user['role'],
                    "full_name": user['full_name'],
                    "permissions": self.ROLES[user['role']]
                }
            }
    
    def create_access_token(self, data: dict, expires_delta: timedelta = None) -> str:
        """Create JWT access token"""
        to_encode = data.copy()
        
        if expires_delta:
            expire = datetime.utcnow() + expires_delta
        else:
            expire = datetime.utcnow() + timedelta(minutes=15)
        
        to_encode.update({
            "exp": expire,
            "iat": datetime.utcnow(),
            "type": "access"
        })
        
        encoded_jwt = jwt.encode(to_encode, self.SECRET_KEY, algorithm=self.ALGORITHM)
        return encoded_jwt
    
    def verify_token(self, token: str) -> Dict:
        """Verify JWT token and return user data"""
        try:
            payload = jwt.decode(token, self.SECRET_KEY, algorithms=[self.ALGORITHM])
            
            # Check if token is in active sessions
            with self._connect() as conn:
                c = conn.cursor()
                c.execute('''SELECT * FROM sessions 
                             WHERE token=? AND is_active=1''', (token,))
                session = c.fetchone()
            
            if not session:
                return {"error": "Session expired or invalid"}
            
            return {
                "valid": True,
                "user_id": payload['user_id'],
                "username": payload['username'],
                "role": payload['role'],
                "permissions": payload['permissions']
            }
        except ExpiredSignatureError:
            return {"error": "Token expired"}
        except InvalidTokenError:
            return {"error": "Invalid token"}
        except Exception:
            return {"error": "Invalid token"}
    
    def logout(self, token: str) -> Dict:
        """Invalidate session"""
        with self._connect() as conn:
            c = conn.cursor()
            c.execute('''UPDATE sessions SET is_active=0 WHERE token=?''', (token,))
        
        return {"status": "logged_out"}
    
    def has_permission(self, user_role: str, required_permission: str) -> bool:
        """Check if user role has required permission"""
        return required_permission in self.ROLES.get(user_role, [])
    
    def list_users(self) -> list:
        """List all users (admin only)"""
        with self._connect(row_factory=True) as conn:
            c = conn.cursor()
            c.execute('''SELECT id, username, role, full_name, email, department, 
                                badge_number, created_at, last_login, is_active
                         FROM users ORDER BY created_at DESC''')
            users = [dict(row) for row in c.fetchall()]
            return users
    
    def deactivate_user(self, user_id: int) -> Dict:
        """Deactivate user account (admin only)"""
        with self._connect() as conn:
            c = conn.cursor()
            c.execute("UPDATE users SET is_active=0 WHERE id=?", (user_id,))
            c.execute("UPDATE sessions SET is_active=0 WHERE user_id=?", (user_id,))
        
        return {"status": "user_deactivated"}
    
    def change_password(self, user_id: int, old_password: str, new_password: str) -> Dict:
        """Change user password"""
        valid_password, reason = self.validate_password_complexity(new_password)
        if not valid_password:
            return {"error": reason}
        
        with self._connect(row_factory=True) as conn:
            c = conn.cursor()
            c.execute("SELECT password_hash FROM users WHERE id=?", (user_id,))
            user = c.fetchone()

            if not user:
                return {"error": "User not found"}

            if not self.pwd_context.verify(old_password, user['password_hash']):
                return {"error": "Incorrect old password"}

            new_hash = self.pwd_context.hash(new_password)
            c.execute("UPDATE users SET password_hash=? WHERE id=?", (new_hash, user_id))
            return {"status": "password_changed"}

    def reset_password_by_username(self, username: str, new_password: str) -> Dict:
        """Reset password by username and unlock account."""
        uname = str(username or "").strip()
        if not uname:
            return {"error": "Username is required"}
        valid_password, reason = self.validate_password_complexity(new_password)
        if not valid_password:
            return {"error": reason}

        with self._connect(row_factory=True) as conn:
            c = conn.cursor()
            c.execute("SELECT id FROM users WHERE username=?", (uname,))
            user = c.fetchone()
            if not user:
                return {"error": "User not found"}

            new_hash = self.pwd_context.hash(new_password)
            c.execute(
                '''UPDATE users
                   SET password_hash=?, failed_login_attempts=0, locked_until=NULL, is_active=1
                   WHERE id=?''',
                (new_hash, int(user["id"])),
            )
            c.execute("UPDATE sessions SET is_active=0 WHERE user_id=?", (int(user["id"]),))
            return {"status": "password_reset", "username": uname}


# FastAPI Dependency for protected routes
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

security = HTTPBearer()
auth_manager = AuthManager()

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)) -> Dict:
    """Dependency to get current authenticated user"""
    token = credentials.credentials
    user = auth_manager.verify_token(token)
    
    if "error" in user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=user["error"],
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    return user

async def require_permission(permission: str):
    """Dependency to require specific permission"""
    async def permission_checker(current_user: Dict = Depends(get_current_user)):
        if not auth_manager.has_permission(current_user['role'], permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission '{permission}' required"
            )
        return current_user
    return permission_checker


# Usage example in main.py:
"""
from auth.auth_manager import auth_manager, get_current_user, require_permission

# Login endpoint
@app.post("/api/auth/login")
async def login(username: str, password: str, request: Request):
    result = auth_manager.authenticate(
        username, 
        password,
        ip_address=request.client.host,
        user_agent=request.headers.get("user-agent")
    )
    return result

# Protected endpoint
@app.post("/api/scrape/start")
async def start_live_scrape(
    request: ScrapeRequest,
    current_user: Dict = Depends(require_permission("scrape"))
):
    # Log action
    audit_log.add_entry({
        "user_id": current_user['user_id'],
        "username": current_user['username'],
        "action": "START_SCRAPE",
        "resource": "system_scrape",
        "timestamp": datetime.utcnow().isoformat()
    })
    
    # ... rest of your code
"""
