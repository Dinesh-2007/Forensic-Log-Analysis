"""Auth module initialization"""
from .auth_manager import AuthManager, auth_manager, get_current_user, require_permission

__all__ = ['AuthManager', 'auth_manager', 'get_current_user', 'require_permission']
