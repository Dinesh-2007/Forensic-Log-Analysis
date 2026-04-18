import React, { useState, useEffect, useMemo } from 'react';
import {
  Activity, Upload, BarChart3, Shield, Menu, User,
  ChevronRight, Laptop, Database, BrainCircuit, AlertTriangle, FolderKanban, Clock3,
  Eye, EyeOff
} from 'lucide-react';
import axios from 'axios';
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  BarElement,
  PointElement,
  LineElement,
  ArcElement,
  RadialLinearScale,
  Tooltip,
  Legend
} from 'chart.js';
import { Bar, Doughnut, Line, Radar } from 'react-chartjs-2';
import Page1LiveScraping from './pages/Page1LiveScraping';
import Page2DatasetManagement from './pages/Page2DatasetManagement';
import Page3AIForensicEngine from './pages/Page3AIForensicEngine';
import Page4CaseManagement from './pages/Page4CaseManagement';
import Page5History from './pages/Page5History';
import Page6AttackPrevention from './pages/Page6AttackPrevention';
import NotificationPanel from './components/NotificationPanel';
import Chatbot from './components/Chatbot';

const API_BASE = 'http://localhost:5006/api';
const API_ROOT = API_BASE.replace(/\/api$/, '');
const AUTH_TOKEN_KEY = 'tracematrix_admin_token';
const OVERVIEW_BASE_ROUTE = '/overview';
const OVERVIEW_SECTIONS = ['summary', 'risks', 'mission', 'incidents'];
const DEFAULT_RUNTIME_IDENTITY = {
  current_user: 'unknown',
  hostname: '',
  is_admin: false
};

const normalizePath = (value) => {
  const raw = String(value || '/').trim() || '/';
  if (raw === '/') return '/';
  return raw.endsWith('/') ? raw.slice(0, -1) : raw;
};

const safeDecodeURIComponent = (value) => {
  try {
    return decodeURIComponent(String(value || ''));
  } catch {
    return String(value || '');
  }
};

const parseOverviewSection = (path) => {
  const normalized = normalizePath(path);
  if (normalized === '/') return 'summary';
  if (normalized === OVERVIEW_BASE_ROUTE) return 'summary';
  if (normalized.startsWith(`${OVERVIEW_BASE_ROUTE}/`)) {
    const section = safeDecodeURIComponent(normalized.slice(OVERVIEW_BASE_ROUTE.length + 1)).split('/')[0];
    return OVERVIEW_SECTIONS.includes(section) ? section : 'summary';
  }
  return null;
};

ChartJS.register(
  CategoryScale,
  LinearScale,
  BarElement,
  PointElement,
  LineElement,
  ArcElement,
  RadialLinearScale,
  Tooltip,
  Legend
);

export default function App() {
  const [currentPage, setCurrentPage] = useState('home');
  const [currentPath, setCurrentPath] = useState(window.location.pathname || '/');
  const [systemHealth, setSystemHealth] = useState(null);
  const [runtimeIdentity, setRuntimeIdentity] = useState(DEFAULT_RUNTIME_IDENTITY);
  const [loading, setLoading] = useState(true);
  const [isAuthenticated, setIsAuthenticated] = useState(true);
  const [authLoading, setAuthLoading] = useState(false);
  const [authError, setAuthError] = useState('');
  const [authNotice, setAuthNotice] = useState('');
  const [authView, setAuthView] = useState('login');
  const [showLoginPassword, setShowLoginPassword] = useState(false);
  const [loginForm, setLoginForm] = useState({ username: 'admin', password: '' });
  const [registerLoading, setRegisterLoading] = useState(false);
  const [registerError, setRegisterError] = useState('');
  const [showRegisterPassword, setShowRegisterPassword] = useState(false);
  const [showRegisterConfirmPassword, setShowRegisterConfirmPassword] = useState(false);
  const [registerForm, setRegisterForm] = useState({
    username: '',
    password: '',
    confirmPassword: '',
    fullName: '',
    email: '',
    securityKey: ''
  });
  const [forgotLoading, setForgotLoading] = useState(false);
  const [forgotError, setForgotError] = useState('');
  const [showForgotPassword, setShowForgotPassword] = useState(false);
  const [showForgotConfirmPassword, setShowForgotConfirmPassword] = useState(false);
  const [forgotForm, setForgotForm] = useState({
    username: '',
    newPassword: '',
    confirmPassword: '',
    securityKey: ''
  });
  const [isSidebarOpen, setIsSidebarOpen] = useState(true);

  // Simple route mapping for sidebar pages
  const pageRoutes = {
    home: `${OVERVIEW_BASE_ROUTE}/summary`,
    scrape: '/live-sentinel',
    history: '/history',
    dataset: '/evidence-locker',
    analysis: '/neural-engine',
    cases: '/cases',
    prevention: '/attack-prevention'
  };

  const getPageFromPath = (path) => {
    const normalized = normalizePath(path);
    if (parseOverviewSection(normalized) !== null) {
      return 'home';
    }
    if (normalized.startsWith('/cases')) {
      return 'cases';
    }

    const entry = Object.entries(pageRoutes).find(([, routePath]) => routePath === normalized);
    return entry ? entry[0] : 'home';
  };

  const syncFromLocation = () => {
    const path = normalizePath(window.location.pathname || '/');
    setCurrentPath(path);
    setCurrentPage(getPageFromPath(path));
  };

  const applyAuthToken = (token) => {
    const trimmed = String(token || '').trim();
    if (trimmed) {
      axios.defaults.headers.common.Authorization = `Bearer ${trimmed}`;
    } else {
      delete axios.defaults.headers.common.Authorization;
    }
  };

  const authEndpointCandidates = (endpoint) => {
    const clean = String(endpoint || '').replace(/^\/+/, '').replace(/\/+$/, '');
    return [
      `${API_BASE}/auth/${clean}`,
      `${API_BASE}/auth/${clean}/`,
      `${API_ROOT}/auth/${clean}`,
      `${API_ROOT}/auth/${clean}/`
    ];
  };

  const isPathCompatibilityError = (error) => {
    const statusCode = error?.response?.status;
    return statusCode === 404 || statusCode === 405;
  };

  const authRequest = async (method, endpoint, payload = null, config = {}) => {
    const urls = authEndpointCandidates(endpoint);
    let lastError = null;
    for (let i = 0; i < urls.length; i += 1) {
      const url = urls[i];
      try {
        if (method === 'get') {
          return await axios.get(url, { ...(config || {}), params: payload || {} });
        }
        if (method === 'post') {
          return await axios.post(url, payload || {}, config || {});
        }
        throw new Error(`Unsupported auth method: ${method}`);
      } catch (error) {
        lastError = error;
        if (isPathCompatibilityError(error)) continue;
        throw error;
      }
    }
    throw lastError || new Error('Authentication endpoint unavailable');
  };

  const clearAuthSession = () => {
    localStorage.removeItem(AUTH_TOKEN_KEY);
    applyAuthToken('');
    setIsAuthenticated(false);
    setRuntimeIdentity(DEFAULT_RUNTIME_IDENTITY);
    setAuthView('login');
  };

  const validateAdminSession = async () => {
    try {
      const response = await authRequest('get', 'me');
      const role = String(response?.data?.user?.role || '').toLowerCase();
      return role === 'admin';
    } catch {
      return false;
    }
  };

  // Initial app bootstrap
  useEffect(() => {
    let active = true;
    const initialize = async () => {
      await checkSystemHealth();
      syncFromLocation();

      const storedToken = String(localStorage.getItem(AUTH_TOKEN_KEY) || '').trim();
      applyAuthToken(storedToken);

      if (!storedToken) {
        if (active) {
          setIsAuthenticated(false);
          setRuntimeIdentity(DEFAULT_RUNTIME_IDENTITY);
        }
      } else {
        const sessionValid = await validateAdminSession();
        if (!sessionValid) {
          clearAuthSession();
          if (active) {
            setAuthNotice('Session expired. Sign in again to continue.');
          }
        } else {
          if (active) {
            setIsAuthenticated(true);
          }
          await fetchRuntimeIdentity();
        }
      }

      if (active) {
        setLoading(false);
      }
    };

    initialize();
    window.addEventListener('popstate', syncFromLocation);
    return () => {
      active = false;
      window.removeEventListener('popstate', syncFromLocation);
    };
  }, []);

  // Background health/identity polling
  useEffect(() => {
    const healthTimer = setInterval(() => {
      checkSystemHealth();
      if (isAuthenticated) {
        fetchRuntimeIdentity();
      }
    }, 30000);
    return () => clearInterval(healthTimer);
  }, [isAuthenticated]);

  const navigateToPage = (pageId) => {
    const targetPage = pageId || 'home';
    const existingOverview = parseOverviewSection(currentPath) || 'summary';
    const path = targetPage === 'home'
      ? `${OVERVIEW_BASE_ROUTE}/${existingOverview}`
      : (pageRoutes[targetPage] || '/');
    setCurrentPage(targetPage);
    setCurrentPath(path);
    if (window.location.pathname !== path) {
      window.history.pushState({}, '', path);
    }
  };

  const navigateToPath = (path) => {
    const nextPath = normalizePath(path || '/');
    setCurrentPath(nextPath);
    setCurrentPage(getPageFromPath(nextPath));
    if (window.location.pathname !== nextPath) {
      window.history.pushState({}, '', nextPath);
    }
  };

  const checkSystemHealth = async () => {
    try {
      const response = await axios.get(`${API_BASE.replace('/api', '')}/health`);
      setSystemHealth(response.data);
    } catch (error) {
      console.error('System unavailable:', error);
    }
  };

  const fetchRuntimeIdentity = async () => {
    try {
      const response = await axios.get(`${API_BASE}/system/identity`);
      const identity = response?.data?.identity || {};
      setRuntimeIdentity({
        current_user: identity.current_user || 'unknown',
        hostname: identity.hostname || '',
        is_admin: Boolean(identity.is_admin)
      });
    } catch (error) {
      console.error('Identity fetch failed:', error);
    }
  };

  const setLoginField = (e) => {
    const { name, value } = e.target;
    setLoginForm((prev) => ({ ...prev, [name]: value }));
  };

  const setRegisterField = (e) => {
    const { name, value } = e.target;
    setRegisterForm((prev) => ({ ...prev, [name]: value }));
  };

  const setForgotField = (e) => {
    const { name, value } = e.target;
    setForgotForm((prev) => ({ ...prev, [name]: value }));
  };

  const switchAuthView = (nextView) => {
    setAuthView(nextView);
    setAuthError('');
    if (nextView !== 'login') {
      setAuthNotice('');
    }
    setRegisterError('');
    setForgotError('');
  };

  const handleLogin = async (e) => {
    e.preventDefault();
    setAuthError('');
    setAuthNotice('');
    setAuthLoading(true);
    try {
      const username = String(loginForm.username || '').trim();
      const password = String(loginForm.password || '');
      let response = null;
      try {
        response = await authRequest('post', 'login', { username, password });
      } catch (postError) {
        if (isPathCompatibilityError(postError)) {
          // Legacy compatibility: some deployments expose login via query-based GET.
          response = await authRequest('get', 'login', { username, password });
        } else {
          throw postError;
        }
      }

      const token = String(response?.data?.access_token || '').trim();
      if (!token) throw new Error('Login failed: token not received');

      localStorage.setItem(AUTH_TOKEN_KEY, token);
      applyAuthToken(token);
      setIsAuthenticated(true);
      setLoginForm((prev) => ({ ...prev, password: '' }));
      await fetchRuntimeIdentity();
    } catch (error) {
      clearAuthSession();
      const detail = error?.response?.data?.detail || error.message || 'Login failed';
      if (String(detail).toLowerCase().includes('not found')) {
        setAuthError('Login endpoint not found. Restart backend and try again.');
      } else {
        setAuthError(detail);
      }
    } finally {
      setAuthLoading(false);
    }
  };

  const handleRegister = async (e) => {
    e.preventDefault();
    setRegisterError('');
    setAuthNotice('');
    setRegisterLoading(true);
    try {
      const username = String(registerForm.username || '').trim();
      const password = String(registerForm.password || '');
      const confirmPassword = String(registerForm.confirmPassword || '');
      if (!username || !password) {
        throw new Error('Username and password are required');
      }
      if (password !== confirmPassword) {
        throw new Error('Passwords do not match');
      }

      await authRequest('post', 'register', {
        username,
        password,
        full_name: String(registerForm.fullName || '').trim(),
        email: String(registerForm.email || '').trim(),
        security_key: String(registerForm.securityKey || '').trim()
      });

      setLoginForm((prev) => ({ ...prev, username, password: '' }));
      setAuthNotice('New admin user created. You can sign in now.');
      setRegisterForm({
        username: '',
        password: '',
        confirmPassword: '',
        fullName: '',
        email: '',
        securityKey: ''
      });
      switchAuthView('login');
    } catch (error) {
      setRegisterError(error?.response?.data?.detail || error.message || 'Failed to create user');
    } finally {
      setRegisterLoading(false);
    }
  };

  const handleForgotPassword = async (e) => {
    e.preventDefault();
    setForgotError('');
    setAuthNotice('');
    setForgotLoading(true);
    try {
      const username = String(forgotForm.username || '').trim();
      const newPassword = String(forgotForm.newPassword || '');
      const confirmPassword = String(forgotForm.confirmPassword || '');
      if (!username || !newPassword) {
        throw new Error('Username and new password are required');
      }
      if (newPassword !== confirmPassword) {
        throw new Error('Passwords do not match');
      }

      await authRequest('post', 'forgot-password', {
        username,
        new_password: newPassword,
        security_key: String(forgotForm.securityKey || '').trim()
      });

      setLoginForm((prev) => ({ ...prev, username, password: '' }));
      setAuthNotice('Password reset successful. Sign in with the new password.');
      setForgotForm({
        username: '',
        newPassword: '',
        confirmPassword: '',
        securityKey: ''
      });
      switchAuthView('login');
    } catch (error) {
      setForgotError(error?.response?.data?.detail || error.message || 'Failed to reset password');
    } finally {
      setForgotLoading(false);
    }
  };

  const handleLogout = async () => {
    try {
      await authRequest('post', 'logout');
    } catch {
      // Ignore logout errors; local session is still cleared.
    }
    clearAuthSession();
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-screen bg-slate-50">
        <div className="text-center">
          <div className="animate-spin rounded-full h-12 w-12 border-t-2 border-b-2 border-blue-500 mx-auto mb-4"></div>
          <p className="text-blue-600 font-medium tracking-wide">INITIALIZING WIN SENTINEL...</p>
        </div>
      </div>
    );
  }

  if (!isAuthenticated) {
    const backendOnline = ['ok', 'online', 'healthy'].includes(String(systemHealth?.status || '').toLowerCase());
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center p-6">
        <div className="w-full max-w-md glass-card rounded-2xl border border-slate-200 p-6">
          <div className="mb-6">
            <h1 className="text-2xl font-bold text-slate-800">Admin Login Required</h1>
            <p className="text-sm text-slate-600 mt-2">Only the admin account can access TraceMatrix.</p>
            <p className="text-xs mt-2">
              Backend status:{' '}
              <span className={backendOnline ? 'text-emerald-600 font-semibold' : 'text-red-600 font-semibold'}>
                {backendOnline ? 'Online' : 'Offline'}
              </span>
            </p>
          </div>
          <div className="grid grid-cols-3 gap-2 mb-4">
            <button
              type="button"
              onClick={() => switchAuthView('login')}
              className={`px-2 py-1.5 rounded-lg text-xs font-semibold border transition ${
                authView === 'login'
                  ? 'bg-cyan-600 text-white border-cyan-600'
                  : 'bg-white text-slate-600 border-slate-300 hover:bg-slate-50'
              }`}
            >
              Login
            </button>
            <button
              type="button"
              onClick={() => switchAuthView('register')}
              className={`px-2 py-1.5 rounded-lg text-xs font-semibold border transition ${
                authView === 'register'
                  ? 'bg-cyan-600 text-white border-cyan-600'
                  : 'bg-white text-slate-600 border-slate-300 hover:bg-slate-50'
              }`}
            >
              New User
            </button>
            <button
              type="button"
              onClick={() => switchAuthView('forgot')}
              className={`px-2 py-1.5 rounded-lg text-xs font-semibold border transition ${
                authView === 'forgot'
                  ? 'bg-cyan-600 text-white border-cyan-600'
                  : 'bg-white text-slate-600 border-slate-300 hover:bg-slate-50'
              }`}
            >
              Forgot Pass
            </button>
          </div>

          {authNotice && <p className="text-sm text-emerald-700 mb-3">{authNotice}</p>}

          {authView === 'login' && (
            <form onSubmit={handleLogin} className="space-y-4">
              <div>
                <label className="block text-xs font-semibold text-slate-600 mb-1">Username</label>
                <input
                  name="username"
                  value={loginForm.username}
                  onChange={setLoginField}
                  autoComplete="username"
                  className="w-full bg-white border border-slate-300 rounded-lg px-3 py-2 text-slate-800"
                  placeholder="admin"
                />
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-600 mb-1">Password</label>
                <div className="relative">
                  <input
                    name="password"
                    type={showLoginPassword ? 'text' : 'password'}
                    value={loginForm.password}
                    onChange={setLoginField}
                    autoComplete="current-password"
                    className="w-full bg-white border border-slate-300 rounded-lg px-3 py-2 pr-10 text-slate-800"
                    placeholder="Enter password"
                  />
                  <button
                    type="button"
                    onClick={() => setShowLoginPassword((prev) => !prev)}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-700"
                    aria-label={showLoginPassword ? 'Hide password' : 'Show password'}
                  >
                    {showLoginPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
              {authError && <p className="text-sm text-red-600">{authError}</p>}
              <button
                type="submit"
                disabled={authLoading}
                className="w-full px-4 py-2 rounded-lg bg-cyan-600 text-white hover:bg-cyan-700 disabled:opacity-60 disabled:cursor-not-allowed"
              >
                {authLoading ? 'Signing in...' : 'Sign in as Admin'}
              </button>
            </form>
          )}

          {authView === 'register' && (
            <form onSubmit={handleRegister} className="space-y-3">
              <div>
                <label className="block text-xs font-semibold text-slate-600 mb-1">Username</label>
                <input
                  name="username"
                  value={registerForm.username}
                  onChange={setRegisterField}
                  autoComplete="username"
                  className="w-full bg-white border border-slate-300 rounded-lg px-3 py-2 text-slate-800"
                  placeholder="new admin username"
                />
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-600 mb-1">Password</label>
                <div className="relative">
                  <input
                    name="password"
                    type={showRegisterPassword ? 'text' : 'password'}
                    value={registerForm.password}
                    onChange={setRegisterField}
                    className="w-full bg-white border border-slate-300 rounded-lg px-3 py-2 pr-10 text-slate-800"
                    placeholder="Min 12 chars + upper/lower/number/symbol"
                  />
                  <button
                    type="button"
                    onClick={() => setShowRegisterPassword((prev) => !prev)}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-700"
                  >
                    {showRegisterPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-600 mb-1">Confirm Password</label>
                <div className="relative">
                  <input
                    name="confirmPassword"
                    type={showRegisterConfirmPassword ? 'text' : 'password'}
                    value={registerForm.confirmPassword}
                    onChange={setRegisterField}
                    className="w-full bg-white border border-slate-300 rounded-lg px-3 py-2 pr-10 text-slate-800"
                    placeholder="re-enter password"
                  />
                  <button
                    type="button"
                    onClick={() => setShowRegisterConfirmPassword((prev) => !prev)}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-700"
                  >
                    {showRegisterConfirmPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-600 mb-1">Full Name (optional)</label>
                <input
                  name="fullName"
                  value={registerForm.fullName}
                  onChange={setRegisterField}
                  className="w-full bg-white border border-slate-300 rounded-lg px-3 py-2 text-slate-800"
                  placeholder="Admin User"
                />
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-600 mb-1">Email (optional)</label>
                <input
                  name="email"
                  value={registerForm.email}
                  onChange={setRegisterField}
                  className="w-full bg-white border border-slate-300 rounded-lg px-3 py-2 text-slate-800"
                  placeholder="admin@example.com"
                />
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-600 mb-1">Security Key (optional)</label>
                <input
                  name="securityKey"
                  value={registerForm.securityKey}
                  onChange={setRegisterField}
                  className="w-full bg-white border border-slate-300 rounded-lg px-3 py-2 text-slate-800"
                  placeholder="Required if backend key is configured"
                />
              </div>
              {registerError && <p className="text-sm text-red-600">{registerError}</p>}
              <button
                type="submit"
                disabled={registerLoading}
                className="w-full px-4 py-2 rounded-lg bg-cyan-600 text-white hover:bg-cyan-700 disabled:opacity-60 disabled:cursor-not-allowed"
              >
                {registerLoading ? 'Creating user...' : 'Create Admin User'}
              </button>
            </form>
          )}

          {authView === 'forgot' && (
            <form onSubmit={handleForgotPassword} className="space-y-3">
              <div>
                <label className="block text-xs font-semibold text-slate-600 mb-1">Username</label>
                <input
                  name="username"
                  value={forgotForm.username}
                  onChange={setForgotField}
                  className="w-full bg-white border border-slate-300 rounded-lg px-3 py-2 text-slate-800"
                  placeholder="admin"
                />
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-600 mb-1">New Password</label>
                <div className="relative">
                  <input
                    name="newPassword"
                    type={showForgotPassword ? 'text' : 'password'}
                    value={forgotForm.newPassword}
                    onChange={setForgotField}
                    className="w-full bg-white border border-slate-300 rounded-lg px-3 py-2 pr-10 text-slate-800"
                    placeholder="Min 12 chars + upper/lower/number/symbol"
                  />
                  <button
                    type="button"
                    onClick={() => setShowForgotPassword((prev) => !prev)}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-700"
                  >
                    {showForgotPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-600 mb-1">Confirm Password</label>
                <div className="relative">
                  <input
                    name="confirmPassword"
                    type={showForgotConfirmPassword ? 'text' : 'password'}
                    value={forgotForm.confirmPassword}
                    onChange={setForgotField}
                    className="w-full bg-white border border-slate-300 rounded-lg px-3 py-2 pr-10 text-slate-800"
                    placeholder="re-enter new password"
                  />
                  <button
                    type="button"
                    onClick={() => setShowForgotConfirmPassword((prev) => !prev)}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-700"
                  >
                    {showForgotConfirmPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>
              </div>
              <div>
                <label className="block text-xs font-semibold text-slate-600 mb-1">Security Key (optional)</label>
                <input
                  name="securityKey"
                  value={forgotForm.securityKey}
                  onChange={setForgotField}
                  className="w-full bg-white border border-slate-300 rounded-lg px-3 py-2 text-slate-800"
                  placeholder="Required if backend key is configured"
                />
              </div>
              {forgotError && <p className="text-sm text-red-600">{forgotError}</p>}
              <button
                type="submit"
                disabled={forgotLoading}
                className="w-full px-4 py-2 rounded-lg bg-cyan-600 text-white hover:bg-cyan-700 disabled:opacity-60 disabled:cursor-not-allowed"
              >
                {forgotLoading ? 'Updating password...' : 'Reset Password'}
              </button>
            </form>
          )}

          <p className="text-[11px] text-slate-500 mt-4">
            First run may generate a bootstrap admin password file on the backend host. Rotate credentials after first login.
          </p>
        </div>
      </div>
    );
  }

  // Define nav items
  const navItems = [
    { id: 'home', label: 'Overview', icon: <Activity className="h-5 w-5" /> },
    { id: 'scrape', label: 'Live Sentinel', icon: <Laptop className="h-5 w-5"/> },
    { id: 'history', label: 'History', icon: <Clock3 className="h-5 w-5" /> },
    { id: 'dataset', label: 'Evidence Locker', icon: <Database className="h-5 w-5" /> },
    { id: 'analysis', label: 'Neural Engine', icon: <BrainCircuit className="h-5 w-5" /> },
    { id: 'cases', label: 'Cases', icon: <FolderKanban className="h-5 w-5" /> },
    { id: 'prevention', label: 'Attack Prevention', icon: <Shield className="h-5 w-5" /> },
  ];

  const backendOnline = ['ok', 'online', 'healthy'].includes(String(systemHealth?.status || '').toLowerCase());
  const backendStatusText = backendOnline ? 'Online 5006' : 'Offline 5006';
  const runtimeDisplayName = runtimeIdentity?.current_user && runtimeIdentity.current_user !== 'unknown'
    ? runtimeIdentity.current_user
    : 'admin';
  const runtimeHost = '';
  const privilegeLabel = runtimeIdentity?.is_admin ? 'Elevated' : 'Standard';

  return (
    <div className="min-h-screen bg-slate-50 text-slate-800 flex overflow-hidden">

      {/* 🚀 SIDEBAR NAVIGATION */}
      <aside
        className={`${isSidebarOpen ? 'w-72' : 'w-20'} bg-gradient-to-b from-[#183a64] to-[#102944] border-r border-blue-900/50 shadow-sm flex flex-col transition-all duration-300 z-50`}
      >
        {/* Brand Header */}
        <div className="h-20 flex items-center px-6 border-b border-blue-900/40">
          <div className="flex items-center space-x-3">
            <div className="w-10 h-10 bg-gradient-to-tr from-blue-500 to-blue-600 rounded-xl flex items-center justify-center shadow-md">
              <Shield className="h-6 w-6 text-white" />
            </div>
            {isSidebarOpen && (
              <div>
                <h1 className="text-xl font-bold text-slate-100 tracking-tight">TraceMatrix</h1>
                <p className="text-xs text-blue-200 font-medium tracking-wider">FORENSIC SUITE</p>
              </div>
            )}
          </div>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 py-8 px-4 space-y-2">
          {navItems.map((item) => (
            <button
              key={item.id}
              onClick={() => navigateToPage(item.id)}
              className={`w-full flex items-center px-4 py-3.5 rounded-xl transition-all duration-200 group relative
                ${currentPage === item.id
                  ? 'bg-white/15 text-cyan-100 font-medium'
                  : 'text-blue-100/85 hover:text-white hover:bg-white/10'
                }`}
            >
              {currentPage === item.id && (
                <div className="absolute left-0 w-1 h-8 bg-cyan-300 rounded-r-full"></div>
              )}
              {item.icon}
              {isSidebarOpen && (
                <span className="ml-3 font-medium tracking-wide">{item.label}</span>
              )}
              {!isSidebarOpen && (
                <div className="absolute left-16 bg-slate-800 text-white text-xs px-2 py-1 rounded opacity-0 group-hover:opacity-100 transition whitespace-nowrap z-50 pointer-events-none">
                  {item.label}
                </div>
              )}
            </button>
          ))}
        </nav>

        {/* System Status Footer */}
        <div className="p-4 border-t border-blue-900/40">
          {isSidebarOpen ? (
            <div className="bg-white/10 rounded-xl p-4 border border-white/15">
              <div className="flex justify-between items-center mb-2">
                <span className="text-xs font-semibold text-blue-100">SYSTEM STATUS</span>
                <span className={`flex h-2 w-2 rounded-full ${backendOnline ? 'bg-green-500' : 'bg-red-500'}`}></span>
              </div>
              <div className="text-xs text-blue-200 flex justify-between">
                <span>Backend API</span>
                <span className={backendOnline ? 'text-emerald-300' : 'text-red-300'}>{backendStatusText}</span>
              </div>
            </div>
          ) : (
            <div className="flex justify-center">
              <span className="flex h-3 w-3 rounded-full bg-green-500"></span>
            </div>
          )}
        </div>
      </aside>

      {/* 🖥️ MAIN CONTENT AREA */}
      <div className="flex-1 flex flex-col relative overflow-hidden">

        {/* Background Ambient Glows */}
        <div className="absolute top-0 left-0 w-full h-full overflow-hidden -z-10 pointer-events-none">
          <div className="absolute top-[-10%] left-[-10%] w-[500px] h-[500px] bg-cyan-500/5 rounded-full blur-[100px]"></div>
          <div className="absolute bottom-[-10%] right-[-10%] w-[600px] h-[600px] bg-blue-600/5 rounded-full blur-[120px]"></div>
        </div>

        {/* Top Header */}
        <header className="h-20 border-b border-blue-900/40 flex items-center justify-between px-8 bg-[#16365e]/90 backdrop-blur-sm sticky top-0 z-40 shadow-sm">
          <div className="flex items-center">
            <button
              onClick={() => setIsSidebarOpen(!isSidebarOpen)}
              className="p-2 -ml-2 rounded-lg hover:bg-white/10 text-blue-100 hover:text-white transition mr-4"
            >
              <Menu className="h-5 w-5" />
            </button>
            <h2 className="text-xl font-semibold text-slate-100 tracking-wide">
              {navItems.find(n => n.id === currentPage)?.label}
            </h2>
          </div>

          <div className="flex items-center space-x-6">
            <NotificationPanel />
            <div className="flex items-center space-x-3 pl-6 border-l border-white/20">
              <div className="text-right hidden md:block">
                <p className="text-sm font-medium text-slate-100">{runtimeDisplayName}{runtimeHost}</p>
                <p className="text-xs text-blue-200">Privilege: {privilegeLabel}</p>
              </div>
              <div className="w-10 h-10 rounded-full bg-gradient-to-br from-sky-100 to-blue-100 border border-white/40 flex items-center justify-center">
                <User className="h-5 w-5 text-blue-700" />
              </div>
            </div>
          </div>
        </header>

        {/* Page Content */}
        <main className="flex-1 overflow-auto relative">
         {/*<div className="max-w-7xl mx-auto animate-fade-in-up"> this one */}
         <div className="p-[9px]">
            {currentPage === 'home' && (
              <Dashboard
                setCurrentPage={navigateToPage}
                runtimeIdentity={runtimeIdentity}
                systemHealth={systemHealth}
                currentPath={currentPath}
                onNavigate={navigateToPath}
              />
            )}
            {currentPage === 'scrape' && <div className="glass-card rounded-2xl p-1"><Page1LiveScraping /></div>}
            {currentPage === 'history' && <div className="glass-card rounded-2xl p-1"><Page5History /></div>}
            {currentPage === 'dataset' && <div className="glass-card rounded-2xl p-1"><Page2DatasetManagement /></div>}
            {currentPage === 'analysis' && <div className="glass-card rounded-2xl p-1"><Page3AIForensicEngine /></div>}
            {currentPage === 'cases' && <div className="glass-card rounded-2xl p-1"><Page4CaseManagement currentPath={currentPath} onNavigate={navigateToPath} /></div>}
            {currentPage === 'prevention' && <div className="glass-card rounded-2xl p-1"><Page6AttackPrevention /></div>}
          </div>
        </main>
        <Chatbot />
      </div>
    </div>
  );
}

function Dashboard({ setCurrentPage, runtimeIdentity, systemHealth, currentPath, onNavigate }) {
  const [dashboardData, setDashboardData] = useState(null);
  const [recentIncidents, setRecentIncidents] = useState([]);
  const [missionBrief, setMissionBrief] = useState(null);
  const [riskGauge, setRiskGauge] = useState(null);
  const [parameterBreakdown, setParameterBreakdown] = useState(null);
  const [iocWatchlist, setIocWatchlist] = useState([]);
  const [riskHistory, setRiskHistory] = useState([]);
  const [incidentsLoading, setIncidentsLoading] = useState(true);
  const [loading, setLoading] = useState(true);

  const chartOptions = useMemo(() => ({
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: { labels: { color: '#64748b', font: { size: 11 } } },
      tooltip: {
        backgroundColor: 'rgba(15,23,42,0.95)',
        titleColor: '#e2e8f0',
        bodyColor: '#cbd5e1'
      }
    },
    scales: {
      x: { ticks: { color: '#64748b' }, grid: { color: 'rgba(148,163,184,0.18)' } },
      y: { ticks: { color: '#64748b' }, grid: { color: 'rgba(148,163,184,0.18)' }, beginAtZero: true }
    }
  }), []);

  const radarOptions = useMemo(() => ({
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: { labels: { color: '#64748b', font: { size: 11 } } },
      tooltip: {
        backgroundColor: 'rgba(15,23,42,0.95)',
        titleColor: '#e2e8f0',
        bodyColor: '#cbd5e1'
      }
    },
    scales: {
      r: {
        angleLines: { color: 'rgba(148,163,184,0.25)' },
        grid: { color: 'rgba(148,163,184,0.25)' },
        pointLabels: { color: '#475569', font: { size: 10 } },
        ticks: { color: '#64748b', backdropColor: 'transparent' },
        suggestedMin: 0
      }
    }
  }), []);

  const pushRiskHistory = (scoreValue) => {
    const numeric = Number(scoreValue);
    if (!Number.isFinite(numeric)) return;
    const bounded = Math.max(0, Math.min(100, numeric));
    const now = new Date();
    const label = now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    setRiskHistory((prev) => {
      const next = [...prev, { label, score: bounded }];
      return next.slice(-16);
    });
  };

  useEffect(() => {
    const refresh = async () => {
      await Promise.all([fetchDashboardData(), fetchRecentIncidents(), fetchAdvancedSignals()]);
    };
    refresh();
    const timer = setInterval(refresh, 30000);
    return () => clearInterval(timer);
  }, []);

  const fetchDashboardData = async () => {
    try {
      const response = await axios.get(`${API_BASE}/dashboard/stats`);
      setDashboardData(response.data);
    } catch (error) {
      console.error('Failed to fetch dashboard data:', error);
    } finally {
      setLoading(false);
    }
  };

  const fetchRecentIncidents = async () => {
    try {
      const response = await axios.get(`${API_BASE}/notifications`);
      const notifications = Array.isArray(response.data?.notifications) ? response.data.notifications : [];
      setRecentIncidents(notifications.slice(0, 8));
    } catch (error) {
      console.error('Failed to fetch notifications:', error);
      setRecentIncidents([]);
    } finally {
      setIncidentsLoading(false);
    }
  };

  const fetchAdvancedSignals = async () => {
    try {
      const [missionRes, riskRes, paramsRes, iocRes] = await Promise.allSettled([
        axios.get(`${API_BASE}/analysis/mission-brief`, { params: { max_items: 8 } }),
        axios.get(`${API_BASE}/analysis/risk-gauge`),
        axios.get(`${API_BASE}/analysis/parameter-breakdown`),
        axios.get(`${API_BASE}/analysis/ioc-watchlist`, { params: { limit: 12 } })
      ]);

      if (missionRes.status === 'fulfilled') {
        setMissionBrief(missionRes.value.data || null);
      }
      if (riskRes.status === 'fulfilled') {
        setRiskGauge(riskRes.value.data || null);
        const gaugeRisk = Number(riskRes.value?.data?.risk_score);
        if (Number.isFinite(gaugeRisk)) {
          pushRiskHistory(gaugeRisk);
        }
      }
      if (paramsRes.status === 'fulfilled') {
        setParameterBreakdown(paramsRes.value.data || null);
      }
      if (iocRes.status === 'fulfilled') {
        const rows = Array.isArray(iocRes.value?.data?.iocs) ? iocRes.value.data.iocs : [];
        setIocWatchlist(rows);
      } else {
        setIocWatchlist([]);
      }
    } catch (error) {
      console.error('Failed to fetch advanced signals:', error);
    }
  };

  const formatTimestamp = (ts) => {
    if (!ts) return 'Never';
    const date = new Date(ts);
    return date.toLocaleString();
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="animate-spin rounded-full h-8 w-8 border-t-2 border-b-2 border-cyan-500"></div>
      </div>
    );
  }

  const stats = dashboardData?.stats || {};
  const latestAnalysis = dashboardData?.latest_analysis || {};
  const lastScrape = dashboardData?.last_scrape || {};
  const userLabel = runtimeIdentity?.current_user || 'analyst';
  const hostLabel = runtimeIdentity?.hostname ? ` on ${runtimeIdentity.hostname}` : '';
  const resolvedRiskScore = Number(riskGauge?.risk_score ?? latestAnalysis?.risk_score ?? 0);
  const riskScore = Number.isFinite(resolvedRiskScore) ? Math.max(0, Math.min(100, resolvedRiskScore)) : 0;
  const securityStatus = riskScore >= 70 ? 'CRITICAL' : riskScore >= 45 ? 'ELEVATED' : riskScore >= 20 ? 'GUARDED' : 'STABLE';
  const securitySub = lastScrape?.timestamp
    ? `Last scan: ${formatTimestamp(lastScrape.timestamp)}`
    : 'No live scans captured yet';
  const aiReadiness = latestAnalysis?.timestamp ? 'Operational' : 'Awaiting first analysis run';
  const backendOnline = ['ok', 'online', 'healthy'].includes(String(systemHealth?.status || '').toLowerCase());

  const alertBreakdown = stats.alert_breakdown || {};
  const alertChartData = {
    labels: ['Brute Force', 'Malware', 'Recon', 'Persistence'],
    datasets: [
      {
        label: 'Alert Count',
        data: [
          Number(alertBreakdown.brute_force || 0),
          Number(alertBreakdown.malware || 0),
          Number(alertBreakdown.reconnaissance || 0),
          Number(alertBreakdown.persistence || 0)
        ],
        backgroundColor: ['#ef4444', '#f97316', '#eab308', '#8b5cf6'],
        borderRadius: 8,
        borderWidth: 0
      }
    ]
  };

  const riskChartData = {
    labels: ['Risk', 'Headroom'],
    datasets: [
      {
        data: [riskScore, Math.max(0, 100 - riskScore)],
        backgroundColor: [riskScore >= 70 ? '#ef4444' : riskScore >= 45 ? '#f97316' : '#22c55e', '#dbeafe'],
        borderColor: ['#ffffff', '#ffffff'],
        borderWidth: 1
      }
    ]
  };

  const parameterRows = Object.entries(parameterBreakdown || {});
  const parameterLabels = parameterRows.map(([key]) =>
    String(key).replace(/_/g, ' ').replace(/\b\w/g, (m) => m.toUpperCase())
  );
  const parameterScores = parameterRows.map(([, row]) => {
    const alerts = Number(row?.alerts || 0);
    const risk = String(row?.risk || 'low').toLowerCase();
    const weight = risk === 'critical' ? 12 : risk === 'high' ? 8 : risk === 'medium' ? 5 : 2;
    return alerts * weight;
  });
  const parameterChartData = {
    labels: parameterLabels.length ? parameterLabels : ['No Parameters'],
    datasets: [
      {
        label: 'Risk Pressure',
        data: parameterScores.length ? parameterScores : [0],
        backgroundColor: 'rgba(14, 165, 233, 0.2)',
        borderColor: '#0ea5e9',
        pointBackgroundColor: '#0369a1',
        pointBorderColor: '#ffffff',
        borderWidth: 2
      }
    ]
  };

  const riskTrendData = {
    labels: riskHistory.length ? riskHistory.map((row) => row.label) : ['Now'],
    datasets: [
      {
        label: 'Risk Score',
        data: riskHistory.length ? riskHistory.map((row) => row.score) : [riskScore],
        borderColor: riskScore >= 70 ? '#ef4444' : riskScore >= 45 ? '#f97316' : '#0ea5e9',
        backgroundColor: 'rgba(14, 165, 233, 0.15)',
        fill: true,
        tension: 0.35,
        pointRadius: 3
      }
    ]
  };

  const techniqueRows = Array.isArray(missionBrief?.top_mitre_techniques)
    ? missionBrief.top_mitre_techniques.slice(0, 6)
    : [];
  const techniqueChartData = {
    labels: techniqueRows.length
      ? techniqueRows.map((row) => `${row.technique || 'T-UNK'} (${row.tactic || 'Other'})`)
      : ['No mapped techniques'],
    datasets: [
      {
        label: 'Detections',
        data: techniqueRows.length ? techniqueRows.map((row) => Number(row.count || 0)) : [0],
        backgroundColor: techniqueRows.length
          ? techniqueRows.map((_, idx) => `hsl(${190 + idx * 15}, 74%, 46%)`)
          : ['#94a3b8'],
        borderRadius: 7,
        borderWidth: 0
      }
    ]
  };

  const priorityActions = Array.isArray(missionBrief?.priority_actions) ? missionBrief.priority_actions : [];
  const topIocs = iocWatchlist.length
    ? iocWatchlist
    : (Array.isArray(missionBrief?.top_iocs) ? missionBrief.top_iocs : []);
  const overviewSection = parseOverviewSection(currentPath) || 'summary';
  const showSummary = overviewSection === 'summary';
  const showRisks = showSummary || overviewSection === 'risks';
  const showMission = showSummary || overviewSection === 'mission';
  const showIncidents = showSummary || overviewSection === 'incidents';
  const overviewTabs = [
    { id: 'summary', label: 'Summary' },
    { id: 'risks', label: 'Risk Ops' },
    { id: 'mission', label: 'Mission Brief' },
    { id: 'incidents', label: 'Incident Queue' }
  ];
  const navigateOverviewSection = (sectionId) => {
    if (!OVERVIEW_SECTIONS.includes(sectionId)) return;
    onNavigate(`${OVERVIEW_BASE_ROUTE}/${sectionId}`);
  };

  return (
    <div className="space-y-6">
      <div className="relative overflow-hidden rounded-3xl border border-cyan-500/20 bg-gradient-to-r from-[#0e2848] via-[#16365e] to-[#103150] p-8 text-slate-100 shadow-xl">
        <div className="absolute -right-16 -top-16 h-56 w-56 rounded-full bg-cyan-400/10 blur-2xl"></div>
        <div className="absolute -left-10 -bottom-16 h-56 w-56 rounded-full bg-sky-300/10 blur-2xl"></div>
        <div className="relative z-10 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h1 className="text-3xl md:text-4xl font-semibold tracking-tight">
              Security Command Center
            </h1>
            <div className="flex flex-wrap gap-2">
              <span className={`px-3 py-1 rounded-full text-xs font-semibold ${backendOnline ? 'bg-emerald-500/20 text-emerald-200' : 'bg-red-500/20 text-red-200'}`}>
                Backend {backendOnline ? 'Online' : 'Offline'}
              </span>
              <span className="px-3 py-1 rounded-full text-xs font-semibold bg-cyan-500/20 text-cyan-100">
                Posture {securityStatus}
              </span>
              <span className="px-3 py-1 rounded-full text-xs font-semibold bg-blue-500/20 text-blue-100">
                Risk {riskScore.toFixed(1)}%
              </span>
            </div>
          </div>
          <p className="max-w-3xl text-sm md:text-base text-slate-200/90">
            Analyst <span className="font-semibold text-cyan-200">{userLabel}</span> is monitoring live telemetry{hostLabel}.
            Review model-driven risk visuals, attack intelligence, and response priorities from one operational view.
          </p>
          <div className="flex flex-wrap gap-3">
            <button
              onClick={() => setCurrentPage('scrape')}
              className="px-5 py-2.5 rounded-xl bg-cyan-400 hover:bg-cyan-300 text-slate-900 font-semibold transition flex items-center"
            >
              <Activity className="h-4 w-4 mr-2" />
              Launch Live Sentinel
            </button>
            <button
              onClick={() => setCurrentPage('analysis')}
              className="px-5 py-2.5 rounded-xl bg-white/10 hover:bg-white/20 border border-white/25 text-white font-semibold transition flex items-center"
            >
              <BrainCircuit className="h-4 w-4 mr-2" />
              Open Neural Engine
            </button>
            <button
              onClick={() => setCurrentPage('dataset')}
              className="px-5 py-2.5 rounded-xl bg-white/10 hover:bg-white/20 border border-white/25 text-white font-semibold transition flex items-center"
            >
              <Database className="h-4 w-4 mr-2" />
              Review Evidence Locker
            </button>
          </div>
        </div>
      </div>

      <div className="glass-panel p-3 rounded-2xl border border-slate-200">
        <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
          {overviewTabs.map((tab) => (
            <button
              key={tab.id}
              onClick={() => navigateOverviewSection(tab.id)}
              className={`px-3 py-2 rounded-xl text-sm font-semibold transition ${
                overviewSection === tab.id
                  ? 'bg-cyan-600 text-white shadow'
                  : 'bg-white text-slate-600 border border-slate-200 hover:bg-slate-50'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {showSummary && (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-4">
          <MetricCard
            icon={<Shield className="text-emerald-500" />}
            label="Security Posture"
            value={securityStatus}
            sub={securitySub}
            trend={`Risk ${riskScore.toFixed(1)}%`}
            trendUp={riskScore < 45}
          />
          <MetricCard
            icon={<BrainCircuit className="text-violet-500" />}
            label="AI Pipeline"
            value={aiReadiness}
            sub={latestAnalysis.status || 'Awaiting first analysis run'}
            trend={latestAnalysis.timestamp ? formatTimestamp(latestAnalysis.timestamp) : 'No update'}
            trendUp={Boolean(latestAnalysis.timestamp)}
          />
          <MetricCard
            icon={<Activity className="text-rose-500" />}
            label="Total Alerts"
            value={stats.total_alerts || 0}
            sub={`${stats.critical_threats || 0} critical`}
            trend={(stats.critical_threats || 0) > 0 ? 'Escalation needed' : 'Stable'}
            trendUp={(stats.critical_threats || 0) === 0}
          />
          <MetricCard
            icon={<Database className="text-sky-500" />}
            label="Evidence Assets"
            value={dashboardData?.datasets_count || 0}
            sub="Datasets in locker"
            trend={`${dashboardData?.chain_of_custody_count || 0} custody entries`}
            trendUp={true}
          />
          <MetricCard
            icon={<Clock3 className="text-orange-500" />}
            label="Investigation Pulse"
            value={recentIncidents.length}
            sub="Recent surfaced incidents"
            trend={incidentsLoading ? 'Refreshing...' : 'Live feed'}
            trendUp={!incidentsLoading}
          />
        </div>
      )}

      {showRisks && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
          <div className="glass-panel p-5 rounded-2xl border border-slate-200">
            <h3 className="text-lg font-semibold text-slate-800 mb-3">Risk Gauge</h3>
            <div className="relative h-64">
              <Doughnut
                data={riskChartData}
                options={{
                  responsive: true,
                  maintainAspectRatio: false,
                  cutout: '72%',
                  plugins: { legend: { display: false } }
                }}
              />
              <div className="absolute inset-0 flex items-center justify-center flex-col pointer-events-none">
                <span className="text-3xl font-bold text-slate-800">{riskScore.toFixed(1)}%</span>
                <span className="text-xs text-slate-500 uppercase tracking-wide">{securityStatus}</span>
              </div>
            </div>
          </div>

          <div className="glass-panel p-5 rounded-2xl border border-slate-200">
            <h3 className="text-lg font-semibold text-slate-800 mb-3">Alert Taxonomy</h3>
            <div className="h-64">
              <Bar data={alertChartData} options={chartOptions} />
            </div>
          </div>

          <div className="glass-panel p-5 rounded-2xl border border-slate-200">
            <h3 className="text-lg font-semibold text-slate-800 mb-3">Parameter Pressure Map</h3>
            <div className="h-64">
              <Radar data={parameterChartData} options={radarOptions} />
            </div>
          </div>

          <div className="glass-panel p-5 rounded-2xl border border-slate-200">
            <h3 className="text-lg font-semibold text-slate-800 mb-3">Risk Trend (Recent Polls)</h3>
            <div className="h-64">
              <Line data={riskTrendData} options={chartOptions} />
            </div>
          </div>
        </div>
      )}

      {showMission && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
          <div className="glass-panel p-6 rounded-2xl border border-slate-200">
            <h3 className="text-lg font-semibold text-slate-800 mb-2">Mission Brief</h3>
            <p className="text-sm text-slate-700 font-medium">
              {missionBrief?.headline || 'No active mission brief yet. Run dataset analysis to populate attack narrative.'}
            </p>
            <p className="text-sm text-slate-500 mt-2">
              {missionBrief?.narrative || 'Awaiting correlation output from AI analytics engine.'}
            </p>
            <div className="mt-4 space-y-2">
              {priorityActions.length === 0 ? (
                <p className="text-sm text-slate-500">No prioritized actions available.</p>
              ) : priorityActions.slice(0, 4).map((action, idx) => (
                <div key={`mission-action-${idx}`} className="rounded-lg border border-slate-200 bg-white p-3">
                  <div className="flex items-center justify-between gap-2">
                    <p className="text-sm font-semibold text-slate-800">{action.title || 'Action'}</p>
                    <span className="px-2 py-0.5 rounded-full text-xs font-semibold bg-amber-100 text-amber-700">
                      {action.priority || 'P3'}
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 mt-1">{action.rationale || ''}</p>
                </div>
              ))}
            </div>
          </div>

          <div className="glass-panel p-6 rounded-2xl border border-slate-200">
            <h3 className="text-lg font-semibold text-slate-800 mb-3">MITRE Technique Pressure</h3>
            <div className="h-56">
              <Bar data={techniqueChartData} options={chartOptions} />
            </div>
            <h4 className="text-sm font-semibold text-slate-700 mt-5 mb-2">IOC Hotlist</h4>
            <div className="space-y-2 max-h-44 overflow-y-auto pr-1">
              {topIocs.length === 0 ? (
                <p className="text-sm text-slate-500">No IOC watchlist entries available.</p>
              ) : topIocs.slice(0, 8).map((ioc, idx) => (
                <div key={`ioc-row-${idx}`} className="rounded-lg border border-slate-200 bg-white p-2.5">
                  <div className="flex items-center justify-between gap-3">
                    <p className="text-xs font-mono text-slate-800 truncate">{ioc.ioc_value || 'n/a'}</p>
                    <span className="text-[11px] font-semibold px-2 py-0.5 rounded bg-rose-100 text-rose-700 uppercase">
                      {ioc.ioc_type || 'ioc'}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-500 mt-1">
                    Priority {Number(ioc.priority_score || 0).toFixed(1)} | Confidence {(Number(ioc.confidence || 0) * 100).toFixed(1)}%
                  </p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {showIncidents && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
          <div className="glass-panel p-6 rounded-2xl border border-slate-200">
            <h3 className="text-lg font-semibold text-slate-800 mb-4">Recent Incidents</h3>
            <div className="space-y-3">
              {incidentsLoading && (
                <p className="text-sm text-slate-500">Loading recent findings...</p>
              )}
              {!incidentsLoading && recentIncidents.length === 0 && (
                <p className="text-sm text-slate-500">No incidents yet. Run Live Scan to populate findings.</p>
              )}
              {!incidentsLoading && recentIncidents.map((incident, idx) => (
                <ActivityItem
                  key={incident.id || idx}
                  icon={
                    <AlertTriangle
                      className={`h-4 w-4 ${
                        incident.severity === 'critical' || incident.severity === 'high'
                          ? 'text-red-500'
                          : incident.severity === 'medium'
                            ? 'text-amber-500'
                            : 'text-sky-500'
                      }`}
                    />
                  }
                  title={incident.title || 'Forensic finding'}
                  subtitle={incident.message || 'No details'}
                  time={formatTimestamp(incident.timestamp)}
                />
              ))}
            </div>
          </div>

          <div className="glass-panel p-6 rounded-2xl border border-slate-200">
            <h3 className="text-lg font-semibold text-slate-800 mb-4">Module Shortcuts</h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <ActionCard
                title="Live Sentinel"
                desc="Run immediate telemetry sweep."
                icon={<Laptop className="h-6 w-6 text-cyan-400" />}
                onClick={() => setCurrentPage('scrape')}
              />
              <ActionCard
                title="Evidence Locker"
                desc="Inspect uploaded forensic datasets."
                icon={<Database className="h-6 w-6 text-blue-400" />}
                onClick={() => setCurrentPage('dataset')}
              />
              <ActionCard
                title="Neural Engine"
                desc="Run AI analytics and reports."
                icon={<BrainCircuit className="h-6 w-6 text-purple-400" />}
                onClick={() => setCurrentPage('analysis')}
              />
              <ActionCard
                title="Case Workspace"
                desc="Track chain of custody and actions."
                icon={<FolderKanban className="h-6 w-6 text-emerald-400" />}
                onClick={() => setCurrentPage('cases')}
              />
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function AlertBar({ label, value, color }) {
  const maxValue = 20; // Scale for display
  const width = Math.min((value / maxValue) * 100, 100);
  return (
    <div>
      <div className="flex justify-between text-sm mb-1">
        <span className="text-slate-600">{label}</span>
        <span className="text-slate-800 font-medium">{value}</span>
      </div>
      <div className="h-2 bg-slate-200 rounded-full overflow-hidden">
        <div className={`h-full ${color} rounded-full transition-all duration-500`} style={{ width: `${width}%` }}></div>
      </div>
    </div>
  );
}

function ActivityItem({ icon, title, subtitle, time }) {
  return (
    <div className="flex items-center justify-between p-3 bg-slate-50 border border-slate-200 rounded-lg hover:bg-slate-100 transition">
      <div className="flex items-center space-x-3">
        <div className="p-2 bg-white border border-slate-200 rounded-lg">{icon}</div>
        <div>
          <p className="text-sm font-medium text-slate-800">{title}</p>
          <p className="text-xs text-slate-500">{subtitle}</p>
        </div>
      </div>
      <span className="text-xs text-slate-400">{time}</span>
    </div>
  );
}

function MetricCard({ icon, label, value, sub, trend, trendUp }) {
  return (
    <div className="glass-panel p-6 rounded-2xl hover:bg-sky-50/40 transition-all duration-300 hover:-translate-y-1 hover:shadow-lg hover:shadow-cyan-500/10">
      <div className="flex justify-between items-start mb-4">
        <div className="p-3 bg-sky-50 rounded-lg border border-sky-100">
          {React.cloneElement(icon, { className: `h-6 w-6 ${icon.props.className}` })}
        </div>
        {trend && (
          <span className={`text-xs font-medium px-2 py-1 rounded-full ${trendUp ? 'bg-emerald-100 text-emerald-700' : 'bg-slate-100 text-slate-500'}`}>
            {trend}
          </span>
        )}
      </div>
      <div>
        <h4 className="text-2xl font-bold text-slate-800 mb-1">{value}</h4>
        <p className="text-sm text-slate-600">{label}</p>
        <p className="text-xs text-slate-500 mt-1">{sub}</p>
      </div>
    </div>
  );
}

function ActionCard({ title, desc, icon, onClick }) {
  return (
    <button
      onClick={onClick}
      className="text-left group glass-panel p-6 rounded-2xl hover:border-cyan-500/30 hover:bg-sky-50/40 transition-all duration-300 relative overflow-hidden hover:-translate-y-1 hover:shadow-lg hover:shadow-cyan-500/15"
    >
      <div className="absolute top-0 right-0 p-6 opacity-0 group-hover:opacity-100 transition-opacity duration-300">
        <ChevronRight className="h-5 w-5 text-gray-400" />
      </div>
      <div className="mb-4 p-3 bg-sky-50 border border-sky-100 rounded-xl w-fit group-hover:scale-110 transition-transform duration-300">
        {icon}
      </div>
      <h4 className="text-lg font-bold text-slate-800 mb-2 group-hover:text-cyan-600 transition-colors">{title}</h4>
      <p className="text-sm text-slate-600 leading-relaxed">{desc}</p>
    </button>
  );
}
