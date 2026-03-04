import React, { useState, useEffect } from 'react';
import { Bell, X, AlertTriangle, Shield, Info, CheckCircle, AlertCircle, Clock, Trash2, Eye } from 'lucide-react';
import axios from 'axios';

const API_BASE = 'http://localhost:5006/api';

export default function NotificationPanel() {
  const [isOpen, setIsOpen] = useState(false);
  const [notifications, setNotifications] = useState([]);
  const [filter, setFilter] = useState('all');

  useEffect(() => {
    const fetchNotifications = async () => {
      try {
        const resp = await axios.get(`${API_BASE}/notifications`);
        const items = (resp.data?.notifications || []).map((n, i) => ({ ...n, id: n.id || `n${i}` }));
        setNotifications(items);
      } catch (e) {
        setNotifications([]);
      }
    };
    fetchNotifications();
    const interval = setInterval(fetchNotifications, 30000);
    return () => clearInterval(interval);
  }, []);

  const unreadCount = notifications.filter(n => !n.read).length;

  const filteredNotifications = notifications.filter(notification => {
    if (filter === 'all') return true;
    if (filter === 'unread') return !notification.read;
    return notification.type === filter;
  });

  const markAsRead = (id) => {
    setNotifications(prev => 
      prev.map(n => n.id === id ? { ...n, read: true } : n)
    );
  };

  const markAllAsRead = () => {
    setNotifications(prev => prev.map(n => ({ ...n, read: true })));
  };

  const deleteNotification = (id) => {
    setNotifications(prev => prev.filter(n => n.id !== id));
  };

  const clearAll = () => {
    setNotifications([]);
  };

  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'high': return 'text-red-600 border-l-red-500';
      case 'medium': return 'text-amber-600 border-l-amber-500';
      case 'low': return 'text-emerald-600 border-l-emerald-500';
      default: return 'text-slate-500 border-l-slate-400';
    }
  };

  const getIcon = (type, severity) => {
    switch (type) {
      case 'alert':
        return <AlertTriangle className={`w-5 h-5 ${severity === 'high' ? 'text-red-500' : 'text-amber-500'}`} />;
      case 'warning':
        return <AlertCircle className="w-5 h-5 text-amber-500" />;
      case 'success':
        return <CheckCircle className="w-5 h-5 text-emerald-500" />;
      case 'info':
      default:
        return <Info className="w-5 h-5 text-sky-500" />;
    }
  };

  const formatTime = (timestamp) => {
    const ts = typeof timestamp === 'string' ? new Date(timestamp) : timestamp;
    const now = new Date();
    const diff = now - ts;
    const minutes = Math.floor(diff / 1000 / 60);
    const hours = Math.floor(diff / 1000 / 60 / 60);
    
    if (minutes < 1) return 'Just now';
    if (minutes < 60) return `${minutes}m ago`;
    if (hours < 24) return `${hours}h ago`;
    return ts.toLocaleDateString();
  };

  return (
    <div className="relative">
      {/* Notification Button */}
      <button
        onClick={() => setIsOpen(!isOpen)}
        className="relative p-2 text-blue-100 hover:text-cyan-200 transition"
      >
        <Bell className="h-5 w-5" />
        {unreadCount > 0 && (
          <span className="absolute -top-1 -right-1 w-5 h-5 bg-red-500 rounded-full flex items-center justify-center text-[10px] font-bold text-white animate-pulse">
            {unreadCount}
          </span>
        )}
      </button>

      {/* Notification Panel */}
      {isOpen && (
        <div className="notification-panel">
          {/* Header */}
          <div className="flex items-center justify-between p-4 border-b border-white/10">
            <div className="flex items-center gap-2">
              <Bell className="w-5 h-5 text-sky-500" />
              <h3 className="font-semibold text-slate-800">Notifications</h3>
              {unreadCount > 0 && (
                <span className="px-2 py-0.5 text-xs bg-red-100 text-red-600 rounded-full">
                  {unreadCount} new
                </span>
              )}
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={markAllAsRead}
                className="p-1.5 hover:bg-sky-50 rounded-lg transition"
                title="Mark all as read"
              >
                <Eye className="w-4 h-4 text-gray-400" />
              </button>
              <button
                onClick={clearAll}
                className="p-1.5 hover:bg-sky-50 rounded-lg transition"
                title="Clear all"
              >
                <Trash2 className="w-4 h-4 text-gray-400" />
              </button>
              <button
                onClick={() => setIsOpen(false)}
                className="p-1.5 hover:bg-sky-50 rounded-lg transition"
              >
                <X className="w-4 h-4 text-slate-500" />
              </button>
            </div>
          </div>

          {/* Filters */}
          <div className="flex items-center gap-1 p-2 border-b border-slate-100 overflow-x-auto">
            {['all', 'unread', 'alert', 'warning', 'info', 'success'].map((f) => (
              <button
                key={f}
                onClick={() => setFilter(f)}
                className={`px-3 py-1 text-xs rounded-lg whitespace-nowrap transition ${
                  filter === f 
                    ? 'bg-sky-100 text-sky-700 border border-sky-200' 
                    : 'text-slate-500 hover:text-slate-800 hover:bg-sky-50'
                }`}
              >
                {f.charAt(0).toUpperCase() + f.slice(1)}
              </button>
            ))}
          </div>

          {/* Notifications List */}
          <div className="max-h-96 overflow-y-auto">
            {filteredNotifications.length === 0 ? (
              <div className="p-8 text-center">
                <Shield className="w-12 h-12 text-slate-300 mx-auto mb-3" />
                <p className="text-slate-500 text-sm">No notifications. Run Live Scan to see findings.</p>
              </div>
            ) : (
              filteredNotifications.map((notification) => (
                <div
                  key={notification.id}
                  className={`notification-item ${!notification.read ? 'unread' : ''} ${getSeverityColor(notification.severity)}`}
                  onClick={() => markAsRead(notification.id)}
                >
                  <div className="flex items-start gap-3">
                    <div className="flex-shrink-0 mt-0.5">
                      {getIcon(notification.type, notification.severity)}
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center justify-between gap-2">
                        <h4 className={`text-sm font-medium ${!notification.read ? 'text-slate-800' : 'text-slate-600'}`}>
                          {notification.title}
                        </h4>
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            deleteNotification(notification.id);
                          }}
                          className="p-1 hover:bg-sky-50 rounded transition"
                        >
                          <X className="w-3 h-3 text-gray-500" />
                        </button>
                      </div>
                      <p className="text-xs text-slate-500 mt-1 line-clamp-2">
                        {notification.message}
                      </p>
                      <div className="flex items-center gap-2 mt-2">
                        <Clock className="w-3 h-3 text-gray-500" />
                        <span className="text-[10px] text-slate-500">
                          {formatTime(notification.timestamp)}
                        </span>
                        {!notification.read && (
                          <span className="px-1.5 py-0.5 text-[10px] bg-sky-100 text-sky-600 rounded">
                            New
                          </span>
                        )}
                      </div>
                    </div>
                  </div>
                </div>
              ))
            )}
          </div>

          {/* Footer */}
          {notifications.length > 0 && (
            <div className="p-3 border-t border-slate-100">
              <button
                onClick={clearAll}
                className="w-full py-2 text-xs text-slate-500 hover:text-slate-800 hover:bg-sky-50 rounded-lg transition"
              >
                Clear all notifications
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
