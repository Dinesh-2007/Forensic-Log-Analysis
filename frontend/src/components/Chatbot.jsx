import React, { useState, useRef, useEffect } from 'react';
import {
  MessageCircle,
  X,
  Send,
  Minimize2,
  Bot,
  User,
  Sparkles,
  Shield,
  Activity,
  Search,
  Database,
  ClipboardList,
  CheckCircle2
} from 'lucide-react';
import axios from 'axios';

const API_BASE = 'http://localhost:5006/api';

const formatTimestamp = (value) => {
  if (!value) return '';
  const dt = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(dt.getTime())) return '';
  return dt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
};

const normalizeList = (value) => (Array.isArray(value) ? value.map((x) => String(x || '').trim()).filter(Boolean) : []);

function SectionCard({ title, items = [], tone = 'slate' }) {
  if (!items.length) return null;
  const toneClasses = {
    emerald: 'border-emerald-200 bg-emerald-50/70',
    sky: 'border-sky-200 bg-sky-50/70',
    amber: 'border-amber-200 bg-amber-50/70',
    violet: 'border-violet-200 bg-violet-50/70',
    slate: 'border-slate-200 bg-slate-50/80'
  };
  return (
    <div className={`rounded-xl border p-3 ${toneClasses[tone] || toneClasses.slate}`}>
      <p className="text-[11px] uppercase tracking-wide font-semibold text-slate-600">{title}</p>
      <ul className="mt-2 space-y-1.5">
        {items.slice(0, 8).map((item, idx) => (
          <li key={`${title}-${idx}`} className="text-xs text-slate-700 leading-relaxed flex items-start gap-2">
            <span className="mt-1 h-1.5 w-1.5 rounded-full bg-slate-400 flex-shrink-0" />
            <span>{item}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

export default function Chatbot() {
  const [isOpen, setIsOpen] = useState(false);
  const [messages, setMessages] = useState([
    {
      id: 1,
      role: 'bot',
      content:
        "I’m TraceMatrix AI. Ask for verified findings, signature matches, process/network/registry pivots, or response actions from the latest live scan.",
      timestamp: new Date(),
    }
  ]);
  const [inputValue, setInputValue] = useState('');
  const [isTyping, setIsTyping] = useState(false);
  const messagesEndRef = useRef(null);
  const inputRef = useRef(null);

  const scrollToBottom = () => messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  useEffect(() => scrollToBottom(), [messages, isTyping]);
  useEffect(() => {
    if (isOpen && inputRef.current) setTimeout(() => inputRef.current?.focus(), 100);
  }, [isOpen]);

  const handleSend = async (rawMessage) => {
    const message = (rawMessage ?? inputValue).trim();
    if (!message) return;

    const userMessage = { id: Date.now(), role: 'user', content: message, timestamp: new Date() };
    setMessages((prev) => [...prev, userMessage]);
    setInputValue('');
    setIsTyping(true);

    try {
      const resp = await axios.post(`${API_BASE}/chat`, { message });
      const payload = resp.data || {};
      const content = payload.response || 'No evidence-backed response returned. Run Live Scan and retry.';
      setMessages((prev) => [
        ...prev,
        {
          id: Date.now() + 1,
          role: 'bot',
          content,
          timestamp: new Date(),
          sections: payload.sections || {},
          models: payload.models || {},
        }
      ]);
    } catch (e) {
      const content =
        e?.code === 'ERR_NETWORK'
          ? 'Backend is offline. Start backend on http://localhost:5006 and run Live Scan first.'
          : 'Unable to fetch an evidence-backed answer right now. Run Live Scan and retry.';
      setMessages((prev) => [...prev, { id: Date.now() + 1, role: 'bot', content, timestamp: new Date() }]);
    } finally {
      setIsTyping(false);
    }
  };

  const handleKeyDown = (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      handleSend();
    }
  };

  const handleQuickAction = (query) => {
    if (!isOpen) setIsOpen(true);
    setTimeout(() => handleSend(query), 100);
  };

  const quickActions = [
    { label: 'Verified Risk', icon: Shield, query: 'Give me verified findings with evidence references and risk score.' },
    { label: 'Signature Matches', icon: Search, query: 'Show signature matches and what evidence they mapped to.' },
    { label: 'Process + Network', icon: Activity, query: 'Correlate suspicious processes with suspicious network activity.' },
    { label: 'Collector Logs', icon: Database, query: 'Summarize recent scraper logs and explain what failed or succeeded.' }
  ];

  return (
    <div className="fixed bottom-6 right-6 z-50">
      <div
        className={`absolute bottom-20 right-0 w-[440px] rounded-2xl shadow-2xl border border-slate-200 bg-white/95 backdrop-blur flex flex-col transition-all duration-300 origin-bottom-right ${
          isOpen ? 'opacity-100 scale-100 max-h-[88vh]' : 'opacity-0 scale-95 pointer-events-none invisible'
        }`}
        style={{ height: isOpen ? 'min(700px, 88vh)' : 0 }}
      >
        <div className="flex-shrink-0 flex items-center justify-between px-4 py-3 border-b border-slate-200 bg-gradient-to-r from-white via-slate-50 to-sky-50 rounded-t-2xl">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-slate-900 to-sky-700 flex items-center justify-center shadow-lg">
              <Bot className="w-5 h-5 text-white" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-slate-900 tracking-wide">TraceMatrix AI</h3>
              <p className="text-[11px] text-slate-500">Hybrid offline + online forensic assistant</p>
            </div>
          </div>
          <button onClick={() => setIsOpen(false)} className="p-2 rounded-lg hover:bg-slate-100 transition">
            <Minimize2 className="w-5 h-5 text-slate-500" />
          </button>
        </div>

        <div className="flex-1 min-h-0 overflow-hidden flex flex-col">
          <div className="flex-1 overflow-y-auto px-4 py-3 space-y-4 bg-[radial-gradient(circle_at_top_right,_rgba(14,165,233,0.08),_transparent_48%),radial-gradient(circle_at_bottom_left,_rgba(15,23,42,0.06),_transparent_45%)]">
            {messages.map((msg) => {
              const sections = msg.sections || {};
              const verified = normalizeList(sections.verified_findings);
              const analysisPoints = normalizeList(sections.analysis_points);
              const actions = normalizeList(sections.recommended_actions);
              const notes = normalizeList(sections.verification_notes);
              const citations = normalizeList(sections.citations);
              const modelMode = String(msg.models?.mode || '').trim();
              const modelUsed = msg.models?.used || {};

              return (
                <div key={msg.id} className={`flex gap-2.5 ${msg.role === 'user' ? 'flex-row-reverse' : ''}`}>
                  <div
                    className={`flex-shrink-0 w-8 h-8 rounded-lg flex items-center justify-center ${
                      msg.role === 'user'
                        ? 'bg-sky-600'
                        : 'bg-white border border-slate-200 shadow-sm'
                    }`}
                  >
                    {msg.role === 'bot' ? <Bot className="w-4 h-4 text-slate-700" /> : <User className="w-4 h-4 text-white" />}
                  </div>

                  <div
                    className={`max-w-[88%] rounded-2xl px-4 py-3 ${
                      msg.role === 'user'
                        ? 'bg-sky-600 text-white shadow-md'
                        : 'bg-white border border-slate-200 text-slate-800 shadow-sm'
                    }`}
                  >
                    <p className="text-sm whitespace-pre-wrap leading-relaxed">{msg.content}</p>
                    <p className={`text-[10px] mt-2 ${msg.role === 'user' ? 'text-sky-100' : 'text-slate-400'}`}>
                      {formatTimestamp(msg.timestamp)}
                    </p>

                    {msg.role === 'bot' && (verified.length || analysisPoints.length || actions.length || notes.length || citations.length || modelMode) && (
                      <div className="mt-3 space-y-2.5">
                        {(modelMode || modelUsed.online || modelUsed.offline) && (
                          <div className="flex flex-wrap items-center gap-2">
                            {modelMode && (
                              <span className="inline-flex items-center gap-1 rounded-full border border-violet-200 bg-violet-50 px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wide text-violet-700">
                                <Sparkles className="w-3 h-3" />
                                {modelMode}
                              </span>
                            )}
                            {modelUsed.online && (
                              <span className="inline-flex items-center gap-1 rounded-full border border-sky-200 bg-sky-50 px-2.5 py-1 text-[10px] font-semibold text-sky-700">
                                Online model
                              </span>
                            )}
                            {modelUsed.offline && (
                              <span className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-[10px] font-semibold text-emerald-700">
                                Offline model
                              </span>
                            )}
                          </div>
                        )}

                        <SectionCard title="Verified Findings" items={verified} tone="emerald" />
                        <SectionCard title="Detailed Analysis" items={analysisPoints} tone="sky" />
                        <SectionCard title="Recommended Actions" items={actions} tone="amber" />
                        <SectionCard title="Verification Notes" items={notes} tone="violet" />
                        <SectionCard title="Evidence Citations" items={citations} tone="slate" />
                      </div>
                    )}
                  </div>
                </div>
              );
            })}

            {isTyping && (
              <div className="flex gap-2.5">
                <div className="flex-shrink-0 w-8 h-8 rounded-lg bg-white border border-slate-200 shadow-sm flex items-center justify-center">
                  <Bot className="w-4 h-4 text-slate-700" />
                </div>
                <div className="bg-white border border-slate-200 rounded-2xl px-4 py-3 flex gap-1 shadow-sm">
                  <span className="w-2 h-2 bg-slate-500 rounded-full animate-bounce" style={{ animationDelay: '0ms' }} />
                  <span className="w-2 h-2 bg-slate-500 rounded-full animate-bounce" style={{ animationDelay: '140ms' }} />
                  <span className="w-2 h-2 bg-slate-500 rounded-full animate-bounce" style={{ animationDelay: '280ms' }} />
                </div>
              </div>
            )}
            <div ref={messagesEndRef} />
          </div>

          {messages.length <= 1 && (
            <div className="flex-shrink-0 px-4 pb-2 pt-1 border-t border-slate-100 bg-white">
              <p className="text-[11px] font-semibold text-slate-500 mb-2 uppercase tracking-wide">Quick prompts</p>
              <div className="grid grid-cols-2 gap-2">
                {quickActions.map((action) => (
                  <button
                    key={action.query}
                    onClick={() => handleQuickAction(action.query)}
                    className="flex items-center gap-1.5 px-2.5 py-2 text-[11px] font-medium bg-slate-50 hover:bg-slate-100 rounded-lg border border-slate-200 text-slate-700 transition text-left"
                  >
                    <action.icon className="w-3.5 h-3.5 text-slate-600 flex-shrink-0" />
                    <span className="truncate">{action.label}</span>
                  </button>
                ))}
              </div>
            </div>
          )}

          <div className="flex-shrink-0 p-3 border-t border-slate-200 bg-white rounded-b-2xl">
            <div className="flex items-end gap-2">
              <div className="flex-1">
                <input
                  ref={inputRef}
                  type="text"
                  value={inputValue}
                  onChange={(e) => setInputValue(e.target.value)}
                  onKeyDown={handleKeyDown}
                  placeholder="Ask for verified evidence-backed analysis..."
                  className="w-full px-3 py-3 rounded-xl border border-slate-300 bg-white text-slate-800 placeholder-slate-400 focus:border-slate-800 focus:ring-2 focus:ring-slate-200 outline-none transition text-sm"
                />
              </div>
              <button
                onClick={() => handleSend()}
                disabled={!inputValue.trim() || isTyping}
                className="h-[46px] w-[46px] rounded-xl bg-slate-900 text-white disabled:opacity-40 disabled:cursor-not-allowed hover:bg-slate-800 transition shadow"
                aria-label="Send message"
              >
                <Send className="w-4 h-4 mx-auto" />
              </button>
            </div>
            <div className="mt-2 flex items-center gap-3 text-[10px] text-slate-500">
              <span className="inline-flex items-center gap-1">
                <CheckCircle2 className="w-3 h-3 text-emerald-600" />
                Evidence-grounded
              </span>
              <span className="inline-flex items-center gap-1">
                <ClipboardList className="w-3 h-3 text-sky-600" />
                Structured answer
              </span>
            </div>
          </div>
        </div>
      </div>

      <button
        onClick={() => setIsOpen(!isOpen)}
        className="w-14 h-14 rounded-2xl bg-gradient-to-br from-slate-900 to-sky-700 flex items-center justify-center shadow-xl shadow-slate-800/30 hover:scale-105 transition-all"
      >
        {isOpen ? <X className="w-6 h-6 text-white" /> : <MessageCircle className="w-6 h-6 text-white" />}
      </button>
    </div>
  );
}
