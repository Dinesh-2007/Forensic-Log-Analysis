import React from 'react';

/**
 * Test Component - Demonstrates Cybersecurity-Themed Tailwind Setup
 * 
 * This component showcases all custom colors and utilities defined in the Tailwind config.
 * Use this as a reference for building your UI components.
 */
export default function TailwindThemeTest() {
  return (
    <div className="min-h-screen bg-slate-950 p-8 space-y-8">
      
      {/* Header */}
      <div className="glass-card p-6 text-center">
        <h1 className="text-4xl font-bold neon-text-cyan mb-2">
          🔒 TraceMatrix Cybersecurity Theme
        </h1>
        <p className="text-slate-400">Tailwind CSS Setup Verification</p>
      </div>

      {/* Color Palette */}
      <div className="glass-panel p-6">
        <h2 className="text-2xl font-bold text-neon-cyan mb-4">Color Palette</h2>
        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-4">
          
          <div className="text-center">
            <div className="w-full h-24 bg-cyber-card rounded-lg border border-neon-cyan/20 shadow-neon-cyan"></div>
            <p className="text-sm mt-2 text-slate-400">cyber-card</p>
          </div>

          <div className="text-center">
            <div className="w-full h-24 bg-neon-cyan rounded-lg shadow-neon-cyan"></div>
            <p className="text-sm mt-2 text-neon-cyan">neon-cyan</p>
          </div>

          <div className="text-center">
            <div className="w-full h-24 bg-neon-pink rounded-lg shadow-neon-pink"></div>
            <p className="text-sm mt-2 text-neon-pink">neon-pink</p>
          </div>

          <div className="text-center">
            <div className="w-full h-24 bg-neon-purple rounded-lg shadow-neon-purple"></div>
            <p className="text-sm mt-2 text-neon-purple">neon-purple</p>
          </div>

          <div className="text-center">
            <div className="w-full h-24 bg-neon-green rounded-lg shadow-neon-green"></div>
            <p className="text-sm mt-2 text-neon-green">neon-green</p>
          </div>
        </div>
      </div>

      {/* Neon Text Effects */}
      <div className="glass-panel p-6">
        <h2 className="text-2xl font-bold text-neon-cyan mb-4">Neon Text Effects</h2>
        <div className="space-y-3">
          <p className="neon-text-cyan text-xl">Cyan Glowing Text</p>
          <p className="neon-text-purple text-xl">Purple Glowing Text</p>
          <p className="neon-text-pink text-xl">Pink Glowing Text</p>
          <p className="neon-text-green text-xl">Green Glowing Text</p>
          <p className="neon-text-red text-xl">Red Glowing Text</p>
          <p className="gradient-text text-2xl font-bold">Rainbow Gradient Text</p>
        </div>
      </div>

      {/* Buttons */}
      <div className="glass-panel p-6">
        <h2 className="text-2xl font-bold text-neon-cyan mb-4">Neon Buttons</h2>
        <div className="flex flex-wrap gap-4">
          <button className="btn-neon-cyan">Cyan Button</button>
          <button className="btn-neon-purple">Purple Button</button>
          <button className="btn-neon-pink">Pink Button</button>
        </div>
      </div>

      {/* Cards with Different Effects */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        
        <div className="glass-card p-6 hover-scale">
          <h3 className="text-xl font-bold text-neon-cyan mb-2">Glass Card</h3>
          <p className="text-slate-400">Glassmorphism effect with blur</p>
        </div>

        <div className="neon-surface p-6 hover-scale">
          <h3 className="text-xl font-bold text-neon-purple mb-2">Neon Surface</h3>
          <p className="text-slate-400">Purple-accented surface</p>
        </div>

        <div className="card-neon-hover p-6 border border-slate-700 rounded-lg">
          <h3 className="text-xl font-bold text-neon-green mb-2">Hover Card</h3>
          <p className="text-slate-400">Hover for glow effect</p>
        </div>
      </div>

      {/* Status Indicators */}
      <div className="glass-panel p-6">
        <h2 className="text-2xl font-bold text-neon-cyan mb-4">Status Indicators</h2>
        <div className="space-y-3">
          <div className="flex items-center gap-3">
            <span className="status-dot status-online"></span>
            <span className="text-slate-300">System Online</span>
          </div>
          <div className="flex items-center gap-3">
            <span className="status-dot status-offline"></span>
            <span className="text-slate-300">Service Offline</span>
          </div>
          <div className="flex items-center gap-3">
            <span className="status-dot status-warning"></span>
            <span className="text-slate-300">Warning Alert</span>
          </div>
          <div className="flex items-center gap-3">
            <span className="status-dot status-critical"></span>
            <span className="text-slate-300">Critical Alert (Pulsing)</span>
          </div>
        </div>
      </div>

      {/* Borders */}
      <div className="glass-panel p-6">
        <h2 className="text-2xl font-bold text-neon-cyan mb-4">Neon Borders</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="neon-border-cyan p-4 rounded-lg">
            <p className="text-slate-300">Cyan Glowing Border</p>
          </div>
          <div className="neon-border-purple p-4 rounded-lg">
            <p className="text-slate-300">Purple Glowing Border</p>
          </div>
          <div className="neon-border-pink p-4 rounded-lg">
            <p className="text-slate-300">Pink Glowing Border</p>
          </div>
          <div className="neon-border-green p-4 rounded-lg">
            <p className="text-slate-300">Green Glowing Border</p>
          </div>
        </div>
      </div>

      {/* Animations */}
      <div className="glass-panel p-6">
        <h2 className="text-2xl font-bold text-neon-cyan mb-4">Animations</h2>
        <div className="flex flex-wrap gap-8 items-center">
          <div className="text-center">
            <div className="w-20 h-20 bg-neon-cyan rounded-full animate-glow"></div>
            <p className="text-sm mt-2 text-slate-400">Glow Animation</p>
          </div>
          <div className="text-center">
            <div className="w-20 h-20 bg-neon-purple rounded-full animate-float"></div>
            <p className="text-sm mt-2 text-slate-400">Float Animation</p>
          </div>
          <div className="text-center">
            <div className="w-20 h-20 bg-neon-pink rounded-full pulse-dot"></div>
            <p className="text-sm mt-2 text-slate-400">Pulse Dot</p>
          </div>
          <div className="text-center scanline w-32 h-32 border-2 border-neon-cyan rounded-lg"></div>
          <p className="text-sm mt-2 text-slate-400">Scan Line</p>
        </div>
      </div>

      {/* Gradient Border Card */}
      <div className="gradient-border-card p-6">
        <h3 className="text-xl font-bold text-neon-cyan mb-2">Gradient Border Card</h3>
        <p className="text-slate-400">Hover to see the animated rainbow border</p>
      </div>

      {/* Progress Bar */}
      <div className="glass-panel p-6">
        <h2 className="text-2xl font-bold text-neon-cyan mb-4">Progress Bar with Glow</h2>
        <div className="space-y-4">
          <div>
            <div className="flex justify-between text-sm text-slate-400 mb-2">
              <span>System Scan</span>
              <span>75%</span>
            </div>
            <div className="w-full bg-slate-800 rounded-full h-2">
              <div className="progress-glow" style={{ width: '75%' }}></div>
            </div>
          </div>
        </div>
      </div>

      {/* Data Table */}
      <div className="glass-panel p-6">
        <h2 className="text-2xl font-bold text-neon-cyan mb-4">Data Table</h2>
        <table className="data-table">
          <thead>
            <tr>
              <th>Event ID</th>
              <th>Type</th>
              <th>Severity</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>EVT-001</td>
              <td>Login Attempt</td>
              <td className="text-neon-green">Low</td>
              <td><span className="status-dot status-online inline-block"></span></td>
            </tr>
            <tr>
              <td>EVT-002</td>
              <td>File Access</td>
              <td className="text-yellow-500">Medium</td>
              <td><span className="status-dot status-warning inline-block"></span></td>
            </tr>
            <tr>
              <td>EVT-003</td>
              <td>Unauthorized Access</td>
              <td className="text-red-500">Critical</td>
              <td><span className="status-dot status-critical inline-block"></span></td>
            </tr>
          </tbody>
        </table>
      </div>

      {/* Tooltips */}
      <div className="glass-panel p-6">
        <h2 className="text-2xl font-bold text-neon-cyan mb-4">Tooltips</h2>
        <div className="flex gap-4">
          <span className="tooltip" data-tooltip="Standard tooltip">
            Hover me (Standard)
          </span>
          <span className="tooltip tooltip-neon" data-tooltip="Neon-themed tooltip">
            Hover me (Neon)
          </span>
        </div>
      </div>

      {/* Tabs */}
      <div className="glass-panel p-6">
        <h2 className="text-2xl font-bold text-neon-cyan mb-4">Tabs</h2>
        <div className="flex gap-6 border-b border-slate-700">
          <button className="tab-active pb-2">Active Tab</button>
          <button className="tab-inactive pb-2">Inactive Tab</button>
          <button className="tab-inactive pb-2">Another Tab</button>
        </div>
      </div>

      {/* Footer */}
      <div className="text-center text-slate-400 text-sm">
        <p>✅ All Tailwind customizations are working correctly!</p>
        <p className="mt-2">Color palette, animations, components, and utilities verified.</p>
      </div>
    </div>
  );
}
