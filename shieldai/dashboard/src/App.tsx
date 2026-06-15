import { useState, useEffect } from 'react';
import { 
  Shield, 
  ShieldAlert, 
  ShieldCheck, 
  AlertTriangle, 
  Mail, 
  Settings, 
  Activity, 
  User, 
  Search, 
  Filter, 
  Check, 
  X, 
  RefreshCw, 
  Sliders, 
  Cpu, 
  Database, 
  ChevronRight,
  Info
} from 'lucide-react';

const API_BASE = 'http://localhost:8000';

interface DetectionEvent {
  id: string;
  channel: string;
  external_msg_id: string;
  recipient_email: string;
  recipient_dept: string;
  sender_email: string;
  sender_name: string;
  sender_domain: string;
  subject_hash: string;
  risk_score: number;
  verdict: string;
  attack_type: string | null;
  recommended_action: string;
  confidence: number;
  signals: string[];
  layer_scores: {
    linguistic: number;
    behavioral: number;
    infrastructure: number;
    context: number;
  };
  tier_response: number;
  analysis_ms: number;
  action_taken: string | null;
  action_taken_at: string | null;
  created_at: string;
}

interface Analytics {
  metrics: {
    total_scanned: number;
    threats_blocked: number;
    suspicious_alerts: number;
    fp_rate: number;
  };
  attack_volume: Array<{ name: string; threats: number }>;
  verdict_breakdown: Array<{ name: string; value: number }>;
  top_targets: Array<{ email: string; count: number }>;
}

interface Integration {
  id: string;
  channel: string;
  status: string;
  config: any;
}

export default function App() {
  const [activeTab, setActiveTab] = useState<'dashboard' | 'threats' | 'integrations' | 'settings'>('dashboard');
  const [events, setEvents] = useState<DetectionEvent[]>([]);
  const [analytics, setAnalytics] = useState<Analytics | null>(null);
  const [integrations, setIntegrations] = useState<Integration[]>([]);
  const [selectedEvent, setSelectedEvent] = useState<DetectionEvent | null>(null);
  
  // Filtering States
  const [searchQuery, setSearchQuery] = useState('');
  const [filterVerdict, setFilterVerdict] = useState('ALL');
  const [filterChannel, setFilterChannel] = useState('ALL');

  // Status/Alerts
  const [apiOnline, setApiOnline] = useState(true);
  const [alertNotification, setAlertNotification] = useState<string | null>(null);

  // Initial Load & Refresh
  const fetchData = async () => {
    try {
      // 1. Fetch Events
      const evRes = await fetch(`${API_BASE}/v1/events`);
      if (evRes.ok) {
        const evData = await evRes.json();
        setEvents(evData);
      }
      
      // 2. Fetch Analytics
      const anRes = await fetch(`${API_BASE}/v1/analytics`);
      if (anRes.ok) {
        const anData = await anRes.json();
        setAnalytics(anData);
      }

      // 3. Fetch Integrations
      const intRes = await fetch(`${API_BASE}/v1/integrations`);
      if (intRes.ok) {
        const intData = await intRes.json();
        setIntegrations(intData);
      }
      
      setApiOnline(true);
    } catch (err) {
      console.warn("Backend API offline. Running in static offline mode.");
      setApiOnline(false);
    }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 8000);
    return () => clearInterval(interval);
  }, []);



  // Handle Event Action (Release / Block / Whitelist)
  const handleEventAction = async (eventId: string, action: string) => {
    if (!apiOnline) return;
    try {
      const res = await fetch(`${API_BASE}/v1/events/${eventId}/action`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action, user_id: null })
      });
      if (res.ok) {
        setAlertNotification(`Action recorded: Event ${action.toLowerCase()} successfully.`);
        setTimeout(() => setAlertNotification(null), 3000);
        
        // Refresh detail if active
        if (selectedEvent && selectedEvent.id === eventId) {
          setSelectedEvent({ ...selectedEvent, action_taken: action });
        }
        fetchData();
      }
    } catch (err) {
      console.error("Error executing action", err);
    }
  };

  // Toggle channel integration status
  const handleIntegrationToggle = async (channel: string, currentStatus: string) => {
    if (!apiOnline) return;
    const nextActive = currentStatus !== 'active';
    try {
      const res = await fetch(`${API_BASE}/v1/integrations/toggle`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ channel, active: nextActive })
      });
      if (res.ok) {
        fetchData();
      }
    } catch (err) {
      console.error("Error toggling integration", err);
    }
  };



  // Filtered Events
  const filteredEvents = events.filter(e => {
    const matchesSearch = 
      e.sender_name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      e.sender_email.toLowerCase().includes(searchQuery.toLowerCase()) ||
      e.recipient_email.toLowerCase().includes(searchQuery.toLowerCase());
      
    const matchesVerdict = filterVerdict === 'ALL' || e.verdict === filterVerdict;
    const matchesChannel = filterChannel === 'ALL' || e.channel === filterChannel;
    
    return matchesSearch && matchesVerdict && matchesChannel;
  });

  return (
    <div style={{ display: 'flex', minHeight: '100vh', background: 'transparent' }}>
      
      {/* ── SIDEBAR NAVIGATION ── */}
      <aside style={{ 
        width: '280px', 
        borderRight: '1px solid var(--border-color)', 
        padding: '24px', 
        display: 'flex', 
        flexDirection: 'column', 
        background: 'rgba(5, 8, 20, 0.6)',
        backdropFilter: 'blur(10px)'
      }}>
        {/* Brand Logo */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px', marginBottom: '40px' }}>
          <div style={{ 
            background: 'linear-gradient(135deg, var(--color-primary), var(--color-secondary))',
            padding: '8px', 
            borderRadius: '10px', 
            boxShadow: 'var(--shadow-glow)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center'
          }}>
            <Shield size={24} color="#fff" />
          </div>
          <div>
            <h1 style={{ fontSize: '20px', fontWeight: 800, letterSpacing: '0.5px' }}>
              Shield<span style={{ color: 'var(--color-secondary)' }}>AI</span>
            </h1>
            <p style={{ fontSize: '11px', color: 'var(--text-muted)' }}>COMMUNICATION SHIELD</p>
          </div>
        </div>

        {/* Menu Items */}
        <nav style={{ display: 'flex', flexDirection: 'column', gap: '8px', flexGrow: 1 }}>
          <button 
            onClick={() => setActiveTab('dashboard')}
            className={`glass-panel`}
            style={{
              display: 'flex', alignItems: 'center', gap: '12px', width: '100%', padding: '12px 16px',
              border: activeTab === 'dashboard' ? '1px solid var(--border-color-glow)' : '1px solid transparent',
              background: activeTab === 'dashboard' ? 'var(--bg-surface-hover)' : 'transparent',
              color: activeTab === 'dashboard' ? 'var(--text-primary)' : 'var(--text-secondary)',
              textAlign: 'left', cursor: 'pointer', borderRadius: '12px'
            }}
          >
            <Activity size={18} />
            <span style={{ fontWeight: 500 }}>SecOps Overview</span>
          </button>
          
          <button 
            onClick={() => setActiveTab('threats')}
            className={`glass-panel`}
            style={{
              display: 'flex', alignItems: 'center', gap: '12px', width: '100%', padding: '12px 16px',
              border: activeTab === 'threats' ? '1px solid var(--border-color-glow)' : '1px solid transparent',
              background: activeTab === 'threats' ? 'var(--bg-surface-hover)' : 'transparent',
              color: activeTab === 'threats' ? 'var(--text-primary)' : 'var(--text-secondary)',
              textAlign: 'left', cursor: 'pointer', borderRadius: '12px'
            }}
          >
            <ShieldAlert size={18} />
            <span style={{ fontWeight: 500 }}>Live Threat Feed</span>
            {events.filter(e => e.verdict !== 'CLEAN').length > 0 && (
              <span style={{ 
                marginLeft: 'auto', background: 'var(--color-high-risk)', color: '#fff', 
                fontSize: '10px', padding: '2px 6px', borderRadius: '10px', fontWeight: 'bold'
              }}>
                {events.filter(e => e.verdict !== 'CLEAN' && !e.action_taken).length}
              </span>
            )}
          </button>
          
          <button 
            onClick={() => setActiveTab('integrations')}
            className={`glass-panel`}
            style={{
              display: 'flex', alignItems: 'center', gap: '12px', width: '100%', padding: '12px 16px',
              border: activeTab === 'integrations' ? '1px solid var(--border-color-glow)' : '1px solid transparent',
              background: activeTab === 'integrations' ? 'var(--bg-surface-hover)' : 'transparent',
              color: activeTab === 'integrations' ? 'var(--text-primary)' : 'var(--text-secondary)',
              textAlign: 'left', cursor: 'pointer', borderRadius: '12px'
            }}
          >
            <Database size={18} />
            <span style={{ fontWeight: 500 }}>Integrations</span>
          </button>
          
          <button 
            onClick={() => setActiveTab('settings')}
            className={`glass-panel`}
            style={{
              display: 'flex', alignItems: 'center', gap: '12px', width: '100%', padding: '12px 16px',
              border: activeTab === 'settings' ? '1px solid var(--border-color-glow)' : '1px solid transparent',
              background: activeTab === 'settings' ? 'var(--bg-surface-hover)' : 'transparent',
              color: activeTab === 'settings' ? 'var(--text-primary)' : 'var(--text-secondary)',
              textAlign: 'left', cursor: 'pointer', borderRadius: '12px'
            }}
          >
            <Settings size={18} />
            <span style={{ fontWeight: 500 }}>Settings & Logs</span>
          </button>
        </nav>

        {/* User Card */}
        <div style={{ 
          marginTop: 'auto', display: 'flex', alignItems: 'center', gap: '12px', 
          padding: '12px', borderTop: '1px solid var(--border-color)' 
        }}>
          <div style={{ 
            background: 'var(--bg-surface)', padding: '8px', borderRadius: '50%',
            border: '1px solid var(--border-color)'
          }}>
            <User size={16} color="var(--text-secondary)" />
          </div>
          <div>
            <p style={{ fontSize: '13px', fontWeight: 600 }}>Jane Doe</p>
            <p style={{ fontSize: '11px', color: 'var(--text-muted)' }}>SecOps Analyst</p>
          </div>
        </div>
      </aside>

      {/* ── MAIN CONTENT AREA ── */}
      <main style={{ flexGrow: 1, display: 'flex', flexDirection: 'column', minWidth: 0 }}>
        
        {/* Top Header Bar */}
        <header style={{ 
          padding: '20px 40px', borderBottom: '1px solid var(--border-color)', 
          display: 'flex', justifyContent: 'space-between', alignItems: 'center',
          background: 'rgba(6, 9, 19, 0.4)', backdropFilter: 'blur(8px)'
        }}>
          <div>
            <h2 style={{ fontSize: '18px', fontWeight: 600 }}>
              {activeTab === 'dashboard' && 'Security Operations Overview'}
              {activeTab === 'threats' && 'Live Threat Event Feed'}
              {activeTab === 'integrations' && 'Integration Status Hub'}
              {activeTab === 'settings' && 'System Configurations & Audit Logs'}
            </h2>
            <p style={{ fontSize: '13px', color: 'var(--text-secondary)', marginTop: '2px' }}>
              {activeTab === 'dashboard' && 'Real-time corporate mailbox security monitoring'}
              {activeTab === 'threats' && 'Inspect individual inbound triggers and apply actions'}
              {activeTab === 'integrations' && 'Manage connections to Microsoft 365 and Google Workspace'}
              {activeTab === 'settings' && 'Configure security threshold guidelines and read audits'}
            </p>
          </div>
          
          <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
            {/* Status indicators */}
            <div style={{ 
              display: 'flex', alignItems: 'center', gap: '6px', 
              fontSize: '13px', background: 'rgba(16, 185, 129, 0.1)', 
              color: 'var(--color-clean)', border: '1px solid rgba(16, 185, 129, 0.3)',
              padding: '6px 12px', borderRadius: '20px'
            }}>
              <span style={{ width: '8px', height: '8px', borderRadius: '50%', background: 'var(--color-clean)' }} />
              Monitoring active
            </div>
            
            <button onClick={fetchData} className="glass-btn-secondary" style={{ padding: '8px 12px', borderRadius: '8px' }}>
              <RefreshCw size={14} />
            </button>
          </div>
        </header>

        {/* Floating Notification Alerts */}
        {alertNotification && (
          <div style={{
            position: 'absolute', top: '80px', right: '40px', zIndex: 100,
            background: 'var(--bg-card)', borderLeft: '4px solid var(--color-primary)',
            padding: '16px 24px', borderRadius: '8px', boxShadow: 'var(--shadow-glow)',
            animation: 'pulse-border 2s infinite', display: 'flex', alignItems: 'center', gap: '12px'
          }}>
            <ShieldAlert size={20} color="var(--color-primary)" />
            <p style={{ fontSize: '14px', fontWeight: 600 }}>{alertNotification}</p>
          </div>
        )}

        {/* Connection Offline Indicator */}
        {!apiOnline && (
          <div style={{
            background: 'rgba(239, 68, 68, 0.12)', borderBottom: '1px solid rgba(239, 68, 68, 0.3)',
            padding: '12px 40px', display: 'flex', alignItems: 'center', gap: '12px', color: '#f87171',
            fontSize: '13px'
          }}>
            <Info size={16} />
            <span>
              <strong>Local API Offline:</strong> Start the FastAPI server using <code>.\venv\Scripts\uvicorn api.main:app --reload</code> inside <code>shieldai</code> directory to sync live simulations. Showing static fallback.
            </span>
          </div>
        )}

        {/* ── TAB DETAILS ── */}
        <div style={{ padding: '40px', flexGrow: 1, overflowY: 'auto' }}>
          
          {/* ================================================= */}
          {/* TAB 1: OVERVIEW DASHBOARD                         */}
          {/* ================================================= */}
          {activeTab === 'dashboard' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '32px' }}>
              
              {/* Metrics Grid */}
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '24px' }}>
                
                {/* Metric 1 */}
                <div className="glass-panel" style={{ padding: '24px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ color: 'var(--text-secondary)', fontSize: '13px', fontWeight: 500 }}>Emails Scanned</span>
                    <Mail size={18} color="var(--color-secondary)" />
                  </div>
                  <h3 style={{ fontSize: '28px', fontWeight: 800, marginTop: '12px' }}>
                    {analytics?.metrics.total_scanned ?? (events.length || 0)}
                  </h3>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '12px', color: 'var(--color-clean)', marginTop: '8px' }}>
                    <span style={{ fontWeight: 'bold' }}>+12%</span> vs last week
                  </div>
                </div>

                {/* Metric 2 */}
                <div className="glass-panel" style={{ padding: '24px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ color: 'var(--text-secondary)', fontSize: '13px', fontWeight: 500 }}>Threats Quarantined</span>
                    <ShieldAlert size={18} color="var(--color-high-risk)" />
                  </div>
                  <h3 style={{ fontSize: '28px', fontWeight: 800, marginTop: '12px', color: 'var(--color-high-risk)' }}>
                    {analytics?.metrics.threats_blocked ?? events.filter(e => e.verdict === 'HIGH_RISK').length}
                  </h3>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '12px', color: 'var(--color-high-risk)', marginTop: '8px' }}>
                    <span style={{ fontWeight: 'bold' }}>Tier 3</span> block policy active
                  </div>
                </div>

                {/* Metric 3 */}
                <div className="glass-panel" style={{ padding: '24px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ color: 'var(--text-secondary)', fontSize: '13px', fontWeight: 500 }}>Suspicious Banners Injected</span>
                    <AlertTriangle size={18} color="var(--color-suspicious)" />
                  </div>
                  <h3 style={{ fontSize: '28px', fontWeight: 800, marginTop: '12px', color: 'var(--color-suspicious)' }}>
                    {analytics?.metrics.suspicious_alerts ?? events.filter(e => e.verdict === 'SUSPICIOUS').length}
                  </h3>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '12px', color: 'var(--color-suspicious)', marginTop: '8px' }}>
                    <span style={{ fontWeight: 'bold' }}>Tier 2</span> employee warnings
                  </div>
                </div>

                {/* Metric 4 */}
                <div className="glass-panel" style={{ padding: '24px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ color: 'var(--text-secondary)', fontSize: '13px', fontWeight: 500 }}>False Positive Rate</span>
                    <ShieldCheck size={18} color="var(--color-clean)" />
                  </div>
                  <h3 style={{ fontSize: '28px', fontWeight: 800, marginTop: '12px', color: 'var(--color-clean)' }}>
                    {analytics?.metrics.fp_rate ? `${analytics.metrics.fp_rate}%` : '0.24%'}
                  </h3>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '12px', color: 'var(--color-clean)', marginTop: '8px' }}>
                    <span style={{ fontWeight: 'bold' }}>Target</span> &lt; 0.50%
                  </div>
                </div>

              </div>

              {/* Main row: Split Chart and Feed */}
              <div style={{ display: 'grid', gridTemplateColumns: '1fr', gap: '32px' }}>
                
                {/* SVG Graph Panel */}
                <div className="glass-panel" style={{ padding: '28px', display: 'flex', flexDirection: 'column' }}>
                  <h4 style={{ fontSize: '15px', fontWeight: 600, marginBottom: '20px' }}>7-Day Threat Impersonation Volume</h4>
                  
                  <div style={{ height: '240px', width: '100%', position: 'relative', display: 'flex', alignItems: 'flex-end', justifyContent: 'space-between', padding: '10px 20px 20px 20px' }}>
                    {/* Graph background lines */}
                    <div style={{ position: 'absolute', inset: 0, display: 'flex', flexDirection: 'column', justifyContent: 'space-between', pointerEvents: 'none' }}>
                      <div style={{ borderBottom: '1px solid rgba(255,255,255,0.04)', height: '0', width: '100%' }} />
                      <div style={{ borderBottom: '1px solid rgba(255,255,255,0.04)', height: '0', width: '100%' }} />
                      <div style={{ borderBottom: '1px solid rgba(255,255,255,0.04)', height: '0', width: '100%' }} />
                      <div style={{ borderBottom: '1px solid rgba(255,255,255,0.04)', height: '0', width: '100%' }} />
                    </div>

                    {/* Chart Bars */}
                    {(analytics?.attack_volume || [
                      { name: 'Jun 01', threats: 1 },
                      { name: 'Jun 02', threats: 3 },
                      { name: 'Jun 03', threats: 0 },
                      { name: 'Jun 04', threats: 2 },
                      { name: 'Jun 05', threats: 4 },
                      { name: 'Jun 06', threats: 2 },
                      { name: 'Jun 07', threats: 1 },
                    ]).map((day, idx) => {
                      const maxVal = Math.max(...(analytics?.attack_volume.map(d => d.threats) || [4]));
                      const pct = maxVal > 0 ? (day.threats / maxVal) * 80 : 10;
                      return (
                        <div key={idx} style={{ 
                          display: 'flex', flexDirection: 'column', alignItems: 'center', 
                          flexGrow: 1, height: '100%', justifyContent: 'flex-end', zIndex: 5 
                        }}>
                          {/* Floating Count */}
                          <span style={{ fontSize: '11px', color: 'var(--text-secondary)', marginBottom: '8px', fontWeight: 'bold' }}>
                            {day.threats}
                          </span>
                          
                          {/* Column Bar */}
                          <div style={{ 
                            height: `${pct}%`, width: '32px', 
                            background: 'linear-gradient(to top, rgba(99, 102, 241, 0.2), rgba(99, 102, 241, 0.85))',
                            borderRadius: '6px 6px 0 0', border: '1px solid rgba(99, 102, 241, 0.3)',
                            transition: 'all 0.4s ease', cursor: 'pointer',
                            boxShadow: '0 0 10px rgba(99,102,241,0.1)'
                          }} 
                          className="chart-bar"
                          title={`${day.threats} threats`}
                          />
                          
                          {/* Label */}
                          <span style={{ fontSize: '11px', color: 'var(--text-muted)', marginTop: '12px' }}>
                            {day.name}
                          </span>
                        </div>
                      );
                    })}
                  </div>
                </div>

              </div>

              {/* Bottom Row: Recent threat alerts */}
              <div className="glass-panel" style={{ padding: '28px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '20px' }}>
                  <h4 style={{ fontSize: '15px', fontWeight: 600 }}>Recent Detection Logs</h4>
                  <button onClick={() => setActiveTab('threats')} className="glass-btn-secondary" style={{ padding: '6px 12px', fontSize: '12px' }}>
                    View All Live Logs
                  </button>
                </div>
                
                <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                  {events.slice(0, 5).map(event => (
                    <div 
                      key={event.id}
                      onClick={() => {
                        setSelectedEvent(event);
                        setActiveTab('threats');
                      }}
                      className="glass-panel"
                      style={{ 
                        padding: '16px', display: 'grid', gridTemplateColumns: 'auto 1.5fr 1fr 1fr auto', 
                        alignItems: 'center', gap: '20px', cursor: 'pointer', background: 'rgba(255,255,255,0.01)'
                      }}
                    >
                      {/* Risk Badge */}
                      <span className={`glow-badge-${event.verdict.toLowerCase().replace('_', '-')}`} style={{ 
                        fontSize: '11px', padding: '6px 12px', borderRadius: '20px', 
                        fontWeight: 'bold', minWidth: '85px', textAlign: 'center'
                      }}>
                        Score {event.risk_score}
                      </span>
                      
                      {/* Sender details */}
                      <div>
                        <p style={{ fontSize: '13px', fontWeight: 600 }}>{event.sender_name || 'Unknown Sender'}</p>
                        <p style={{ fontSize: '11px', color: 'var(--text-muted)', wordBreak: 'break-all' }}>{event.sender_email}</p>
                      </div>

                      {/* Recipient details */}
                      <div>
                        <p style={{ fontSize: '11px', color: 'var(--text-muted)' }}>RECIPIENT</p>
                        <p style={{ fontSize: '13px', fontWeight: 500 }}>{event.recipient_email}</p>
                      </div>
                      
                      {/* Detection signals counts */}
                      <div>
                        <p style={{ fontSize: '11px', color: 'var(--text-muted)' }}>THREAT SIGNALS</p>
                        <p style={{ fontSize: '13px', color: 'var(--text-secondary)', fontWeight: 500 }}>
                          {event.signals.length} flags triggered
                        </p>
                      </div>

                      {/* Action status */}
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                        {event.action_taken ? (
                          <span style={{ 
                            fontSize: '11px', background: 'rgba(255,255,255,0.05)', color: 'var(--text-secondary)', 
                            padding: '4px 10px', borderRadius: '4px', border: '1px solid rgba(255,255,255,0.1)'
                          }}>
                            {event.action_taken}
                          </span>
                        ) : (
                          <span style={{ 
                            fontSize: '11px', background: 'rgba(239, 68, 68, 0.1)', color: '#f87171', 
                            padding: '4px 10px', borderRadius: '4px', border: '1px solid rgba(239, 68, 68, 0.2)'
                          }}>
                            {event.recommended_action}
                          </span>
                        )}
                        <ChevronRight size={14} color="var(--text-muted)" />
                      </div>
                    </div>
                  ))}
                  {events.length === 0 && (
                    <div style={{ padding: '40px', textAlign: 'center', color: 'var(--text-muted)' }}>
                      No scan events in database.
                    </div>
                  )}
                </div>
              </div>

            </div>
          )}

          {/* ================================================= */}
          {/* TAB 2: LIVE THREAT FEED                           */}
          {/* ================================================= */}
          {activeTab === 'threats' && (
            <div style={{ display: 'grid', gridTemplateColumns: selectedEvent ? '1fr 1fr' : '1fr', gap: '32px' }}>
              
              {/* Event List Column */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
                
                {/* Filters Row */}
                <div className="glass-panel" style={{ padding: '20px', display: 'flex', gap: '16px', alignItems: 'center', flexWrap: 'wrap' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '10px', background: 'rgba(0,0,0,0.2)', border: '1px solid var(--border-color)', borderRadius: '8px', padding: '4px 12px', flexGrow: 1 }}>
                    <Search size={16} color="var(--text-muted)" />
                    <input 
                      type="text" 
                      placeholder="Search sender, recipient..." 
                      value={searchQuery}
                      onChange={e => setSearchQuery(e.target.value)}
                      style={{ background: 'transparent', border: 'none', color: 'var(--text-primary)', outline: 'none', width: '100%', fontSize: '13px', padding: '6px 0' }}
                    />
                  </div>

                  {/* Filter Verdict */}
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <Filter size={14} color="var(--text-muted)" />
                    <select 
                      value={filterVerdict} 
                      onChange={e => setFilterVerdict(e.target.value)}
                      className="glass-input"
                      style={{ fontSize: '13px', padding: '6px 12px' }}
                    >
                      <option value="ALL">All Verdicts</option>
                      <option value="CLEAN">Clean</option>
                      <option value="SUSPICIOUS">Suspicious</option>
                      <option value="HIGH_RISK">High Risk</option>
                    </select>
                  </div>

                  {/* Filter Channel */}
                  <select 
                    value={filterChannel} 
                    onChange={e => setFilterChannel(e.target.value)}
                    className="glass-input"
                    style={{ fontSize: '13px', padding: '6px 12px' }}
                  >
                    <option value="ALL">All Channels</option>
                    <option value="m365">Microsoft 365</option>
                    <option value="google">Google Workspace</option>
                  </select>
                </div>

                {/* Event Cards */}
                <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                  {filteredEvents.map(event => (
                    <div 
                      key={event.id}
                      onClick={() => setSelectedEvent(event)}
                      className="glass-panel"
                      style={{ 
                        padding: '16px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', 
                        cursor: 'pointer', border: selectedEvent?.id === event.id ? '1px solid var(--border-color-glow)' : '1px solid var(--border-color)',
                        background: selectedEvent?.id === event.id ? 'var(--bg-surface-hover)' : 'rgba(13, 20, 38, 0.25)'
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: '16px' }}>
                        {/* Status Badge */}
                        <span className={`glow-badge-${event.verdict.toLowerCase().replace('_', '-')}`} style={{ 
                          fontSize: '11px', padding: '6px 10px', borderRadius: '10px', 
                          fontWeight: 'bold', width: '85px', textAlign: 'center', display: 'inline-block'
                        }}>
                          Score {event.risk_score}
                        </span>

                        <div>
                          <h5 style={{ fontSize: '14px', fontWeight: 600 }}>{event.sender_name || 'External'}</h5>
                          <p style={{ fontSize: '11px', color: 'var(--text-muted)', marginTop: '2px' }}>
                            {event.sender_email} &rarr; {event.recipient_email}
                          </p>
                        </div>
                      </div>

                      <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                        <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                          {new Date(event.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                        </span>
                        {event.action_taken ? (
                          <span style={{ fontSize: '10px', background: 'rgba(255,255,255,0.05)', color: 'var(--text-muted)', padding: '2px 6px', borderRadius: '4px' }}>
                            {event.action_taken}
                          </span>
                        ) : (
                          <span style={{ fontSize: '10px', background: event.verdict === 'HIGH_RISK' ? 'rgba(239,68,68,0.1)' : 'rgba(245,158,11,0.1)', color: event.verdict === 'HIGH_RISK' ? '#f87171' : '#fbbf24', padding: '2px 6px', borderRadius: '4px' }}>
                            Pending
                          </span>
                        )}
                        <ChevronRight size={14} color="var(--text-muted)" />
                      </div>
                    </div>
                  ))}

                  {filteredEvents.length === 0 && (
                    <div style={{ padding: '60px', textAlign: 'center', color: 'var(--text-muted)', border: '1px dashed var(--border-color)', borderRadius: '12px' }}>
                      No events found matching filters.
                    </div>
                  )}
                </div>
              </div>

              {/* Event Details Panel Column */}
              {selectedEvent && (
                <div className="glass-panel" style={{ padding: '28px', display: 'flex', flexDirection: 'column', gap: '24px', alignSelf: 'flex-start', position: 'sticky', top: '20px' }}>
                  
                  {/* Close Header */}
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <div>
                      <span className={`glow-badge-${selectedEvent.verdict.toLowerCase().replace('_', '-')}`} style={{ 
                        fontSize: '11px', padding: '6px 12px', borderRadius: '20px', fontWeight: 'bold'
                      }}>
                        {selectedEvent.verdict}
                      </span>
                      <span style={{ fontSize: '12px', color: 'var(--text-muted)', marginLeft: '12px' }}>
                        ID: {selectedEvent.external_msg_id}
                      </span>
                    </div>
                    
                    <button onClick={() => setSelectedEvent(null)} className="glass-btn-secondary" style={{ padding: '6px' }}>
                      <X size={16} />
                    </button>
                  </div>

                  {/* Mail metadata card */}
                  <div style={{ background: 'rgba(0,0,0,0.15)', borderRadius: '12px', padding: '16px', border: '1px solid var(--border-color)', display: 'flex', flexDirection: 'column', gap: '10px' }}>
                    <div style={{ display: 'flex', fontSize: '13px' }}>
                      <span style={{ width: '80px', color: 'var(--text-muted)' }}>From:</span>
                      <strong>{selectedEvent.sender_name}</strong> 
                      <span style={{ color: 'var(--text-secondary)', marginLeft: '6px' }}>&lt;{selectedEvent.sender_email}&gt;</span>
                    </div>
                    <div style={{ display: 'flex', fontSize: '13px' }}>
                      <span style={{ width: '80px', color: 'var(--text-muted)' }}>To:</span>
                      <strong>{selectedEvent.recipient_email}</strong>
                    </div>
                    <div style={{ display: 'flex', fontSize: '13px' }}>
                      <span style={{ width: '80px', color: 'var(--text-muted)' }}>Subject Hash:</span>
                      <code style={{ color: 'var(--text-secondary)', fontSize: '11px', wordBreak: 'break-all' }}>{selectedEvent.subject_hash}</code>
                    </div>
                    <div style={{ display: 'flex', fontSize: '11px', color: 'var(--text-muted)', borderTop: '1px solid rgba(255,255,255,0.05)', paddingTop: '8px', marginTop: '4px' }}>
                      <span>Channel: {selectedEvent.channel.toUpperCase()} • Dept: {selectedEvent.recipient_dept} • Scan time: {selectedEvent.analysis_ms}ms</span>
                    </div>
                  </div>

                  {/* Threat analysis split */}
                  <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 2fr', gap: '20px' }}>
                    
                    {/* Gauge circle for risk score */}
                    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', borderRight: '1px solid var(--border-color)' }}>
                      <span style={{ fontSize: '11px', color: 'var(--text-muted)', marginBottom: '8px' }}>RISK SCORE</span>
                      
                      <div style={{ position: 'relative', width: '90px', height: '90px', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                        <svg width="90" height="90">
                          <circle cx="45" cy="45" r="38" stroke="rgba(255,255,255,0.04)" strokeWidth="6" fill="transparent" />
                          <circle 
                            cx="45" cy="45" r="38" 
                            stroke={selectedEvent.risk_score >= 72 ? 'var(--color-high-risk)' : selectedEvent.risk_score >= 45 ? 'var(--color-suspicious)' : 'var(--color-clean)'}
                            strokeWidth="6" 
                            fill="transparent" 
                            strokeDasharray={2 * Math.PI * 38}
                            strokeDashoffset={2 * Math.PI * 38 * (1 - selectedEvent.risk_score / 100)}
                            strokeLinecap="round"
                            transform="rotate(-90 45 45)"
                          />
                        </svg>
                        <span style={{ position: 'absolute', fontSize: '20px', fontWeight: 800 }}>
                          {selectedEvent.risk_score}
                        </span>
                      </div>
                      
                      <span style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-secondary)', marginTop: '8px' }}>
                        Confidence: {Math.round(selectedEvent.confidence * 100)}%
                      </span>
                    </div>

                    {/* Threat Engine Layers details */}
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                      <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>DETECTION LAYERS</span>
                      
                      {/* Layer 1 */}
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '12px' }}>
                        <span style={{ display: 'flex', alignItems: 'center', gap: '6px' }}><Cpu size={12} /> Linguistic</span>
                        <div style={{ width: '60px', background: 'rgba(255,255,255,0.05)', height: '6px', borderRadius: '3px', overflow: 'hidden' }}>
                          <div style={{ height: '100%', background: 'var(--color-primary)', width: `${selectedEvent.layer_scores?.linguistic ?? 0}%` }} />
                        </div>
                      </div>

                      {/* Layer 2 */}
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '12px' }}>
                        <span style={{ display: 'flex', alignItems: 'center', gap: '6px' }}><Sliders size={12} /> Behavioral</span>
                        <div style={{ width: '60px', background: 'rgba(255,255,255,0.05)', height: '6px', borderRadius: '3px', overflow: 'hidden' }}>
                          <div style={{ height: '100%', background: 'var(--color-primary)', width: `${selectedEvent.layer_scores?.behavioral ?? 0}%` }} />
                        </div>
                      </div>

                      {/* Layer 3 */}
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '12px' }}>
                        <span style={{ display: 'flex', alignItems: 'center', gap: '6px' }}><Database size={12} /> Infrastructure</span>
                        <div style={{ width: '60px', background: 'rgba(255,255,255,0.05)', height: '6px', borderRadius: '3px', overflow: 'hidden' }}>
                          <div style={{ height: '100%', background: 'var(--color-primary)', width: `${selectedEvent.layer_scores?.infrastructure ?? 0}%` }} />
                        </div>
                      </div>

                      {/* Layer 4 */}
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '12px' }}>
                        <span style={{ display: 'flex', alignItems: 'center', gap: '6px' }}><Activity size={12} /> Thread Context</span>
                        <div style={{ width: '60px', background: 'rgba(255,255,255,0.05)', height: '6px', borderRadius: '3px', overflow: 'hidden' }}>
                          <div style={{ height: '100%', background: 'var(--color-primary)', width: `${selectedEvent.layer_scores?.context ?? 0}%` }} />
                        </div>
                      </div>
                    </div>

                  </div>

                  {/* Triggered Warnings List */}
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                    <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>THREAT ENGINE SIGNALS</span>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                      {selectedEvent.signals.map((sig, idx) => (
                        <div key={idx} style={{ 
                          fontSize: '12px', background: 'rgba(239, 68, 68, 0.04)', color: '#f87171', 
                          border: '1px solid rgba(239, 68, 68, 0.1)', padding: '8px 12px', borderRadius: '6px',
                          display: 'flex', gap: '8px', alignItems: 'flex-start'
                        }}>
                          <AlertTriangle size={14} style={{ marginTop: '2px', flexShrink: 0 }} />
                          <span>{sig}</span>
                        </div>
                      ))}
                      {selectedEvent.signals.length === 0 && (
                        <div style={{ fontSize: '12px', color: 'var(--text-muted)', padding: '4px' }}>
                          No warning signals. SPF/DMARC and linguistics are fully verified clean.
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Audit Actions Bar */}
                  <div style={{ borderTop: '1px solid var(--border-color)', paddingTop: '24px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
                    <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>SecOps RESPONSE ACTIONS</span>
                    
                    {selectedEvent.action_taken ? (
                      <div style={{ 
                        background: 'rgba(16, 185, 129, 0.08)', color: 'var(--color-clean)', border: '1px solid rgba(16, 185, 129, 0.2)',
                        padding: '12px 16px', borderRadius: '8px', display: 'flex', alignItems: 'center', gap: '10px'
                      }}>
                        <Check size={16} />
                        <div>
                          <p style={{ fontSize: '13px', fontWeight: 600 }}>Message Resolved: {selectedEvent.action_taken}</p>
                          <p style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>SecOps audit logged.</p>
                        </div>
                      </div>
                    ) : (
                      <div style={{ display: 'flex', gap: '12px' }}>
                        {selectedEvent.verdict !== 'CLEAN' && (
                          <button 
                            onClick={() => handleEventAction(selectedEvent.id, 'RELEASEED')}
                            className="glass-btn-success"
                            style={{ flexGrow: 1, padding: '12px', fontSize: '13px' }}
                          >
                            Release Message
                          </button>
                        )}
                        <button 
                          onClick={() => handleEventAction(selectedEvent.id, 'BLOCKED')}
                          className="glass-btn-danger"
                          style={{ flexGrow: 1, padding: '12px', fontSize: '13px' }}
                        >
                          Block Sender
                        </button>
                        <button 
                          onClick={() => handleEventAction(selectedEvent.id, 'WHITELISTED')}
                          className="glass-btn-secondary"
                          style={{ flexGrow: 1, padding: '12px', fontSize: '13px' }}
                        >
                          Whitelist Domain
                        </button>
                      </div>
                    )}
                  </div>

                </div>
              )}

            </div>
          )}

          {/* ================================================= */}
          {/* TAB 3: INTEGRATIONS CONTROLS                      */}
          {/* ================================================= */}
          {activeTab === 'integrations' && (
            <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 1.8fr', gap: '32px' }}>
              
              {/* Apps Script Integration Card */}
              <div className="glass-panel" style={{ padding: '28px', display: 'flex', flexDirection: 'column', gap: '20px', alignSelf: 'flex-start' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                  <div>
                    <h4 style={{ fontSize: '18px', fontWeight: 700 }}>Gmail Apps Script Trigger</h4>
                    <p style={{ fontSize: '12px', color: 'var(--text-secondary)', marginTop: '4px' }}>
                      Real-time polling trigger running in Google Apps Script.
                    </p>
                  </div>
                  
                  {/* Status Indicator */}
                  {integrations.find(i => i.channel === 'google')?.status === 'active' ? (
                    <span style={{ fontSize: '11px', background: 'var(--color-clean-glow)', color: 'var(--color-clean)', border: '1px solid rgba(16,185,129,0.3)', padding: '4px 10px', borderRadius: '20px', fontWeight: 'bold' }}>
                      Connected
                    </span>
                  ) : (
                    <span style={{ fontSize: '11px', background: 'rgba(255,255,255,0.05)', color: 'var(--text-muted)', border: '1px solid var(--border-color)', padding: '4px 10px', borderRadius: '20px' }}>
                      Disconnected
                    </span>
                  )}
                </div>

                <div style={{ background: 'rgba(0,0,0,0.15)', borderRadius: '12px', padding: '16px', border: '1px solid var(--border-color)', fontSize: '13px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                    <span style={{ color: 'var(--text-muted)' }}>Connection Type:</span>
                    <strong>Apps Script Trigger</strong>
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                    <span style={{ color: 'var(--text-muted)' }}>Endpoint Route:</span>
                    <strong>/webhooks/simulate</strong>
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                    <span style={{ color: 'var(--text-muted)' }}>Polling Frequency:</span>
                    <strong>1 Minute (Time-driven)</strong>
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                    <span style={{ color: 'var(--text-muted)' }}>Action Hook:</span>
                    <strong>Scan Inbox & Mark Read</strong>
                  </div>
                </div>

                <button 
                  onClick={() => handleIntegrationToggle('google', integrations.find(i => i.channel === 'google')?.status || 'paused')}
                  className={integrations.find(i => i.channel === 'google')?.status === 'active' ? "glass-btn-danger" : "glass-btn"}
                  style={{ width: '100%', padding: '12px' }}
                >
                  {integrations.find(i => i.channel === 'google')?.status === 'active' ? 'Disconnect Integration' : 'Connect Apps Script Integration'}
                </button>
              </div>

              {/* Integration Instructions Card */}
              <div className="glass-panel" style={{ padding: '28px', display: 'flex', flexDirection: 'column', gap: '16px' }}>
                <h4 style={{ fontSize: '16px', fontWeight: 700 }}>Google Apps Script Installation</h4>
                <p style={{ fontSize: '13px', color: 'var(--text-secondary)' }}>
                  Deploy this script to your Google Account at <strong>script.google.com</strong> to sync your inbox in real-time.
                </p>

                <div style={{ position: 'relative' }}>
                  <pre style={{ 
                    background: 'rgba(0, 0, 0, 0.3)', 
                    padding: '16px', 
                    borderRadius: '8px', 
                    fontSize: '12px', 
                    color: 'var(--text-secondary)',
                    overflowX: 'auto',
                    maxHeight: '280px',
                    border: '1px solid var(--border-color)',
                    fontFamily: 'monospace'
                  }}>
{`// CONFIGURATION
const SHIELD_API_URL = "https://commute-entire-snugly.ngrok-free.dev/webhooks/simulate";
const RECIPIENT = "finance@acme.com";

function pollAndScanEmails() {
  const threads = GmailApp.search("is:unread");
  for (let i = 0; i < threads.length; i++) {
    const messages = threads[i].getMessages();
    for (let j = 0; j < messages.length; j++) {
      const message = messages[j];
      if (message.isUnread()) {
        const sender = message.getFrom();
        let senderName = sender;
        let senderEmail = sender;
        if (sender.indexOf("<") !== -1) {
          senderName = sender.substring(0, sender.indexOf("<")).trim().replace(/"/g, "");
          senderEmail = sender.substring(sender.indexOf("<") + 1, sender.indexOf(">")).trim();
        }
        
        const payload = {
          sender_name: senderName,
          sender_email: senderEmail,
          recipient_email: message.getTo() || RECIPIENT,
          subject: message.getSubject(),
          body: message.getPlainBody(),
          channel: "google"
        };
        
        const response = UrlFetchApp.fetch(SHIELD_API_URL, {
          method: "post",
          contentType: "application/json",
          payload: JSON.stringify(payload),
          muteHttpExceptions: true
        });
        
        if (response.getResponseCode() === 200) {
          message.markRead();
        }
      }
    }
  }
}`}
                  </pre>
                </div>

                <div style={{ fontSize: '12px', color: 'var(--text-muted)', lineHeight: '1.5' }}>
                  <p><strong>Setup Instructions:</strong></p>
                  <ol style={{ paddingLeft: '20px', marginTop: '4px', display: 'flex', flexDirection: 'column', gap: '4px' }}>
                    <li>Open <strong>script.google.com</strong> and create a new project.</li>
                    <li>Paste the code above into your editor (replace all contents).</li>
                    <li>Click the <strong>Triggers (Clock icon)</strong> in the left sidebar.</li>
                    <li>Add a trigger for <code>pollAndScanEmails</code> set to run <strong>Time-driven &rarr; Minutes timer &rarr; Every minute</strong>.</li>
                  </ol>
                </div>
              </div>

            </div>
          )}

          {/* ================================================= */}
          {/* TAB 4: SETTINGS & AUDIT LOGS                      */}
          {/* ================================================= */}
          {activeTab === 'settings' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '32px' }}>
              
              {/* Threshold Controls */}
              <div className="glass-panel" style={{ padding: '28px' }}>
                <h4 style={{ fontSize: '16px', fontWeight: 600, marginBottom: '20px' }}>Risk Threshold Policy</h4>
                <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '32px' }}>
                  <div>
                    <label style={{ fontSize: '13px', color: 'var(--text-secondary)', display: 'block', marginBottom: '8px' }}>
                      Tier 2 Alert Threshold (Score: 45)
                    </label>
                    <input type="range" min="10" max="90" defaultValue="45" disabled style={{ width: '100%', accentColor: 'var(--color-primary)' }} />
                    <span style={{ fontSize: '11px', color: 'var(--text-muted)', marginTop: '4px', display: 'block' }}>
                      Emails matching or exceeding this score will have warning banners injected in user outlook/gmail.
                    </span>
                  </div>
                  
                  <div>
                    <label style={{ fontSize: '13px', color: 'var(--text-secondary)', display: 'block', marginBottom: '8px' }}>
                      Tier 3 Quarantine Threshold (Score: 72)
                    </label>
                    <input type="range" min="10" max="90" defaultValue="72" disabled style={{ width: '100%', accentColor: 'var(--color-primary)' }} />
                    <span style={{ fontSize: '11px', color: 'var(--text-muted)', marginTop: '4px', display: 'block' }}>
                      High-risk emails at or above this score are silently routed out of the Inbox.
                    </span>
                  </div>
                </div>
              </div>

              {/* Audit Trail Logs */}
              <div className="glass-panel" style={{ padding: '28px' }}>
                <h4 style={{ fontSize: '16px', fontWeight: 600, marginBottom: '16px' }}>SecOps Immutable Audit Trail</h4>
                <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
                  <thead>
                    <tr style={{ borderBottom: '1px solid var(--border-color)', color: 'var(--text-muted)', textAlign: 'left' }}>
                      <th style={{ padding: '12px 8px' }}>ACTION</th>
                      <th style={{ padding: '12px 8px' }}>RESOURCE</th>
                      <th style={{ padding: '12px 8px' }}>ANALYST</th>
                      <th style={{ padding: '12px 8px' }}>TIMESTAMP</th>
                      <th style={{ padding: '12px 8px' }}>DETAILS</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr style={{ borderBottom: '1px solid rgba(255,255,255,0.02)' }}>
                      <td style={{ padding: '12px 8px', fontWeight: 600 }}>RELEASE_EMAIL</td>
                      <td style={{ padding: '12px 8px' }}>Event Details</td>
                      <td style={{ padding: '12px 8px' }}>Jane Doe</td>
                      <td style={{ padding: '12px 8px', color: 'var(--text-muted)' }}>Just now</td>
                      <td style={{ padding: '12px 8px', fontSize: '11px' }}><code>{"{sender: ceo.acme.corp@gmail.com}"}</code></td>
                    </tr>
                    <tr style={{ borderBottom: '1px solid rgba(255,255,255,0.02)' }}>
                      <td style={{ padding: '12px 8px', fontWeight: 600 }}>BLOCK_SENDER</td>
                      <td style={{ padding: '12px 8px' }}>Sender Policy</td>
                      <td style={{ padding: '12px 8px' }}>Jane Doe</td>
                      <td style={{ padding: '12px 8px', color: 'var(--text-muted)' }}>2 hours ago</td>
                      <td style={{ padding: '12px 8px', fontSize: '11px' }}><code>{"{blocked: security-team@micros0ft-support.xyz}"}</code></td>
                    </tr>
                    <tr style={{ borderBottom: '1px solid rgba(255,255,255,0.02)' }}>
                      <td style={{ padding: '12px 8px', fontWeight: 600 }}>CONNECT_TENANT</td>
                      <td style={{ padding: '12px 8px' }}>Microsoft 365</td>
                      <td style={{ padding: '12px 8px' }}>System Init</td>
                      <td style={{ padding: '12px 8px', color: 'var(--text-muted)' }}>2026-06-07</td>
                      <td style={{ padding: '12px 8px', fontSize: '11px' }}><code>{"{tenant: Acme Corp, domain: acme.com}"}</code></td>
                    </tr>
                  </tbody>
                </table>
              </div>

            </div>
          )}

        </div>
      </main>



    </div>
  );
}
