import React, { useMemo } from 'react';
import { ArrowLeft, FolderKanban, Users, FileCheck2, Clock3, BadgeAlert, CheckCircle2, MessageSquare, BarChart3, TrendingUp, Award, Zap, Shield, Lock, Eye, FileText, Target, Activity, Briefcase, Clock } from 'lucide-react';

const sections = ['info', 'investigators', 'evidence', 'timeline', 'alerts', 'analysis', 'notes', 'closure', 'metrics'];
const sectionLabels = {
  info: 'Info',
  investigators: 'Investigators',
  evidence: 'Evidence',
  timeline: 'Timeline',
  alerts: 'Alerts',
  analysis: 'Analysis',
  notes: 'Notes',
  closure: 'Closure',
  metrics: 'Metrics'
};

const investigatorsById = {
  'inv-001': {
    id: 'inv-001',
    name: 'Ava Patel',
    email: 'ava.patel@tracematrix.local',
    role: 'Lead Forensic Analyst',
    department: 'Digital Forensics',
    workloadStatus: 'Normal',
    assignedTasksCount: 12,
    caseContributionPercent: 35,
    investigationHoursLogged: 142,
    lastActivityTimestamp: 'Feb 15, 2026 15:04:22',
    approvalAuthority: 'Yes',
    digitalSignature: 'SHA256:A7F3E2D8C9B1...',
    activeCasesCount: 2,
    closedCasesCount: 18,
    escalationsHandled: 7,
    activity: { casesAssigned: 26, actionsPerformed: 194, evidenceUploaded: 71, reportsGenerated: 16, alertsReviewed: 82, timelineEntriesAdded: 122 },
    performance: { averageCaseResolutionTime: '4.2 days', riskCasesHandled: 13, aiReportsGenerated: 24, lastActiveDate: 'Feb 15, 2026 15:04' }
  },
  'inv-002': {
    id: 'inv-002',
    name: 'Noah Reyes',
    email: 'noah.reyes@tracematrix.local',
    role: 'Threat Hunter',
    department: 'Threat Hunting',
    workloadStatus: 'High',
    assignedTasksCount: 18,
    caseContributionPercent: 28,
    investigationHoursLogged: 167,
    lastActivityTimestamp: 'Feb 15, 2026 14:39:11',
    approvalAuthority: 'No',
    digitalSignature: 'SHA256:B2E9F1C7D4A3...',
    activeCasesCount: 3,
    closedCasesCount: 11,
    escalationsHandled: 4,
    activity: { casesAssigned: 19, actionsPerformed: 146, evidenceUploaded: 64, reportsGenerated: 11, alertsReviewed: 77, timelineEntriesAdded: 94 },
    performance: { averageCaseResolutionTime: '5.1 days', riskCasesHandled: 9, aiReportsGenerated: 18, lastActiveDate: 'Feb 15, 2026 14:39' }
  },
  'inv-003': {
    id: 'inv-003',
    name: 'Mia Chen',
    email: 'mia.chen@tracematrix.local',
    role: 'Senior Reviewer',
    department: 'Incident Response QA',
    workloadStatus: 'Normal',
    assignedTasksCount: 8,
    caseContributionPercent: 22,
    investigationHoursLogged: 98,
    lastActivityTimestamp: 'Feb 15, 2026 13:56:48',
    approvalAuthority: 'Yes',
    digitalSignature: 'SHA256:C8D4A6B9E2F1...',
    activeCasesCount: 1,
    closedCasesCount: 22,
    escalationsHandled: 11,
    activity: { casesAssigned: 28, actionsPerformed: 118, evidenceUploaded: 33, reportsGenerated: 29, alertsReviewed: 104, timelineEntriesAdded: 58 },
    performance: { averageCaseResolutionTime: '3.7 days', riskCasesHandled: 15, aiReportsGenerated: 31, lastActiveDate: 'Feb 15, 2026 13:56' }
  }
};

const caseRecords = [
  {
    id: 'CASE-2026-0001',
    title: 'Credential Dumping on FIN-SRV-02',
    description: 'Potential LSASS memory dump and suspicious privilege escalation chain.',
    createdDate: 'Feb 12, 2026 08:30',
    lastUpdated: 'Feb 15, 2026 15:02',
    createdBy: 'Ava Patel',
    priority: 'Critical',
    status: 'In Progress',
    // Enhanced INFO fields
    caseCategory: 'Credential Abuse',
    incidentType: 'Confirmed',
    businessImpact: 'Severe',
    affectedAssetsCount: 3,
    affectedUsersCount: 12,
    mitreAttackTechniques: ['T1003.001', 'T1098', 'T1078'],
    initialDetectionSource: 'EDR Alert',
    slaDeadline: 'Feb 17, 2026 18:00',
    escalationLevel: 'Level 3',
    complianceTag: 'SOC2',
    riskScore: 87,
    investigators: [
      { investigatorId: 'inv-001', role: 'Lead Forensic Analyst', assignedDate: 'Feb 12, 2026 08:35', investigatorStatus: 'Active', workloadStatus: 'Normal', assignedTasksCount: 5, caseContributionPercent: 45, investigationHoursLogged: 18, lastActivityTimestamp: 'Feb 15, 2026 15:02', approvalAuthority: 'Yes', digitalSignature: 'SHA256:A7F3E2D8C9B1...' },
      { investigatorId: 'inv-002', role: 'Threat Hunter', assignedDate: 'Feb 12, 2026 09:10', investigatorStatus: 'Active', workloadStatus: 'High', assignedTasksCount: 3, caseContributionPercent: 35, investigationHoursLogged: 14, lastActivityTimestamp: 'Feb 15, 2026 14:39', approvalAuthority: 'No', digitalSignature: 'SHA256:B2E9F1C7D4A3...' },
      { investigatorId: 'inv-003', role: 'Senior Reviewer', assignedDate: 'Feb 12, 2026 12:22', investigatorStatus: 'Active', workloadStatus: 'Normal', assignedTasksCount: 2, caseContributionPercent: 20, investigationHoursLogged: 6, lastActivityTimestamp: 'Feb 15, 2026 13:56', approvalAuthority: 'Yes', digitalSignature: 'SHA256:C8D4A6B9E2F1...' }
    ],
    evidence: [
      {
        id: 'EV-001',
        name: 'lsass_dump_0212.dmp',
        evidenceType: 'Memory Dump',
        fileSize: '2.3 GB',
        hashMD5: '5d41402abc4b2a76b9719d911017c592',
        hashSHA256: 'a7f3e2d8c9b1f4a6e8d2c5b7a9f1e3d6c8b2a4f7e9d1c3b5a8f2e4d7c9b1a3f5',
        hashSHA1: '2fd4e1c67a2d28fced849ee1bb76e7391b93eb12',
        integrityStatus: 'Verified',
        collectedFrom: 'FIN-SRV-02 (10.20.5.142)',
        collectionMethod: 'Automated',
        chainOfCustodyLog: ['Collected by Noah Reyes (Feb 12, 2026 09:41)', 'Transferred to Evidence Locker (Feb 12, 2026 09:45)', 'Analyzed by Ava Patel (Feb 12, 2026 10:03)'],
        uploadedBy: 'inv-002',
        uploadedAt: 'Feb 12, 2026 09:41',
        evidenceStatus: 'Verified',
        accessHistory: ['Ava Patel viewed (Feb 12, 2026 10:03)', 'Mia Chen downloaded (Feb 13, 2026 11:18)', 'Noah Reyes analyzed (Feb 14, 2026 08:22)'],
        legalHoldStatus: 'Active'
      },
      {
        id: 'EV-002',
        name: 'security_events_4624_4625.evtx',
        evidenceType: 'Log',
        fileSize: '45.2 MB',
        hashMD5: 'c4ca4238a0b923820dcc509a6f75849b',
        hashSHA256: 'b2e9f1c7d4a3f6b8e2d5c9a7f1e4d8c6b3a5f9e2d4c7b1a8f3e6d9c2b5a7f4e1',
        hashSHA1: 'aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d',
        integrityStatus: 'Verified',
        collectedFrom: 'FIN-SRV-02 (10.20.5.142)',
        collectionMethod: 'Manual',
        chainOfCustodyLog: ['Collected by Ava Patel (Feb 12, 2026 08:52)', 'Stored in Evidence DB (Feb 12, 2026 08:55)'],
        uploadedBy: 'inv-001',
        uploadedAt: 'Feb 12, 2026 08:52',
        evidenceStatus: 'Verified',
        accessHistory: ['Noah Reyes viewed (Feb 12, 2026 09:16)', 'Ava Patel viewed (Feb 12, 2026 10:30)'],
        legalHoldStatus: 'Active'
      }
    ],
    timeline: [
      { id: 'TL-001', action: 'Case Created', eventType: 'Detection', performedBy: 'inv-001', toolUsed: 'TraceMatrix Auto-Triage', affectedAsset: 'FIN-SRV-02', severityTag: 'Critical', correlatedEvents: ['AL-001'], dateTime: 'Feb 12, 2026 08:30:15 UTC', localTime: 'Feb 12, 2026 03:30:15 EST', systemAction: true, notes: 'Automatic trigger from SIEM correlation.' },
      { id: 'TL-002', action: 'Memory Artifact Uploaded', eventType: 'Analysis', performedBy: 'inv-002', toolUsed: 'Volatility Framework', affectedAsset: 'FIN-SRV-02', severityTag: 'High', correlatedEvents: ['EV-001'], dateTime: 'Feb 12, 2026 09:41:33 UTC', localTime: 'Feb 12, 2026 04:41:33 EST', systemAction: false, notes: 'Uploaded volatile memory snapshot.' },
      { id: 'TL-003', action: 'Endpoint Isolated', eventType: 'Containment', performedBy: 'inv-001', toolUsed: 'CrowdStrike RTR', affectedAsset: 'FIN-SRV-02', severityTag: 'Critical', correlatedEvents: ['AL-001', 'AL-002'], dateTime: 'Feb 12, 2026 10:15:08 UTC', localTime: 'Feb 12, 2026 05:15:08 EST', systemAction: false, notes: 'Network isolation applied to prevent lateral movement.' }
    ],
    alerts: [
      { id: 'AL-001', alert: 'Suspicious LSASS Access', alertId: 'ALT-20260212-00847', detectionRule: 'LSASS Memory Dump Detection v2.3', triggeredBy: 'EDR', confidenceScore: 0.94, falsePositiveProb: 0.06, linkedThreatIntel: 'MITRE T1003.001', responseActionTaken: 'Memory snapshot collected and process tree isolated.', escalationStatus: 'Escalated to L3', mttr: '12 minutes', severity: 'Critical', assignedInvestigator: 'inv-002', responseTime: '12 minutes', actionTaken: 'Memory snapshot collected and process tree isolated.' },
      { id: 'AL-002', alert: 'Credential Validation Storm', alertId: 'ALT-20260212-00851', detectionRule: 'Abnormal Auth Velocity v1.8', triggeredBy: 'SIEM', confidenceScore: 0.88, falsePositiveProb: 0.12, linkedThreatIntel: 'Pass-the-Hash Attack', responseActionTaken: 'Applied temporary account lockout.', escalationStatus: 'Under Investigation', mttr: '8 minutes', severity: 'High', assignedInvestigator: 'inv-001', responseTime: '8 minutes', actionTaken: 'Applied temporary account lockout.' }
    ],
    analysis: [
      { id: 'AN-001', summary: 'Signature match for credential dumping behavior.', aiModelVersion: 'TraceMatrix Neural v3.2', analysisType: 'Signature', confidencePercent: 92, threatClassification: 'Credential Access', rootCauseAnalysis: 'Unauthorized process injected into lsass.exe to extract credentials from memory.', lateralMovementDetection: 'Detected attempts to access HR-SRV-01 and FIN-SRV-05 using dumped credentials.', privilegeEscalationChain: 'Standard User → Debug Privilege → SYSTEM', indicatorsOfCompromise: ['powershell.exe -enc payload', 'mimikatz.exe', 'Suspicious registry key: HKLM\\...\\Run'], riskAssessmentSummary: 'High risk of data exfiltration and further compromise.', recommendedMitigationSteps: ['Rotate all credentials for affected users', 'Deploy enhanced monitoring on financial servers', 'Review access logs for lateral movement'], performedBy: 'inv-002', investigationTag: 'AI', confidenceScore: 0.92 },
      { id: 'AN-002', summary: 'Manual review confirmed unauthorized debug privilege.', aiModelVersion: 'N/A', analysisType: 'Manual Review', confidencePercent: 88, threatClassification: 'Privilege Escalation', rootCauseAnalysis: 'Attacker exploited vulnerable service to elevate privileges.', lateralMovementDetection: 'None detected during this phase.', privilegeEscalationChain: 'Standard User → SeDebugPrivilege → Administrator', indicatorsOfCompromise: ['SeDebugPrivilege enabled for non-admin user', 'Suspicious service execution'], riskAssessmentSummary: 'Moderate risk, contained to single endpoint.', recommendedMitigationSteps: ['Patch vulnerable service', 'Review privilege assignments', 'Enable stricter UAC policies'], performedBy: 'inv-001', investigationTag: 'Manual', confidenceScore: 0.88 }
    ],
    notes: [
      { id: 'NT-001', author: 'inv-003', noteType: 'Internal', visibilityLevel: 'All Investigators', attachments: [], versionHistory: ['v1 created Feb 13, 2026 10:22'], editedBy: 'Mia Chen', approvalRequired: false, mentions: ['inv-001', 'inv-002'], visibility: 'Internal', text: 'Please verify endpoint isolation timeline. Need confirmation before presenting to CISO.' },
      { id: 'NT-002', author: 'inv-001', noteType: 'Executive Summary', visibilityLevel: 'Restricted', attachments: ['executive_brief_v2.pdf'], versionHistory: ['v1 created Feb 14, 2026 09:15', 'v2 updated Feb 15, 2026 08:30'], editedBy: 'Ava Patel', approvalRequired: true, mentions: [], visibility: 'External', text: 'Executive brief prepared for stakeholder update. Awaiting legal review.' }
    ],
    closure: { 
      closedBy: 'Not Closed', 
      reviewerName: 'Mia Chen', 
      approvalWorkflowStatus: 'Pending Review',
      finalSeverityRating: 'TBD',
      resolutionCategory: 'TBD',
      lessonsLearned: '',
      preventiveControlsImplemented: '',
      policyUpdated: 'No',
      approvedBy: '',
      complianceReportGenerated: 'No',
      caseReopenOption: 'Available',
      postIncidentReviewDate: ''
    },
    metrics: {
      totalInvestigationTime: '42.5 hours',
      evidenceCount: 2,
      alertsCorrelated: 2,
      responseTime: '8 minutes',
      aiAccuracyImpact: 92
    }
  },
  {
    id: 'CASE-2026-0002',
    title: 'Outbound Beaconing from HR-LAP-08',
    description: 'Recurring encrypted outbound traffic to low-reputation infrastructure.',
    createdDate: 'Feb 09, 2026 14:21',
    lastUpdated: 'Feb 14, 2026 19:17',
    createdBy: 'Noah Reyes',
    priority: 'High',
    status: 'On Hold',
    caseCategory: 'Malware',
    incidentType: 'Suspected',
    businessImpact: 'Moderate',
    affectedAssetsCount: 1,
    affectedUsersCount: 1,
    mitreAttackTechniques: ['T1071.001', 'T1573'],
    initialDetectionSource: 'Firewall Alert',
    slaDeadline: 'Feb 16, 2026 12:00',
    escalationLevel: 'Level 2',
    complianceTag: 'ISO27001',
    riskScore: 68,
    investigators: [{ investigatorId: 'inv-002', role: 'Lead Forensic Analyst', assignedDate: 'Feb 09, 2026 14:25', investigatorStatus: 'Active', workloadStatus: 'High', assignedTasksCount: 4, caseContributionPercent: 100, investigationHoursLogged: 12, lastActivityTimestamp: 'Feb 14, 2026 19:17', approvalAuthority: 'No', digitalSignature: 'SHA256:B2E9F1C7D4A3...' }],
    evidence: [],
    timeline: [],
    alerts: [],
    analysis: [],
    notes: [],
    closure: { closedBy: 'Not Closed', reviewerName: 'Mia Chen', approvalWorkflowStatus: 'Awaiting Final Evidence', finalSeverityRating: 'TBD', resolutionCategory: 'TBD', lessonsLearned: '', preventiveControlsImplemented: '', policyUpdated: 'No', approvedBy: '', complianceReportGenerated: 'No', caseReopenOption: 'Available', postIncidentReviewDate: '' },
    metrics: {
      totalInvestigationTime: '12 hours',
      evidenceCount: 0,
      alertsCorrelated: 0,
      responseTime: 'N/A',
      aiAccuracyImpact: 0
    }
  }
];

function parseCasesPath(path) {
  const parts = (path || '/cases').split('/').filter(Boolean);
  if (parts[0] !== 'cases') return { view: 'list' };
  if (parts[1] === 'investigator' && parts[2]) return { view: 'investigator', investigatorId: decodeURIComponent(parts[2]) };
  if (parts[1]) {
    const sectionRaw = parts[2] ? decodeURIComponent(parts[2]).toLowerCase() : 'info';
    return { view: 'detail', caseId: decodeURIComponent(parts[1]), section: sections.includes(sectionRaw) ? sectionRaw : 'info' };
  }
  return { view: 'list' };
}

function badgeClasses(value) {
  const map = {
    Low: 'bg-emerald-500/15 text-emerald-700 border-emerald-500/30',
    Medium: 'bg-yellow-500/15 text-yellow-700 border-yellow-500/30',
    High: 'bg-orange-500/15 text-orange-700 border-orange-500/30',
    Critical: 'bg-red-500/15 text-red-700 border-red-500/30',
    Open: 'bg-sky-500/15 text-sky-700 border-sky-500/30',
    'In Progress': 'bg-cyan-500/15 text-cyan-700 border-cyan-500/30',
    'On Hold': 'bg-amber-500/15 text-amber-700 border-amber-500/30',
    Closed: 'bg-emerald-500/15 text-emerald-700 border-emerald-500/30',
    Active: 'bg-emerald-500/15 text-emerald-700 border-emerald-500/30',
    Removed: 'bg-sky-50 text-slate-700 border-slate-500/30',
    Verified: 'bg-emerald-500/15 text-emerald-700 border-emerald-500/30',
    Pending: 'bg-yellow-500/15 text-yellow-700 border-yellow-500/30',
    Rejected: 'bg-red-500/15 text-red-700 border-red-500/30'
  };
  return `px-2 py-1 rounded-full text-xs border ${map[value] || 'bg-slate-300 text-slate-700 border-slate-600'}`;
}

function InvestigatorLink({ investigatorId, onOpenInvestigator }) {
  const name = investigatorsById[investigatorId]?.name || investigatorId;
  return <button onClick={() => onOpenInvestigator(investigatorId)} className="text-cyan-700 hover:text-cyan-800 underline underline-offset-2">{name}</button>;
}

function InfoItem({ label, value }) {
  return (
    <div className="bg-sky-50/40 border border-slate-300 rounded-lg p-3">
      <p className="text-xs text-slate-600 mb-1">{label}</p>
      <p className="text-sm text-slate-800">{value}</p>
    </div>
  );
}

export default function Page4CaseManagement({ currentPath = '/cases', onNavigate }) {
  const routeState = useMemo(() => parseCasesPath(currentPath), [currentPath]);
  const selectedCase = routeState.view === 'detail' ? caseRecords.find((record) => record.id === routeState.caseId) : null;
  const selectedInvestigator = routeState.view === 'investigator' ? investigatorsById[routeState.investigatorId] : null;

  const openCases = () => onNavigate('/cases');
  const openCase = (caseId, section = 'info') => onNavigate(`/cases/${encodeURIComponent(caseId)}/${section}`);
  const openInvestigator = (investigatorId) => onNavigate(`/cases/investigator/${encodeURIComponent(investigatorId)}`);

  const assignedCases = useMemo(
    () => routeState.view === 'investigator'
      ? caseRecords.filter((record) => record.investigators.some((assignment) => assignment.investigatorId === routeState.investigatorId))
      : [],
    [routeState]
  );

  if (routeState.view === 'list') {
    return (
      <div className="space-y-6 p-4 md:p-6">
        <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20">
          <div className="flex items-center gap-3 mb-2"><FolderKanban className="h-5 w-5 text-cyan-400" /><h2 className="text-xl font-semibold text-slate-900">Case List</h2></div>
          <p className="text-sm text-slate-600">Case ID, Info, Investigators, Evidence, Timeline, Alerts, Analysis, Notes, and Closure.</p>
        </div>
        <div className="glass-panel rounded-2xl overflow-hidden border border-cyan-500/20">
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-sky-100 border-b border-cyan-500/20"><tr><th className="p-3 text-left text-slate-700">Case ID (Auto-generated)</th><th className="p-3 text-left text-slate-700">Case Title</th><th className="p-3 text-left text-slate-700">Priority</th><th className="p-3 text-left text-slate-700">Status</th><th className="p-3 text-left text-slate-700">Action</th></tr></thead>
              <tbody className="divide-y divide-slate-800">
                {caseRecords.map((record) => (
                  <tr key={record.id} className="hover:bg-sky-50/40">
                    <td className="p-3 font-mono text-cyan-700">{record.id}</td>
                    <td className="p-3"><div className="text-slate-900 font-medium">{record.title}</div><div className="text-xs text-slate-600 mt-1">{record.description}</div></td>
                    <td className="p-3"><span className={badgeClasses(record.priority)}>{record.priority}</span></td>
                    <td className="p-3"><span className={badgeClasses(record.status)}>{record.status}</span></td>
                    <td className="p-3"><button onClick={() => openCase(record.id)} className="px-3 py-1.5 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-800 rounded-lg border border-cyan-500/30">Open Case</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    );
  }

  if (routeState.view === 'investigator') {
    return (
      <div className="space-y-6 p-4 md:p-6">
        <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20">
          <button onClick={openCases} className="text-sm text-slate-600 hover:text-slate-800 mb-3 flex items-center gap-2"><ArrowLeft className="h-4 w-4" />Back to Case List</button>
          <h2 className="text-2xl font-semibold text-slate-900">Investigator Detail Page</h2>
        </div>
        {!selectedInvestigator && <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20 text-slate-700">Investigator not found.</div>}
        {selectedInvestigator && (
          <>
            <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20">
              <h3 className="text-lg font-semibold text-slate-900 mb-4 flex items-center gap-2"><Users className="h-5 w-5 text-cyan-400" />Basic Info</h3>
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                <InfoItem label="Name" value={selectedInvestigator.name} />
                <InfoItem label="Email" value={selectedInvestigator.email} />
                <InfoItem label="Role in Case" value={selectedInvestigator.role} />
                <InfoItem label="Department" value={selectedInvestigator.department} />
                <InfoItem label="Workload Status" value={selectedInvestigator.workloadStatus} />
                <InfoItem label="Assigned Tasks Count" value={String(selectedInvestigator.assignedTasksCount)} />
                <InfoItem label="Case Contribution %" value={`${selectedInvestigator.caseContributionPercent}%`} />
                <InfoItem label="Investigation Hours Logged" value={String(selectedInvestigator.investigationHoursLogged)} />
                <InfoItem label="Last Activity Timestamp" value={selectedInvestigator.lastActivityTimestamp} />
                <InfoItem label="Approval Authority" value={selectedInvestigator.approvalAuthority} />
                <InfoItem label="Digital Signature" value={selectedInvestigator.digitalSignature} />
                <InfoItem label="Active Cases Count" value={String(selectedInvestigator.activeCasesCount)} />
                <InfoItem label="Closed Cases Count" value={String(selectedInvestigator.closedCasesCount)} />
                <InfoItem label="Escalations Handled" value={String(selectedInvestigator.escalationsHandled)} />
              </div>
            </div>
            <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20">
              <h3 className="text-lg font-semibold text-slate-900 mb-4 flex items-center gap-2"><Activity className="h-5 w-5 text-purple-400" />Investigation Activity</h3>
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                <InfoItem label="Cases Assigned" value={String(selectedInvestigator.activity.casesAssigned)} />
                <InfoItem label="Actions Performed" value={String(selectedInvestigator.activity.actionsPerformed)} />
                <InfoItem label="Evidence Uploaded" value={String(selectedInvestigator.activity.evidenceUploaded)} />
                <InfoItem label="Reports Generated" value={String(selectedInvestigator.activity.reportsGenerated)} />
                <InfoItem label="Alerts Reviewed" value={String(selectedInvestigator.activity.alertsReviewed)} />
                <InfoItem label="Timeline Entries Added" value={String(selectedInvestigator.activity.timelineEntriesAdded)} />
              </div>
            </div>
            <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20">
              <h3 className="text-lg font-semibold text-slate-900 mb-4 flex items-center gap-2"><Award className="h-5 w-5 text-yellow-400" />Performance Metrics</h3>
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
                <InfoItem label="Average Case Resolution Time" value={selectedInvestigator.performance.averageCaseResolutionTime} />
                <InfoItem label="Risk Cases Handled" value={String(selectedInvestigator.performance.riskCasesHandled)} />
                <InfoItem label="AI Reports Generated" value={String(selectedInvestigator.performance.aiReportsGenerated)} />
                <InfoItem label="Last Active Date" value={selectedInvestigator.performance.lastActiveDate} />
              </div>
            </div>
            <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20">
              <h3 className="text-lg font-semibold text-slate-900 mb-4 flex items-center gap-2"><Briefcase className="h-5 w-5 text-cyan-400" />Cases Assigned</h3>
              <div className="space-y-2">
                {assignedCases.map((record) => (
                  <button key={record.id} onClick={() => openCase(record.id, 'info')} className="w-full text-left bg-sky-50/40 hover:bg-sky-100 rounded-lg border border-slate-300 p-3">
                    <p className="text-slate-900 font-medium">{record.title}</p><p className="text-xs text-slate-600 mt-1">{record.id}</p>
                  </button>
                ))}
              </div>
            </div>
          </>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-6 p-4 md:p-6">
      <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20">
        <button onClick={openCases} className="text-sm text-slate-600 hover:text-slate-800 mb-3 flex items-center gap-2"><ArrowLeft className="h-4 w-4" />Back to Case List</button>
        {!selectedCase && <p className="text-slate-700">Case not found for route: {routeState.caseId}</p>}
        {selectedCase && (
          <>
            <h2 className="text-2xl font-semibold text-slate-900">{selectedCase.title}</h2>
            <p className="text-slate-600 mt-1">{selectedCase.description}</p>
          </>
        )}
      </div>
      {selectedCase && (
        <>
          <div className="glass-panel rounded-2xl p-3 border border-cyan-500/20 overflow-x-auto">
            <div className="flex gap-2 min-w-max">
              {sections.map((sectionId) => (
                <button key={sectionId} onClick={() => openCase(selectedCase.id, sectionId)} className={`px-3 py-2 rounded-lg text-sm border ${routeState.section === sectionId ? 'bg-cyan-500/20 border-cyan-500/30 text-cyan-800' : 'bg-sky-50 border-slate-300 text-slate-700 hover:bg-sky-50'}`}>{sectionLabels[sectionId]}</button>
              ))}
            </div>
          </div>

          {routeState.section === 'info' && (
            <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20">
              <h3 className="text-lg font-semibold text-slate-900 mb-4 flex items-center gap-2"><FolderKanban className="h-5 w-5 text-cyan-400" />Case Information (Enhanced Professional Fields)</h3>
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                <InfoItem label="Case ID (Auto-generated)" value={selectedCase.id} />
                <InfoItem label="Case Title" value={selectedCase.title} />
                <InfoItem label="Description" value={selectedCase.description} />
                <InfoItem label="Created Date" value={selectedCase.createdDate} />
                <InfoItem label="Last Updated" value={selectedCase.lastUpdated} />
                <InfoItem label="Created By" value={selectedCase.createdBy} />
                <InfoItem label="Priority" value={selectedCase.priority} />
                <InfoItem label="Status" value={selectedCase.status} />
                <InfoItem label="Case Category" value={selectedCase.caseCategory} />
                <InfoItem label="Incident Type" value={selectedCase.incidentType} />
                <InfoItem label="Business Impact" value={selectedCase.businessImpact} />
                <InfoItem label="Affected Assets Count" value={String(selectedCase.affectedAssetsCount)} />
                <InfoItem label="Affected Users Count" value={String(selectedCase.affectedUsersCount)} />
                <InfoItem label="MITRE ATT&CK Techniques" value={selectedCase.mitreAttackTechniques.join(', ')} />
                <InfoItem label="Initial Detection Source" value={selectedCase.initialDetectionSource} />
                <InfoItem label="SLA Deadline" value={selectedCase.slaDeadline} />
                <InfoItem label="Escalation Level" value={selectedCase.escalationLevel} />
                <InfoItem label="Compliance Tag" value={selectedCase.complianceTag} />
                <InfoItem label="Risk Score (0-100)" value={String(selectedCase.riskScore)} />
              </div>
              <div className="mt-6">
                <div className="bg-sky-50/40 border border-slate-300 rounded-lg p-4">
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-sm text-slate-600">Risk Score</span>
                    <span className={`text-lg font-bold ${selectedCase.riskScore >= 80 ? 'text-red-400' : selectedCase.riskScore >= 60 ? 'text-orange-400' : selectedCase.riskScore >= 40 ? 'text-yellow-400' : 'text-green-400'}`}>{selectedCase.riskScore}/100</span>
                  </div>
                  <div className="w-full bg-slate-300 rounded-full h-3 overflow-hidden">
                    <div className={`h-full ${selectedCase.riskScore >= 80 ? 'bg-red-500' : selectedCase.riskScore >= 60 ? 'bg-orange-500' : selectedCase.riskScore >= 40 ? 'bg-yellow-500' : 'bg-green-500'}`} style={{ width: `${selectedCase.riskScore}%` }}></div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {routeState.section === 'investigators' && (
            <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20">
              <h3 className="text-lg font-semibold text-slate-900 mb-4 flex items-center gap-2"><Users className="h-5 w-5 text-cyan-400" />Investigators (Advanced Version)</h3>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead className="bg-sky-100 border-b border-cyan-500/20">
                    <tr>
                      <th className="p-3 text-left text-slate-700">Investigator</th>
                      <th className="p-3 text-left text-slate-700">Role in Case</th>
                      <th className="p-3 text-left text-slate-700">Workload Status</th>
                      <th className="p-3 text-left text-slate-700">Assigned Tasks</th>
                      <th className="p-3 text-left text-slate-700">Contribution %</th>
                      <th className="p-3 text-left text-slate-700">Hours Logged</th>
                      <th className="p-3 text-left text-slate-700">Last Activity</th>
                      <th className="p-3 text-left text-slate-700">Approval Authority</th>
                      <th className="p-3 text-left text-slate-700">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800">
                    {selectedCase.investigators.map((assignment) => (
                      <tr key={assignment.investigatorId} className="hover:bg-sky-50/40">
                        <td className="p-3">
                          <InvestigatorLink investigatorId={assignment.investigatorId} onOpenInvestigator={openInvestigator} />
                        </td>
                        <td className="p-3 text-slate-700">{assignment.role}</td>
                        <td className="p-3">
                          <span className={badgeClasses(assignment.workloadStatus)}>{assignment.workloadStatus}</span>
                        </td>
                        <td className="p-3 text-slate-700">{assignment.assignedTasksCount}</td>
                        <td className="p-3 text-slate-700">{assignment.caseContributionPercent}%</td>
                        <td className="p-3 text-slate-700">{assignment.investigationHoursLogged}h</td>
                        <td className="p-3 text-slate-700 text-xs">{assignment.lastActivityTimestamp}</td>
                        <td className="p-3 text-slate-700">{assignment.approvalAuthority}</td>
                        <td className="p-3">
                          <span className={badgeClasses(assignment.investigatorStatus)}>{assignment.investigatorStatus}</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="mt-6 grid grid-cols-1 md:grid-cols-3 gap-4">
                {selectedCase.investigators.map((inv) => (
                  <div key={inv.investigatorId} className="bg-sky-50/40 border border-slate-300 rounded-lg p-4">
                    <p className="text-slate-900 font-medium mb-2">{investigatorsById[inv.investigatorId]?.name}</p>
                    <div className="space-y-1 text-xs text-slate-600">
                      <p>Digital Signature: <span className="text-cyan-700 font-mono text-[10px]">{inv.digitalSignature}</span></p>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {routeState.section === 'evidence' && (
            <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20">
              <h3 className="text-lg font-semibold text-slate-900 mb-4 flex items-center gap-2"><FileCheck2 className="h-5 w-5 text-cyan-400" />Evidence (Enterprise Upgrade)</h3>
              <div className="space-y-4">
                {selectedCase.evidence.map((item) => (
                  <div key={item.id} className="bg-sky-50/40 rounded-xl border border-slate-300 p-5">
                    <div className="flex items-start justify-between mb-3">
                      <div>
                        <p className="text-slate-900 font-medium text-lg">{item.name}</p>
                        <p className="text-xs text-slate-700 mt-1">{item.id} • {item.uploadedAt}</p>
                      </div>
                      <span className={badgeClasses(item.evidenceStatus)}>{item.evidenceStatus}</span>
                    </div>
                    
                    <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3 mt-4">
                      <div className="bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600">Evidence Type</p>
                        <p className="text-sm text-slate-800 mt-1">{item.evidenceType}</p>
                      </div>
                      <div className="bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600">File Size</p>
                        <p className="text-sm text-slate-800 mt-1">{item.fileSize}</p>
                      </div>
                      <div className="bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600">Integrity Status</p>
                        <p className={`text-sm mt-1 font-semibold ${item.integrityStatus === 'Verified' ? 'text-green-400' : 'text-red-400'}`}>{item.integrityStatus}</p>
                      </div>
                      <div className="bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600">Collected From</p>
                        <p className="text-sm text-slate-800 mt-1">{item.collectedFrom}</p>
                      </div>
                      <div className="bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600">Collection Method</p>
                        <p className="text-sm text-slate-800 mt-1">{item.collectionMethod}</p>
                      </div>
                      <div className="bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600">Legal Hold Status</p>
                        <p className="text-sm text-orange-400 mt-1 font-semibold">{item.legalHoldStatus}</p>
                      </div>
                    </div>

                    <div className="mt-4 bg-sky-50 rounded p-3 border border-slate-300">
                      <p className="text-xs text-slate-600 mb-2 flex items-center gap-2"><Shield className="h-3 w-3" />File Hashes (Integrity Verification)</p>
                      <div className="space-y-1 font-mono text-xs">
                        <p className="text-slate-700">MD5: <span className="text-green-400">{item.hashMD5}</span></p>
                        <p className="text-slate-700">SHA1: <span className="text-green-400">{item.hashSHA1}</span></p>
                        <p className="text-slate-700">SHA256: <span className="text-green-400">{item.hashSHA256}</span></p>
                      </div>
                    </div>

                    <div className="mt-4 bg-sky-50 rounded p-3 border border-slate-300">
                      <p className="text-xs text-slate-600 mb-2 flex items-center gap-2"><Lock className="h-3 w-3" />Chain of Custody Log</p>
                      {item.chainOfCustodyLog.map((log, idx) => (
                        <p key={idx} className="text-xs text-slate-700 py-1 border-b border-slate-800 last:border-0">
                          {log}
                        </p>
                      ))}
                    </div>

                    <div className="mt-4 bg-sky-50 rounded p-3 border border-slate-300">
                      <p className="text-xs text-slate-600 mb-2 flex items-center gap-2"><Eye className="h-3 w-3" />Access History</p>
                      {item.accessHistory.map((access, idx) => (
                        <p key={idx} className="text-xs text-slate-700 bg-sky-100 rounded p-2 mb-1 last:mb-0">
                          {access}
                        </p>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {routeState.section === 'timeline' && (
            <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20">
              <h3 className="text-lg font-semibold text-slate-900 mb-4 flex items-center gap-2"><Clock3 className="h-5 w-5 text-cyan-400" />Timeline (Forensic Level)</h3>
              <div className="space-y-3">
                {selectedCase.timeline.map((entry) => (
                  <div key={entry.id} className="bg-sky-50/40 rounded-xl border-l-4 border-cyan-500 p-4">
                    <div className="flex items-start justify-between mb-2">
                      <p className="text-slate-900 font-medium text-lg">{entry.action}</p>
                      <span className={`px-3 py-1 rounded-full text-xs font-semibold ${entry.severityTag === 'Critical' ? 'bg-red-500/20 text-red-700 border border-red-500/30' : entry.severityTag === 'High' ? 'bg-orange-500/20 text-orange-700 border border-orange-500/30' : 'bg-yellow-500/20 text-yellow-700 border border-yellow-500/30'}`}>{entry.severityTag}</span>
                    </div>
                    
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mt-3">
                      <div className="bg-sky-50 rounded p-2 border border-slate-300">
                        <p className="text-xs text-slate-600">Event Type</p>
                        <p className="text-sm text-slate-800 mt-1">{entry.eventType}</p>
                      </div>
                      <div className="bg-sky-50 rounded p-2 border border-slate-300">
                        <p className="text-xs text-slate-600">Performed By</p>
                        <p className="text-sm text-slate-800 mt-1">
                          <InvestigatorLink investigatorId={entry.performedBy} onOpenInvestigator={openInvestigator} />
                        </p>
                      </div>
                      <div className="bg-sky-50 rounded p-2 border border-slate-300">
                        <p className="text-xs text-slate-600">Tool Used</p>
                        <p className="text-sm text-slate-800 mt-1">{entry.toolUsed}</p>
                      </div>
                      <div className="bg-sky-50 rounded p-2 border border-slate-300">
                        <p className="text-xs text-slate-600">Affected Asset</p>
                        <p className="text-sm text-slate-800 mt-1">{entry.affectedAsset}</p>
                      </div>
                      <div className="bg-sky-50 rounded p-2 border border-slate-300">
                        <p className="text-xs text-slate-600">Timestamp (UTC)</p>
                        <p className="text-sm text-slate-800 mt-1 font-mono text-xs">{entry.dateTime}</p>
                      </div>
                      <div className="bg-sky-50 rounded p-2 border border-slate-300">
                        <p className="text-xs text-slate-600">Local Time (EST)</p>
                        <p className="text-sm text-slate-800 mt-1 font-mono text-xs">{entry.localTime}</p>
                      </div>
                    </div>

                    <div className="mt-3 bg-sky-50 rounded p-3 border border-slate-300">
                      <p className="text-xs text-slate-600 mb-1">Notes</p>
                      <p className="text-sm text-slate-700">{entry.notes}</p>
                    </div>

                    <div className="mt-3 flex items-center gap-3">
                      <span className={`px-2 py-1 rounded-full text-xs ${entry.systemAction ? 'bg-purple-500/15 text-purple-700 border border-purple-500/30' : 'bg-blue-500/15 text-blue-700 border border-blue-500/30'}`}>
                        {entry.systemAction ? 'System Action' : 'Manual Action'}
                      </span>
                      {entry.correlatedEvents && entry.correlatedEvents.length > 0 && (
                        <span className="text-xs text-slate-600">
                          Correlated: {entry.correlatedEvents.join(', ')}
                        </span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {routeState.section === 'alerts' && (
            <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20">
              <h3 className="text-lg font-semibold text-slate-900 mb-4 flex items-center gap-2"><BadgeAlert className="h-5 w-5 text-cyan-400" />Alerts (SOC Style)</h3>
              <div className="space-y-4">
                {selectedCase.alerts.map((alert) => (
                  <div key={alert.id} className="bg-sky-50/40 rounded-xl border border-slate-300 p-5">
                    <div className="flex items-start justify-between mb-3">
                      <div>
                        <p className="text-slate-900 font-medium text-lg">{alert.alert}</p>
                        <p className="text-xs text-slate-700 mt-1">Alert ID: {alert.alertId}</p>
                      </div>
                      <span className={badgeClasses(alert.severity)}>{alert.severity}</span>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3 mt-4">
                      <div className="bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600">Detection Rule</p>
                        <p className="text-sm text-slate-800 mt-1">{alert.detectionRule}</p>
                      </div>
                      <div className="bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600">Triggered By</p>
                        <p className="text-sm text-slate-800 mt-1">{alert.triggeredBy}</p>
                      </div>
                      <div className="bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600">Confidence Score</p>
                        <p className="text-sm text-green-400 mt-1 font-semibold">{Math.round(alert.confidenceScore * 100)}%</p>
                      </div>
                      <div className="bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600">False Positive Probability</p>
                        <p className="text-sm text-yellow-400 mt-1">{Math.round(alert.falsePositiveProb * 100)}%</p>
                      </div>
                      <div className="bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600">Linked Threat Intel</p>
                        <p className="text-sm text-red-400 mt-1 font-mono">{alert.linkedThreatIntel}</p>
                      </div>
                      <div className="bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600">MTTR</p>
                        <p className="text-sm text-cyan-400 mt-1 font-semibold">{alert.mttr}</p>
                      </div>
                    </div>

                    <div className="mt-4 bg-sky-50 rounded p-3 border border-slate-300">
                      <p className="text-xs text-slate-600 mb-2">Response Action Taken</p>
                      <p className="text-sm text-slate-700">{alert.responseActionTaken}</p>
                    </div>

                    <div className="mt-3 flex items-center gap-3">
                      <span className="text-xs text-slate-600">
                        Assigned to: <InvestigatorLink investigatorId={alert.assignedInvestigator} onOpenInvestigator={openInvestigator} />
                      </span>
                      <span className={`px-2 py-1 rounded-full text-xs ${alert.escalationStatus === 'Escalated to L3' ? 'bg-red-500/15 text-red-700 border border-red-500/30' : 'bg-yellow-500/15 text-yellow-700 border border-yellow-500/30'}`}>
                        {alert.escalationStatus}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {routeState.section === 'analysis' && (
            <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20">
              <h3 className="text-lg font-semibold text-slate-900 mb-4 flex items-center gap-2"><Target className="h-5 w-5 text-cyan-400" />Analysis (Neural Engine Pro)</h3>
              <div className="space-y-4">
                {selectedCase.analysis.map((finding) => (
                  <div key={finding.id} className="bg-sky-50/40 rounded-xl border border-slate-300 p-5">
                    <div className="flex items-start justify-between mb-3">
                      <div className="flex-1">
                        <p className="text-slate-900 font-medium text-lg">{finding.summary}</p>
                        <p className="text-xs text-slate-700 mt-1">Analysis ID: {finding.id}</p>
                      </div>
                      <span className={`px-3 py-1 rounded-full text-xs font-semibold ${finding.investigationTag === 'AI' ? 'bg-purple-500/20 text-purple-700 border border-purple-500/30' : 'bg-blue-500/20 text-blue-700 border border-blue-500/30'}`}>
                        {finding.investigationTag}
                      </span>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3 mt-4">
                      <div className="bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600">AI Model Version</p>
                        <p className="text-sm text-slate-800 mt-1">{finding.aiModelVersion}</p>
                      </div>
                      <div className="bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600">Analysis Type</p>
                        <p className="text-sm text-slate-800 mt-1">{finding.analysisType}</p>
                      </div>
                      <div className="bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600">Confidence %</p>
                        <div className="mt-1">
                          <p className="text-sm text-green-400 font-semibold">{finding.confidencePercent}%</p>
                          <div className="w-full bg-slate-300 rounded-full h-2 mt-1">
                            <div className="h-full bg-green-500 rounded-full" style={{ width: `${finding.confidencePercent}%` }}></div>
                          </div>
                        </div>
                      </div>
                      <div className="bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600">Threat Classification</p>
                        <p className="text-sm text-red-400 mt-1 font-semibold">{finding.threatClassification}</p>
                      </div>
                      <div className="bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600">Performed By</p>
                        <p className="text-sm text-slate-800 mt-1">
                          <InvestigatorLink investigatorId={finding.performedBy} onOpenInvestigator={openInvestigator} />
                        </p>
                      </div>
                      <div className="bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600">Privilege Escalation Chain</p>
                        <p className="text-sm text-orange-400 mt-1 font-mono text-xs">{finding.privilegeEscalationChain}</p>
                      </div>
                    </div>

                    <div className="mt-4 bg-sky-50 rounded p-3 border border-slate-300">
                      <p className="text-xs text-slate-600 mb-2 flex items-center gap-2"><FileText className="h-3 w-3" />Root Cause Analysis</p>
                      <p className="text-sm text-slate-700">{finding.rootCauseAnalysis}</p>
                    </div>

                    <div className="mt-3 bg-sky-50 rounded p-3 border border-slate-300">
                      <p className="text-xs text-slate-600 mb-2 flex items-center gap-2"><Zap className="h-3 w-3" />Lateral Movement Detection</p>
                      <p className="text-sm text-slate-700">{finding.lateralMovementDetection}</p>
                    </div>

                    <div className="mt-3 bg-sky-50 rounded p-3 border border-slate-300">
                      <p className="text-xs text-slate-600 mb-2 flex items-center gap-2"><Shield className="h-3 w-3" />Indicators of Compromise (IOCs)</p>
                      <div className="space-y-1 mt-2">
                        {finding.indicatorsOfCompromise.map((ioc, idx) => (
                          <div key={idx} className="bg-sky-100 rounded p-2 border border-red-500/20">
                            <p className="text-xs text-red-700 font-mono">{ioc}</p>
                          </div>
                        ))}
                      </div>
                    </div>

                    <div className="mt-3 bg-sky-50 rounded p-3 border border-slate-300">
                      <p className="text-xs text-slate-600 mb-2">Risk Assessment Summary</p>
                      <p className="text-sm text-slate-700">{finding.riskAssessmentSummary}</p>
                    </div>

                    <div className="mt-3 bg-sky-50 rounded p-3 border border-green-500/20">
                      <p className="text-xs text-slate-600 mb-2 flex items-center gap-2"><CheckCircle2 className="h-3 w-3" />Recommended Mitigation Steps</p>
                      <ul className="space-y-1 mt-2">
                        {finding.recommendedMitigationSteps.map((step, idx) => (
                          <li key={idx} className="text-sm text-green-300 flex items-start gap-2">
                            <span className="text-green-500 mt-1">•</span>
                            <span>{step}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {routeState.section === 'notes' && (
            <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20">
              <h3 className="text-lg font-semibold text-slate-900 mb-4 flex items-center gap-2"><MessageSquare className="h-5 w-5 text-cyan-400" />Notes (Professional Collaboration)</h3>
              <div className="space-y-4">
                {selectedCase.notes.map((note) => (
                  <div key={note.id} className="bg-sky-50/40 rounded-xl border border-slate-300 p-5">
                    <div className="flex items-start justify-between mb-3">
                      <div>
                        <p className="text-xs text-slate-700">Note ID: {note.id}</p>
                        <p className="text-sm text-slate-600 mt-1">
                          Author: <InvestigatorLink investigatorId={note.author} onOpenInvestigator={openInvestigator} />
                        </p>
                      </div>
                      <div className="flex gap-2">
                        <span className={badgeClasses(note.noteType)}>{note.noteType}</span>
                        <span className={`px-2 py-1 rounded-full text-xs ${note.visibilityLevel === 'Restricted' ? 'bg-red-500/15 text-red-700 border border-red-500/30' : 'bg-green-500/15 text-green-300 border border-green-500/30'}`}>
                          {note.visibilityLevel}
                        </span>
                      </div>
                    </div>

                    <div className="bg-sky-50 rounded p-4 border border-slate-300 mt-3">
                      <p className="text-sm text-slate-800 leading-relaxed">{note.text}</p>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mt-4">
                      <div className="bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600">Edited By</p>
                        <p className="text-sm text-slate-800 mt-1">{note.editedBy}</p>
                      </div>
                      <div className="bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600">Approval Required</p>
                        <p className={`text-sm mt-1 font-semibold ${note.approvalRequired ? 'text-orange-400' : 'text-green-400'}`}>
                          {note.approvalRequired ? 'Yes' : 'No'}
                        </p>
                      </div>
                    </div>

                    {note.attachments && note.attachments.length > 0 && (
                      <div className="mt-3 bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600 mb-2">Attachments</p>
                        <div className="space-y-1">
                          {note.attachments.map((attachment, idx) => (
                            <div key={idx} className="flex items-center gap-2 text-sm text-cyan-700">
                              <FileText className="h-4 w-4" />
                              {attachment}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {note.versionHistory && note.versionHistory.length > 0 && (
                      <div className="mt-3 bg-sky-50 rounded p-3 border border-slate-300">
                        <p className="text-xs text-slate-600 mb-2">Version History</p>
                        <div className="space-y-1">
                          {note.versionHistory.map((version, idx) => (
                            <p key={idx} className="text-xs text-slate-700">{version}</p>
                          ))}
                        </div>
                      </div>
                    )}

                    {note.mentions && note.mentions.length > 0 && (
                      <div className="mt-3 flex flex-wrap gap-2">
                        <span className="text-xs text-slate-600">Mentions:</span>
                        {note.mentions.map((mentionId) => (
                          <button key={mentionId} onClick={() => openInvestigator(mentionId)} className="px-2 py-1 rounded-full text-xs bg-cyan-500/15 text-cyan-700 border border-cyan-500/30 hover:bg-cyan-500/25">
                            @{(investigatorsById[mentionId]?.name || mentionId).toLowerCase().replace(/\s+/g, '.')}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {routeState.section === 'closure' && (
            <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20">
              <h3 className="text-lg font-semibold text-slate-900 mb-4 flex items-center gap-2"><CheckCircle2 className="h-5 w-5 text-cyan-400" />Case Closure (Enterprise Level)</h3>
              
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
                <InfoItem label="Closed By" value={selectedCase.closure.closedBy} />
                <InfoItem label="Reviewer Name" value={selectedCase.closure.reviewerName} />
                <InfoItem label="Approval Workflow Status" value={selectedCase.closure.approvalWorkflowStatus} />
                <InfoItem label="Final Severity Rating" value={selectedCase.closure.finalSeverityRating} />
                <InfoItem label="Resolution Category" value={selectedCase.closure.resolutionCategory} />
                <InfoItem label="Policy Updated" value={selectedCase.closure.policyUpdated} />
                <InfoItem label="Approved By" value={selectedCase.closure.approvedBy || 'Pending'} />
                <InfoItem label="Compliance Report Generated" value={selectedCase.closure.complianceReportGenerated} />
                <InfoItem label="Case Reopen Option" value={selectedCase.closure.caseReopenOption} />
                <InfoItem label="Post-Incident Review Date" value={selectedCase.closure.postIncidentReviewDate || 'Not Scheduled'} />
              </div>

              <div className="mt-6 bg-sky-50 rounded p-4 border border-slate-300">
                <p className="text-xs text-slate-600 mb-2">Lessons Learned</p>
                <p className="text-sm text-slate-700">
                  {selectedCase.closure.lessonsLearned || 'Not yet documented. This section will contain insights and improvements identified during case resolution.'}
                </p>
              </div>

              <div className="mt-4 bg-sky-50 rounded p-4 border border-slate-300">
                <p className="text-xs text-slate-600 mb-2">Preventive Controls Implemented</p>
                <p className="text-sm text-slate-700">
                  {selectedCase.closure.preventiveControlsImplemented || 'Not yet documented. List of security controls and mitigations implemented to prevent recurrence.'}
                </p>
              </div>

              <div className="mt-6 p-4 bg-yellow-500/10 border border-yellow-500/30 rounded-lg">
                <div className="flex items-start gap-3">
                  <BadgeAlert className="h-5 w-5 text-yellow-400 mt-0.5" />
                  <div>
                    <p className="text-sm font-semibold text-yellow-700">Closure Status</p>
                    <p className="text-xs text-slate-700 mt-1">
                      {selectedCase.closure.closedBy === 'Not Closed' 
                        ? 'This case is still active and pending closure. Complete all required sections and obtain approval before closing.'
                        : 'Case has been officially closed and archived.'}
                    </p>
                  </div>
                </div>
              </div>
            </div>
          )}

          {routeState.section === 'metrics' && (
            <div className="space-y-6">
              <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20">
                <h3 className="text-lg font-semibold text-slate-900 mb-4 flex items-center gap-2"><BarChart3 className="h-5 w-5 text-cyan-400" />Case Metrics & Analytics</h3>
                
                <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
                  <div className="bg-sky-50/40 border border-slate-300 rounded-lg p-4">
                    <div className="flex items-center justify-between mb-2">
                      <Clock className="h-5 w-5 text-blue-400" />
                      <span className="text-xs text-slate-600">Investigation Time</span>
                    </div>
                    <p className="text-2xl font-bold text-slate-900">{selectedCase.metrics.totalInvestigationTime}</p>
                    <p className="text-xs text-slate-600 mt-1">Total Hours Logged</p>
                  </div>

                  <div className="bg-sky-50/40 border border-slate-300 rounded-lg p-4">
                    <div className="flex items-center justify-between mb-2">
                      <FileCheck2 className="h-5 w-5 text-green-400" />
                      <span className="text-xs text-slate-600">Evidence</span>
                    </div>
                    <p className="text-2xl font-bold text-slate-900">{selectedCase.metrics.evidenceCount}</p>
                    <p className="text-xs text-slate-600 mt-1">Artifacts Collected</p>
                  </div>

                  <div className="bg-sky-50/40 border border-slate-300 rounded-lg p-4">
                    <div className="flex items-center justify-between mb-2">
                      <BadgeAlert className="h-5 w-5 text-orange-400" />
                      <span className="text-xs text-slate-600">Alerts</span>
                    </div>
                    <p className="text-2xl font-bold text-slate-900">{selectedCase.metrics.alertsCorrelated}</p>
                    <p className="text-xs text-slate-600 mt-1">Correlated Events</p>
                  </div>

                  <div className="bg-sky-50/40 border border-slate-300 rounded-lg p-4">
                    <div className="flex items-center justify-between mb-2">
                      <Zap className="h-5 w-5 text-yellow-400" />
                      <span className="text-xs text-slate-600">Response Time</span>
                    </div>
                    <p className="text-2xl font-bold text-slate-900">{selectedCase.metrics.responseTime}</p>
                    <p className="text-xs text-slate-600 mt-1">Initial Response</p>
                  </div>
                </div>
              </div>

              <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20">
                <h3 className="text-sm font-semibold text-slate-900 mb-4 flex items-center gap-2"><Target className="h-4 w-4 text-purple-400" />AI Accuracy Impact</h3>
                <div className="bg-sky-50/40 border border-slate-300 rounded-lg p-5">
                  <div className="flex items-center justify-between mb-3">
                    <span className="text-sm text-slate-600">AI Detection Confidence</span>
                    <span className={`text-xl font-bold ${selectedCase.metrics.aiAccuracyImpact >= 80 ? 'text-green-400' : selectedCase.metrics.aiAccuracyImpact >= 60 ? 'text-yellow-400' : 'text-orange-400'}`}>
                      {selectedCase.metrics.aiAccuracyImpact}%
                    </span>
                  </div>
                  <div className="w-full bg-slate-300 rounded-full h-4 overflow-hidden">
                    <div className={`h-full ${selectedCase.metrics.aiAccuracyImpact >= 80 ? 'bg-green-500' : selectedCase.metrics.aiAccuracyImpact >= 60 ? 'bg-yellow-500' : 'bg-orange-500'}`} style={{ width: `${selectedCase.metrics.aiAccuracyImpact}%` }}></div>
                  </div>
                  <p className="text-xs text-slate-600 mt-2">Average confidence score across all AI-powered analyses</p>
                </div>
              </div>

              <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20">
                <h3 className="text-sm font-semibold text-slate-900 mb-4 flex items-center gap-2"><TrendingUp className="h-4 w-4 text-cyan-400" />Investigation Timeline Breakdown</h3>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <div className="bg-sky-50/40 border border-slate-300 rounded-lg p-4">
                    <p className="text-xs text-slate-600 mb-2">Detection to Response</p>
                    <p className="text-xl font-bold text-cyan-400">{selectedCase.metrics.responseTime}</p>
                  </div>
                  <div className="bg-sky-50/40 border border-slate-300 rounded-lg p-4">
                    <p className="text-xs text-slate-600 mb-2">Evidence Collection</p>
                    <p className="text-xl font-bold text-blue-400">{selectedCase.metrics.evidenceCount} items</p>
                  </div>
                  <div className="bg-sky-50/40 border border-slate-300 rounded-lg p-4">
                    <p className="text-xs text-slate-600 mb-2">Total Investigation</p>
                    <p className="text-xl font-bold text-purple-400">{selectedCase.metrics.totalInvestigationTime}</p>
                  </div>
                </div>
              </div>

              <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20">
                <h3 className="text-sm font-semibold text-slate-900 mb-4 flex items-center gap-2"><Activity className="h-4 w-4 text-green-400" />Activity Heatmap</h3>
                <div className="bg-sky-50/40 border border-slate-300 rounded-lg p-5">
                  <div className="space-y-3">
                    {selectedCase.investigators.map((inv) => (
                      <div key={inv.investigatorId} className="flex items-center gap-3">
                        <div className="w-32 text-sm text-slate-700 truncate">
                          {investigatorsById[inv.investigatorId]?.name}
                        </div>
                        <div className="flex-1">
                          <div className="w-full bg-slate-300 rounded-full h-6 overflow-hidden relative">
                            <div 
                              className="h-full bg-gradient-to-r from-cyan-500 to-purple-500" 
                              style={{ width: `${inv.caseContributionPercent}%` }}
                            ></div>
                            <span className="absolute inset-0 flex items-center justify-center text-xs font-semibold text-slate-900">
                              {inv.caseContributionPercent}%
                            </span>
                          </div>
                        </div>
                        <div className="text-xs text-slate-600 w-16 text-right">
                          {inv.investigationHoursLogged}h
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              <div className="glass-panel rounded-2xl p-6 border border-cyan-500/20">
                <h3 className="text-sm font-semibold text-slate-900 mb-4 flex items-center gap-2"><Award className="h-4 w-4 text-yellow-400" />Performance Summary</h3>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="bg-sky-50/40 border border-slate-300 rounded-lg p-4">
                    <p className="text-xs text-slate-600 mb-3">Case Status</p>
                    <div className="flex items-center justify-between">
                      <span className={badgeClasses(selectedCase.status)}>{selectedCase.status}</span>
                      <span className="text-sm text-slate-700">{selectedCase.priority} Priority</span>
                    </div>
                  </div>
                  <div className="bg-sky-50/40 border border-slate-300 rounded-lg p-4">
                    <p className="text-xs text-slate-600 mb-3">Risk Assessment</p>
                    <div className="flex items-center justify-between">
                      <span className="text-2xl font-bold text-red-400">{selectedCase.riskScore}/100</span>
                      <span className="text-sm text-slate-700">{selectedCase.businessImpact} Impact</span>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}





