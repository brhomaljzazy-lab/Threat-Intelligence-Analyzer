export interface AttackStage {
  id: string;
  title: string;
  subtitle: string;
  attackerBehavior: string;
  defenderStop: string;
  tactic: string;
}

export const ATTACK_STAGES: AttackStage[] = [
  {
    id: 'initial-access',
    title: 'Initial access',
    subtitle: 'Get in',
    attackerBehavior:
      'Reported entry points include VPN services without MFA, valid stolen credentials, and exploitation of vulnerable edge devices.',
    defenderStop:
      'Enforce phishing-resistant MFA. Patch internet-facing devices listed in CISA’s Known Exploited Vulnerabilities catalog.',
    tactic: 'Initial Access',
  },
  {
    id: 'foothold',
    title: 'Foothold',
    subtitle: 'Stay in',
    attackerBehavior:
      'Attackers create new accounts and use credential-dumping tools to gain higher privileges.',
    defenderStop:
      'Alert on new admin accounts and on credential-dumping behavior. Tier admin accounts and limit local admin rights.',
    tactic: 'Persistence, Privilege Escalation, Credential Access',
  },
  {
    id: 'movement',
    title: 'Movement',
    subtitle: 'Spread',
    attackerBehavior:
      'Network scanning, then remote desktop and remote-management tools to reach servers.',
    defenderStop:
      'Segment the network. Alert on unapproved remote-access software and unusual internal logins.',
    tactic: 'Discovery, Lateral Movement',
  },
  {
    id: 'evasion',
    title: 'Evasion',
    subtitle: 'Hide',
    attackerBehavior:
      'Security tools are disabled or tampered with before the main attack. In one August 2026 incident reported by Huntress, an affiliate rebooted a host into Safe Mode with Networking to take EDR offline. Treat that as a single case, not proof of how often Akira does this.',
    defenderStop:
      'Use tamper protection on EDR. Alert when security services stop or change, and on unexpected Safe Mode reboots.',
    tactic: 'Defense Evasion (mapping and version pending)',
  },
  {
    id: 'exfiltration',
    title: 'Exfiltration',
    subtitle: 'Steal',
    attackerBehavior:
      'Data is copied to attacker-controlled storage with file-transfer utilities before encryption.',
    defenderStop:
      'Monitor and limit outbound transfers. Alert on bulk uploads and file-sync tools.',
    tactic: 'Exfiltration',
  },
  {
    id: 'impact',
    title: 'Impact',
    subtitle: 'Encrypt',
    attackerBehavior:
      'Windows hosts and VMware ESXi virtual machines are encrypted. A ransom note appears and a leak is threatened.',
    defenderStop:
      'Keep offline or immutable tested backups. Lock down hypervisor management. Rehearse the ransomware playbook.',
    tactic: 'Impact',
  },
];

export const STATIC_PROPERTIES = [
  {
    property: 'SHA-256',
    value: '0b5b31af5956158bfbd14f6cbf4f1bca23c5d16a40dbf3758f3289146c565f43',
    mono: true,
  },
  {
    property: 'File type',
    value: 'Win32 EXE, PE32+ executable (GUI), x86-64, for Microsoft Windows',
    mono: false,
  },
  {
    property: 'Compiler / linker',
    value: 'Microsoft Visual C/C++ 19.36.32822 · Microsoft Linker 14.36.32822 (Visual Studio 2022, 17.6)',
    mono: false,
  },
  {
    property: 'File size',
    value: '1,005.00 KB (1,029,120 bytes)',
    mono: false,
  },
  {
    property: 'Creation time',
    value: '2023-12-28 14:49:57 UTC',
    mono: true,
  },
  {
    property: 'First submission / first seen in the wild',
    value: '2024-03-28 13:21:41 UTC / 2024-03-29 11:35:26 UTC',
    mono: true,
  },
  {
    property: 'Last submission / last analysis',
    value: '2026-04-22 18:17:48 UTC / 2026-11-21 07:34:03 UTC',
    mono: true,
  },
];

export const DROPPED_FILES = [
  {
    artifact: '4 files ending in .arika',
    note: 'Consistent with the ransomware context. An extension alone does not prove successful encryption.',
  },
  {
    artifact: 'akira_readme.txt',
    note: 'Contents were not captured, so no note text, Tor address or victim ID is reported.',
  },
  {
    artifact: 'Log-22-07-2024-08-55-11.txt',
    note: 'Log text artifact. Hashes in the IOC table below.',
  },
  {
    artifact: 'powershell.exe.log',
    note: 'Source of the shadow-copy deletion command.',
  },
];

export const THREAT_ASSESSMENT = [
  {
    area: 'File reputation',
    assessment: 'High concern',
    tone: 'alert' as const,
    reason: '5 detections and ransomware-related labels',
  },
  {
    area: 'Recovery inhibition',
    assessment: 'Strong evidence',
    tone: 'alert' as const,
    reason: 'PowerShell log removes Win32_Shadowcopy objects',
  },
  {
    area: 'File encryption',
    assessment: 'Platform mapping',
    tone: 'amber' as const,
    reason: 'T1486 in VirusTotal and .arika files listed, but no direct encryption telemetry',
  },
  {
    area: 'Network attribution',
    assessment: 'Inconclusive',
    tone: 'muted' as const,
    reason: 'Only Microsoft/Bing domains visible, IP context incomplete',
  },
  {
    area: 'Actor attribution',
    assessment: 'Not established',
    tone: 'muted' as const,
    reason: 'No actor-specific evidence captured',
  },
];

export type EvidenceStatus = 'Observed' | 'VT mapping' | 'Layer only';

export interface MitreTechnique {
  id: string;
  name: string;
  tactics: string[];
  color: 'red' | 'orange' | '';
  status: EvidenceStatus;
  evidence: string;
  inLayer: boolean;
}

export const MITRE_TECHNIQUES: MitreTechnique[] = [
  {
    id: 'T1059.001',
    name: 'Command and Scripting Interpreter: PowerShell',
    tactics: ['execution'],
    color: 'orange',
    status: 'Observed',
    evidence: 'powershell.exe.log contains the PowerShell command. Strong mapping.',
    inLayer: true,
  },
  {
    id: 'T1490',
    name: 'Inhibit System Recovery',
    tactics: ['impact'],
    color: 'red',
    status: 'Observed',
    evidence: 'Command removes Win32_Shadowcopy objects. Successful deletion not independently verified.',
    inLayer: true,
  },
  {
    id: 'T1486',
    name: 'Data Encrypted for Impact',
    tactics: ['impact'],
    color: 'red',
    status: 'VT mapping',
    evidence: '3 associated observations in VirusTotal. .arika files are consistent with ransomware, but no direct encryption telemetry was captured.',
    inLayer: true,
  },
  {
    id: 'T1489',
    name: 'Service Stop',
    tactics: ['impact'],
    color: 'orange',
    status: 'VT mapping',
    evidence: '1 observation in VirusTotal. Service name and event were not visible.',
    inLayer: true,
  },
  {
    id: 'T1485',
    name: 'Data Destruction',
    tactics: ['impact'],
    color: '',
    status: 'VT mapping',
    evidence: '1 observation in VirusTotal. Details not captured. Not yet in the Navigator layer.',
    inLayer: false,
  },
  {
    id: 'T1047',
    name: 'Windows Management Instrumentation',
    tactics: ['execution'],
    color: 'red',
    status: 'Layer only',
    evidence: 'In the layer, but evidence not documented. The WMI cmdlets in the PowerShell command may support it. Confirm before keeping.',
    inLayer: true,
  },
  {
    id: 'T1547.001',
    name: 'Registry Run Keys / Startup Folder',
    tactics: ['persistence', 'privilege-escalation'],
    color: 'orange',
    status: 'Layer only',
    evidence: 'In the layer under persistence and privilege escalation, evidence not documented.',
    inLayer: true,
  },
  {
    id: 'T1055',
    name: 'Process Injection',
    tactics: ['privilege-escalation', 'stealth'],
    color: 'orange',
    status: 'Layer only',
    evidence: 'In the layer under stealth and privilege escalation, evidence not documented.',
    inLayer: true,
  },
];

export const NAVIGATOR_TACTICS = [
  { id: 'execution', label: 'Execution' },
  { id: 'persistence', label: 'Persistence' },
  { id: 'privilege-escalation', label: 'Privilege escalation' },
  { id: 'stealth', label: 'Stealth' },
  { id: 'impact', label: 'Impact' },
];

export interface IocRecord {
  hash: string;
  context: string;
  category: 'Executable' | '.arika' | 'Other';
}

export const IOC_RECORDS: IocRecord[] = [
  {
    hash: '0b5b31af5956158bfbd14f6cbf4f1bca23c5d16a40dbf3758f3289146c565f43',
    context: 'Primary executable',
    category: 'Executable',
  },
  {
    hash: '9f2fb9d85c74f8a886b36171278a69323f5c80927f751626e8819b5aa5010a63',
    context: 'Dropped 465ce1d315a25020498475cd0e470c2b.arika',
    category: '.arika',
  },
  {
    hash: '41bc5c71280e0e58b84234b728480a13bcb0b588ad62b9050bda4a2fef2e2040',
    context: 'Dropped 65f18c22a26d786d58baf03327b3a4b6.arika',
    category: '.arika',
  },
  {
    hash: '34e68908e3072f3b50b848911e3ae36f5d6a79370ed78243ba7c26bc9b2a52c7',
    context: 'Dropped 74cc718391507614c9a3d103718c64bb.arika',
    category: '.arika',
  },
  {
    hash: '4a633ff1be3d4da2658a0293bbb735007f48f132d8428f0ccbfddf46f91614d2',
    context: 'Dropped 7fec21679f22accab488688e6e88d9a6.arika',
    category: '.arika',
  },
  {
    hash: '1feee87449f929e84e88eedf442fd36303cc7b885b4e3ed07a9f1b4780929f50',
    context: 'akira_readme.txt',
    category: 'Other',
  },
  {
    hash: 'd08ae6c1bb0cef0ad43f0ca42e0cf64a7f45b0c894765423c1d0b9db5a2c4a0b',
    context: 'Log-22-07-2024-08-55-11.txt',
    category: 'Other',
  },
  {
    hash: 'eb31de72690dc3041e4f8e7216fe26e0fd291831721d94083383d52e5bbebd56',
    context: 'powershell.exe.log',
    category: 'Other',
  },
];

export const TIMELINE_EVENTS = [
  {
    step: '01',
    date: '2023',
    detail: 'Akira first observed. Early encryptor written in C++, files renamed with the .akira extension.',
  },
  {
    step: '02',
    date: 'August 2023',
    detail: 'Some attacks begin using the “Megazord” variant. A Linux variant for VMware ESXi is also reported.',
  },
  {
    step: '03',
    date: '18 April 2024',
    detail: 'CISA, FBI and partners publish joint advisory AA24-109A.',
  },
  {
    step: '04',
    date: 'Late September 2025',
    detail: 'CISA cites about $244.17 million in claimed proceeds.',
  },
  {
    step: '05',
    date: '13 November 2025',
    detail: 'Advisory updated with new tactics, indicators and detection guidance. It highlights risk to critical infrastructure.',
  },
  {
    step: '06',
    date: '12 August 2026',
    detail: 'Huntress reports one Akira incident in which an affiliate used Safe Mode with Networking to impair endpoint protection. The encryptor failed in that case. Treated here as a single observation.',
  },
];

export const RISK_SCENARIOS = [
  {
    scenario: 'VPN compromise with stolen or guessed credentials, no MFA',
    likelihood: 'High' as const,
    impact: 'Network foothold, full intrusion chain',
  },
  {
    scenario: 'Exploitation of unpatched edge or backup software',
    likelihood: 'High' as const,
    impact: 'Initial access or privilege escalation',
  },
  {
    scenario: 'Mass data theft followed by leak threat',
    likelihood: 'High' as const,
    impact: 'Fines, reputational damage',
  },
  {
    scenario: 'Hypervisor encryption',
    likelihood: 'Medium' as const,
    impact: 'Prolonged multi-system outage',
  },
  {
    scenario: 'Backup destruction',
    likelihood: 'Medium' as const,
    impact: 'No recovery without paying',
  },
];

export const SOURCE_GRADINGS = [
  {
    source: 'CISA/FBI/HHS advisory AA24-109A, updated Nov 2025',
    type: 'Government advisory',
    grade: 'A',
    use: 'Primary evidence for history, tactics, indicators',
  },
  {
    source: 'CISA alert on the November 2025 update',
    type: 'Government alert',
    grade: 'A',
    use: 'Confirms scope of the update',
  },
  {
    source: 'CISA #StopRansomware index',
    type: 'Government',
    grade: 'A',
    use: 'Context among other advisories',
  },
  {
    source: 'TechTarget HealthTech Security',
    type: 'Trade press',
    grade: 'B',
    use: 'Reports the $244.17M figure attributed to CISA',
  },
  {
    source: 'IDTechWire',
    type: 'Trade press',
    grade: 'C',
    use: '“FBI top five” claim needs a primary source',
  },
  {
    source: 'ISC2 forum, WaterISAC',
    type: 'Community',
    grade: 'C',
    use: 'Re-distribution only, no independent value',
  },
  {
    source: 'Huntress, “Akira Hits Safe Mode” (12 Aug 2026)',
    type: 'Vendor incident report',
    grade: 'B (provisional)',
    use: 'Direct observation of one incident, not evidence of prevalence',
  },
];

export type PriorityLevel = 1 | 2 | 3;

export interface Recommendation {
  priority: PriorityLevel;
  label: 'Critical' | 'High' | 'Medium';
  action: string;
  why: string;
}

export const RECOMMENDATIONS: Recommendation[] = [
  {
    priority: 1,
    label: 'Critical',
    action: 'Enforce MFA, preferably phishing-resistant, on VPN, remote access, email and admin accounts',
    why: 'Reduces risk from password-only remote access. Pair with patching, since MFA does not stop edge-device exploitation',
  },
  {
    priority: 1,
    label: 'Critical',
    action: 'Patch known exploited vulnerabilities on edge devices, VPN, hypervisors and backup software within days (our proposed target; CISA sets no timeline)',
    why: 'Top action in the advisory; attackers favor known flaws',
  },
  {
    priority: 2,
    label: 'High',
    action: 'Keep offline or immutable, tested backups with credentials separate from the domain',
    why: 'Preserves recovery and weakens extortion',
  },
  {
    priority: 2,
    label: 'High',
    action: 'Harden ESXi: restrict the management network, disable unneeded services, monitor logins',
    why: 'Prevents one-step mass encryption',
  },
  {
    priority: 2,
    label: 'High',
    action: 'Hunt and alert on PowerShell using Win32_Shadowcopy with Remove-WmiObject, and on unexpected shadow-copy deletion',
    why: 'Seen in the analyzed sample (powershell.exe.log). Detects recovery inhibition early',
  },
  {
    priority: 3,
    label: 'Medium',
    action: 'Deploy EDR and alert on credential dumping, new admins, disabled security tools, unapproved remote tools',
    why: 'Catches behaviors that persist when indicators change',
  },
  {
    priority: 3,
    label: 'Medium',
    action: 'Alert on bursts of failed VPN logins and on unexpected reboots into Safe Mode',
    why: 'Matches steps in one 2026 Huntress case. Single-incident evidence',
  },
  {
    priority: 3,
    label: 'Medium',
    action: 'Monitor and limit outbound transfers; alert on bulk uploads',
    why: 'Detects theft before encryption',
  },
  {
    priority: 3,
    label: 'Medium',
    action: 'Segment networks and apply least privilege with tiered admin accounts',
    why: 'Limits how far an intruder can spread',
  },
  {
    priority: 3,
    label: 'Medium',
    action: 'Load current indicators from CISA’s STIX files into SIEM/EDR with expiry dates',
    why: 'Cheap detection of known infrastructure',
  },
  {
    priority: 3,
    label: 'Medium',
    action: 'Write and rehearse a ransomware playbook covering legal, communications and law-enforcement reporting',
    why: 'Cuts decision time during an incident',
  },
  {
    priority: 3,
    label: 'Medium',
    action: 'Add the sample file hashes to detection content after validating them; do not block Microsoft/Bing domains from this sandbox report',
    why: 'Hashes are the only validated IOCs from the sample analysis',
  },
];

export const REMEDIATION_PLAN = [
  {
    phase: 'Immediate',
    actions: 'MFA on remote access. Emergency patching of edge and backup systems. Test backup restores.',
    owner: 'IT Operations, Security Lead',
    timeframe: '0–30 days',
  },
  {
    phase: 'Short term',
    actions: 'EDR coverage and detections. Outbound monitoring. Hypervisor hardening. Load current indicators.',
    owner: 'SOC, Infrastructure',
    timeframe: '30–90 days',
  },
  {
    phase: 'Medium term',
    actions: 'Network segmentation. Privileged access management. Credential hygiene campaign.',
    owner: 'Network Architect, IAM',
    timeframe: '3–9 months',
  },
  {
    phase: 'Ongoing',
    actions: 'Ransomware tabletop exercises. Quarterly review of advisory updates.',
    owner: 'CISO, Incident Response Lead',
    timeframe: 'Every 3–6 months',
  },
];

export const ATTCK_CROSSCHECK = [
  { id: 'T1059.001', name: 'Command and Scripting Interpreter: PowerShell', status: 'Observed', modelLabel: 'TECHNIQUE', agrees: true },
  { id: 'T1490', name: 'Inhibit System Recovery', status: 'Observed', modelLabel: 'TECHNIQUE', agrees: true },
  { id: 'T1486', name: 'Data Encrypted for Impact', status: 'VT mapping', modelLabel: 'TECHNIQUE', agrees: true },
  { id: 'T1489', name: 'Service Stop', status: 'VT mapping', modelLabel: 'TECHNIQUE', agrees: true },
  { id: 'T1485', name: 'Data Destruction', status: 'VT mapping', modelLabel: 'TACTIC', agrees: false },
  { id: 'T1047', name: 'Windows Management Instrumentation', status: 'Layer only', modelLabel: 'TECHNIQUE', agrees: true },
  { id: 'T1547.001', name: 'Registry Run Keys / Startup Folder', status: 'Layer only', modelLabel: 'TECHNIQUE', agrees: true },
  { id: 'T1055', name: 'Process Injection', status: 'Layer only', modelLabel: 'TECHNIQUE', agrees: true },
];

export interface TaggedReportEntity {
  term: string;
  label: string;
  runnerUp: string;
  inTraining: boolean;
  action: 'consistent' | 'spot-check' | 'review';
}

export const REPORT_ENTITIES_91: TaggedReportEntity[] = [
  { term: 'MALWARE', label: 'CON', runnerUp: 'TECHNIQUE', inTraining: true, action: 'consistent' },
  { term: 'TLP', label: 'CON', runnerUp: 'TECHNIQUE', inTraining: false, action: 'review' },
  { term: 'Tor', label: 'CON', runnerUp: 'TECHNIQUE', inTraining: true, action: 'consistent' },
  { term: 'TROJAN', label: 'CON', runnerUp: 'LOC', inTraining: false, action: 'review' },
  { term: 'VirusTotal', label: 'CON', runnerUp: 'TECHNIQUE', inTraining: true, action: 'consistent' },
  { term: 'PE32', label: 'GROUP', runnerUp: 'LOC', inTraining: false, action: 'review' },
  { term: 'akira', label: 'LOC', runnerUp: 'ORG', inTraining: false, action: 'spot-check' },
  { term: 'Akira report', label: 'LOC', runnerUp: 'TECHNIQUE', inTraining: false, action: 'spot-check' },
  { term: 'arika', label: 'LOC', runnerUp: 'MALWARE', inTraining: false, action: 'spot-check' },
  { term: 'IPs', label: 'LOC', runnerUp: 'ORG', inTraining: false, action: 'spot-check' },
  { term: 'MFA', label: 'LOC', runnerUp: 'ORG', inTraining: false, action: 'spot-check' },
  { term: 'SHA-256', label: 'LOC', runnerUp: 'TECHNIQUE', inTraining: false, action: 'spot-check' },
  { term: 'VPN', label: 'LOC', runnerUp: 'ORG', inTraining: false, action: 'spot-check' },
  { term: 'ATT&CK', label: 'MALWARE', runnerUp: 'TECHNIQUE', inTraining: false, action: 'review' },
  { term: 'EDR', label: 'MALWARE', runnerUp: 'TECHNIQUE', inTraining: false, action: 'review' },
  { term: 'IDTechWire', label: 'MALWARE', runnerUp: 'TECHNIQUE', inTraining: false, action: 'review' },
  { term: 'KEV', label: 'MALWARE', runnerUp: 'TECHNIQUE', inTraining: false, action: 'review' },
  { term: 'STEALER', label: 'MALWARE', runnerUp: 'TACTIC', inTraining: false, action: 'review' },
  { term: 'Admiralty', label: 'ORG', runnerUp: 'LOC', inTraining: false, action: 'spot-check' },
  { term: 'CISA', label: 'ORG', runnerUp: 'LOC', inTraining: true, action: 'consistent' },
  { term: 'CISA/FBI', label: 'ORG', runnerUp: 'LOC', inTraining: false, action: 'spot-check' },
  { term: 'CISA/FBI/HHS', label: 'ORG', runnerUp: 'LOC', inTraining: false, action: 'spot-check' },
  { term: 'CISO', label: 'ORG', runnerUp: 'LOC', inTraining: false, action: 'spot-check' },
  { term: 'Cybersecurity Diploma', label: 'ORG', runnerUp: 'TECHNIQUE', inTraining: false, action: 'spot-check' },
  { term: 'Enterprise Matrix', label: 'ORG', runnerUp: 'LOC', inTraining: false, action: 'spot-check' },
  { term: 'ESXi', label: 'ORG', runnerUp: 'LOC', inTraining: false, action: 'spot-check' },
  { term: 'FBI', label: 'ORG', runnerUp: 'LOC', inTraining: true, action: 'consistent' },
  { term: 'GitHub', label: 'ORG', runnerUp: 'LOC', inTraining: true, action: 'consistent' },
  { term: 'HealthTech', label: 'ORG', runnerUp: 'TECHNIQUE', inTraining: false, action: 'spot-check' },
  { term: 'HHS', label: 'ORG', runnerUp: 'LOC', inTraining: false, action: 'spot-check' },
  { term: 'IAM', label: 'ORG', runnerUp: 'TECHNIQUE', inTraining: false, action: 'review' },
  { term: 'IOC', label: 'ORG', runnerUp: 'TECHNIQUE', inTraining: false, action: 'spot-check' },
  { term: 'Linux', label: 'ORG', runnerUp: 'MALWARE', inTraining: false, action: 'spot-check' },
  { term: 'Megazord', label: 'ORG', runnerUp: 'CON', inTraining: false, action: 'spot-check' },
  { term: 'Microsoft', label: 'ORG', runnerUp: 'TECHNIQUE', inTraining: true, action: 'consistent' },
  { term: 'Microsoft Linker', label: 'ORG', runnerUp: 'TECHNIQUE', inTraining: false, action: 'spot-check' },
  { term: 'Microsoft Visual', label: 'ORG', runnerUp: 'TECHNIQUE', inTraining: false, action: 'spot-check' },
  { term: 'MITRE', label: 'ORG', runnerUp: 'TECHNIQUE', inTraining: true, action: 'consistent' },
  { term: 'Navigator layer', label: 'ORG', runnerUp: 'MALWARE', inTraining: false, action: 'spot-check' },
  { term: 'OSINT', label: 'ORG', runnerUp: 'TECHNIQUE', inTraining: false, action: 'spot-check' },
  { term: 'Security Lead', label: 'ORG', runnerUp: 'TECHNIQUE', inTraining: false, action: 'spot-check' },
  { term: 'STIX', label: 'ORG', runnerUp: 'LOC', inTraining: false, action: 'spot-check' },
  { term: 'WaterISAC', label: 'ORG', runnerUp: 'MALWARE', inTraining: false, action: 'spot-check' },
  { term: 'Activity Summary', label: 'TACTIC', runnerUp: 'TECHNIQUE', inTraining: false, action: 'spot-check' },
  { term: 'credential theft', label: 'TACTIC', runnerUp: 'TECHNIQUE', inTraining: false, action: 'spot-check' },
  { term: 'critical infrastructure', label: 'TACTIC', runnerUp: 'TECHNIQUE', inTraining: false, action: 'spot-check' },
  { term: 'Data Destruction', label: 'TACTIC', runnerUp: 'TECHNIQUE', inTraining: false, action: 'spot-check' },
  { term: 'EVADER', label: 'TACTIC', runnerUp: 'MALWARE', inTraining: false, action: 'spot-check' },
  { term: 'initial access', label: 'TACTIC', runnerUp: 'TECHNIQUE', inTraining: true, action: 'consistent' },
  { term: 'persistence', label: 'TACTIC', runnerUp: 'TECHNIQUE', inTraining: true, action: 'consistent' },
  { term: 'privilege escalation', label: 'TACTIC', runnerUp: 'TECHNIQUE', inTraining: false, action: 'spot-check' },
  { term: 'AA24-109A', label: 'TECHNIQUE', runnerUp: 'LOC', inTraining: false, action: 'spot-check' },
  { term: 'Akira Hits Safe Mode', label: 'TECHNIQUE', runnerUp: 'LOC', inTraining: false, action: 'spot-check' },
  { term: 'Akira Ransomware', label: 'TECHNIQUE', runnerUp: 'CON', inTraining: false, action: 'spot-check' },
  { term: 'Bing', label: 'TECHNIQUE', runnerUp: 'TACTIC', inTraining: false, action: 'spot-check' },
  { term: 'CVE', label: 'TECHNIQUE', runnerUp: 'ORG', inTraining: false, action: 'spot-check' },
  { term: 'Data Encrypted', label: 'TECHNIQUE', runnerUp: 'TACTIC', inTraining: false, action: 'spot-check' },
  { term: 'Data Encrypted for Impact', label: 'TECHNIQUE', runnerUp: 'TACTIC', inTraining: false, action: 'spot-check' },
  { term: 'DNS', label: 'TECHNIQUE', runnerUp: 'ORG', inTraining: false, action: 'spot-check' },
  { term: 'double extortion', label: 'TECHNIQUE', runnerUp: 'TACTIC', inTraining: false, action: 'spot-check' },
  { term: 'Get-WmiObject', label: 'TECHNIQUE', runnerUp: 'MALWARE', inTraining: false, action: 'spot-check' },
  { term: 'Huntress', label: 'TECHNIQUE', runnerUp: 'TACTIC', inTraining: false, action: 'spot-check' },
  { term: 'Inhibit System Recovery', label: 'TECHNIQUE', runnerUp: 'TACTIC', inTraining: false, action: 'spot-check' },
  { term: 'IOCs', label: 'TECHNIQUE', runnerUp: 'ORG', inTraining: false, action: 'spot-check' },
  { term: 'ISC2', label: 'TECHNIQUE', runnerUp: 'TACTIC', inTraining: false, action: 'spot-check' },
  { term: 'Known Exploited Vulnerabilities Catalog', label: 'TECHNIQUE', runnerUp: 'TACTIC', inTraining: false, action: 'spot-check' },
  { term: 'multi-factor authentication', label: 'TECHNIQUE', runnerUp: 'TACTIC', inTraining: false, action: 'spot-check' },
  { term: 'PowerShell', label: 'TECHNIQUE', runnerUp: 'MALWARE', inTraining: true, action: 'consistent' },
  { term: 'Process Injection', label: 'TECHNIQUE', runnerUp: 'TACTIC', inTraining: true, action: 'consistent' },
  { term: 'Ransomware', label: 'TECHNIQUE', runnerUp: 'CON', inTraining: true, action: 'consistent' },
  { term: 'ransomware-as-a-service', label: 'TECHNIQUE', runnerUp: 'CON', inTraining: true, action: 'consistent' },
  { term: 'Registry Run Keys', label: 'TECHNIQUE', runnerUp: 'ORG', inTraining: false, action: 'spot-check' },
  { term: 'Remove-WmiObject', label: 'TECHNIQUE', runnerUp: 'MALWARE', inTraining: false, action: 'spot-check' },
  { term: 'Safe Mode', label: 'TECHNIQUE', runnerUp: 'LOC', inTraining: false, action: 'spot-check' },
  { term: 'Scripting Interpreter', label: 'TECHNIQUE', runnerUp: 'TOOL', inTraining: false, action: 'spot-check' },
  { term: 'Service Stop', label: 'TECHNIQUE', runnerUp: 'ORG', inTraining: false, action: 'spot-check' },
  { term: 'shadow copy', label: 'TECHNIQUE', runnerUp: 'MALWARE', inTraining: false, action: 'spot-check' },
  { term: 'StopRansomware', label: 'TECHNIQUE', runnerUp: 'CON', inTraining: false, action: 'spot-check' },
  { term: 'TechTarget', label: 'TECHNIQUE', runnerUp: 'MALWARE', inTraining: false, action: 'spot-check' },
  { term: 'ThreatFox', label: 'TECHNIQUE', runnerUp: 'ORG', inTraining: false, action: 'review' },
  { term: 'Visual Studio', label: 'TECHNIQUE', runnerUp: 'ORG', inTraining: false, action: 'spot-check' },
  { term: 'VMware', label: 'TECHNIQUE', runnerUp: 'CON', inTraining: false, action: 'spot-check' },
  { term: 'Volume Shadow Copies', label: 'TECHNIQUE', runnerUp: 'LOC', inTraining: false, action: 'spot-check' },
  { term: 'Volume Shadow Copy', label: 'TECHNIQUE', runnerUp: 'LOC', inTraining: false, action: 'spot-check' },
  { term: 'VPNs', label: 'TECHNIQUE', runnerUp: 'LOC', inTraining: false, action: 'spot-check' },
  { term: 'Win32_Shadowcopy', label: 'TECHNIQUE', runnerUp: 'GROUP', inTraining: false, action: 'spot-check' },
  { term: 'Windows + ESXi', label: 'TECHNIQUE', runnerUp: 'ORG', inTraining: false, action: 'spot-check' },
  { term: 'Windows Management Instrumentation', label: 'TECHNIQUE', runnerUp: 'ORG', inTraining: false, action: 'spot-check' },
  { term: 'WmiObject', label: 'TECHNIQUE', runnerUp: 'TOOL', inTraining: false, action: 'spot-check' },
  { term: 'SOC', label: 'TOOL', runnerUp: 'ORG', inTraining: false, action: 'review' },
  { term: 'WMI', label: 'TOOL', runnerUp: 'ORG', inTraining: false, action: 'review' },
];

export const OPEN_ITEMS = [
  'Complete the claim log: claim, source, location, reliability, credibility, corroboration, confidence.',
  'ATT&CK table: resolve the mismatch with the Navigator layer (T1485 missing from the layer; T1047, T1547.001 and T1055 lack documented evidence) and confirm the framework version and tactic names.',
  'IOC table: sample hashes added. Still to add: the 39 contacted IPs if captured, collection dates, expiry assumptions, and the CISA STIX indicators. Retry the ThreatFox lookup with correct syntax.',
  'Add team names and roles, lab setup, screenshots and contributions. Remove every bracketed placeholder.',
  'Define the High and Medium likelihood criteria and justify each rating.',
  'Do not treat the single Huntress case as corroboration of unrelated claims.',
  'Recheck the cutoff date and search for updates published after the listed sources.',
];

export const REFERENCES = [
  {
    citation: 'CISA, FBI, HHS and partners. #StopRansomware: Akira Ransomware, AA24-109A (2024, updated 2025).',
    label: 'cisa.gov',
    url: 'https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a',
  },
  {
    citation: 'CISA, FBI and partners. Akira advisory, updated 13 Nov 2025 (PDF).',
    label: 'ic3.gov',
    url: 'https://www.ic3.gov/CSA/2025/251113.pdf',
  },
  {
    citation: 'CISA. CISA and partners release advisory update on Akira ransomware (13 Nov 2025).',
    label: 'cisa.gov',
    url: 'https://www.cisa.gov/news-events/alerts/2025/11/13/cisa-and-partners-release-advisory-update-akira-ransomware',
  },
  {
    citation: 'CISA. Ransomware alerts and tips.',
    label: 'cisa.gov',
    url: 'https://www.cisa.gov/ransomware-alerts-and-tips',
  },
  {
    citation: 'TechTarget HealthTech Security. Akira ransomware poses imminent threat to critical infrastructure, CISA says.',
    label: 'techtarget.com',
    url: 'https://www.techtarget.com/healthtechsecurity/news/366634469/Akira-ransomware-poses-imminent-threat-to-critical-infrastructure-CISA-says',
  },
  {
    citation: 'IDTechWire. Akira ransomware now among FBI’s top five threats as CISA updates joint advisory.',
    label: 'idtechwire.com',
    url: 'https://idtechwire.com/akira-ransomware-now-among-fbis-top-five-threats-as-cisa-updates-joint-advisory/',
  },
  {
    citation: 'MITRE. ATT&CK Enterprise Matrix.',
    label: 'attack.mitre.org',
    url: 'https://attack.mitre.org/',
  },
  {
    citation: 'MITRE. Akira_v2, Software S1194.',
    label: 'attack.mitre.org',
    url: 'https://attack.mitre.org/software/S1194',
  },
  {
    citation: 'Huntress. Akira Hits Safe Mode: Ransomware Rebooting Around EDR (12 Aug 2026).',
    label: 'huntress.com',
    url: 'https://www.huntress.com/blog/akira-hits-safe-mode-ransomware-rebooting-around-edr',
  },
  {
    citation: 'CISA. Known Exploited Vulnerabilities Catalog.',
    label: 'cisa.gov',
    url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
  },
  {
    citation: 'CISA. #StopRansomware Guide.',
    label: 'cisa.gov',
    url: 'https://www.cisa.gov/stopransomware',
  },
  {
    citation: 'VirusTotal. File analysis report for SHA-256 0b5b31af…565f43 (2026).',
    label: 'virustotal.com',
    url: 'https://www.virustotal.com/gui/file/0b5b31af5956158bfbd14f6cbf4f1bca23c5d16a40dbf3758f3289146c565f43',
  },
  {
    citation: 'MITRE. ATT&CK Navigator.',
    label: 'mitre-attack.github.io',
    url: 'https://mitre-attack.github.io/attack-navigator/',
  },
];
