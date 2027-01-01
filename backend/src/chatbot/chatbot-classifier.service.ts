import { Injectable } from '@nestjs/common';
import type { CyberCategory } from './chatbot.constants';

export interface ClassificationResult {
  primaryCategory: CyberCategory;
  categories: CyberCategory[];
  isLogAnalysis: boolean;
  isPrevention: boolean;
  confidence: number;
  indicators: string[];
}

@Injectable()
export class ChatbotClassifierService {
  // Regex heuristics for log/alert identification
  private readonly LOG_PATTERNS: RegExp[] = [
    /trojan:[a-z0-9_!.]+/i,
    /virtool:[a-z0-9_!.]+/i,
    /backdoor:[a-z0-9_!.]+/i,
    /ransom:[a-z0-9_!.]+/i,
    /worm:[a-z0-9_!.]+/i,
    /pua:[a-z0-9_!.]+/i,
    /exploit:[a-z0-9_!.]+/i,
    /cve-\d{4}-\d+/i,
    /event\s*(id|viewer|code)?\s*[:=]\s*\d{3,5}/i,
    /threat\s+(detected|quarantined|blocked|found|cleaned)/i,
    /windows\s+defender/i,
    /action:\s*(quarantined|blocked|removed|cleaned|allowed)/i,
    /(src|dst|spt|dpt|proto)=/i,
    /\b(drop|accept|reject|deny|block)\b.*in=\w+.*out=\w*/i,
    /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d{2,5}\b/,
    /http\/\d\.\d["'\s]+[1-5]\d{2}\b/i,
    /(firewall|ids|ips|syslog|auditd|fail2ban).*(alert|warning|drop|block)/i,
    /unusual\s+(sign-in|login|logon)\s+attempt/i,
    /detected\s+an?\s+unauthorized\s+privilege/i,
  ];

  private readonly PREVENTION_PATTERNS: RegExp[] = [
    /how\s+(can|do)\s+i\s+(protect|secure|prevent|safeguard|defend|avoid)/i,
    /how\s+to\s+(protect|secure|prevent|safeguard|defend|avoid|stop)/i,
    /best\s+practices?\s+(for|to|on)/i,
    /what\s+should\s+i\s+do\s+(if|to\s+prevent|to\s+protect)/i,
    /steps\s+to\s+(secure|protect|prevent)/i,
    /how\s+can\s+i\s+make\s+my\s+(password|account|network|wi-?fi|computer)\s+(stronger|safer|more\s+secure)/i,
    /ways\s+to\s+(protect|secure)/i,
  ];

  private readonly CATEGORY_KEYWORDS: Record<CyberCategory, string[]> = {
    MALWARE: [
      'malware', 'virus', 'worm', 'trojan', 'ransomware', 'spyware', 'adware',
      'rootkit', 'keylogger', 'botnet', 'backdoor', 'cryptojacking', 'dropper',
      'payload', 'quarantine', 'quarantined', 'signature', 'heuristic', 'infection',
      'infected', 'wacatac'
    ],
    NETWORK_SECURITY: [
      'ip address', 'public ip', 'private ip', 'mac address', 'dns', 'dhcp',
      'tcp', 'udp', 'http', 'https', 'ssl', 'tls', 'port', 'firewall',
      'proxy', 'vpn', 'nat', 'subnet', 'router', 'packet', 'ddos', 'arp',
      'wi-fi', 'wifi', 'gateway', 'network scan', 'port scan', 'traffic'
    ],
    WEB_SECURITY: [
      'sql injection', 'sqli', 'xss', 'cross-site scripting', 'csrf', 'rce',
      'remote code execution', 'lfi', 'rfi', 'directory traversal', 'cookie',
      'session', 'api', 'endpoint', 'vulnerability', 'exploit', 'zero-day',
      '0-day', 'input validation', 'rate limit'
    ],
    ACCOUNT_SECURITY: [
      'password', 'passphrase', 'hash', 'salting', 'mfa', 'multi-factor',
      '2fa', 'two-factor', 'otp', 'passkey', 'brute-force', 'brute force',
      'credential stuffing', 'password spraying', 'session hijacking',
      'account takeover', 'hacked account', 'stolen password', 'lockout'
    ],
    SOCIAL_ENGINEERING: [
      'phishing', 'spear phishing', 'whaling', 'smishing', 'vishing', 'spoofing',
      'impersonation', 'social engineering', 'attachment', 'suspicious url',
      'fake link', 'typosquatting', 'bec', 'identity theft', 'scam email',
      'fake email'
    ],
    SYSTEM_SECURITY: [
      'process', 'thread', 'service', 'registry', 'system log', 'event viewer',
      'kernel', 'administrator', 'admin', 'root', 'uac', 'user account control',
      'sandbox', 'secure boot', 'bitlocker', 'disk encryption', 'edr',
      'windows defender', 'task manager'
    ],
    CRYPTOGRAPHY: [
      'encryption', 'decryption', 'symmetric', 'asymmetric', 'public key',
      'private key', 'digital signature', 'hashing', 'sha256', 'certificate',
      'ca', 'certificate authority', 'confidentiality', 'integrity', 'pii',
      'data breach', 'exfiltration', 'anonymization', 'cipher'
    ],
    SECURITY_MONITORING: [
      'security alert', 'security event', 'incident', 'ioc', 'threat intel',
      'threat actor', 'severity', 'risk', 'vulnerability assessment', 'pentest',
      'penetration testing', 'log analysis', 'siem', 'alert correlation',
      'incident response', 'containment', 'eradication', 'recovery', 'threat hunting',
      'false positive', 'false negative'
    ],
    GENERAL_CYBERSECURITY: [
      'cybersecurity', 'cyber security', 'information security', 'infosec',
      'ethical hacking', 'hacker', 'hacking', 'cyber safety', 'digital safety'
    ],
    LOG_ANALYSIS: [],
    PREVENTION: [],
    UNKNOWN: []
  };

  /**
   * Classify user input into one or more cybersecurity categories and detect log/analysis modes.
   */
  public classify(text: string): ClassificationResult {
    const raw = (text || '').trim();
    const normalized = raw.toLowerCase();
    const indicators: string[] = [];
    const matchedCategories = new Set<CyberCategory>();

    // 1. Check for Log / Warning patterns
    let isLog = false;
    for (const pattern of this.LOG_PATTERNS) {
      if (pattern.test(raw)) {
        isLog = true;
        indicators.push(`log_pattern:${pattern.source.substring(0, 20)}`);
        matchedCategories.add('LOG_ANALYSIS');
        break;
      }
    }

    // Secondary log indicator: multiple structured log characteristics (e.g. timestamp + bracketed severity)
    if (!isLog) {
      const hasBrackets = /\[(info|warn|warning|error|alert|crit|critical|drop)\]/i.test(raw);
      const hasTimestamp = /\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}|\b[a-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}/i.test(raw);
      if (hasBrackets && hasTimestamp) {
        isLog = true;
        indicators.push('log_pattern:bracket_timestamp');
        matchedCategories.add('LOG_ANALYSIS');
      }
    }

    // 2. Check for Prevention questions
    let isPrevention = false;
    for (const pattern of this.PREVENTION_PATTERNS) {
      if (pattern.test(normalized)) {
        isPrevention = true;
        indicators.push('prevention_intent');
        matchedCategories.add('PREVENTION');
        break;
      }
    }

    // 3. Score against domain categories
    const categoryScores: Partial<Record<CyberCategory, number>> = {};

    for (const [category, keywords] of Object.entries(this.CATEGORY_KEYWORDS) as [CyberCategory, string[]][]) {
      for (const kw of keywords) {
        if (normalized.includes(kw)) {
          categoryScores[category] = (categoryScores[category] || 0) + (kw.length > 5 ? 2 : 1);
          matchedCategories.add(category);
          if (indicators.length < 8) {
            indicators.push(`term:${kw}`);
          }
        }
      }
    }

    // Determine primary category
    let primaryCategory: CyberCategory = 'GENERAL_CYBERSECURITY';

    // If it's a log, LOG_ANALYSIS takes top billing or pairs with the specific threat category
    if (isLog) {
      primaryCategory = 'LOG_ANALYSIS';
    } else if (isPrevention && matchedCategories.size > 1) {
      // If asking "how to prevent phishing", keep phishing as primary or prevention
      primaryCategory = 'PREVENTION';
    } else {
      let highestScore = 0;
      for (const [cat, score] of Object.entries(categoryScores) as [CyberCategory, number][]) {
        if (score > highestScore) {
          highestScore = score;
          primaryCategory = cat;
        }
      }
      if (highestScore === 0) {
        primaryCategory = matchedCategories.size > 0 
          ? Array.from(matchedCategories)[0] 
          : 'GENERAL_CYBERSECURITY';
      }
    }

    const categoriesList = Array.from(matchedCategories);
    if (categoriesList.length === 0) {
      categoriesList.push('GENERAL_CYBERSECURITY');
    }

    const confidence = isLog ? 0.95 : categoriesList.length > 1 ? 0.85 : 0.70;

    return {
      primaryCategory,
      categories: categoriesList,
      isLogAnalysis: isLog,
      isPrevention,
      confidence,
      indicators,
    };
  }
}

