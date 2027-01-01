import { Injectable, Logger, Optional } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { MlClassifierService, MlClassificationResult } from './ml-classifier.service';

export type ThreatVerdict = 'MALICIOUS' | 'SUSPICIOUS' | 'CLEAN' | 'INCONCLUSIVE' | 'INVALID';
export type SafetyVerdict = 'BLOCK' | 'REVIEW' | 'UNVERIFIED' | 'ALLOW (CLEAN)';

export interface ThreatDetail {
  source: 'GOOGLE_SAFE_BROWSING' | 'HEURISTIC' | 'ML_CLASSIFIER';
  threatType: string;
  description: string;
  platform?: string;
  confidence?: number;
}

export interface MlPredictionDetail {
  available: boolean;
  predictedClass: 'MALICIOUS' | 'BENIGN';
  rawScore: number; // 0.0 to 1.0 (mean decision tree vote across ensemble; not a calibrated probability)
  decisionThreshold: number;
  features?: Record<string, number>;
  /**
   * Global feature importances from model training paired with the URL's extracted values.
   * Note: These reflect overall model weights across the training corpus (Mean Decrease in Impurity),
   * NOT per-URL local causal explanations. Must NOT be presented in the UI as reasons why an individual URL was flagged.
   */
  modelFeatureImportances?: Array<{ feature: string; value: number; globalImportance: number }>;
  /**
   * @deprecated Retained strictly for backward-compatibility. Use modelFeatureImportances.
   * Note: These are global dataset-level feature importances, NOT per-URL local explanations.
   * Do NOT present these in the UI as reasons that caused an individual prediction.
   */
  topContributors?: Array<{ feature: string; value: number; importance: number }>;
}

export interface UrlAnalysisResult {
  url: string;
  isSafe: boolean;
  riskScore: number;
  action: 'BLOCK' | 'ALLOW';
  verdict: ThreatVerdict;
  safetyVerdict?: SafetyVerdict;
  reason: string | null;
  providerQueried: boolean;
  providerStatus: 'SUCCESS' | 'NO_MATCH' | 'ERROR' | 'TIMEOUT' | 'DISABLED' | 'SKIPPED';
  threats: ThreatDetail[];
  checkedAt: string;
  mlPrediction?: MlPredictionDetail;
}

/**
 * Evaluates the safety policy verdict according to strict defense-in-depth safety rules:
 * 1. Google Safe Browsing or confirmed malicious/invalid URL -> BLOCK
 * 2. Suspicious heuristic patterns detected -> REVIEW
 * 3. Confirmed clean by trusted external provider (NO_MATCH with isSafe: true and clean heuristics) -> ALLOW (CLEAN)
 * 4. Threat intelligence unavailable, timed out, disabled, unverified, or advisory ML BENIGN alone -> UNVERIFIED
 */
export function getSafetyVerdict(
  result: Partial<UrlAnalysisResult> | null | undefined,
): SafetyVerdict {
  if (!result) return 'UNVERIFIED';

  // 1. Confirmed malicious or invalid URL -> BLOCK
  if (
    result.verdict === 'MALICIOUS' ||
    result.verdict === 'INVALID' ||
    result.threats?.some(
      (t) =>
        t.source === 'GOOGLE_SAFE_BROWSING' ||
        t.threatType === 'KNOWN_THREAT_SIGNATURE',
    )
  ) {
    return 'BLOCK';
  }

  // 2. Suspicious heuristic detection -> REVIEW
  if (
    result.verdict === 'SUSPICIOUS' ||
    (result.threats &&
      result.threats.length > 0 &&
      result.threats.some((t) => t.source === 'HEURISTIC'))
  ) {
    return 'REVIEW';
  }

  // 3. Confirmed clean result from trusted provider -> ALLOW (CLEAN)
  // GSB NO_MATCH must not automatically mean clean if ML predicted MALICIOUS or threats exist
  if (
    result.verdict === 'CLEAN' &&
    result.isSafe === true &&
    result.providerQueried === true &&
    result.providerStatus === 'NO_MATCH' &&
    (!result.threats || result.threats.length === 0) &&
    result.mlPrediction?.predictedClass !== 'MALICIOUS'
  ) {
    return 'ALLOW (CLEAN)';
  }

  // 4. Incomplete verification, timeout, provider error, disabled/unconfigured provider,
  // or advisory ML predicting BENIGN without trusted provider verification -> UNVERIFIED
  return 'UNVERIFIED';
}

@Injectable()
export class ThreatIntelService {
  private readonly logger = new Logger(ThreatIntelService.name);

  // Known test threat signatures for baseline heuristic checking (example.com intentionally excluded)
  private readonly KNOWN_MALICIOUS_DOMAINS = new Set([
    'evil.com',
    'phishing.net',
  ]);

  private readonly safeBrowsingApiKey: string | null;
  private readonly providerTimeoutMs: number;
  private readonly safeBrowsingEndpoint = 'https://safebrowsing.googleapis.com/v4/threatMatches:find';
  private readonly mlClassifier: MlClassifierService;

  constructor(
    private readonly configService: ConfigService,
    @Optional() mlClassifierService?: MlClassifierService,
  ) {
    const rawApiKey = this.configService.get<string>('GOOGLE_SAFE_BROWSING_API_KEY')?.trim() || '';
    const cleanedKey = rawApiKey.replace(/^["']|["']$/g, '').replace(/;+$/, '').trim();
    this.safeBrowsingApiKey = cleanedKey || null;
    this.providerTimeoutMs = Number(this.configService.get<number>('SAFE_BROWSING_TIMEOUT_MS')) || 3000;

    if (mlClassifierService) {
      this.mlClassifier = mlClassifierService;
    } else {
      this.mlClassifier = new MlClassifierService();
      this.mlClassifier.onModuleInit();
    }

    if (this.safeBrowsingApiKey) {
      this.logger.log('Google Safe Browsing provider configured and active.');
    } else {
      this.logger.warn('GOOGLE_SAFE_BROWSING_API_KEY is not set. Operating in heuristic-only mode (results will be flagged as unverified/inconclusive).');
    }
  }

  /**
   * Checks whether a hostname exactly matches or is a subdomain of a known test signature.
   * Prevents partial substring matches (e.g. 'notevil.com' or 'evil.community' will NOT match).
   */
  private isKnownMaliciousDomain(hostname: string): boolean {
    for (const domain of this.KNOWN_MALICIOUS_DOMAINS) {
      if (hostname === domain || hostname.endsWith(`.${domain}`)) {
        return true;
      }
    }
    return false;
  }

  getSafetyVerdict(result: Partial<UrlAnalysisResult> | null | undefined): SafetyVerdict {
    return getSafetyVerdict(result);
  }

  async analyzeUrl(rawUrl: string): Promise<UrlAnalysisResult> {
    const checkedAt = new Date().toISOString();
    const threats: ThreatDetail[] = [];

    // Evaluate advisory ML URL classifier if model is loaded
    let mlPrediction: MlPredictionDetail | undefined = undefined;
    try {
      const mlResult = this.mlClassifier?.classifyUrl(rawUrl);
      if (mlResult?.available) {
        mlPrediction = {
          available: true,
          predictedClass: mlResult.predictedClass,
          rawScore: mlResult.rawScore,
          decisionThreshold: mlResult.decisionThreshold,
          features: mlResult.features,
          modelFeatureImportances: mlResult.modelFeatureImportances,
          topContributors: mlResult.topContributors,
        };
      }
    } catch (mlErr: any) {
      this.logger.warn(`Advisory ML classifier error: ${mlErr?.message || mlErr}`);
    }

    const buildResult = (partial: Omit<UrlAnalysisResult, 'safetyVerdict'>): UrlAnalysisResult => {
      const finalMlPrediction = partial.mlPrediction ?? mlPrediction;
      return {
        ...partial,
        mlPrediction: finalMlPrediction,
        safetyVerdict: getSafetyVerdict({
          ...partial,
          mlPrediction: finalMlPrediction,
        }),
      };
    };

    // 1. URL parsing & structural validation
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(rawUrl);
      if (!['http:', 'https:'].includes(parsedUrl.protocol)) {
        return buildResult({
          url: rawUrl,
          isSafe: false,
          riskScore: 85,
          action: 'BLOCK',
          verdict: 'INVALID',
          reason: `Unsupported URL protocol: only HTTP and HTTPS are permitted; received '${parsedUrl.protocol}'.`,
          providerQueried: false,
          providerStatus: 'DISABLED',
          threats: [{
            source: 'HEURISTIC',
            threatType: 'INVALID_PROTOCOL',
            description: `Only HTTP and HTTPS protocols are permitted; received '${parsedUrl.protocol}'.`,
          }],
          checkedAt,
        });
      }
    } catch {
      return buildResult({
        url: rawUrl,
        isSafe: false,
        riskScore: 90,
        action: 'BLOCK',
        verdict: 'INVALID',
        reason: 'Malformed or unparseable URL format.',
        providerQueried: false,
        providerStatus: 'DISABLED',
        threats: [{
          source: 'HEURISTIC',
          threatType: 'MALFORMED_URL',
          description: 'URL failed RFC-compliant parsing.',
        }],
        checkedAt,
      });
    }

    const hostname = parsedUrl.hostname.toLowerCase();

    // 2. Local heuristic checks
    // Check known test signatures (exact domain or subdomain match)
    if (this.isKnownMaliciousDomain(hostname)) {
      threats.push({
        source: 'HEURISTIC',
        threatType: 'KNOWN_THREAT_SIGNATURE',
        description: `Domain '${hostname}' matches known threat signature database.`,
      });
    }

    // Evaluate IPv4 address structure and private/loopback boundaries
    const ipEvaluation = this.parseIpv4(hostname);
    const isLocalOrPrivate = ipEvaluation.isPrivateOrLoopback || hostname === 'localhost';

    if (ipEvaluation.isIpv4 && !ipEvaluation.isPrivateOrLoopback) {
      threats.push({
        source: 'HEURISTIC',
        threatType: 'PUBLIC_IP_HOSTNAME',
        description: `URL uses a raw public IP address ('${hostname}') instead of a registered domain, a common phishing indicator.`,
      });
    }

    // Check credentials embedded in URL
    if (parsedUrl.username || parsedUrl.password) {
      threats.push({
        source: 'HEURISTIC',
        threatType: 'EMBEDDED_CREDENTIALS',
        description: 'URL contains embedded authentication credentials, a suspected phishing indicator.',
      });
    }

    // Check suspicious punycode
    if (hostname.split('.').some((l) => l.startsWith('xn--'))) {
      threats.push({
        source: 'HEURISTIC',
        threatType: 'PUNYCODE_HOMOGRAPH',
        description: `Domain '${hostname}' utilizes punycode encoding, a suspected homograph phishing vector.`,
      });
    }

    const hasDefinitiveHeuristicThreat = threats.some(t => t.threatType === 'KNOWN_THREAT_SIGNATURE');

    // 3. Local & Private Network Isolation (never query external provider or block legitimate internal IPs)
    if (isLocalOrPrivate) {
      if (hasDefinitiveHeuristicThreat) {
        return buildResult({
          url: rawUrl,
          isSafe: false,
          riskScore: 95,
          action: 'BLOCK',
          verdict: 'MALICIOUS',
          reason: 'Potentially malicious: matches known threat signature.',
          providerQueried: false,
          providerStatus: 'SKIPPED',
          threats,
          checkedAt,
        });
      }

      if (threats.length > 0) {
        return buildResult({
          url: rawUrl,
          isSafe: false,
          riskScore: 70,
          action: 'BLOCK',
          verdict: 'SUSPICIOUS',
          reason: `Potentially suspicious: heuristic patterns detected (${threats.map(t => t.threatType).join(', ')}).`,
          providerQueried: false,
          providerStatus: 'SKIPPED',
          threats,
          checkedAt,
        });
      }

      // Legitimate local or private destination (router / dev server): allow, but do not declare confirmed safe
      return buildResult({
        url: rawUrl,
        isSafe: false,
        riskScore: 15,
        action: 'ALLOW',
        verdict: 'INCONCLUSIVE',
        reason: 'Local or private network destination; unverified by external threat providers.',
        providerQueried: false,
        providerStatus: 'SKIPPED',
        threats: [],
        checkedAt,
      });
    }

    // 4. Query Google Safe Browsing provider for public destinations if configured
    if (this.safeBrowsingApiKey) {
      const providerResult = await this.queryGoogleSafeBrowsing(rawUrl);

      if (providerResult.status === 'SUCCESS' && providerResult.matches.length > 0) {
        for (const match of providerResult.matches) {
          threats.push({
            source: 'GOOGLE_SAFE_BROWSING',
            threatType: match.threatType,
            platform: match.platformType,
            description: `Google Safe Browsing flagged URL as ${match.threatType}.`,
          });
        }

        const primaryThreat = providerResult.matches[0].threatType;
        return buildResult({
          url: rawUrl,
          isSafe: false,
          riskScore: 98,
          action: 'BLOCK',
          verdict: 'MALICIOUS',
          reason: `Flagged by Google Safe Browsing as suspected ${primaryThreat}.`,
          providerQueried: true,
          providerStatus: 'SUCCESS',
          threats,
          checkedAt,
        });
      }

      if (providerResult.status === 'SUCCESS' && providerResult.matches.length === 0) {
        // Provider checked and found no matches
        if (threats.length > 0) {
          // Heuristics flagged something suspicious even though Safe Browsing didn't match
          return buildResult({
            url: rawUrl,
            isSafe: false,
            riskScore: 70,
            action: 'BLOCK',
            verdict: 'SUSPICIOUS',
            reason: `Potentially suspicious: heuristic patterns detected (${threats.map(t => t.threatType).join(', ')}).`,
            providerQueried: true,
            providerStatus: 'NO_MATCH',
            threats,
            checkedAt,
          });
        }

        // Google Safe Browsing NO_MATCH must not automatically mean clean if ML classifier flags MALICIOUS
        if (mlPrediction?.predictedClass === 'MALICIOUS') {
          return buildResult({
            url: rawUrl,
            isSafe: false,
            riskScore: 65,
            action: 'BLOCK',
            verdict: 'SUSPICIOUS',
            reason: `Advisory ML classifier flagged structural anomalies (Score: ${mlPrediction.rawScore}). Google Safe Browsing returned NO_MATCH.`,
            providerQueried: true,
            providerStatus: 'NO_MATCH',
            threats: [{
              source: 'ML_CLASSIFIER',
              threatType: 'ML_ANOMALY',
              description: `Advisory Random Forest model predicted MALICIOUS with raw score ${mlPrediction.rawScore}.`,
            }],
            checkedAt,
          });
        }

        // Clean: Verified by provider with 0 matches and clean heuristics
        return buildResult({
          url: rawUrl,
          isSafe: true,
          riskScore: 5,
          action: 'ALLOW',
          verdict: 'CLEAN',
          reason: null,
          providerQueried: true,
          providerStatus: 'NO_MATCH',
          threats: [],
          checkedAt,
        });
      }

      // Provider call failed (error or timeout)
      if (hasDefinitiveHeuristicThreat) {
        return buildResult({
          url: rawUrl,
          isSafe: false,
          riskScore: 95,
          action: 'BLOCK',
          verdict: 'MALICIOUS',
          reason: 'Potentially malicious: matches known threat signature.',
          providerQueried: true,
          providerStatus: providerResult.status,
          threats,
          checkedAt,
        });
      }

      if (threats.length > 0) {
        return buildResult({
          url: rawUrl,
          isSafe: false,
          riskScore: 70,
          action: 'BLOCK',
          verdict: 'SUSPICIOUS',
          reason: `Potentially suspicious: heuristic patterns detected (${threats.map(t => t.threatType).join(', ')}). Threat provider lookup was inconclusive.`,
          providerQueried: true,
          providerStatus: providerResult.status,
          threats,
          checkedAt,
        });
      }

      // Inconclusive: Provider failed/timed out and heuristics were clean
      return buildResult({
        url: rawUrl,
        isSafe: false,
        riskScore: 35,
        action: 'ALLOW',
        verdict: 'INCONCLUSIVE',
        reason: `Threat intelligence provider ${providerResult.status === 'TIMEOUT' ? 'timed out' : 'encountered an error'}; URL verdict is inconclusive.`,
        providerQueried: true,
        providerStatus: providerResult.status,
        threats: [],
        checkedAt,
      });
    }

    // 5. Provider disabled / not configured
    if (hasDefinitiveHeuristicThreat) {
      return buildResult({
        url: rawUrl,
        isSafe: false,
        riskScore: 95,
        action: 'BLOCK',
        verdict: 'MALICIOUS',
        reason: 'Potentially malicious: matches known threat signature.',
        providerQueried: false,
        providerStatus: 'DISABLED',
        threats,
        checkedAt,
      });
    }

    if (threats.length > 0) {
      return buildResult({
        url: rawUrl,
        isSafe: false,
        riskScore: 70,
        action: 'BLOCK',
        verdict: 'SUSPICIOUS',
        reason: `Potentially suspicious: heuristic patterns detected (${threats.map(t => t.threatType).join(', ')}).`,
        providerQueried: false,
        providerStatus: 'DISABLED',
        threats,
        checkedAt,
      });
    }

    // No live provider, no heuristic flags: cannot claim safe
    return buildResult({
      url: rawUrl,
      isSafe: false,
      riskScore: 30,
      action: 'ALLOW',
      verdict: 'INCONCLUSIVE',
      reason: 'No threat provider configured. Heuristics show no obvious flags, but URL remains unverified.',
      providerQueried: false,
      providerStatus: 'DISABLED',
      threats: [],
      checkedAt,
    });
  }

  /**
   * Evaluates whether a hostname is a valid IPv4 address and checks if it falls
   * into private/loopback/link-local ranges (RFC 1918, RFC 3927, RFC 1122).
   */
  private parseIpv4(hostname: string): { isIpv4: boolean; isPrivateOrLoopback: boolean } {
    const parts = hostname.split('.');
    if (parts.length !== 4) {
      return { isIpv4: false, isPrivateOrLoopback: false };
    }

    const octets: number[] = [];
    for (const part of parts) {
      if (!/^\d+$/.test(part)) return { isIpv4: false, isPrivateOrLoopback: false };
      const num = parseInt(part, 10);
      if (num < 0 || num > 255 || (part.length > 1 && part.startsWith('0'))) {
        return { isIpv4: false, isPrivateOrLoopback: false };
      }
      octets.push(num);
    }

    const [a, b] = octets;
    const isLoopback = a === 127;
    const isPrivate =
      a === 10 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168);
    const isLinkLocal = a === 169 && b === 254;
    const isZero = a === 0;

    return {
      isIpv4: true,
      isPrivateOrLoopback: isLoopback || isPrivate || isLinkLocal || isZero,
    };
  }

  private async queryGoogleSafeBrowsing(url: string): Promise<{
    status: 'SUCCESS' | 'ERROR' | 'TIMEOUT';
    matches: Array<{ threatType: string; platformType: string }>;
  }> {
    if (!this.safeBrowsingApiKey) {
      return { status: 'ERROR', matches: [] };
    }

    const requestBody = {
      client: {
        clientId: 'cybersentinel',
        clientVersion: '1.0.0',
      },
      threatInfo: {
        threatTypes: [
          'MALWARE',
          'SOCIAL_ENGINEERING',
          'UNWANTED_SOFTWARE',
          'POTENTIALLY_HARMFUL_APPLICATION',
        ],
        platformTypes: ['ANY_PLATFORM'],
        threatEntryTypes: ['URL'],
        threatEntries: [{ url }],
      },
    };

    try {
      const endpoint = `${this.safeBrowsingEndpoint}?key=${encodeURIComponent(this.safeBrowsingApiKey)}`;
      const response = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(requestBody),
        signal: AbortSignal.timeout(this.providerTimeoutMs),
      });

      if (!response.ok) {
        let errorDetails = '';
        try {
          const errText = await response.text();
          let sanitized = errText;
          if (this.safeBrowsingApiKey) {
            sanitized = sanitized.split(this.safeBrowsingApiKey).join('[REDACTED_API_KEY]');
          }
          errorDetails = `: ${sanitized}`;
        } catch {
          // ignore parsing error
        }
        this.logger.error(`Google Safe Browsing returned HTTP status ${response.status}${errorDetails}`);
        return { status: 'ERROR', matches: [] };
      }

      const data = await response.json() as { matches?: Array<{ threatType: string; platformType: string }> };
      const matches = Array.isArray(data?.matches) ? data.matches : [];
      return { status: 'SUCCESS', matches };

    } catch (error: any) {
      if (error?.name === 'TimeoutError' || error?.name === 'AbortError') {
        this.logger.warn(`Google Safe Browsing request timed out after ${this.providerTimeoutMs}ms`);
        return { status: 'TIMEOUT', matches: [] };
      }
      this.logger.error('Google Safe Browsing network error', error?.message || error);
      return { status: 'ERROR', matches: [] };
    }
  }
}
