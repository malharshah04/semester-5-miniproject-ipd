import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import * as fs from 'fs';
import * as path from 'path';

export interface TreeData {
  children_left: number[];
  children_right: number[];
  feature: number[];
  threshold: number[];
  value: number[][];
}

export interface ModelArtifact {
  model_type: string;
  version: string;
  feature_names: string[];
  n_features: number;
  n_estimators: number;
  n_classes: number;
  threshold_malicious: number;
  trees: TreeData[];
  feature_importances?: Record<string, number>;
}

export interface MlFeatureImportance {
  feature: string;
  value: number;
  globalImportance: number;
}

export interface MlClassificationResult {
  available: boolean;
  predictedClass: 'MALICIOUS' | 'BENIGN';
  rawScore: number; // 0.0 to 1.0 (mean decision tree vote; not a calibrated probability)
  decisionThreshold: number;
  features: Record<string, number>;
  /**
   * Global feature importances from model training paired with the URL's extracted values.
   * Note: These reflect overall model weights across the training corpus (Mean Decrease in Impurity),
   * NOT per-URL local causal explanations. Must NOT be presented in the UI as reasons why an individual URL was flagged.
   */
  modelFeatureImportances: MlFeatureImportance[];
  /**
   * @deprecated Retained strictly for backward-compatibility. Use modelFeatureImportances.
   * Note: These are global dataset-level feature importances, NOT per-URL local explanations.
   * Do NOT present these in the UI as reasons that caused an individual prediction.
   */
  topContributors: Array<{ feature: string; value: number; importance: number }>;
}


@Injectable()
export class MlClassifierService implements OnModuleInit {
  private readonly logger = new Logger(MlClassifierService.name);

  public readonly FEATURE_NAMES: string[] = [
    'url_length',
    'hostname_length',
    'path_length',
    'query_length',
    'num_dots',
    'num_hyphens',
    'num_underscores',
    'num_slashes',
    'num_question_marks',
    'num_equal_signs',
    'num_at_symbols',
    'num_percent_signs',
    'num_digits',
    'digit_ratio',
    'num_subdomains',
    'domain_entropy',
    'has_ip_hostname',
    'suspicious_token_count',
  ];

  private readonly SUSPICIOUS_KEYWORDS = new Set([
    'login',
    'verify',
    'account',
    'update',
    'banking',
    'secure',
    'security',
    'signin',
    'confirm',
    'password',
    'ebayisapi',
    'webscr',
    'wallet',
    'crypto',
    'authenticate',
    'admin',
    'service',
    'portal',
    'validation',
    'recover',
  ]);

  private model: ModelArtifact | null = null;
  private isModelLoaded = false;

  onModuleInit() {
    this.loadModel();
  }

  /**
   * Loads the exported model.json artifact.
   * Looks in multiple possible paths (src/, dist/, ml/) to ensure resilience in dev, test, and prod.
   */
  public loadModel(customPath?: string): boolean {
    const candidatePaths = customPath
      ? [customPath]
      : [
          path.resolve(__dirname, 'model', 'model.json'),
          path.resolve(__dirname, '..', '..', 'src', 'threat-intel', 'model', 'model.json'),
          path.resolve(__dirname, '..', '..', 'ml', 'model.json'),
          path.resolve(process.cwd(), 'src', 'threat-intel', 'model', 'model.json'),
          path.resolve(process.cwd(), 'ml', 'model.json'),
        ];

    for (const p of candidatePaths) {
      try {
        if (fs.existsSync(p)) {
          const raw = fs.readFileSync(p, 'utf-8');
          const parsed = JSON.parse(raw) as ModelArtifact;

          if (parsed && Array.isArray(parsed.trees) && parsed.trees.length > 0) {
            // Validate tree structure integrity to prevent corrupt nodes from causing runtime exceptions
            const validTrees = parsed.trees.every(
              (t) =>
                t &&
                Array.isArray(t.children_left) &&
                Array.isArray(t.children_right) &&
                Array.isArray(t.feature) &&
                Array.isArray(t.threshold) &&
                Array.isArray(t.value),
            );
            if (!validTrees) {
              this.logger.warn(`Model artifact candidate at ${p} has corrupted tree arrays. Skipping.`);
              continue;
            }
            this.model = parsed;
            this.isModelLoaded = true;
            this.logger.log(`ML URL classifier loaded successfully from ${p} (${parsed.n_estimators} trees).`);
            return true;
          }
        }
      } catch (err: any) {
        this.logger.warn(`Failed reading model candidate at ${p}: ${err?.message || err}`);
      }
    }

    this.logger.warn(
      'ML model.json artifact could not be located. Operating in advisory fallback mode (ML inference disabled).',
    );
    this.model = null;
    this.isModelLoaded = false;
    return false;
  }

  public isAvailable(): boolean {
    return this.isModelLoaded && this.model !== null;
  }

  /**
   * Calculates Shannon entropy for a given text.
   * Mirror of features.py:calculate_entropy
   */
  public calculateEntropy(text: string): number {
    if (!text) return 0;
    const freq: Record<string, number> = {};
    for (let i = 0; i < text.length; i++) {
      const char = text[i];
      freq[char] = (freq[char] || 0) + 1;
    }

    let entropy = 0;
    const len = text.length;
    for (const count of Object.values(freq)) {
      const p = count / len;
      entropy -= p * Math.log2(p);
    }
    return Number(entropy.toFixed(4));
  }

  /**
   * Validates whether a hostname string is a standard IPv4 address.
   */
  public isIpv4Hostname(hostname: string): boolean {
    const parts = hostname.split('.');
    if (parts.length !== 4) return false;
    for (const part of parts) {
      if (!/^\d+$/.test(part)) return false;
      const num = parseInt(part, 10);
      if (num < 0 || num > 255) return false;
    }
    return true;
  }

  public countSubdomains(hostname: string): number {
    const parts = hostname.split('.').filter(Boolean);
    if (parts.length <= 2) return 0;
    return parts.length - 2;
  }

  /**
   * Extracts the 18 lexical and statistical features from a raw URL.
   * Guaranteed zero-skew parity with Python ml/features.py.
   */
  public extractFeatures(rawUrl: string): {
    features: Record<string, number>;
    vector: number[];
  } {
    const url = (rawUrl || '').trim();
    let hostname = '';
    let pathPart = '';
    let queryPart = '';


    const protoIndex = url.indexOf('://');
    const withoutProto = protoIndex !== -1 ? url.slice(protoIndex + 3) : url;
    const firstSlash = withoutProto.indexOf('/');
    const firstQ = withoutProto.indexOf('?');
    const firstHash = withoutProto.indexOf('#');


    try {
      const parsed = new URL(url.includes('://') ? url : `http://${url}`);
      hostname = (parsed.hostname || '').toLowerCase();
    } catch {
      if (firstSlash !== -1) {
        hostname = withoutProto.slice(0, firstSlash).toLowerCase();
      } else if (firstQ !== -1) {
        hostname = withoutProto.slice(0, firstQ).toLowerCase();
      } else {
        hostname = withoutProto.toLowerCase();
      }
    }

    // Exact parity with Python urllib.parse.urlparse:
    // If raw URL does not contain an explicit path after the authority, pathPart is ''
    if (firstSlash === -1) {
      pathPart = '';
    } else {
      let endIdx = withoutProto.length;
      if (firstQ !== -1 && firstQ > firstSlash) endIdx = Math.min(endIdx, firstQ);
      if (firstHash !== -1 && firstHash > firstSlash) endIdx = Math.min(endIdx, firstHash);
      pathPart = withoutProto.slice(firstSlash, endIdx);
    }

    if (firstQ !== -1) {
      let queryEnd = withoutProto.length;
      if (firstHash !== -1 && firstHash > firstQ) queryEnd = firstHash;
      queryPart = withoutProto.slice(firstQ + 1, queryEnd);
    }


    const urlLength = url.length;
    const hostnameLength = hostname.length;
    const pathLength = pathPart.length;
    const queryLength = queryPart.length;

    let numDots = 0;
    let numHyphens = 0;
    let numUnderscores = 0;
    let numSlashes = 0;
    let numQuestionMarks = 0;
    let numEqualSigns = 0;
    let numAtSymbols = 0;
    let numPercentSigns = 0;
    let numDigits = 0;

    for (let i = 0; i < url.length; i++) {
      const ch = url[i];
      if (ch === '.') numDots++;
      else if (ch === '-') numHyphens++;
      else if (ch === '_') numUnderscores++;
      else if (ch === '/') numSlashes++;
      else if (ch === '?') numQuestionMarks++;
      else if (ch === '=') numEqualSigns++;
      else if (ch === '@') numAtSymbols++;
      else if (ch === '%') numPercentSigns++;

      if (ch >= '0' && ch <= '9') {
        numDigits++;
      }
    }

    const digitRatio = urlLength > 0 ? Number((numDigits / urlLength).toFixed(4)) : 0;
    const numSubdomains = this.countSubdomains(hostname);
    const domainEntropy = this.calculateEntropy(hostname);
    const hasIpHotname = this.isIpv4Hostname(hostname) ? 1 : 0;

    const urlLower = url.toLowerCase();
    let suspiciousCount = 0;
    for (const kw of this.SUSPICIOUS_KEYWORDS) {
      if (urlLower.includes(kw)) {
        suspiciousCount++;
      }
    }

    const features: Record<string, number> = {
      url_length: urlLength,
      hostname_length: hostnameLength,
      path_length: pathLength,
      query_length: queryLength,
      num_dots: numDots,
      num_hyphens: numHyphens,
      num_underscores: numUnderscores,
      num_slashes: numSlashes,
      num_question_marks: numQuestionMarks,
      num_equal_signs: numEqualSigns,
      num_at_symbols: numAtSymbols,
      num_percent_signs: numPercentSigns,
      num_digits: numDigits,
      digit_ratio: digitRatio,
      num_subdomains: numSubdomains,
      domain_entropy: domainEntropy,
      has_ip_hostname: hasIpHotname,
      suspicious_token_count: suspiciousCount,
    };

    const vector = this.FEATURE_NAMES.map((name) => features[name] ?? 0);
    return { features, vector };
  }

  /**
   * Evaluates an input URL against the loaded Random Forest model artifact.
   * Returns advisory classification result with feature attribution.
   */
  public classifyUrl(rawUrl: string): MlClassificationResult {
    const { features, vector } = this.extractFeatures(rawUrl);

    if (!this.model || !this.isModelLoaded) {
      return {
        available: false,
        predictedClass: 'BENIGN',
        rawScore: 0.0,
        decisionThreshold: 0.5,
        features,
        modelFeatureImportances: [],
        topContributors: [],
      };

    }

    try {
      const nEstimators = this.model.n_estimators || this.model.trees.length;
      let totalMaliciousProb = 0;

      // Traverse each decision tree estimator
      for (const tree of this.model.trees) {
        let node = 0;
        const cLeft = tree.children_left;
        const cRight = tree.children_right;
        const featIdx = tree.feature;
        const thresh = tree.threshold;
        const values = tree.value;

        while (cLeft[node] !== -1 && cRight[node] !== -1) {
          const featureIndex = featIdx[node];
          const threshold = thresh[node];

          if (vector[featureIndex] <= threshold) {
            node = cLeft[node];
          } else {
            node = cRight[node];
          }
        }

        const leafValue = values[node];
        const sumVal = leafValue[0] + leafValue[1];
        const p1 = sumVal > 0 ? leafValue[1] / sumVal : 0;
        totalMaliciousProb += p1;
      }

      const rawScore = Number((totalMaliciousProb / nEstimators).toFixed(4));
      const decisionThreshold = this.model.threshold_malicious ?? 0.5;
      const predictedClass: 'MALICIOUS' | 'BENIGN' = rawScore >= decisionThreshold ? 'MALICIOUS' : 'BENIGN';

      // Global model feature importances from training paired with the URL's extracted values
      const importances = this.model.feature_importances || {};
      const modelFeatureImportances: MlFeatureImportance[] = Object.entries(importances)
        .map(([feat, imp]) => ({
          feature: feat,
          value: features[feat] ?? 0,
          globalImportance: imp,
        }))
        .sort((a, b) => b.globalImportance - a.globalImportance)
        .slice(0, 5);

      const topContributors = modelFeatureImportances.map((item) => ({
        feature: item.feature,
        value: item.value,
        importance: item.globalImportance,
      }));

      return {
        available: true,
        predictedClass,
        rawScore,
        decisionThreshold,
        features,
        modelFeatureImportances,
        topContributors,
      };
    } catch (evalErr: any) {
      this.logger.warn(`Model inference failed unexpectedly: ${evalErr?.message || evalErr}`);
      return {
        available: false,
        predictedClass: 'BENIGN',
        rawScore: 0.0,
        decisionThreshold: 0.5,
        features,
        modelFeatureImportances: [],
        topContributors: [],
      };
    }
  }
}

