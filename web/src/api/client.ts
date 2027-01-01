export const API_URL = (
  process.env.NEXT_PUBLIC_API_URL || 'http://localhost:3001/api/v1'
).replace(/\/+$/, '');

// ============================================================================
// 1. URL THREAT INTELLIGENCE & ADVISORY ML TYPES & FUNCTIONS
// ============================================================================

export type ThreatVerdict = 'MALICIOUS' | 'SUSPICIOUS' | 'CLEAN' | 'INCONCLUSIVE' | 'INVALID';

export interface ThreatDetail {
  source: 'GOOGLE_SAFE_BROWSING' | 'HEURISTIC' | 'ML_CLASSIFIER';
  threatType: string;
  description: string;
  platform?: string;
  confidence?: number;
}

export interface MlFeatureImportance {
  feature: string;
  value: number;
  globalImportance: number;
}

export interface MlPredictionDetail {
  available: boolean;
  predictedClass: 'MALICIOUS' | 'BENIGN';
  rawScore: number; // 0.0 to 1.0 (mean decision tree vote across ensemble; not a calibrated probability)
  decisionThreshold: number;
  features: Record<string, number>;
  /**
   * Global model feature importances from training paired with the URL's extracted values.
   * Note: These reflect overall model weights across the training corpus (Mean Decrease in Impurity),
   * NOT per-URL local causal explanations. Must NOT be presented in the UI as reasons why an individual URL was flagged.
   */
  modelFeatureImportances: MlFeatureImportance[];
  /**
   * @deprecated Retained for backward-compatibility.
   */
  topContributors?: Array<{ feature: string; value: number; importance: number }>;
}

export interface UrlAnalysisResult {
  url: string;
  isSafe: boolean;
  riskScore: number;
  action: 'BLOCK' | 'ALLOW';
  verdict: ThreatVerdict;
  reason: string | null;
  providerQueried: boolean;
  providerStatus: 'SUCCESS' | 'NO_MATCH' | 'ERROR' | 'TIMEOUT' | 'DISABLED' | 'SKIPPED';
  threats: ThreatDetail[];
  checkedAt: string;
  mlPrediction?: MlPredictionDetail;
}

export interface ApiResponse<T> {
  data: T | null;
  error: string | null;
}

/**
 * Validates whether a destination is verified clean by live external threat intelligence.
 * Defense-in-depth: Requires explicit 'CLEAN' verdict, isSafe: true, active provider query, and 'NO_MATCH' status.
 * Provider timeouts, disabled provider, private destinations, or advisory ML predictions alone NEVER qualify as clean.
 */
export function isResultVerifiedClean(result: UrlAnalysisResult | null | undefined): boolean {
  if (!result) return false;
  return (
    result.verdict === 'CLEAN' &&
    result.isSafe === true &&
    result.providerQueried === true &&
    result.providerStatus === 'NO_MATCH'
  );
}

export interface PolicyBadge {
  label: 'Policy: BLOCK' | 'Policy: ALLOW (CLEAN)' | 'Policy: PASSIVE (UNVERIFIED)';
  colorClass: string;
}

/**
 * Determines the policy badge distinguishing automated blocking action from safety verification.
 * - action === 'BLOCK' -> 'Policy: BLOCK'
 * - isResultVerifiedClean(result) -> 'Policy: ALLOW (CLEAN)'
 * - Otherwise (INCONCLUSIVE, unverified, timeouts, errors) -> 'Policy: PASSIVE (UNVERIFIED)'
 */
export function getPolicyBadge(result: UrlAnalysisResult | null | undefined): PolicyBadge {
  if (!result || result.action === 'BLOCK') {
    return {
      label: 'Policy: BLOCK',
      colorClass: 'bg-red-500/20 text-red-400 border border-red-500/30',
    };
  }

  if (isResultVerifiedClean(result)) {
    return {
      label: 'Policy: ALLOW (CLEAN)',
      colorClass: 'bg-green-500/20 text-green-400 border border-green-500/30',
    };
  }

  return {
    label: 'Policy: PASSIVE (UNVERIFIED)',
    colorClass: 'bg-zinc-800 text-zinc-400 border border-zinc-700/60',
  };
}

export async function checkBackendHealth() {
  try {
    const res = await fetch(`${API_URL}/health`, {
      method: 'GET',
      headers: {
        'Content-Type': 'application/json',
      },
      // Short timeout to fail fast if backend is down
      signal: AbortSignal.timeout(3000), 
    });
    if (!res.ok) throw new Error('Health check failed');
    return await res.json();
  } catch (error) {
    console.error('[API] Health Check Error:', error);
    return null;
  }
}

export async function analyzeUrl(rawUrl: string): Promise<ApiResponse<UrlAnalysisResult>> {
  const trimmed = (rawUrl || '').trim();
  if (!trimmed) {
    return { data: null, error: 'Please enter a URL to analyze.' };
  }

  // Prepend protocol if missing for better user UX
  const urlToSubmit = trimmed.includes('://') ? trimmed : `http://${trimmed}`;

  try {
    const res = await fetch(`${API_URL}/threat-intel/analyze`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ url: urlToSubmit }),
      signal: AbortSignal.timeout(10000),
    });

    if (!res.ok) {
      let errorMsg = `Server returned HTTP ${res.status}`;
      try {
        const errJson = await res.json();
        if (errJson && errJson.message) {
          errorMsg = Array.isArray(errJson.message) ? errJson.message.join(', ') : errJson.message;
        }
      } catch {
        // Fallback to generic message
      }
      return { data: null, error: errorMsg };
    }

    const data = (await res.json()) as UrlAnalysisResult;
    return { data, error: null };
  } catch (err: unknown) {
    const errorObj = err as { name?: string };
    if (errorObj?.name === 'TimeoutError' || errorObj?.name === 'AbortError') {
      return { data: null, error: 'Analysis request timed out after 10 seconds. Check if backend is running.' };
    }
    return {
      data: null,
      error: `Could not connect to CyberSentinel API at ${API_URL}. Ensure the backend service is running.`,
    };
  }
}

// ============================================================================
// 2. NETWORK INTRUSION DETECTION SYSTEM (NIDS / UNSW-NB15) TYPES & FUNCTIONS
// ============================================================================

export interface NidsConfusionMatrix {
  trueNegative: number;
  falsePositive: number;
  falseNegative: number;
  truePositive: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
}

export interface NidsPredictionRecord {
  index: number;
  prediction: 'Normal' | 'Attack';
  predictedClass: number;
  confidence: number;
  riskScore: number;
  riskLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  proto: string;
  service: string;
  state: string;
  dur: number;
  sbytes: number;
  dbytes: number;
  actualLabel?: 'Normal' | 'Attack';
  isCorrect?: boolean;
}

export interface NidsAnalysisResult {
  success: boolean;
  totalRecords: number;
  normalCount: number;
  attackCount: number;
  attackPercentage: number;
  hasActualLabels: boolean;
  confusionMatrix: NidsConfusionMatrix | null;
  predictions: NidsPredictionRecord[];
  truncated?: boolean;
  modelInfo: {
    algorithm: string;
    dataset: string;
    estimators: number;
    binaryClassification: string;
  };
  analyzedAt: string;
  filename?: string;
  disclaimer: string;
  error?: string;
}

/**
 * Uploads CSV content or a browser File to the NIDS analysis endpoint via JSON body.
 * Expects JSON payload with property `csvContent` and optional `filename`.
 */
export async function uploadNidsCsv(
  fileOrContent: File | string,
  filename?: string,
): Promise<ApiResponse<NidsAnalysisResult>> {
  try {
    let content: string;
    let finalFilename = filename || 'uploaded_traffic.csv';

    if (typeof fileOrContent === 'string') {
      content = fileOrContent;
    } else {
      finalFilename = fileOrContent.name || finalFilename;
      if (fileOrContent.size > 15 * 1024 * 1024) {
        return { data: null, error: 'CSV content must not exceed 15MB.' };
      }
      content = await fileOrContent.text();
    }

    const trimmed = (content || '').trim();
    if (!trimmed) {
      return { data: null, error: 'csvContent should not be empty' };
    }

    // Check size limit: 15MB
    const byteSize = typeof Blob !== 'undefined' ? new Blob([trimmed]).size : Buffer.byteLength(trimmed, 'utf8');
    if (byteSize > 15 * 1024 * 1024) {
      return { data: null, error: 'CSV content must not exceed 15MB.' };
    }

    const res = await fetch(`${API_URL}/nids/upload`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ csvContent: trimmed, filename: finalFilename }),
      signal: AbortSignal.timeout(30000),
    });

    const data = await res.json();
    if (!res.ok) {
      let errorMsg = `Server returned ${res.status}`;
      if (data && data.message) {
        errorMsg = Array.isArray(data.message) ? data.message.join(', ') : data.message;
      }
      return { data: null, error: errorMsg };
    }

    return { data, error: null };
  } catch (err: unknown) {
    const errorObj = err as { message?: string };
    return { data: null, error: errorObj?.message || 'Failed to upload and analyze CSV file.' };
  }
}

/**
 * Analyzes raw CSV text content via JSON body.
 */
export async function analyzeNidsCsvContent(
  csvContent: string,
  filename = 'pasted_traffic.csv',
): Promise<ApiResponse<NidsAnalysisResult>> {
  return uploadNidsCsv(csvContent, filename);
}

/**
 * Runs inference on pre-bundled authentic UNSW-NB15 sample datasets.
 */
export async function analyzeNidsSample(
  type: 'normal' | 'attacks' | 'mixed' | 'unlabelled',
): Promise<ApiResponse<NidsAnalysisResult>> {
  try {
    const res = await fetch(`${API_URL}/nids/analyze-sample`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ type }),
      signal: AbortSignal.timeout(30000),
    });

    const data = await res.json();
    if (!res.ok) {
      return { data: null, error: data.message || `Server returned ${res.status}` };
    }

    return { data, error: null };
  } catch (err: unknown) {
    const errorObj = err as { message?: string };
    return { data: null, error: errorObj?.message || 'Failed to analyze sample dataset.' };
  }
}

/**
 * Fetches NIDS service and model metadata.
 */
export async function getNidsStatus() {
  try {
    const res = await fetch(`${API_URL}/nids/status`, {
      method: 'GET',
      headers: { 'Content-Type': 'application/json' },
      signal: AbortSignal.timeout(3000),
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

/**
 * Fetches a raw sample CSV file for local inspection or download.
 */
export async function getSampleCsv(type: string): Promise<string | null> {
  try {
    const res = await fetch(`${API_URL}/nids/sample/${type}`, {
      method: 'GET',
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) return null;
    const json = await res.json();
    return json.csvContent || null;
  } catch {
    return null;
  }
}

// ============================================================================
// 3. AI CYBERSECURITY CHATBOT ASSISTANT TYPES & FUNCTIONS
// ============================================================================

export interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: string;
  category?: string[];
  severity?: string;
  isLogAnalysis?: boolean;
  matchedTerms?: string[];
  modelUsed?: string;
  isFallback?: boolean;
}

export interface ChatRequest {
  message: string;
  conversationId?: string;
  history?: Array<{ role: 'user' | 'assistant'; content: string }>;
  mlContext?: Record<string, any>;
}

export interface ChatResponse {
  reply: string;
  conversationId: string;
  category: string[];
  isLogAnalysis: boolean;
  matchedTerms: string[];
  severity?: string;
  modelUsed: string;
  isFallback?: boolean;
}

export interface ChatbotHealth {
  status: string;
  service: string;
  provider: string;
  configuredModel: string;
  hasApiKey: boolean;
  mode: string;
  timestamp: string;
}

/**
 * Sends a user message to the CyberSentinel AI Assistant.
 */
export async function chatWithAssistant(
  req: ChatRequest,
): Promise<ApiResponse<ChatResponse>> {
  const trimmed = (req.message || '').trim();
  if (!trimmed) {
    return { data: null, error: 'Message cannot be empty.' };
  }

  if (trimmed.length > 10000) {
    return { data: null, error: 'Message exceeds maximum length of 10,000 characters.' };
  }

  try {
    const res = await fetch(`${API_URL}/chatbot/chat`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        message: trimmed,
        conversationId: req.conversationId,
        history: req.history || [],
        mlContext: req.mlContext,
      }),
      signal: AbortSignal.timeout(35000),
    });

    const data = await res.json();
    if (!res.ok) {
      let errorMsg = `Server returned ${res.status}`;
      if (data && data.message) {
        errorMsg = Array.isArray(data.message) ? data.message.join(', ') : data.message;
      }
      return { data: null, error: errorMsg };
    }

    return { data, error: null };
  } catch (err: unknown) {
    const errorObj = err as { name?: string; message?: string };
    if (errorObj?.name === 'TimeoutError' || errorObj?.name === 'AbortError') {
      return { data: null, error: 'Chat assistant timed out. Please try asking again.' };
    }
    return {
      data: null,
      error: `Could not connect to CyberSentinel Assistant at ${API_URL}. Ensure the backend service is running.`,
    };
  }
}

/**
 * Fetches Chatbot health and configuration status.
 */
export async function getChatbotHealth(): Promise<ChatbotHealth | null> {
  try {
    const res = await fetch(`${API_URL}/chatbot/health`, {
      method: 'GET',
      headers: { 'Content-Type': 'application/json' },
      signal: AbortSignal.timeout(3000),
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

/**
 * Fetches available terminology categories and sample terms.
 */
export async function getChatbotCategories(): Promise<{ success: boolean; categories: Record<string, string[]> } | null> {
  try {
    const res = await fetch(`${API_URL}/chatbot/categories`, {
      method: 'GET',
      headers: { 'Content-Type': 'application/json' },
      signal: AbortSignal.timeout(3000),
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}
