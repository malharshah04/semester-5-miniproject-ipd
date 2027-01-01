
import assert from 'node:assert';
import { ChatbotClassifierService } from './chatbot-classifier.service';
import { ChatbotContextService } from './chatbot-context.service';
import { ChatbotService } from './chatbot.service';

// Mock ConfigService
class MockConfigService {
  private config: Record<string, string> = {};

  set(key: string, val: string) {
    this.config[key] = val;
  }

  get<T = any>(key: string): T | undefined {
    return this.config[key] as unknown as T;
  }
}

describe('ChatbotClassifierService', () => {
  let classifier: ChatbotClassifierService;

  beforeEach(() => {
    classifier = new ChatbotClassifierService();
  });

  test('should classify "What is cybersecurity?" as GENERAL_CYBERSECURITY', () => {
    const res = classifier.classify('What is cybersecurity?');
    assert.strictEqual(res.isLogAnalysis, false);
    assert.ok(res.categories.includes('GENERAL_CYBERSECURITY'));
  });

  test('should classify "What is the difference between a virus and a worm?" as MALWARE', () => {
    const res = classifier.classify('What is the difference between a virus and a worm?');
    assert.strictEqual(res.isLogAnalysis, false);
    assert.ok(res.categories.includes('MALWARE'));
  });

  test('should classify "What is phishing?" as SOCIAL_ENGINEERING', () => {
    const res = classifier.classify('What is phishing and how does it work?');
    assert.strictEqual(res.isLogAnalysis, false);
    assert.ok(res.categories.includes('SOCIAL_ENGINEERING'));
  });

  test('should classify "What does DNS spoofing mean?" as NETWORK_SECURITY', () => {
    const res = classifier.classify('What does DNS spoofing mean?');
    assert.strictEqual(res.isLogAnalysis, false);
    assert.ok(res.categories.includes('NETWORK_SECURITY'));
  });

  test('should detect prevention intent for "How can I protect my Wi-Fi?"', () => {
    const res = classifier.classify('How can I protect my Wi-Fi network?');
    assert.strictEqual(res.isPrevention, true);
    assert.ok(res.categories.includes('NETWORK_SECURITY'));
    assert.ok(res.categories.includes('PREVENTION'));
  });

  test('should classify Windows Defender alert as LOG_ANALYSIS and MALWARE', () => {
    const log = 'Windows Defender: Threat detected Trojan:Win32/Wacatac.B!ml in C:\\Downloads\\invoice.exe. Action: Quarantined.';
    const res = classifier.classify(log);
    assert.strictEqual(res.isLogAnalysis, true);
    assert.strictEqual(res.primaryCategory, 'LOG_ANALYSIS');
    assert.ok(res.categories.includes('MALWARE'));
  });

  test('should classify firewall drop log as LOG_ANALYSIS and NETWORK_SECURITY', () => {
    const log = '[FIREWALL ALERT] DROP IN=eth0 OUT= SRC=198.51.100.24 DST=192.168.1.100 PROTO=TCP SPT=44812 DPT=3389';
    const res = classifier.classify(log);
    assert.strictEqual(res.isLogAnalysis, true);
    assert.ok(res.categories.includes('NETWORK_SECURITY'));
  });

  test('should handle multi-topic queries mentioning ransomware, encryption, and backups', () => {
    const query = 'How does ransomware use encryption, and why do backups help?';
    const res = classifier.classify(query);
    assert.ok(res.categories.includes('MALWARE'));
    assert.ok(res.categories.includes('CRYPTOGRAPHY'));
  });
});

describe('ChatbotContextService', () => {
  let contextService: ChatbotContextService;

  beforeEach(() => {
    contextService = new ChatbotContextService();
  });

  test('should retrieve definition for exact term "Ransomware"', () => {
    const res = contextService.selectContext('What is ransomware?');
    assert.ok(res.matchedTermNames.includes('Ransomware'));
    assert.ok(res.formattedContext.includes('Ransomware'));
    assert.match(res.formattedContext, /Extortion software/i);
  });

  test('should match via alias for "2fa"', () => {
    const res = contextService.selectContext('How does 2fa protect my account?');
    assert.ok(res.matchedTermNames.some(t => t.includes('Two-Factor') || t.includes('Multi-Factor')));
  });

  test('should fall back to general cyber foundation context when no terms match', () => {
    const res = contextService.selectContext('Tell me some good habits for computers');
    assert.strictEqual(res.matchedEntries.length, 0);
    assert.match(res.formattedContext, /GENERAL CYBERSECURITY FOUNDATION/);
    assert.match(res.formattedContext, /Defense-in-Depth/);
  });

  test('should respect maxEntries limit', () => {
    const res = contextService.selectContext('What are virus, trojan, worm, spyware, adware, rootkit, and malware?', ['MALWARE'], 3);
    assert.ok(res.matchedEntries.length <= 3);
  });

  test('should return categories summary with representative terms', () => {
    const summary = contextService.getCategoriesSummary();
    assert.ok(summary['MALWARE']);
    assert.ok(summary['NETWORK_SECURITY']);
    assert.ok(summary['ACCOUNT_SECURITY']);
    assert.ok(summary['MALWARE'].length > 0);
  });
});

describe('ChatbotService', () => {
  let chatbotService: ChatbotService;
  let mockConfig: MockConfigService;
  let classifier: ChatbotClassifierService;
  let contextService: ChatbotContextService;
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    mockConfig = new MockConfigService();
    classifier = new ChatbotClassifierService();
    contextService = new ChatbotContextService();
    chatbotService = new ChatbotService(
      mockConfig as any,
      classifier,
      contextService,
    );
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  test('should provide structured fallback response when OPENROUTER_API_KEY is not configured', async () => {
    const res = await chatbotService.processChat({
      message: 'What is phishing?',
    });

    assert.strictEqual(res.isFallback, true);
    assert.ok(res.reply.length > 50);
    assert.match(res.reply, /Phishing/i);
    assert.ok(res.conversationId);
    assert.ok(res.matchedTerms.includes('Phishing'));
  });

  test('should provide structured log analysis fallback when a warning is submitted without API key', async () => {
    const warning = 'Windows Defender: Threat detected Trojan:Win32/Wacatac.B!ml in C:\\Downloads\\invoice.exe. Action: Quarantined.';
    const res = await chatbotService.processChat({
      message: warning,
    });

    assert.strictEqual(res.isLogAnalysis, true);
    assert.match(res.reply, /Simple Explanation/i);
    assert.match(res.reply, /What Happened/i);
    assert.match(res.reply, /Severity Assessment/i);
    assert.match(res.reply, /Recommended Actions/i);
    assert.match(res.reply, /Prevention Advice/i);
  });

  test('should call OpenRouter API when key is configured', async () => {
    mockConfig.set('OPENROUTER_API_KEY', 'sk-or-v1-fake-test-key-12345');
    mockConfig.set('OPENROUTER_MODEL', 'google/gemini-2.0-flash-001');

    let capturedUrl = '';
    let capturedAuth = '';
    globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
      capturedUrl = url.toString();
      const headers = init?.headers as Record<string, string>;
      capturedAuth = headers?.['Authorization'] || '';
      return new Response(
        JSON.stringify({
          choices: [
            {
              message: {
                role: 'assistant',
                content: '### Simple Explanation\nPhishing is a deceptive trick used by scammers to steal your passwords.\n\n### Why It Matters\nIt can lead to account takeover.',
              },
            },
          ],
        }),
        { status: 200 }
      );
    }) as typeof fetch;

    const res = await chatbotService.processChat({
      message: 'What is phishing?',
    });

    assert.strictEqual(res.isFallback, false);
    assert.strictEqual(res.modelUsed, 'google/gemini-2.0-flash-001');
    assert.match(res.reply, /Phishing is a deceptive trick/);
    assert.strictEqual(capturedUrl, 'https://openrouter.ai/api/v1/chat/completions');
    assert.strictEqual(capturedAuth, 'Bearer sk-or-v1-fake-test-key-12345');
  });

  test('should handle OpenRouter API errors gracefully with resilient fallback', async () => {
    mockConfig.set('OPENROUTER_API_KEY', 'sk-or-v1-fake-test-key');
    globalThis.fetch = (async () => {
      return new Response(JSON.stringify({ error: { message: 'Provider quota exceeded' } }), { status: 429 });
    }) as typeof fetch;

    const res = await chatbotService.processChat({
      message: 'What is malware?',
    });

    assert.strictEqual(res.isFallback, true);
    assert.match(res.reply, /Provider quota exceeded|local CyberSentinel/i);
    assert.match(res.reply, /Malware/i);
  });

  test('should return health status indicating current configuration', () => {
    const health = chatbotService.getHealthStatus();
    assert.strictEqual(health.status, 'ok');
    assert.strictEqual(health.service, 'CyberSentinel-Chatbot');
    assert.strictEqual(health.hasApiKey, false);
    assert.strictEqual(health.mode, 'LOCAL_KNOWLEDGE_BASE_FALLBACK');
  });
});
