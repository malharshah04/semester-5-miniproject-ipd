import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { ThreatIntelService, getSafetyVerdict } from './threat-intel.service';
import { MlClassifierService } from './ml-classifier.service';

describe('ThreatIntelService', () => {
  let service: ThreatIntelService;
  let configService: Partial<ConfigService>;
  const originalFetch = global.fetch;

  beforeEach(async () => {
    configService = {
      get: jest.fn((key: string) => {
        if (key === 'GOOGLE_SAFE_BROWSING_API_KEY') return 'test-fake-api-key';
        if (key === 'SAFE_BROWSING_TIMEOUT_MS') return 1000;
        return undefined;
      }),
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        ThreatIntelService,
        { provide: ConfigService, useValue: configService },
      ],
    }).compile();

    service = module.get<ThreatIntelService>(ThreatIntelService);
  });

  afterEach(() => {
    global.fetch = originalFetch;
    jest.restoreAllMocks();
  });

  describe('Provider Threat Matches', () => {
    it('should classify a URL as MALICIOUS when Google Safe Browsing returns a match', async () => {
      global.fetch = jest.fn().mockResolvedValue({
        ok: true,
        json: async () => ({
          matches: [
            {
              threatType: 'SOCIAL_ENGINEERING',
              platformType: 'ANY_PLATFORM',
            },
          ],
        }),
      } as Response);

      const result = await service.analyzeUrl('https://phishing-site-test.com/login');

      expect(result.isSafe).toBe(false);
      expect(result.action).toBe('BLOCK');
      expect(result.verdict).toBe('MALICIOUS');
      expect(result.riskScore).toBeGreaterThanOrEqual(95);
      expect(result.providerStatus).toBe('SUCCESS');
      expect(result.providerQueried).toBe(true);
      expect(result.reason).toContain('SOCIAL_ENGINEERING');
      expect(result.threats).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            source: 'GOOGLE_SAFE_BROWSING',
            threatType: 'SOCIAL_ENGINEERING',
          }),
        ]),
      );
    });
  });

  describe('Provider Clean / No Matches', () => {
    it('should classify a URL as CLEAN when provider returns no threat matches and heuristics are clean', async () => {
      global.fetch = jest.fn().mockResolvedValue({
        ok: true,
        json: async () => ({}),
      } as Response);

      const result = await service.analyzeUrl('https://legitimate-service.org/docs');

      expect(result.isSafe).toBe(true);
      expect(result.action).toBe('ALLOW');
      expect(result.verdict).toBe('CLEAN');
      expect(result.riskScore).toBe(5);
      expect(result.reason).toBeNull();
      expect(result.providerStatus).toBe('NO_MATCH');
      expect(result.providerQueried).toBe(true);
      expect(result.threats).toHaveLength(0);
    });
  });

  describe('URL Validation & Malformed Input Handling', () => {
    it('should reject malformed or non-parseable URLs as INVALID and BLOCK without crashing', async () => {
      const result = await service.analyzeUrl('htp:/bad-scheme:::');

      expect(result.isSafe).toBe(false);
      expect(result.action).toBe('BLOCK');
      expect(result.verdict).toBe('INVALID');
      expect(result.riskScore).toBeGreaterThanOrEqual(80);
      expect(result.providerQueried).toBe(false);
      expect(result.reason).toBeDefined();
    });

    it('should reject unsupported protocols (e.g. ftp, javascript)', async () => {
      const result = await service.analyzeUrl('ftp://ftp.example.org/files');

      expect(result.isSafe).toBe(false);
      expect(result.action).toBe('BLOCK');
      expect(result.verdict).toBe('INVALID');
      expect(result.reason).toContain('protocol');
    });
  });

  describe('Provider Failures and Timeouts', () => {
    it('should handle HTTP error responses safely and mark result as INCONCLUSIVE rather than safe', async () => {
      global.fetch = jest.fn().mockResolvedValue({
        ok: false,
        status: 503,
      } as Response);

      const result = await service.analyzeUrl('https://uncertain-domain.com');

      expect(result.isSafe).toBe(false); // Crucial: Never mark unchecked as safe
      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.providerStatus).toBe('ERROR');
      expect(result.reason).toContain('error');
    });

    it('should handle provider request timeouts safely and mark result as INCONCLUSIVE', async () => {
      const timeoutError = new Error('Request aborted');
      timeoutError.name = 'TimeoutError';
      global.fetch = jest.fn().mockRejectedValue(timeoutError);

      const result = await service.analyzeUrl('https://slow-responding-provider.com');

      expect(result.isSafe).toBe(false); // Never mark unchecked as safe
      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.providerStatus).toBe('TIMEOUT');
      expect(result.reason).toContain('timed out');
    });
  });

  describe('IP Address Heuristics: Private, Loopback, and Public IPs', () => {
    it('should allow legitimate private IPv4 router addresses without blocking, but retain unverified status', async () => {
      const fetchSpy = jest.fn();
      global.fetch = fetchSpy;

      const result192 = await service.analyzeUrl('http://192.168.1.1/admin');
      expect(result192.action).toBe('ALLOW'); // Not blocked
      expect(result192.isSafe).toBe(false);   // Not certified safe
      expect(result192.verdict).toBe('INCONCLUSIVE');
      expect(result192.providerStatus).toBe('SKIPPED');
      expect(fetchSpy).not.toHaveBeenCalled();

      const result10 = await service.analyzeUrl('http://10.0.0.1:8080/dashboard');
      expect(result10.action).toBe('ALLOW');
      expect(result10.isSafe).toBe(false);
      expect(result10.verdict).toBe('INCONCLUSIVE');

      const result172 = await service.analyzeUrl('http://172.16.0.1/status');
      expect(result172.action).toBe('ALLOW');
      expect(result172.isSafe).toBe(false);
      expect(result172.verdict).toBe('INCONCLUSIVE');
    });

    it('should allow loopback IPs and localhost for local development without blocking, retaining unverified status', async () => {
      const fetchSpy = jest.fn();
      global.fetch = fetchSpy;

      const resultLoopback = await service.analyzeUrl('http://127.0.0.1:3000/api');
      expect(resultLoopback.action).toBe('ALLOW');
      expect(resultLoopback.isSafe).toBe(false);
      expect(resultLoopback.verdict).toBe('INCONCLUSIVE');
      expect(resultLoopback.providerStatus).toBe('SKIPPED');
      expect(fetchSpy).not.toHaveBeenCalled();

      const resultLocalhost = await service.analyzeUrl('http://localhost:3000/');
      expect(resultLocalhost.action).toBe('ALLOW');
      expect(resultLocalhost.isSafe).toBe(false);
      expect(resultLocalhost.verdict).toBe('INCONCLUSIVE');
    });

    it('should flag and BLOCK suspicious raw public IP addresses as SUSPICIOUS', async () => {
      global.fetch = jest.fn().mockResolvedValue({
        ok: true,
        json: async () => ({}),
      } as Response);

      const resultPublicIp = await service.analyzeUrl('http://45.33.32.156/login');
      expect(resultPublicIp.action).toBe('BLOCK');
      expect(resultPublicIp.isSafe).toBe(false);
      expect(resultPublicIp.verdict).toBe('SUSPICIOUS');
      expect(resultPublicIp.riskScore).toBe(70);
      expect(resultPublicIp.threats.some((t) => t.threatType === 'PUBLIC_IP_HOSTNAME')).toBe(true);
    });

    it('should block private IPs if they have suspicious embedded credentials', async () => {
      const resultCreds = await service.analyzeUrl('http://admin:secret@192.168.1.1/setup');
      expect(resultCreds.action).toBe('BLOCK');
      expect(resultCreds.isSafe).toBe(false);
      expect(resultCreds.verdict).toBe('SUSPICIOUS');
      expect(resultCreds.threats.some((t) => t.threatType === 'EMBEDDED_CREDENTIALS')).toBe(true);
    });

    it('should handle invalid IP-like hostnames without misclassifying them as private IPs', async () => {
      global.fetch = jest.fn().mockResolvedValue({
        ok: true,
        json: async () => ({}),
      } as Response);

      const result = await service.analyzeUrl('http://999.999.999.999/test');
      expect(result.providerStatus).not.toBe('SKIPPED');
    });
  });

  describe('Missing Configuration & Heuristic-Only Evaluation', () => {
    let unconfiguredService: ThreatIntelService;

    beforeEach(async () => {
      const unconfiguredConfigService = {
        get: jest.fn(() => undefined),
      };

      const module: TestingModule = await Test.createTestingModule({
        providers: [
          ThreatIntelService,
          { provide: ConfigService, useValue: unconfiguredConfigService },
        ],
      }).compile();

      unconfiguredService = module.get<ThreatIntelService>(ThreatIntelService);
    });

    it('should mark unverified URLs as INCONCLUSIVE (never confirmed safe) when API key is missing', async () => {
      const result = await unconfiguredService.analyzeUrl('https://unknown-domain.io');

      expect(result.isSafe).toBe(false);
      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.providerStatus).toBe('DISABLED');
      expect(result.providerQueried).toBe(false);
      expect(result.reason).toContain('No threat provider configured');
    });

    it('should detect known heuristic test signatures as MALICIOUS even without provider configuration', async () => {
      const result = await unconfiguredService.analyzeUrl('https://evil.com/banking');

      expect(result.isSafe).toBe(false);
      expect(result.action).toBe('BLOCK');
      expect(result.verdict).toBe('MALICIOUS');
      expect(result.riskScore).toBe(95);
      expect(result.providerStatus).toBe('DISABLED');
      expect(result.threats[0].threatType).toBe('KNOWN_THREAT_SIGNATURE');
    });

    it('should flag punycode domains as SUSPICIOUS', async () => {
      const result = await unconfiguredService.analyzeUrl('https://xn--pple-43d.com');

      expect(result.isSafe).toBe(false);
      expect(result.action).toBe('BLOCK');
      expect(result.verdict).toBe('SUSPICIOUS');
      expect(result.threats.some((t) => t.threatType === 'PUNYCODE_HOMOGRAPH')).toBe(true);
    });

    it('REGRESSION: should NOT classify example.com as malicious and should return INCONCLUSIVE when provider is unconfigured', async () => {
      const result = await unconfiguredService.analyzeUrl('https://example.com');

      expect(result.action).toBe('ALLOW');
      expect(result.isSafe).toBe(false); // Never claim safe without provider
      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.riskScore).toBe(30);
      expect(result.providerStatus).toBe('DISABLED');
      expect(result.providerQueried).toBe(false);
      expect(result.threats).toHaveLength(0);
      expect(result.reason).toContain('No threat provider configured');

      const resultWithPath = await unconfiguredService.analyzeUrl('https://example.com/test/page?query=1');
      expect(resultWithPath.action).toBe('ALLOW');
      expect(resultWithPath.isSafe).toBe(false);
      expect(resultWithPath.verdict).toBe('INCONCLUSIVE');
      expect(resultWithPath.threats).toHaveLength(0);
    });

    it('should match explicitly defined subdomains of known test signatures but reject arbitrary substring domain matches', async () => {
      // Subdomain of evil.com should match
      const resultSubdomain = await unconfiguredService.analyzeUrl('https://login.evil.com/auth');
      expect(resultSubdomain.action).toBe('BLOCK');
      expect(resultSubdomain.verdict).toBe('MALICIOUS');
      expect(resultSubdomain.threats[0].threatType).toBe('KNOWN_THREAT_SIGNATURE');

      // Subdomain of phishing.net should match
      const resultPhishingSub = await unconfiguredService.analyzeUrl('https://secure.phishing.net');
      expect(resultPhishingSub.action).toBe('BLOCK');
      expect(resultPhishingSub.verdict).toBe('MALICIOUS');

      // Non-matching partial substring domains should NOT match test signatures
      const resultSubstring1 = await unconfiguredService.analyzeUrl('https://notevil.com');
      expect(resultSubstring1.verdict).toBe('INCONCLUSIVE');
      expect(resultSubstring1.action).toBe('ALLOW');

      const resultSubstring2 = await unconfiguredService.analyzeUrl('https://notphishing.net');
      expect(resultSubstring2.verdict).toBe('INCONCLUSIVE');
      expect(resultSubstring2.action).toBe('ALLOW');

      const resultSubstring3 = await unconfiguredService.analyzeUrl('https://evil.community');
      expect(resultSubstring3.verdict).toBe('INCONCLUSIVE');
      expect(resultSubstring3.action).toBe('ALLOW');
    });
  });

  describe('Mandatory Safety Rules & Regression Tests (5 Focused Cases)', () => {
    it('1. ML BENIGN + threat intelligence unavailable = UNVERIFIED', async () => {
      const unconfiguredConfigService = {
        get: jest.fn(() => undefined),
      };
      const module: TestingModule = await Test.createTestingModule({
        providers: [
          ThreatIntelService,
          { provide: ConfigService, useValue: unconfiguredConfigService },
        ],
      }).compile();
      const localService = module.get<ThreatIntelService>(ThreatIntelService);

      const result = await localService.analyzeUrl('https://unverified-sample.com');
      // Even if advisory ML predicts BENIGN, unverified destination must remain UNVERIFIED
      result.mlPrediction = {
        available: true,
        predictedClass: 'BENIGN',
        rawScore: 0.08,
        decisionThreshold: 0.5,
      };

      expect(getSafetyVerdict(result)).toBe('UNVERIFIED');
      expect(result.safetyVerdict).toBe('UNVERIFIED');
      expect(result.isSafe).toBe(false);
      expect(result.verdict).toBe('INCONCLUSIVE');
    });

    it('2. Confirmed malicious URL = BLOCK', async () => {
      global.fetch = jest.fn().mockResolvedValue({
        ok: true,
        json: async () => ({
          matches: [
            {
              threatType: 'MALWARE',
              platformType: 'ANY_PLATFORM',
            },
          ],
        }),
      } as Response);

      const result = await service.analyzeUrl('https://malicious-confirmed-threat.com/payload');

      expect(result.safetyVerdict).toBe('BLOCK');
      expect(result.action).toBe('BLOCK');
      expect(result.verdict).toBe('MALICIOUS');
      expect(getSafetyVerdict(result)).toBe('BLOCK');
    });

    it('3. Suspicious heuristic detection = REVIEW', async () => {
      global.fetch = jest.fn().mockResolvedValue({
        ok: true,
        json: async () => ({}),
      } as Response);

      const result = await service.analyzeUrl('http://198.51.100.45/login');

      expect(result.safetyVerdict).toBe('REVIEW');
      expect(result.verdict).toBe('SUSPICIOUS');
      expect(result.threats.some((t) => t.source === 'HEURISTIC')).toBe(true);
      expect(getSafetyVerdict(result)).toBe('REVIEW');
    });

    it('4. Threat intelligence timeout = UNVERIFIED', async () => {
      const timeoutError = new Error('Operation aborted');
      timeoutError.name = 'TimeoutError';
      global.fetch = jest.fn().mockRejectedValue(timeoutError);

      const result = await service.analyzeUrl('https://slow-provider-lookup.io');

      expect(result.safetyVerdict).toBe('UNVERIFIED');
      expect(result.isSafe).toBe(false);
      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.providerStatus).toBe('TIMEOUT');
      expect(getSafetyVerdict(result)).toBe('UNVERIFIED');
    });

    it('5. Confirmed clean result from trusted provider = ALLOW (CLEAN)', async () => {
      global.fetch = jest.fn().mockResolvedValue({
        ok: true,
        json: async () => ({}),
      } as Response);

      const result = await service.analyzeUrl('https://legitimate-python-docs.org/3/library');

      expect(result.safetyVerdict).toBe('ALLOW (CLEAN)');
      expect(result.isSafe).toBe(true);
      expect(result.verdict).toBe('CLEAN');
      expect(result.providerStatus).toBe('NO_MATCH');
      expect(result.providerQueried).toBe(true);
      expect(getSafetyVerdict(result)).toBe('ALLOW (CLEAN)');
    });
  });

  describe('Machine Learning Model & Advisory Integration', () => {
    it('should include mlPrediction details in UrlAnalysisResult for public URLs', async () => {
      global.fetch = jest.fn().mockResolvedValue({
        ok: true,
        json: async () => ({}),
      } as Response);

      const result = await service.analyzeUrl('https://legitimate-service.org/docs');

      expect(result.mlPrediction).toBeDefined();
      expect(result.mlPrediction?.available).toBe(true);
      expect(result.mlPrediction?.decisionThreshold).toBe(0.5);
      expect(result.mlPrediction?.features).toBeDefined();
      expect(result.mlPrediction?.features?.url_length).toBeGreaterThan(0);
      expect(result.mlPrediction?.modelFeatureImportances).toHaveLength(5);
      expect(result.mlPrediction?.topContributors).toHaveLength(5);
    });

    it('CRITICAL SAFETY INVARIANT: low ML score alone must NEVER mark an unverified URL as safe', async () => {
      const unconfiguredService = new ThreatIntelService({ get: jest.fn(() => undefined) } as any);

      const result = await unconfiguredService.analyzeUrl('https://example.com');

      // Even if ML predicts benign/clean, absence of live provider must keep it inconclusive
      expect(result.isSafe).toBe(false);
      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.action).toBe('ALLOW');
      expect(result.providerStatus).toBe('DISABLED');
      expect(result.reason).toContain('No threat provider configured');
      expect(result.mlPrediction?.predictedClass).toBe('BENIGN');
    });

    it('should prioritize confirmed Google Safe Browsing MALICIOUS matches regardless of ML score', async () => {
      global.fetch = jest.fn().mockResolvedValue({
        ok: true,
        json: async () => ({
          matches: [{ threatType: 'MALWARE', platformType: 'ANY_PLATFORM' }],
        }),
      } as Response);

      const result = await service.analyzeUrl('https://innocuous-looking-malware-host.org/download');

      expect(result.isSafe).toBe(false);
      expect(result.action).toBe('BLOCK');
      expect(result.verdict).toBe('MALICIOUS');
      expect(result.threats.some((t) => t.source === 'GOOGLE_SAFE_BROWSING')).toBe(true);
      expect(result.mlPrediction).toBeDefined();
    });

    it('should prioritize known heuristic threat signatures regardless of ML score', async () => {
      const result = await service.analyzeUrl('https://phishing.net');

      expect(result.isSafe).toBe(false);
      expect(result.action).toBe('BLOCK');
      expect(result.verdict).toBe('MALICIOUS');
      expect(result.threats[0].threatType).toBe('KNOWN_THREAT_SIGNATURE');
    });

    it('should preserve localhost and private IP evaluation without ML interference', async () => {
      const result = await service.analyzeUrl('http://192.168.1.1/admin');

      expect(result.action).toBe('ALLOW');
      expect(result.isSafe).toBe(false);
      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.providerStatus).toBe('SKIPPED');
    });

    it('should NEVER crash or mark an unverified URL safe when model artifact is missing or corrupt', async () => {
      const dummyConfig = { get: jest.fn(() => undefined) } as any;
      const missingClassifier = new MlClassifierService();
      missingClassifier.loadModel('C:\\nonexistent\\model.json');

      const resilientService = new ThreatIntelService(dummyConfig, missingClassifier);
      const result = await resilientService.analyzeUrl('https://unverified-domain.org/path');

      expect(result).toBeDefined();
      expect(result.isSafe).toBe(false); // MUST NEVER be marked safe
      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.action).toBe('ALLOW');
      expect(result.mlPrediction).toBeUndefined();
    });

    it('should NEVER crash or mark an unverified URL safe if ML classifier throws an unexpected runtime error', async () => {
      const dummyConfig = { get: jest.fn(() => undefined) } as any;
      const throwingClassifier = new MlClassifierService();
      jest.spyOn(throwingClassifier, 'classifyUrl').mockImplementation(() => {
        throw new Error('Unexpected fatal error during decision forest traversal');
      });

      const resilientService = new ThreatIntelService(dummyConfig, throwingClassifier);
      const result = await resilientService.analyzeUrl('https://some-unverified-site.com');

      expect(result).toBeDefined();
      expect(result.isSafe).toBe(false); // MUST NEVER be marked safe
      expect(result.verdict).toBe('INCONCLUSIVE');
      expect(result.action).toBe('ALLOW');
      expect(result.mlPrediction).toBeUndefined();
    });
  });
});
