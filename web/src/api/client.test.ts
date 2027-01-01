import { test, describe, afterEach } from "node:test";
import assert from "node:assert";
import {
  analyzeUrl,
  isResultVerifiedClean,
  getPolicyBadge,
  analyzeNidsSample,
  getNidsStatus,
  uploadNidsCsv,
  chatWithAssistant,
  getChatbotHealth,
} from "./client.ts";
import type { UrlAnalysisResult, MlPredictionDetail, ChatResponse, ChatbotHealth } from "./client.ts";

describe("Web UI Threat Intel & ML Client", () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  test("should reject empty or whitespace URLs without making a network call", async () => {
    const res1 = await analyzeUrl("");
    assert.strictEqual(res1.data, null);
    assert.match(res1.error ?? "", /enter a url/i);

    const res2 = await analyzeUrl("   ");
    assert.strictEqual(res2.data, null);
    assert.match(res2.error ?? "", /enter a url/i);
  });

  test("should automatically prepend http:// to bare domain inputs", async () => {
    let capturedBody = "";
    globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
      capturedBody = init?.body as string;
      const mockResult: UrlAnalysisResult = {
        url: "http://example.com",
        isSafe: false,
        riskScore: 30,
        action: "ALLOW",
        verdict: "INCONCLUSIVE",
        reason: "No threat provider configured. Heuristics show no obvious flags, but URL remains unverified.",
        providerQueried: false,
        providerStatus: "DISABLED",
        threats: [],
        checkedAt: new Date().toISOString(),
      };
      return new Response(JSON.stringify(mockResult), { status: 200 });
    }) as typeof fetch;

    const res = await analyzeUrl("example.com");
    assert.strictEqual(res.error, null);
    assert.ok(res.data);
    const parsedReq = JSON.parse(capturedBody);
    assert.strictEqual(parsedReq.url, "http://example.com");
  });

  test("should parse full response containing mlPrediction details", async () => {
    const mockPrediction: MlPredictionDetail = {
      available: true,
      predictedClass: "BENIGN",
      rawScore: 0.1245,
      decisionThreshold: 0.5,
      features: {
        url_length: 25,
        hostname_length: 15,
        path_length: 0,
        query_length: 0,
        num_dots: 1,
        num_hyphens: 0,
        num_underscores: 0,
        num_slashes: 0,
        num_question_marks: 0,
        num_equal_signs: 0,
        num_at_symbols: 0,
        num_percent_signs: 0,
        num_digits: 0,
        digit_ratio: 0.0,
        num_subdomains: 0,
        domain_entropy: 2.75,
        has_ip_hostname: 0,
        suspicious_token_count: 0,
      },
      modelFeatureImportances: [
        { feature: "num_digits", value: 0, globalImportance: 0.1942 },
        { feature: "url_length", value: 25, globalImportance: 0.1623 },
      ],
    };

    const mockResult: UrlAnalysisResult = {
      url: "https://legitimate-service.org",
      isSafe: true,
      riskScore: 5,
      action: "ALLOW",
      verdict: "CLEAN",
      reason: null,
      providerQueried: true,
      providerStatus: "NO_MATCH",
      threats: [],
      checkedAt: new Date().toISOString(),
      mlPrediction: mockPrediction,
    };

    globalThis.fetch = (async () => {
      return new Response(JSON.stringify(mockResult), { status: 200 });
    }) as typeof fetch;

    const res = await analyzeUrl("https://legitimate-service.org");
    assert.strictEqual(res.error, null);
    assert.ok(res.data);
    assert.strictEqual(res.data.isSafe, true);
    assert.strictEqual(res.data.verdict, "CLEAN");
    assert.ok(res.data.mlPrediction);
    assert.strictEqual(res.data.mlPrediction.predictedClass, "BENIGN");
    assert.strictEqual(res.data.mlPrediction.rawScore, 0.1245);
    assert.strictEqual(res.data.mlPrediction.modelFeatureImportances.length, 2);
  });

  test("CRITICAL SAFETY INVARIANT: unverified destination with BENIGN ML prediction must remain isSafe === false", async () => {
    const mockPrediction: MlPredictionDetail = {
      available: true,
      predictedClass: "BENIGN",
      rawScore: 0.082,
      decisionThreshold: 0.5,
      features: {},
      modelFeatureImportances: [],
    };

    const mockResult: UrlAnalysisResult = {
      url: "https://unknown-domain.io",
      isSafe: false, // Inconclusive destination must NEVER be marked safe
      riskScore: 30,
      action: "ALLOW",
      verdict: "INCONCLUSIVE",
      reason: "No threat provider configured. Heuristics show no obvious flags, but URL remains unverified.",
      providerQueried: false,
      providerStatus: "DISABLED",
      threats: [],
      checkedAt: new Date().toISOString(),
      mlPrediction: mockPrediction,
    };

    globalThis.fetch = (async () => {
      return new Response(JSON.stringify(mockResult), { status: 200 });
    }) as typeof fetch;

    const res = await analyzeUrl("https://unknown-domain.io");
    assert.strictEqual(res.error, null);
    assert.ok(res.data);
    assert.strictEqual(res.data.isSafe, false, "Unverified URL must NOT be safe even if ML predicts BENIGN");
    assert.strictEqual(res.data.verdict, "INCONCLUSIVE");
    assert.strictEqual(res.data.mlPrediction?.predictedClass, "BENIGN");
  });

  test("should handle missing mlPrediction gracefully without error", async () => {
    const mockResult: UrlAnalysisResult = {
      url: "https://example.com",
      isSafe: false,
      riskScore: 30,
      action: "ALLOW",
      verdict: "INCONCLUSIVE",
      reason: "Model offline",
      providerQueried: false,
      providerStatus: "DISABLED",
      threats: [],
      checkedAt: new Date().toISOString(),
      // mlPrediction omitted
    };

    globalThis.fetch = (async () => {
      return new Response(JSON.stringify(mockResult), { status: 200 });
    }) as typeof fetch;

    const res = await analyzeUrl("https://example.com");
    assert.strictEqual(res.error, null);
    assert.ok(res.data);
    assert.strictEqual(res.data.mlPrediction, undefined);
  });

  test("should handle backend HTTP errors gracefully and return descriptive error", async () => {
    globalThis.fetch = (async () => {
      return new Response(JSON.stringify({ message: "URL failed validation" }), { status: 400 });
    }) as typeof fetch;

    const res = await analyzeUrl("https://bad-input");
    assert.strictEqual(res.data, null);
    assert.match(res.error ?? "", /URL failed validation/);
  });

  test("should handle network disconnects or offline backend gracefully", async () => {
    globalThis.fetch = (async () => {
      throw new Error("ECONNREFUSED");
    }) as typeof fetch;

    const res = await analyzeUrl("https://example.com");
    assert.strictEqual(res.data, null);
    assert.match(res.error ?? "", /Could not connect to CyberSentinel API/);
  });

  test("should handle timeout errors gracefully and return clear timeout message", async () => {
    globalThis.fetch = (async () => {
      const err = new Error("The operation was aborted");
      err.name = "TimeoutError";
      throw err;
    }) as typeof fetch;

    const res = await analyzeUrl("https://slow-backend.org");
    assert.strictEqual(res.data, null);
    assert.match(res.error ?? "", /timed out after 10 seconds/i);
  });

  describe("isResultVerifiedClean Security Invariants", () => {
    const baseResult: UrlAnalysisResult = {
      url: "https://legitimate.org",
      isSafe: true,
      riskScore: 5,
      action: "ALLOW",
      verdict: "CLEAN",
      reason: null,
      providerQueried: true,
      providerStatus: "NO_MATCH",
      threats: [],
      checkedAt: new Date().toISOString(),
    };

    test("should return true only when verified by provider with NO_MATCH and isSafe is true", () => {
      assert.strictEqual(isResultVerifiedClean(baseResult), true);
    });

    test("should return false if provider timed out, even if heuristics are clean", () => {
      const timeoutResult: UrlAnalysisResult = {
        ...baseResult,
        isSafe: false,
        verdict: "INCONCLUSIVE",
        providerStatus: "TIMEOUT",
      };
      assert.strictEqual(isResultVerifiedClean(timeoutResult), false);
    });

    test("should return false if provider is disabled, even if heuristics are clean", () => {
      const disabledResult: UrlAnalysisResult = {
        ...baseResult,
        isSafe: false,
        verdict: "INCONCLUSIVE",
        providerStatus: "DISABLED",
        providerQueried: false,
      };
      assert.strictEqual(isResultVerifiedClean(disabledResult), false);
    });

    test("should return false if destination is private/local network (provider skipped)", () => {
      const privateResult: UrlAnalysisResult = {
        ...baseResult,
        url: "http://192.168.1.1",
        isSafe: false,
        verdict: "INCONCLUSIVE",
        providerStatus: "SKIPPED",
        providerQueried: false,
      };
      assert.strictEqual(isResultVerifiedClean(privateResult), false);
    });

    test("should return false if provider encountered an error", () => {
      const errorResult: UrlAnalysisResult = {
        ...baseResult,
        isSafe: false,
        verdict: "INCONCLUSIVE",
        providerStatus: "ERROR",
      };
      assert.strictEqual(isResultVerifiedClean(errorResult), false);
    });

    test("should return false for MALICIOUS or SUSPICIOUS verdicts", () => {
      const malResult: UrlAnalysisResult = {
        ...baseResult,
        isSafe: false,
        verdict: "MALICIOUS",
        action: "BLOCK",
        providerStatus: "SUCCESS",
      };
      assert.strictEqual(isResultVerifiedClean(malResult), false);

      const suspResult: UrlAnalysisResult = {
        ...baseResult,
        isSafe: false,
        verdict: "SUSPICIOUS",
        action: "BLOCK",
      };
      assert.strictEqual(isResultVerifiedClean(suspResult), false);
    });

    test("should return false for null or undefined input safely", () => {
      assert.strictEqual(isResultVerifiedClean(null), false);
      assert.strictEqual(isResultVerifiedClean(undefined), false);
    });
  });

  describe("getPolicyBadge Policy and Safety Invariants", () => {
    const cleanVerifiedResult: UrlAnalysisResult = {
      url: "https://legitimate.org",
      isSafe: true,
      riskScore: 5,
      action: "ALLOW",
      verdict: "CLEAN",
      reason: null,
      providerQueried: true,
      providerStatus: "NO_MATCH",
      threats: [],
      checkedAt: new Date().toISOString(),
    };

    test("should return 'Policy: BLOCK' whenever action is BLOCK (MALICIOUS or SUSPICIOUS)", () => {
      const blockMal: UrlAnalysisResult = {
        ...cleanVerifiedResult,
        action: "BLOCK",
        isSafe: false,
        verdict: "MALICIOUS",
      };
      assert.strictEqual(getPolicyBadge(blockMal).label, "Policy: BLOCK");

      const blockSusp: UrlAnalysisResult = {
        ...cleanVerifiedResult,
        action: "BLOCK",
        isSafe: false,
        verdict: "SUSPICIOUS",
      };
      assert.strictEqual(getPolicyBadge(blockSusp).label, "Policy: BLOCK");
    });

    test("should return 'Policy: ALLOW (CLEAN)' ONLY when result is genuinely clean and verified by provider", () => {
      const badge = getPolicyBadge(cleanVerifiedResult);
      assert.strictEqual(badge.label, "Policy: ALLOW (CLEAN)");
      assert.match(badge.colorClass, /text-green-400/);
    });

    test("should return 'Policy: PASSIVE (UNVERIFIED)' for INCONCLUSIVE unverified destinations with action ALLOW", () => {
      const unverified: UrlAnalysisResult = {
        ...cleanVerifiedResult,
        isSafe: false,
        verdict: "INCONCLUSIVE",
        providerStatus: "DISABLED",
        providerQueried: false,
      };
      const badge = getPolicyBadge(unverified);
      assert.strictEqual(badge.label, "Policy: PASSIVE (UNVERIFIED)");
      assert.match(badge.colorClass, /text-zinc-400/);
    });

    test("should return 'Policy: PASSIVE (UNVERIFIED)' when provider timed out, even if heuristics are clean", () => {
      const timeoutRes: UrlAnalysisResult = {
        ...cleanVerifiedResult,
        isSafe: false,
        verdict: "INCONCLUSIVE",
        providerStatus: "TIMEOUT",
      };
      assert.strictEqual(getPolicyBadge(timeoutRes).label, "Policy: PASSIVE (UNVERIFIED)");
    });

    test("should return 'Policy: PASSIVE (UNVERIFIED)' when provider returned an error", () => {
      const errorRes: UrlAnalysisResult = {
        ...cleanVerifiedResult,
        isSafe: false,
        verdict: "INCONCLUSIVE",
        providerStatus: "ERROR",
      };
      assert.strictEqual(getPolicyBadge(errorRes).label, "Policy: PASSIVE (UNVERIFIED)");
    });

    test("should return 'Policy: PASSIVE (UNVERIFIED)' for private/local destinations (skipped provider)", () => {
      const privateRes: UrlAnalysisResult = {
        ...cleanVerifiedResult,
        url: "http://192.168.1.1",
        isSafe: false,
        verdict: "INCONCLUSIVE",
        providerStatus: "SKIPPED",
        providerQueried: false,
      };
      assert.strictEqual(getPolicyBadge(privateRes).label, "Policy: PASSIVE (UNVERIFIED)");
    });

    test("CRITICAL SAFETY INVARIANT: never show ALLOW (CLEAN) merely because ML predicts BENIGN", () => {
      const mlBenignUnverified: UrlAnalysisResult = {
        ...cleanVerifiedResult,
        isSafe: false,
        verdict: "INCONCLUSIVE",
        providerStatus: "DISABLED",
        providerQueried: false,
        mlPrediction: {
          available: true,
          predictedClass: "BENIGN",
          rawScore: 0.05,
          decisionThreshold: 0.5,
          features: {},
          modelFeatureImportances: [],
        },
      };
      const badge = getPolicyBadge(mlBenignUnverified);
      assert.strictEqual(badge.label, "Policy: PASSIVE (UNVERIFIED)");
      assert.notStrictEqual(badge.label, "Policy: ALLOW (CLEAN)");
    });

    test("should return 'Policy: BLOCK' for null or undefined input safely", () => {
      assert.strictEqual(getPolicyBadge(null).label, "Policy: BLOCK");
      assert.strictEqual(getPolicyBadge(undefined).label, "Policy: BLOCK");
    });
  });

  describe("Web UI NIDS Client", () => {
    test("should call /nids/analyze-sample with correct payload", async () => {
      let capturedBody = "";
      globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
        capturedBody = init?.body as string;
        const mockResult = {
          success: true,
          totalRecords: 20,
          normalCount: 10,
          attackCount: 10,
          attackPercentage: 50.0,
          hasActualLabels: true,
          confusionMatrix: null,
          predictions: [],
        };
        return new Response(JSON.stringify(mockResult), { status: 200 });
      }) as typeof fetch;

      const res = await analyzeNidsSample("mixed");
      assert.strictEqual(res.error, null);
      assert.strictEqual(res.data?.totalRecords, 20);
      assert.strictEqual(capturedBody, JSON.stringify({ type: "mixed" }));
    });

    test("should call /nids/upload with json payload containing csvContent", async () => {
      let capturedBody = "";
      let capturedHeaders: Record<string, string> = {};
      globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
        capturedBody = init?.body as string;
        capturedHeaders = (init?.headers || {}) as Record<string, string>;
        const mockResult = {
          success: true,
          totalRecords: 1,
          normalCount: 1,
          attackCount: 0,
          attackPercentage: 0.0,
          hasActualLabels: false,
          confusionMatrix: null,
          predictions: [],
        };
        return new Response(JSON.stringify(mockResult), { status: 200 });
      }) as typeof fetch;

      const dummyCsv = "proto,service,state,dur,sbytes,dbytes\nudp,dns,CON,0.001,130,162";
      const res = await uploadNidsCsv(dummyCsv, "test_traffic.csv");
      assert.strictEqual(res.error, null);
      assert.strictEqual(res.data?.success, true);
      assert.strictEqual(capturedHeaders["Content-Type"], "application/json");
      const parsed = JSON.parse(capturedBody);
      assert.strictEqual(parsed.csvContent, dummyCsv);
      assert.strictEqual(parsed.filename, "test_traffic.csv");
    });

    test("should reject empty csvContent without making a network call", async () => {
      let called = false;
      globalThis.fetch = (async () => {
        called = true;
        return new Response("{}", { status: 200 });
      }) as typeof fetch;

      const res = await uploadNidsCsv("   ");
      assert.strictEqual(called, false);
      assert.strictEqual(res.data, null);
      assert.match(res.error ?? "", /empty/i);
    });

    test("should reject csv content exceeding 15MB without making a network call", async () => {
      let called = false;
      globalThis.fetch = (async () => {
        called = true;
        return new Response("{}", { status: 200 });
      }) as typeof fetch;

      // Create a mock large string > 15MB
      const largeContent = "a".repeat(15 * 1024 * 1024 + 10);
      const res = await uploadNidsCsv(largeContent, "large.csv");
      assert.strictEqual(called, false);
      assert.strictEqual(res.data, null);
      assert.match(res.error ?? "", /exceed 15MB/i);
    });

    test("should call /nids/status and return status metadata", async () => {
      globalThis.fetch = (async () => {
        const mockStatus = {
          status: "READY",
          model: "Random Forest Classifier (150 Estimators)",
          benchmarkDataset: "UNSW-NB15",
        };
        return new Response(JSON.stringify(mockStatus), { status: 200 });
      }) as typeof fetch;

      const status = await getNidsStatus();
      assert.strictEqual(status?.status, "READY");
      assert.match(status?.model ?? "", /150 Estimators/);
    });
  });

  describe("Web UI Chatbot Client", () => {
    test("should reject empty or whitespace message without making a network call", async () => {
      let called = false;
      globalThis.fetch = (async () => {
        called = true;
        return new Response("{}", { status: 200 });
      }) as typeof fetch;

      const res = await chatWithAssistant({ message: "   " });
      assert.strictEqual(called, false);
      assert.strictEqual(res.data, null);
      assert.match(res.error ?? "", /cannot be empty/i);
    });

    test("should reject message exceeding 10,000 characters without making a network call", async () => {
      let called = false;
      globalThis.fetch = (async () => {
        called = true;
        return new Response("{}", { status: 200 });
      }) as typeof fetch;

      const oversized = "x".repeat(10001);
      const res = await chatWithAssistant({ message: oversized });
      assert.strictEqual(called, false);
      assert.strictEqual(res.data, null);
      assert.match(res.error ?? "", /maximum length/i);
    });

    test("should send valid chat message and return parsed ChatResponse", async () => {
      let capturedBody = "";
      globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
        capturedBody = init?.body as string;
        const mockResponse: ChatResponse = {
          reply: "Phishing is a deceptive attempt to steal sensitive data.",
          conversationId: "test-conv-123",
          category: ["SOCIAL_ENGINEERING"],
          isLogAnalysis: false,
          matchedTerms: ["Phishing"],
          modelUsed: "google/gemini-2.0-flash-001",
        };
        return new Response(JSON.stringify(mockResponse), { status: 200 });
      }) as typeof fetch;

      const res = await chatWithAssistant({
        message: "What is phishing?",
        conversationId: "test-conv-123",
        history: [{ role: "user", content: "Hi" }],
      });

      assert.strictEqual(res.error, null);
      assert.strictEqual(res.data?.conversationId, "test-conv-123");
      assert.strictEqual(res.data?.reply, "Phishing is a deceptive attempt to steal sensitive data.");
      assert.deepStrictEqual(res.data?.matchedTerms, ["Phishing"]);

      const sentPayload = JSON.parse(capturedBody);
      assert.strictEqual(sentPayload.message, "What is phishing?");
      assert.strictEqual(sentPayload.conversationId, "test-conv-123");
      assert.strictEqual(sentPayload.history.length, 1);
    });

    test("should handle backend error response gracefully", async () => {
      globalThis.fetch = (async () => {
        return new Response(JSON.stringify({ message: "Rate limit exceeded" }), { status: 429 });
      }) as typeof fetch;

      const res = await chatWithAssistant({ message: "Hello" });
      assert.strictEqual(res.data, null);
      assert.match(res.error ?? "", /Rate limit exceeded/);
    });

    test("should fetch chatbot health metadata", async () => {
      globalThis.fetch = (async () => {
        const mockHealth: ChatbotHealth = {
          status: "ok",
          service: "CyberSentinel-Chatbot",
          provider: "OpenRouter",
          configuredModel: "google/gemini-2.0-flash-001",
          hasApiKey: true,
          mode: "LLM_GENERATIVE",
          timestamp: new Date().toISOString(),
        };
        return new Response(JSON.stringify(mockHealth), { status: 200 });
      }) as typeof fetch;

      const health = await getChatbotHealth();
      assert.strictEqual(health?.status, "ok");
      assert.strictEqual(health?.service, "CyberSentinel-Chatbot");
      assert.strictEqual(health?.mode, "LLM_GENERATIVE");
    });
  });
});

