import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { ChatbotClassifierService } from './chatbot-classifier.service';
import type { ClassificationResult } from './chatbot-classifier.service';
import { ChatbotContextService } from './chatbot-context.service';
import type { ContextSelectionResult } from './chatbot-context.service';
import { BASE_SYSTEM_PROMPT } from './prompts/system-prompt';
import { LOG_ANALYSIS_INSTRUCTIONS } from './prompts/log-analysis-prompt';
import { GENERAL_CYBER_INSTRUCTIONS } from './prompts/general-cyber-prompt';
import { PREVENTION_INSTRUCTIONS } from './prompts/prevention-prompt';
import type { ChatRequestDto, ChatMessageDto } from './dto/chat-request.dto';
import type { ChatResponseDto } from './dto/chat-response.dto';
import * as crypto from 'crypto';

class DefaultLogger {
  private context: string;
  constructor(context: string) {
    this.context = context;
  }
  log(msg: string) { console.log(`[${this.context}] ${msg}`); }
  warn(msg: string) { console.warn(`[${this.context}] ${msg}`); }
  error(msg: string) { console.error(`[${this.context}] ${msg}`); }
}

function resolveLogger(context: string): any {
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const nest = require('@nestjs/common');
    if (nest?.Logger) return new nest.Logger(context);
  } catch {}
  return new DefaultLogger(context);
}

function tryInjectable(target: any) {
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const nest = require('@nestjs/common');
    if (nest?.Injectable) nest.Injectable()(target);
  } catch {}
}

export interface IConfigService {
  get<T = any>(key: string): T | undefined;
}

interface OpenRouterMessage {
  role: 'system' | 'user' | 'assistant';
  content: string;
}

@Injectable()
export class ChatbotService {
  private readonly logger = resolveLogger(ChatbotService.name);
  private readonly defaultModel = 'google/gemini-2.0-flash-001';
  private readonly defaultBaseUrl = 'https://openrouter.ai/api/v1';

  constructor(
    private readonly configService: ConfigService,
    private readonly classifierService: ChatbotClassifierService,
    private readonly contextService: ChatbotContextService,
  ) {}

  /**
   * Process incoming user chat message through classification, context selection,
   * prompt construction, and OpenRouter completion.
   */
  public async processChat(dto: ChatRequestDto): Promise<ChatResponseDto> {
    const conversationId = dto.conversationId || crypto.randomUUID();
    const rawMessage = (dto.message || '').trim();

    // 1. Classify input
    const classification: ClassificationResult = this.classifierService.classify(rawMessage);

    // 2. Select relevant context from hardcoded terminology
    const contextResult: ContextSelectionResult = this.contextService.selectContext(
      rawMessage,
      classification.categories,
      5,
    );

    // 3. Select task-specific instructions
    let taskInstructions = GENERAL_CYBER_INSTRUCTIONS;
    if (classification.isLogAnalysis) {
      taskInstructions = LOG_ANALYSIS_INSTRUCTIONS;
    } else if (classification.isPrevention) {
      taskInstructions = PREVENTION_INSTRUCTIONS;
    }

    // 4. Construct ML Context if provided (from URL scanner or NIDS)
    let mlContextNote = '';
    if (dto.mlContext && typeof dto.mlContext === 'object') {
      mlContextNote = `\n\n### ATTACHED SYSTEM ML PREDICTION DATA (UNVERIFIED / ADVISORY):\n` +
        JSON.stringify(dto.mlContext, null, 2) +
        `\nExplain these ML prediction results in simple terms if relevant to the user's question, without claiming they represent absolute certainty.`;
    }

    // 5. Compose System Prompt
    const fullSystemPrompt = [
      BASE_SYSTEM_PROMPT,
      taskInstructions,
      contextResult.formattedContext,
      mlContextNote,
    ]
      .filter(Boolean)
      .join('\n\n');

    // 6. Build message array with limited history (up to last 8 turns)
    const messages: OpenRouterMessage[] = [
      { role: 'system', content: fullSystemPrompt },
    ];

    if (Array.isArray(dto.history)) {
      const sanitizedHistory = dto.history
        .filter((h) => h && (h.role === 'user' || h.role === 'assistant') && typeof h.content === 'string')
        .slice(-8); // limit history depth to protect token budget

      for (const msg of sanitizedHistory) {
        messages.push({
          role: msg.role,
          content: msg.content.substring(0, 4000), // cap individual historical message length
        });
      }
    }

    // Add current user message
    messages.push({
      role: 'user',
      content: rawMessage,
    });

    // 7. Call OpenRouter API or use intelligent fallback if unconfigured
    const apiKey = this.configService.get<string>('OPENROUTER_API_KEY') || process.env.OPENROUTER_API_KEY;
    const model = this.configService.get<string>('OPENROUTER_MODEL') || process.env.OPENROUTER_MODEL || this.defaultModel;
    const baseUrl = this.configService.get<string>('OPENROUTER_BASE_URL') || process.env.OPENROUTER_BASE_URL || this.defaultBaseUrl;

    if (!apiKey || apiKey.trim() === '' || apiKey.includes('your_openrouter_api_key')) {
      this.logger.warn('OPENROUTER_API_KEY is not configured. Serving high-fidelity context-based fallback response.');
      const fallbackReply = this.generateFallbackResponse(rawMessage, classification, contextResult, dto.mlContext);
      return {
        reply: fallbackReply,
        conversationId,
        category: classification.categories,
        isLogAnalysis: classification.isLogAnalysis,
        matchedTerms: contextResult.matchedTermNames,
        severity: this.extractSeverity(fallbackReply, classification),
        modelUsed: `${model} (Local Knowledge Base Mode)`,
        isFallback: true,
      };
    }

    try {
      const llmReply = await this.callOpenRouter(messages, apiKey, model, baseUrl);
      const severity = this.extractSeverity(llmReply, classification);

      return {
        reply: llmReply,
        conversationId,
        category: classification.categories,
        isLogAnalysis: classification.isLogAnalysis,
        matchedTerms: contextResult.matchedTermNames,
        severity,
        modelUsed: model,
        isFallback: false,
      };
    } catch (err: any) {
      this.logger.error(`OpenRouter API invocation failed: ${err.message}. Falling back to structured response.`);
      const fallbackReply = this.generateFallbackResponse(rawMessage, classification, contextResult, dto.mlContext, err.message);
      return {
        reply: fallbackReply,
        conversationId,
        category: classification.categories,
        isLogAnalysis: classification.isLogAnalysis,
        matchedTerms: contextResult.matchedTermNames,
        severity: this.extractSeverity(fallbackReply, classification),
        modelUsed: `${model} (Resilient Fallback)`,
        isFallback: true,
      };
    }
  }

  /**
   * Dispatches chat completions request to OpenRouter.
   */
  private async callOpenRouter(
    messages: OpenRouterMessage[],
    apiKey: string,
    model: string,
    baseUrl: string,
  ): Promise<string> {
    const endpoint = `${baseUrl.replace(/\/+$/, '')}/chat/completions`;

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 30000);

    try {
      const modelList = model
        .split(',')
        .map((m) => m.trim())
        .filter((m) => Boolean(m) && !m.toLowerCase().includes('embed'));
      const requestPayload: any = {
        messages,
        temperature: 0.3,
        max_tokens: 1500,
      };

      if (modelList.length > 1) {
        requestPayload.models = modelList;
      } else {
        requestPayload.model = modelList[0] || model;
      }

      const response = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${apiKey.trim()}`,
          'Content-Type': 'application/json',
          'HTTP-Referer': 'https://cybersentinel.local',
          'X-Title': 'CyberSentinel AI Assistant',
        },
        body: JSON.stringify(requestPayload),
        signal: controller.signal,
      });

      if (!response.ok) {
        let errorDetails = `HTTP ${response.status}`;
        try {
          const errBody = await response.json();
          if (errBody?.error?.message) {
            errorDetails = `${response.status} - ${errBody.error.message}`;
          }
        } catch {
          // fallback to status code
        }
        throw new Error(`OpenRouter returned ${errorDetails}`);
      }

      const json = await response.json();
      const content = json?.choices?.[0]?.message?.content;
      if (!content || typeof content !== 'string') {
        throw new Error('Malformed or empty response payload from OpenRouter');
      }

      return content.trim();
    } finally {
      clearTimeout(timeout);
    }
  }

  /**
   * Deterministic, informative fallback response when OpenRouter API is unavailable or unconfigured.
   * Ensures the system is always responsive and useful for beginners.
   */
  private generateFallbackResponse(
    userMessage: string,
    classification: ClassificationResult,
    context: ContextSelectionResult,
    mlContext?: Record<string, any>,
    errorMessage?: string,
  ): string {
    const notice = errorMessage 
      ? `> *Note: OpenRouter service temporarily unreachable (${errorMessage}). Providing verified response from local CyberSentinel knowledge base.*`
      : `> *Note: OpenRouter API key not configured in .env. Providing verified response from local CyberSentinel cybersecurity knowledge base.*`;

    // 1. Log Analysis Fallback
    if (classification.isLogAnalysis) {
      const isQuarantined = /quarantined|blocked|removed/i.test(userMessage);
      const severity = isQuarantined ? 'MEDIUM' : /trojan|ransom|rootkit|backdoor/i.test(userMessage) ? 'HIGH' : 'LOW';

      return `${notice}

### 1. Simple Explanation
This technical notification describes a security event flagged on your system or network. Based on the indicators, your security software spotted suspicious or malicious patterns and logged an alert.

### 2. What Happened
${isQuarantined 
  ? '**Good news:** Your security software actively intercepted and quarantined/blocked the item. This means the immediate threat was neutralized before it could execute or harm your files.' 
  : 'The security monitoring tool recorded an alert regarding a potential threat or connection event that requires review.'}

### 3. Severity Assessment: **${severity}**
${isQuarantined 
  ? 'While the file or activity detected was hazardous, your defensive tools successfully contained it, significantly reducing immediate danger.' 
  : 'The activity represents potential malicious behavior that warrants inspection and remediation.'}

### 4. Potential Risk
If such threats are left unaddressed or allowed to run, they can attempt to steal personal passwords, download further malicious payloads, or provide remote access to unauthorized attackers.

### 5. Recommended Actions
1. **Leave Quarantined**: Keep the file in your security tool's quarantine—do not restore it.
2. **Run Full System Scan**: Open Windows Defender or your installed antivirus and run a comprehensive offline or full scan.
3. **Check Running Processes**: Inspect Task Manager for any unfamiliar applications using unusually high CPU or memory.
4. **Update Software**: Ensure your operating system and web browsers are up to date with the latest security patches.

### 6. Prevention Advice
- Avoid downloading files, attachments, or executable utilities from unofficial websites.
- Keep automatic antivirus definition updates enabled.
- Be cautious of urgent emails prompting you to open unexpected invoice or receipt attachments.`;
    }

    // 2. Prevention Guidance Fallback
    if (classification.isPrevention) {
      const termsList = context.matchedEntries.length > 0 
        ? context.matchedEntries.map(e => `**${e.term}**: ${e.simpleDefinition}`).join('\n- ')
        : 'defense-in-depth principles and password hygiene.';

      return `${notice}

### 1. The Risk Explained
Cybersecurity threats target weak passwords, unpatched software, and deceptive links to compromise accounts and personal information.

### 2. Priority Defensive Measures
1. **Enable Multi-Factor Authentication (MFA/2FA)**: Add a secondary verification step to your email, banking, and primary accounts.
2. **Use Unique, Strong Passphrases**: Use a password manager to maintain distinct 16+ character passwords for every website.
3. **Keep Everything Updated**: Enable automatic updates for Windows/macOS, mobile devices, and browsers.
4. **Maintain Offline Backups**: Keep copies of crucial documents and photos on a disconnected external hard drive.

### 3. Key Concepts to Know
- ${termsList}

### 4. Important Daily Habits
- Always double-check sender email addresses before clicking links.
- When an unexpected website asks for login details, check the browser address bar for the exact domain spelling.`;
    }

    // 3. Educational Q&A Fallback
    if (context.matchedEntries.length > 0) {
      const primaryEntry = context.matchedEntries[0];
      const otherEntries = context.matchedEntries.slice(1);

      let content = `${notice}

### 1. Simple Explanation
**${primaryEntry.term}**: ${primaryEntry.simpleDefinition}

### 2. Why It Matters
${primaryEntry.securityRelevance || 'Understanding this concept helps you identify potential threats, evaluate security warnings, and keep your personal data and devices safe.'}

### 3. Practical Example
${primaryEntry.example || `For instance, when using online services or browsing the internet, ${primaryEntry.term.toLowerCase()} plays a vital role in protecting or structuring communications.`}`;

      if (otherEntries.length > 0) {
        content += `\n\n### Related Concepts\n` + 
          otherEntries.map(e => `- **${e.term}**: ${e.simpleDefinition}`).join('\n');
      }

      content += `\n\n### 4. Safety & Prevention Advice
- Apply the principle of least privilege: only grant apps permissions they strictly require.
- Maintain regular software updates and verify alerts with official sources.`;

      return content;
    }

    // 4. General Cybersecurity Default
    return `${notice}

### Welcome to CyberSentinel Assistant!
I am here to help you understand cybersecurity concepts, decode technical warnings, and protect your digital life in plain English.

**Here are some things you can ask me:**
- *"What is phishing and how do I spot it?"*
- *"What is the difference between a virus and a Trojan?"*
- *"How can I secure my home Wi-Fi network?"*
- *"What is two-factor authentication?"*
- *Paste any antivirus alert or firewall log for a plain-English explanation!*`;
  }

  /**
   * Helper to parse or infer severity from response text.
   */
  private extractSeverity(text: string, classification: ClassificationResult): string {
    const upper = text.toUpperCase();
    if (upper.includes('SEVERITY: CRITICAL') || upper.includes('**CRITICAL**')) return 'CRITICAL';
    if (upper.includes('SEVERITY: HIGH') || upper.includes('**HIGH**')) return 'HIGH';
    if (upper.includes('SEVERITY: MEDIUM') || upper.includes('**MEDIUM**')) return 'MEDIUM';
    if (upper.includes('SEVERITY: LOW') || upper.includes('**LOW**')) return 'LOW';
    if (upper.includes('SEVERITY: INFORMATIONAL') || upper.includes('**INFORMATIONAL**')) return 'INFORMATIONAL';
    return classification.isLogAnalysis ? 'MEDIUM' : 'INFORMATIONAL';
  }

  /**
   * Return health & configuration status of the chatbot service.
   */
  public getHealthStatus() {
    const apiKey = this.configService.get<string>('OPENROUTER_API_KEY') || process.env.OPENROUTER_API_KEY;
    const model = this.configService.get<string>('OPENROUTER_MODEL') || process.env.OPENROUTER_MODEL || this.defaultModel;
    const hasKey = !!(apiKey && apiKey.trim() !== '' && !apiKey.includes('your_openrouter_api_key'));

    return {
      status: 'ok',
      service: 'CyberSentinel-Chatbot',
      provider: 'OpenRouter',
      configuredModel: model,
      hasApiKey: hasKey,
      mode: hasKey ? 'LLM_GENERATIVE' : 'LOCAL_KNOWLEDGE_BASE_FALLBACK',
      timestamp: new Date().toISOString(),
    };
  }
}

