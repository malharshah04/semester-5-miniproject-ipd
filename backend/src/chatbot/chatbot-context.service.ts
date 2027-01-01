import { Injectable } from '@nestjs/common';
import {
  CYBER_TERMINOLOGY,
  GENERAL_CYBER_FOUNDATION,
} from './chatbot.constants';
import type {
  TerminologyEntry,
  CyberCategory,
} from './chatbot.constants';

export interface ContextSelectionResult {
  matchedEntries: TerminologyEntry[];
  matchedTermNames: string[];
  formattedContext: string;
}

@Injectable()
export class ChatbotContextService {
  private readonly terminology: TerminologyEntry[] = CYBER_TERMINOLOGY;
  private readonly defaultMaxEntries = 5;

  /**
   * Selects a small, highly relevant subset of terminology definitions based on the user's message.
   */
  public selectContext(
    userMessage: string,
    categories: CyberCategory[] = [],
    maxEntries: number = this.defaultMaxEntries,
  ): ContextSelectionResult {
    const raw = (userMessage || '').trim();
    const normalized = raw.toLowerCase();

    // Map each entry to a relevance score
    const scoredEntries: Array<{ entry: TerminologyEntry; score: number }> = [];

    for (const entry of this.terminology) {
      let score = 0;
      const termLower = entry.term.toLowerCase();

      // Exact term match (e.g., "what is ransomware?")
      if (normalized.includes(termLower)) {
        score += 10 + termLower.length;
      }

      // Check aliases (e.g., "2fa", "trojan:win32", "webauthn")
      for (const alias of entry.aliases) {
        const aliasLower = alias.toLowerCase();
        if (normalized.includes(aliasLower)) {
          score += 8 + aliasLower.length;
          break;
        }
      }

      // Bonus if this entry belongs to a category detected by the classifier
      if (categories.includes(entry.category)) {
        score += 3;
      }

      // Check simple word boundaries for multi-word or single-word matches
      const wordRegex = new RegExp(`\\b${this.escapeRegex(termLower)}\\b`, 'i');
      if (wordRegex.test(raw)) {
        score += 5;
      }

      if (score > 0) {
        scoredEntries.push({ entry, score });
      }
    }

    // Sort descending by score
    scoredEntries.sort((a, b) => b.score - a.score);

    // Pick top unique entries up to maxEntries
    const selectedEntries = scoredEntries.slice(0, maxEntries).map((item) => item.entry);
    const matchedTermNames = selectedEntries.map((e) => e.term);

    // Format context for LLM prompt
    let formattedContext = '';

    if (selectedEntries.length > 0) {
      formattedContext = '### RELEVANT CYBERSECURITY TERMINOLOGY & CONTEXT:\n' +
        selectedEntries
          .map((entry) => {
            let block = `- **${entry.term}** (${entry.category}):\n`;
            block += `  *Plain Definition*: ${entry.simpleDefinition}\n`;
            block += `  *Technical Meaning*: ${entry.technicalDefinition}\n`;
            if (entry.example) block += `  *Example*: ${entry.example}\n`;
            if (entry.securityRelevance) block += `  *Safety Relevance*: ${entry.securityRelevance}`;
            return block;
          })
          .join('\n\n');
    } else {
      // General foundation context fallback
      formattedContext = '### GENERAL CYBERSECURITY FOUNDATION CONTEXT:\n' +
        GENERAL_CYBER_FOUNDATION
          .map((item) => `- **${item.topic}**: ${item.advice}`)
          .join('\n');
    }

    return {
      matchedEntries: selectedEntries,
      matchedTermNames,
      formattedContext,
    };
  }

  /**
   * Retrieves all available categories and sample terms for informational discovery.
   */
  public getCategoriesSummary() {
    const summary: Record<string, string[]> = {};
    for (const entry of this.terminology) {
      if (!summary[entry.category]) {
        summary[entry.category] = [];
      }
      if (summary[entry.category].length < 8) {
        summary[entry.category].push(entry.term);
      }
    }
    return summary;
  }

  private escapeRegex(str: string): string {
    return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }
}

