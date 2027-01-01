export interface ChatResponseDto {
  reply: string;
  conversationId: string;
  category: string[];
  isLogAnalysis: boolean;
  matchedTerms: string[];
  severity?: string;
  modelUsed: string;
  isFallback?: boolean;
}
