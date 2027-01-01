import { Module } from '@nestjs/common';
import { ChatbotController } from './chatbot.controller';
import { ChatbotService } from './chatbot.service';
import { ChatbotClassifierService } from './chatbot-classifier.service';
import { ChatbotContextService } from './chatbot-context.service';

@Module({
  controllers: [ChatbotController],
  providers: [
    ChatbotService,
    ChatbotClassifierService,
    ChatbotContextService,
  ],
  exports: [ChatbotService, ChatbotClassifierService, ChatbotContextService],
})
export class ChatbotModule {}
