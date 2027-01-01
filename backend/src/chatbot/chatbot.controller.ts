import { Controller, Post, Get, Body, HttpCode, HttpStatus } from '@nestjs/common';
import { ChatbotService } from './chatbot.service';
import { ChatbotContextService } from './chatbot-context.service';
import { ChatRequestDto } from './dto/chat-request.dto';
import { ChatResponseDto } from './dto/chat-response.dto';

@Controller('chatbot')
export class ChatbotController {
  constructor(
    private readonly chatbotService: ChatbotService,
    private readonly contextService: ChatbotContextService,
  ) {}

  @Post('chat')
  @HttpCode(HttpStatus.OK)
  async chat(@Body() dto: ChatRequestDto): Promise<ChatResponseDto> {
    return this.chatbotService.processChat(dto);
  }

  @Get('health')
  getHealth() {
    return this.chatbotService.getHealthStatus();
  }

  @Get('categories')
  getCategories() {
    return {
      success: true,
      categories: this.contextService.getCategoriesSummary(),
    };
  }
}
