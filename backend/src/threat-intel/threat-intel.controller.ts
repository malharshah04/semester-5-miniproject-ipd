import { Controller, Post, Body, HttpCode, HttpStatus } from '@nestjs/common';
import { ThreatIntelService } from './threat-intel.service';
import { AnalyzeUrlDto } from './dto/analyze-url.dto';

@Controller('threat-intel')
export class ThreatIntelController {
  constructor(private readonly threatIntelService: ThreatIntelService) {}

  @Post('analyze')
  @HttpCode(HttpStatus.OK)
  async analyzeUrl(@Body() dto: AnalyzeUrlDto) {
    return this.threatIntelService.analyzeUrl(dto.url);
  }
}
