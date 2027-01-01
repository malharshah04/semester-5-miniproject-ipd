import { Controller, Post, Body, Ip } from '@nestjs/common';
import { TelemetryService } from './telemetry.service';
import { ScanUrlDto } from './dto/scan-url.dto';

@Controller('telemetry')
export class TelemetryController {
  constructor(private readonly telemetryService: TelemetryService) {}

  @Post('scan')
  async scanUrl(@Body() scanUrlDto: ScanUrlDto, @Ip() ip: string) {
    return this.telemetryService.scanUrl(scanUrlDto.url, ip);
  }
}
