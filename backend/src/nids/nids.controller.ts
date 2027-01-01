import {
  Controller,
  Post,
  Get,
  Body,
  Req,
  Param,
  BadRequestException,
  HttpCode,
  HttpStatus,
} from '@nestjs/common';
import { NidsService, NidsAnalysisResult } from './nids.service';
import { AnalyzeCsvBodyDto, AnalyzeSampleDto } from './dto/predict-csv.dto';

@Controller('nids')
export class NidsController {
  constructor(private readonly nidsService: NidsService) {}

  /**
   * Health and model metadata status.
   */
  @Get('status')
  getStatus() {
    return this.nidsService.getStatus();
  }

  /**
   * Primary endpoint to upload and analyze a network traffic CSV file.
   * Supports both multipart/form-data file uploads and application/json bodies with csvContent.
   */
  @Post('upload')
  @HttpCode(HttpStatus.OK)
  async uploadAndAnalyzeCsv(
    @Req() req: any,
    @Body() body?: AnalyzeCsvBodyDto,
  ): Promise<NidsAnalysisResult> {
    // 1. Check if incoming request is multipart/form-data
    if (typeof (req as any).isMultipart === 'function' && (req as any).isMultipart()) {
      const fileData = await (req as any).file();
      if (!fileData) {
        throw new BadRequestException('No CSV file was uploaded in the multipart request.');
      }

      const filename = fileData.filename || 'uploaded_traffic.csv';
      if (!filename.toLowerCase().endsWith('.csv')) {
        throw new BadRequestException('Invalid file type: file must have a .csv extension.');
      }

      const buffer = await fileData.toBuffer();
      const content = buffer.toString('utf-8');
      return this.nidsService.analyzeCsv(content, filename);
    }

    // 2. Fallback to JSON body containing raw csvContent
    if (body && body.csvContent) {
      return this.nidsService.analyzeCsv(body.csvContent, body.filename || 'pasted_traffic.csv');
    }

    throw new BadRequestException('Expected multipart/form-data file upload or JSON body with csvContent.');
  }

  /**
   * Analyzes an authentic pre-bundled UNSW-NB15 sample (for instant 1-click UI demos).
   */
  @Post('analyze-sample')
  @HttpCode(HttpStatus.OK)
  async analyzeSample(@Body() body: AnalyzeSampleDto): Promise<NidsAnalysisResult> {
    const validTypes = ['normal', 'attacks', 'mixed', 'unlabelled'];
    if (!validTypes.includes(body.type)) {
      throw new BadRequestException(`Invalid sample type. Must be one of: ${validTypes.join(', ')}`);
    }

    const content = await this.nidsService.getSampleCsv(body.type);
    return this.nidsService.analyzeCsv(content, `sample_${body.type}.csv`);
  }

  /**
   * Downloads a sample CSV for users to inspect or test locally.
   */
  @Get('sample/:type')
  async getSampleCsv(@Param('type') type: 'normal' | 'attacks' | 'mixed' | 'unlabelled') {
    const content = await this.nidsService.getSampleCsv(type);
    return {
      type,
      filename: `sample_${type}.csv`,
      csvContent: content,
    };
  }
}
