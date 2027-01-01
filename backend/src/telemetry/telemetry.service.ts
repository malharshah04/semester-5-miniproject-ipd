import { Injectable, Logger } from '@nestjs/common';
import { InjectModel } from '@nestjs/mongoose';
import { Model } from 'mongoose';
import { ThreatLog, ThreatLogDocument } from './schemas/threat-log.schema';
import { ThreatIntelService } from '../threat-intel/threat-intel.service';

@Injectable()
export class TelemetryService {
  private readonly logger = new Logger(TelemetryService.name);

  constructor(
    @InjectModel(ThreatLog.name) private threatLogModel: Model<ThreatLogDocument>,
    private readonly threatIntelService: ThreatIntelService,
  ) {}

  async scanUrl(url: string, ipAddress?: string) {
    // 1. Perform threat intelligence analysis
    const analysis = await this.threatIntelService.analyzeUrl(url);

    // 2. Persist audit log to MongoDB without allowing DB failures to override the security verdict
    try {
      const status = analysis.verdict === 'MALICIOUS' 
        ? 'malicious' 
        : analysis.isSafe 
          ? 'benign' 
          : 'unverified';

      const log = new this.threatLogModel({
        url,
        riskScore: analysis.riskScore,
        status,
        ipAddress,
      });
      await log.save();
      this.logger.log(`[Telemetry] Logged URL: ${url} | Score: ${analysis.riskScore} | Verdict: ${analysis.verdict}`);
    } catch (dbError) {
      this.logger.error(`[Telemetry] Failed to persist scan log to MongoDB for URL '${url}'`, dbError);
    }

    // 3. Return backward-compatible telemetry assessment contract
    return {
      url,
      isSafe: analysis.isSafe,
      riskScore: analysis.riskScore,
      action: analysis.action,
      reason: analysis.reason,
    };
  }

  async testDbConnection() {
    try {
      const log = new this.threatLogModel({
        url: 'https://test-connection.com',
        riskScore: 10,
        status: 'test',
      });
      await log.save();
      this.logger.log('Successfully saved test log to MongoDB.');
      return true;
    } catch (e) {
      this.logger.error('Failed to connect to MongoDB', e);
      return false;
    }
  }
}
