import { Module } from '@nestjs/common';
import { MongooseModule, getModelToken } from '@nestjs/mongoose';
import { ThreatLog, ThreatLogSchema } from './schemas/threat-log.schema';
import { TelemetryService } from './telemetry.service';
import { TelemetryController } from './telemetry.controller';
import { ThreatIntelModule } from '../threat-intel/threat-intel.module';

class MockThreatLogModel {
  data: any;
  constructor(data: any) {
    this.data = data;
  }
  async save() {
    return this.data;
  }
  static find() {
    return { exec: async () => [] };
  }
}

const isMongoEnabled = process.env.ENABLE_MONGO === 'true';

@Module({
  imports: [
    ...(isMongoEnabled
      ? [MongooseModule.forFeature([{ name: ThreatLog.name, schema: ThreatLogSchema }])]
      : []),
    ThreatIntelModule,
  ],
  controllers: [TelemetryController],
  providers: [
    TelemetryService,
    ...(!isMongoEnabled
      ? [{ provide: getModelToken(ThreatLog.name), useValue: MockThreatLogModel }]
      : []),
  ],
  exports: [TelemetryService],
})
export class TelemetryModule {}
