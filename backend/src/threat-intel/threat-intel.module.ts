import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { ThreatIntelController } from './threat-intel.controller';
import { ThreatIntelService } from './threat-intel.service';
import { MlClassifierService } from './ml-classifier.service';

@Module({
  imports: [ConfigModule],
  controllers: [ThreatIntelController],
  providers: [ThreatIntelService, MlClassifierService],
  exports: [ThreatIntelService, MlClassifierService],
})
export class ThreatIntelModule {}
