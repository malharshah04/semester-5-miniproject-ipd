import { Module } from '@nestjs/common';
import { TelemetryModule } from './telemetry/telemetry.module';
export { TelemetryModule };

@Module({})
export class ThreatIntelModule {}

@Module({})
export class DarkWebModule {}

@Module({})
export class RedisModule {}
