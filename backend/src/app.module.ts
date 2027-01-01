import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { MongooseModule } from '@nestjs/mongoose';
import { AuthModule } from './auth/auth.module';
import { TelemetryModule } from './telemetry/telemetry.module';
import { ThreatIntelModule } from './threat-intel/threat-intel.module';
import { DarkWebModule } from './dark-web/dark-web.module';
import { RedisModule } from './redis/redis.module';
import { HealthModule } from './health/health.module';
import { NidsModule } from './nids/nids.module';
import { ChatbotModule } from './chatbot/chatbot.module';

const isMongoEnabled = process.env.ENABLE_MONGO === 'true';

@Module({
  imports: [
    ConfigModule.forRoot({
      isGlobal: true,
      envFilePath: '.env',
    }),
    ...(isMongoEnabled
      ? [
          MongooseModule.forRootAsync({
            useFactory: () => ({
              uri: process.env.MONGO_URI || 'mongodb://localhost:27017/cybersentinel',
            }),
          }),
        ]
      : []),
    HealthModule,
    RedisModule,
    AuthModule,
    TelemetryModule,
    ThreatIntelModule,
    DarkWebModule,
    NidsModule,
    ChatbotModule,
  ],
  controllers: [],
  providers: [],
})
export class AppModule {}
