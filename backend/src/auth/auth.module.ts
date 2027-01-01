import { Module } from '@nestjs/common';
import { JwtModule, JwtModuleOptions } from '@nestjs/jwt';
import { ConfigService, ConfigModule } from '@nestjs/config';
import { AuthController } from './auth.controller';
import { AuthService } from './auth.service';

export const KNOWN_JWT_PLACEHOLDERS = new Set([
  'your_jwt_secret_here',
  'super-secret',
]);

export function createJwtOptions(configService: ConfigService): JwtModuleOptions {
  const rawSecret = configService.get<string>('JWT_SECRET');
  const secret = rawSecret?.trim();

  if (!secret) {
    throw new Error(
      'FATAL: JWT_SECRET environment variable is missing or empty. Please set JWT_SECRET in your .env file or environment.',
    );
  }

  if (KNOWN_JWT_PLACEHOLDERS.has(secret.toLowerCase())) {
    throw new Error(
      'FATAL: JWT_SECRET cannot be a known default placeholder in any environment. Please generate a unique secret.',
    );
  }

  if (secret.length < 32) {
    throw new Error(
      'FATAL: JWT_SECRET must be at least 32 characters long in every environment.',
    );
  }

  return {
    secret,
    signOptions: { expiresIn: '60m' },
  };
}

@Module({
  imports: [
    ConfigModule,
    JwtModule.registerAsync({
      imports: [ConfigModule],
      useFactory: async (configService: ConfigService) => createJwtOptions(configService),
      inject: [ConfigService],
    }),
  ],
  controllers: [AuthController],
  providers: [AuthService],
  exports: [AuthService],
})
export class AuthModule {}

