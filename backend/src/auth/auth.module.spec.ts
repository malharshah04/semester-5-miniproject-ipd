import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { AuthModule, createJwtOptions } from './auth.module';

describe('AuthModule JWT Configuration Hardening', () => {
  const createMockConfig = (secretValue?: string, nodeEnv = 'test'): ConfigService => {
    return {
      get: jest.fn((key: string) => {
        if (key === 'JWT_SECRET') return secretValue;
        if (key === 'NODE_ENV') return nodeEnv;
        return undefined;
      }),
    } as unknown as ConfigService;
  };

  describe('createJwtOptions startup validation', () => {
    it('should throw when JWT_SECRET is undefined', () => {
      const configService = createMockConfig(undefined);
      expect(() => createJwtOptions(configService)).toThrow(
        /FATAL: JWT_SECRET environment variable is missing or empty/i,
      );
    });

    it('should throw when JWT_SECRET is an empty string', () => {
      const configService = createMockConfig('');
      expect(() => createJwtOptions(configService)).toThrow(
        /FATAL: JWT_SECRET environment variable is missing or empty/i,
      );
    });

    it('should throw when JWT_SECRET is whitespace only', () => {
      const configService = createMockConfig('   \t\n  ');
      expect(() => createJwtOptions(configService)).toThrow(
        /FATAL: JWT_SECRET environment variable is missing or empty/i,
      );
    });

    it('should throw when JWT_SECRET is the placeholder "your_jwt_secret_here"', () => {
      const configService = createMockConfig('your_jwt_secret_here');
      expect(() => createJwtOptions(configService)).toThrow(
        /FATAL: JWT_SECRET cannot be a known default placeholder in any environment/i,
      );
    });

    it('should throw when JWT_SECRET is the legacy placeholder "super-secret"', () => {
      const configService = createMockConfig('super-secret');
      expect(() => createJwtOptions(configService)).toThrow(
        /FATAL: JWT_SECRET cannot be a known default placeholder in any environment/i,
      );
    });

    it('should throw when JWT_SECRET has mixed casing of a known placeholder', () => {
      const configService = createMockConfig('Your_JWT_Secret_Here');
      expect(() => createJwtOptions(configService)).toThrow(
        /FATAL: JWT_SECRET cannot be a known default placeholder in any environment/i,
      );
    });

    it('should throw when JWT_SECRET is shorter than 32 characters', () => {
      const configService = createMockConfig('short-secret-under-32-chars');
      expect(() => createJwtOptions(configService)).toThrow(
        /FATAL: JWT_SECRET must be at least 32 characters long in every environment/i,
      );
    });

    it('should succeed and return proper JwtModuleOptions when secret is valid (>= 32 chars)', () => {
      const validSecret = 'a-valid-test-secret-that-has-sufficient-length-for-hs256';
      const configService = createMockConfig(validSecret);
      const options = createJwtOptions(configService);

      expect(options).toBeDefined();
      expect(options.secret).toBe(validSecret);
      expect(options.signOptions).toEqual({ expiresIn: '60m' });
    });
  });

  describe('AuthModule DI compilation', () => {
    it('should compile successfully when a valid secret is provided via ConfigService', async () => {
      const validSecret = 'another-valid-test-secret-at-least-32-chars-long-here!';
      const module: TestingModule = await Test.createTestingModule({
        imports: [AuthModule],
      })
        .overrideProvider(ConfigService)
        .useValue(createMockConfig(validSecret))
        .compile();

      expect(module).toBeDefined();
      expect(module.get(AuthModule)).toBeDefined();
    });
  });
});
