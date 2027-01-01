import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { UnauthorizedException } from '@nestjs/common';
import { AuthService } from './auth.service';

describe('AuthService', () => {
  let authService: AuthService;
  let configService: Partial<ConfigService>;
  let jwtService: Partial<JwtService>;

  const setupService = async (nodeEnv?: string) => {
    configService = {
      get: jest.fn((key: string) => {
        if (key === 'NODE_ENV') return nodeEnv;
        return undefined;
      }),
    };

    jwtService = {
      sign: jest.fn(() => 'mock-signed-jwt-token'),
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        AuthService,
        { provide: ConfigService, useValue: configService },
        { provide: JwtService, useValue: jwtService },
      ],
    }).compile();

    return module.get<AuthService>(AuthService);
  };

  describe('Local Development and Test Environments', () => {
    it('should authenticate mock credentials when NODE_ENV is "development"', async () => {
      authService = await setupService('development');
      const result = await authService.login({
        email: 'admin@cybersentinel.com',
        password: 'password',
      });

      expect(result).toEqual({ access_token: 'mock-signed-jwt-token' });
      expect(jwtService.sign).toHaveBeenCalledWith({
        email: 'admin@cybersentinel.com',
        sub: 1,
      });
    });

    it('should authenticate mock credentials when NODE_ENV is "test"', async () => {
      authService = await setupService('test');
      const result = await authService.login({
        email: 'admin@cybersentinel.com',
        password: 'password',
      });

      expect(result).toEqual({ access_token: 'mock-signed-jwt-token' });
    });

    it('should authenticate mock credentials when NODE_ENV is undefined (default local dev)', async () => {
      authService = await setupService(undefined);
      const result = await authService.login({
        email: 'admin@cybersentinel.com',
        password: 'password',
      });

      expect(result).toEqual({ access_token: 'mock-signed-jwt-token' });
    });

    it('should throw UnauthorizedException on invalid credentials in development', async () => {
      authService = await setupService('development');
      await expect(
        authService.login({
          email: 'admin@cybersentinel.com',
          password: 'wrong-password',
        }),
      ).rejects.toThrow(new UnauthorizedException('Invalid credentials'));
    });

    it('should throw UnauthorizedException on unknown email in development', async () => {
      authService = await setupService('development');
      await expect(
        authService.login({
          email: 'intruder@example.com',
          password: 'password',
        }),
      ).rejects.toThrow(new UnauthorizedException('Invalid credentials'));
    });
  });

  describe('Production Environment Guard', () => {
    it('should reject mock credentials when NODE_ENV is "production"', async () => {
      authService = await setupService('production');
      await expect(
        authService.login({
          email: 'admin@cybersentinel.com',
          password: 'password',
        }),
      ).rejects.toThrow(
        new UnauthorizedException(
          'Mock authentication is disabled in production environments. Please configure a production identity provider.',
        ),
      );
      expect(jwtService.sign).not.toHaveBeenCalled();
    });

    it('should reject mock credentials when NODE_ENV has uppercase "PRODUCTION"', async () => {
      authService = await setupService('PRODUCTION');
      await expect(
        authService.login({
          email: 'admin@cybersentinel.com',
          password: 'password',
        }),
      ).rejects.toThrow(
        new UnauthorizedException(
          'Mock authentication is disabled in production environments. Please configure a production identity provider.',
        ),
      );
    });
  });
});
