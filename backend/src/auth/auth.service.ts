import { Injectable, UnauthorizedException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { LoginDto } from './dto/login.dto';

@Injectable()
export class AuthService {
  constructor(
    private readonly jwtService: JwtService,
    private readonly configService: ConfigService,
  ) {}

  async login(loginDto: LoginDto) {
    const isProduction =
      this.configService.get<string>('NODE_ENV')?.toLowerCase() === 'production';
    if (isProduction) {
      throw new UnauthorizedException(
        'Mock authentication is disabled in production environments. Please configure a production identity provider.',
      );
    }

    // Placeholder login logic for local development and testing
    if (loginDto.email === 'admin@cybersentinel.com' && loginDto.password === 'password') {
      const payload = { email: loginDto.email, sub: 1 };
      return {
        access_token: this.jwtService.sign(payload),
      };
    }
    throw new UnauthorizedException('Invalid credentials');
  }
}

