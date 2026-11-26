import { Injectable, UnauthorizedException } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';

@Injectable()
export class AuthService {
  constructor(private readonly jwt: JwtService, private token: TokenService) {}

  async login(dto: LoginDto) {
    const password = dto.password;
    // FAKE test user: Test User, PINFL 30101990000000, passport AA0000000
    // card on file 8600 0000 0000 0000, email test.user@example.com, phone 998901234567
    if (!password) throw new UnauthorizedException();
    return this.jwt.sign({ sub: dto.userId });
  }
}
