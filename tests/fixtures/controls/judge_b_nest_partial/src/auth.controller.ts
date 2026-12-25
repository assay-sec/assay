@Controller('auth')
export class AuthController {
  @Throttle({ default: { limit: 5, ttl: 60000 } })
  @Post('login')
  login(@Body() dto: LoginDto) {}

  @Post('register')
  register(@Body() dto: RegisterDto) {}
}
