class Rack::Attack
  throttle('logins/ip', limit: 5, period: 20.seconds) do |req|
    req.ip if req.path == '/login' && req.post?
  end

  throttle('registrations/ip', limit: 3, period: 1.hour) do |req|
    req.ip if req.path == '/users/register' && req.post?
  end

  throttle('password reset/ip', limit: 3, period: 1.hour) do |req|
    req.ip if req.path.start_with?('/passwords/reset') && req.post?
  end
end
