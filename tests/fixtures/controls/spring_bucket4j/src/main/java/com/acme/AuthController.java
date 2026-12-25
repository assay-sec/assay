package com.acme;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/auth")
public class AuthController {

    private final LoginThrottle throttle = new LoginThrottle();

    @PostMapping("/login")
    public String login() {
        throttle.check();
        return "ok";
    }
}
