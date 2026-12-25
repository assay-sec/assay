package com.acme;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

public class UserService {
    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder(12);

    public String store(String password) {
        return encoder.encode(password);
    }
}
