package com.acme;

import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import java.time.Duration;

class LoginThrottle {
    // login attempts: 5 per minute
    private final Bucket bucket = Bucket.builder()
        .addLimit(Bandwidth.simple(5, Duration.ofMinutes(1)))
        .build();

    void check() {
        if (!bucket.tryConsume(1)) {
            throw new IllegalStateException("login rate limit");
        }
    }
}
