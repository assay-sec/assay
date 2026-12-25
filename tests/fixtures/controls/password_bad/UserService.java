package com.acme;

import java.security.MessageDigest;

public class UserService {
    public byte[] store(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(password.getBytes());
    }
}
