package com.ct.multioauth.service;

import org.springframework.stereotype.Service;

import java.util.List;

@Service
public class UserService {

    public record AppUser(String username, String password, List<String> roles) {}

    public AppUser getUserByUsername(String username) {
        // hardcoded for demo
        if ("venkat".equals(username)) {
            return new AppUser("venkat", "password123", List.of("ROLE_USER"));
        } else if ("admin".equals(username)) {
            return new AppUser("admin", "admin123", List.of("ROLE_ADMIN"));
        }
        return null;
    }
}
