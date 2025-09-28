package com.ct.multioauth.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/secure")
public class SecureController {
    @GetMapping("/info")
    public ResponseEntity<?> printClaims(@RequestHeader("X-Tenant")String tenant, @AuthenticationPrincipal Jwt jwt) {
        return ResponseEntity.ok("Hello " + jwt.getClaimAsString("sub") + "!! You are authorized!");
    }
}
