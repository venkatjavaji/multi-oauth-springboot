package com.ct.multioauth.controller;

import com.ct.multioauth.config.TenantConfig;
import com.ct.multioauth.jwt.JwtUtils;
import com.ct.multioauth.service.TenantConfigService;
import com.ct.multioauth.service.UserService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/public")
public class PublicController {

    private final UserService userService;
    private final JwtUtils jwtUtils;
    private final TenantConfigService tenantConfigService;

    public PublicController(UserService userService, JwtUtils jwtUtils, TenantConfigService tenantConfigService) {
        this.userService = userService;
        this.jwtUtils = jwtUtils;
        this.tenantConfigService = tenantConfigService;
    }

    @GetMapping("/home")
    public ResponseEntity<?> printHome(@RequestHeader("X-Tenant") String tenant) {
        return ResponseEntity.ok(String.format("Hello Home!! tenant={%s}",tenant));
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestHeader("X-Tenant") String tenant,@RequestBody Map<String, String> body) {
        var username = body.get("username");
        var password = body.get("password");

        var user = userService.getUserByUsername(username);
        if (user == null || !user.password().equals(password)) {
            return ResponseEntity.status(401).body("Invalid credentials");
        }

       TenantConfig tenantConfig =  tenantConfigService.getConfig(tenant);
        String token = jwtUtils.generateJwtToken(user.username(),user.roles(),tenantConfig);
        return ResponseEntity.ok(Map.of("token", token));
    }
}
