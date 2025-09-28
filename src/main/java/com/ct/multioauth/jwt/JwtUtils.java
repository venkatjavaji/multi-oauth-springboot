package com.ct.multioauth.jwt;

import com.ct.multioauth.config.TenantConfig;
import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.SignatureException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.Date;
import java.util.List;

@Component
@Slf4j
public class JwtUtils {
//https://medium.com/@bishalf98/jwt-in-springboot-3-e50c2ecb0879

    public String generateJwtToken(String username, List<String> roles, TenantConfig tenantConfig) {
        log.info("inside generate jwt token The time is now: {}", LocalDate.now());

        JwtBuilder builder = Jwts.builder()
                .subject(username)
                .issuedAt(new Date())
                .claim("roles",roles)
                .expiration(new Date((new Date()).getTime() + tenantConfig.getExpirationMs()));

        // Add issuer if not null
        if (tenantConfig.getIssuer() != null) {
            builder.issuer(tenantConfig.getIssuer());
        }

        // Add audience if not null
        if (tenantConfig.getAudience() != null) {
            builder.audience().add(tenantConfig.getAudience());
        }
        return builder.signWith(getSigningKey(tenantConfig.getSecret()),Jwts.SIG.HS512)
                .compact();
    }



    private SecretKey getSigningKey(String jwtSecret) {
        byte[] keyBytes = jwtSecret.getBytes(StandardCharsets.UTF_8);
        if (keyBytes.length < 64) {
            log.warn("Secret key length is {} bytes, invalid for HS512", keyBytes.length);
            throw new IllegalArgumentException("Secret key must be at least 64 bytes for HS512");
        }
        return Keys.hmacShaKeyFor(keyBytes); // Explicitly for HS512
    }

}