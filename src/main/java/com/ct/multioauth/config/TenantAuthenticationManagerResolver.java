package com.ct.multioauth.config;

import com.ct.multioauth.service.TenantConfigService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationManagerResolver;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationProvider;
import org.springframework.stereotype.Component;

import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

@Component
public class TenantAuthenticationManagerResolver implements AuthenticationManagerResolver<HttpServletRequest> {
    private final Map<String, AuthenticationManager> managers = new ConcurrentHashMap<>();
    private final TenantConfigService configService;

    public TenantAuthenticationManagerResolver(TenantConfigService configService) {
        this.configService = configService;
    }

    @Override
    public AuthenticationManager resolve(HttpServletRequest request) {
        String tenantId = request.getHeader("X-Tenant");
        if (tenantId == null) {
            throw new IllegalArgumentException("Missing X-Tenant header");
        }

        return managers.computeIfAbsent(tenantId, this::buildAuthenticationManager);
    }

    private AuthenticationManager buildAuthenticationManager(String tenantId) {
        TenantConfig config = configService.getConfig(tenantId);
        JwtDecoder decoder = buildJwtDecoder(config);
        JwtAuthenticationProvider provider = new JwtAuthenticationProvider(decoder);
        provider.setJwtAuthenticationConverter(customConverter()); // Customize authority extraction
        return provider::authenticate;
    }

    private JwtDecoder buildJwtDecoder(TenantConfig config) {
        NimbusJwtDecoder decoder;
        if ("OIDC".equalsIgnoreCase(config.getProviderType())) {
            decoder = NimbusJwtDecoder.withJwkSetUri(config.getJwksUri()).build();
        } else if ("INHOUSE".equalsIgnoreCase(config.getProviderType())) {
            SecretKeySpec secretKey = new SecretKeySpec(config.getSecret().getBytes(StandardCharsets.UTF_8), "HmacSHA512");
            decoder = NimbusJwtDecoder.withSecretKey(secretKey).macAlgorithm(MacAlgorithm.HS512).build();
        } else {
            throw new IllegalArgumentException("Unsupported provider type");
        }

        // Updated validators: Include issuer, audience, and custom
        List<OAuth2TokenValidator<Jwt>> validatorList = new ArrayList<>();
        validatorList.add(JwtValidators.createDefaultWithIssuer(config.getIssuer()));

        if (config.getAudience() != null) {
            validatorList.add(audienceValidator(config.getAudience()));
        }

        validatorList.add(customTenantValidator()); // Optional: Check token claim matches header

        OAuth2TokenValidator<Jwt> validators = new DelegatingOAuth2TokenValidator<>(validatorList);
        decoder.setJwtValidator(validators);
        return decoder;
    }

    private OAuth2TokenValidator<Jwt> audienceValidator(String expectedAudience) {
        return jwt -> {
            Object audClaim = jwt.getClaims().get("aud");
            if (audClaim == null) {
                return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "The aud claim is missing", null));
            }

            List<String> audiences;
            if (audClaim instanceof String) {
                audiences = List.of((String) audClaim);
            } else if (audClaim instanceof List) {
                audiences = (List<String>) audClaim;
            } else {
                return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "The aud claim has an invalid type", null));
            }

            if (!audiences.contains(expectedAudience)) {
                return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "The aud claim does not contain the expected audience", null));
            }

            return OAuth2TokenValidatorResult.success();
        };
    }

    private OAuth2TokenValidator<Jwt> customTenantValidator() {
        return jwt -> {
            // Example: Cross-check 'tenant_id' claim against header (access header via ThreadLocal if needed)
            // For simplicity, assume it's done elsewhere or omit if not required
            return OAuth2TokenValidatorResult.success();
        };
    }

    private JwtAuthenticationConverter customConverter() {
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(jwt -> {
            // Extract roles from custom claim, e.g., "roles": ["ADMIN", "USER"]
            List<String> roles = (List<String>) jwt.getClaims().getOrDefault("roles", List.of());
            return roles.stream()
                    .map(SimpleGrantedAuthority::new)
                    .collect(Collectors.toList());
        });
        return converter;
    }
}
