package com.ct.multioauth.service;

import com.ct.multioauth.config.TenantConfig;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.Map;

@Service
@Slf4j
public class TenantConfigService {
    private final Map<String, TenantConfig> tenantConfigs = new HashMap<>();

    public TenantConfigService() {
        // Mock data for demo
        tenantConfigs.put("tenantA", TenantConfig.builder()
                .tenantId("tenantA")
                .providerType("OIDC")
                .providerName("auth0")
                .issuer("https://xxxxx.us.auth0.com/")
                .callbackUri("http://localhost:4200/authorization-code/callback")
                .jwksUri("https://xxxxx.us.auth0.com/.well-known/jwks.json")
                .audience("https://my-springboot-api")
                .scope("openid profile email")
                .clientId("client-id")
                .expirationMs(0)
                .build());

        tenantConfigs.put("tenantB", TenantConfig.builder()
                .tenantId("tenantB")
                .providerType("OIDC")
                .providerName("keycloak")
                .issuer("http://localhost:8080/realms/dev")
                .callbackUri("http://localhost:4200/authorization-code/callback")
                .jwksUri("http://localhost:8080/realms/dev/protocol/openid-connect/certs")
                .scope("openid profile email")
                .clientId("angular-spa")
                .expirationMs(0)
                .build());

        tenantConfigs.put("tenantC", TenantConfig.builder()
                .tenantId("tenantC")
                .providerType("INHOUSE")
                .issuer("https://myinhouse.com")
                .secret("a-very-long-secret-key-for-tenantC-to-meet-hs512-requirements-1234567890")
                .audience("https://myinhouse.com/tenantC")
                .expirationMs(3600000) // HMAC example (1 hour)
                .build());
    }

    public TenantConfig getConfig(String tenantId) {
        return tenantConfigs.getOrDefault(tenantId, null); // Return null or throw exception if not found
    }

    // For extensibility in demo: Add methods to add/remove mocks programmatically if needed
    public void addTenant(TenantConfig config) {
        tenantConfigs.put(config.getTenantId(), config);
    }
}
