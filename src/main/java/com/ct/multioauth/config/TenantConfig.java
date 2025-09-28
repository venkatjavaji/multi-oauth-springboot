package com.ct.multioauth.config;

import lombok.*;

@Builder
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class TenantConfig {
    private String tenantId;
    private String providerType; // "OIDC" or "CUSTOM"
    private String providerName;
    private String clientId;
    private String issuer;
    private String jwksUri;
    private String callbackUri;
    private String scope;
    private String secret; // For custom HMAC
    private String audience; // New: Expected audience for JWT validation
    private long expirationMs;

}
