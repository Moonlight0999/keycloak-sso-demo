package com.example.serviceb.controller;

import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import java.util.Map;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class JwksController {

    private final ECKey clientEcEncryptionKey;

    public JwksController(ECKey clientEcEncryptionKey) {
        this.clientEcEncryptionKey = clientEcEncryptionKey;
    }

    @GetMapping(value = "/.well-known/jwks.json", produces = MediaType.APPLICATION_JSON_VALUE)
    public Map<String, Object> jwks() {
        // 개인키(d)를 제거한 공개키(EC P-256)만 Keycloak에 노출
        return new JWKSet(clientEcEncryptionKey.toPublicJWK()).toJSONObject();
    }
}
