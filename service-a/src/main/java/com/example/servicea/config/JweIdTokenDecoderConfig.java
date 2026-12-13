package com.example.servicea.config;

import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.JWEKeySelector;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.interfaces.ECPrivateKey;
import java.text.ParseException;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.ClassPathResource;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenDecoderFactory;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenValidator;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoderFactory;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

@Configuration
public class JweIdTokenDecoderConfig {

    private static final Set<JWSAlgorithm> ALLOWED_JWS_ALGORITHMS = Set.of(
            JWSAlgorithm.RS256,
            JWSAlgorithm.ES256,
            JWSAlgorithm.ES384,
            JWSAlgorithm.ES512
    );

    private static final Set<JWEAlgorithm> ALLOWED_JWE_ALGORITHMS = Set.of(
            JWEAlgorithm.ECDH_ES,
            JWEAlgorithm.ECDH_ES_A128KW,
            JWEAlgorithm.ECDH_ES_A192KW,
            JWEAlgorithm.ECDH_ES_A256KW
    );

    private static final Set<EncryptionMethod> ALLOWED_ENC_METHODS = Set.of(
            EncryptionMethod.A256GCM,
            EncryptionMethod.A128GCM,
            EncryptionMethod.A192GCM,
            EncryptionMethod.A128CBC_HS256,
            EncryptionMethod.A256CBC_HS512
    );

    @Bean
    public ECKey clientEcEncryptionKey() throws IOException, ParseException {
        ClassPathResource resource = new ClassPathResource("keys/ec-enc-jwk.json");
        String jwkJson = resource.getContentAsString(StandardCharsets.UTF_8);
        return ECKey.parse(jwkJson);
    }

    @Bean
    public JwtDecoderFactory<ClientRegistration> idTokenDecoderFactory(ECKey clientEcEncryptionKey) {
        Map<String, JwtDecoder> decoders = new ConcurrentHashMap<>();
        return clientRegistration -> decoders.computeIfAbsent(
                clientRegistration.getRegistrationId(),
                key -> buildJwtDecoder(clientRegistration, clientEcEncryptionKey)
        );
    }

    private JwtDecoder buildJwtDecoder(ClientRegistration clientRegistration, ECKey clientEcKey) {
        try {
            String jwkSetUri = clientRegistration.getProviderDetails().getJwkSetUri();
            JWKSource<SecurityContext> remoteJwkSource =
                    JWKSourceBuilder.<SecurityContext>create(URI.create(jwkSetUri).toURL()).build();

            ECPrivateKey ecPrivateKey = clientEcKey.toECPrivateKey();
            String expectedKid = clientEcKey.getKeyID();

            JWEKeySelector<SecurityContext> jweKeySelector = (header, context) -> {
                if (!ALLOWED_JWE_ALGORITHMS.contains(header.getAlgorithm())) {
                    return List.of();
                }
                if (!ALLOWED_ENC_METHODS.contains(header.getEncryptionMethod())) {
                    return List.of();
                }
                if (header.getKeyID() != null && !header.getKeyID().equals(expectedKid)) {
                    return List.of();
                }
                return List.of(ecPrivateKey);
            };

            ConfigurableJWTProcessor<SecurityContext> jwtProcessor = new DefaultJWTProcessor<>();
            jwtProcessor.setJWSKeySelector(new JWSVerificationKeySelector<>(ALLOWED_JWS_ALGORITHMS, remoteJwkSource));
            jwtProcessor.setJWEKeySelector(jweKeySelector);

            NimbusJwtDecoder decoder = new NimbusJwtDecoder(jwtProcessor);
            decoder.setClaimSetConverter(OidcIdTokenDecoderFactory.createDefaultClaimTypeConverter());
            decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                    new JwtTimestampValidator(),
                    new OidcIdTokenValidator(clientRegistration)
            ));
            return decoder;
        } catch (Exception e) {
            throw new IllegalStateException("JWE/JWS ID Token Decoder 생성에 실패했습니다.", e);
        }
    }
}
