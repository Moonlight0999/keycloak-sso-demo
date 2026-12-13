package com.example.servicea.config;

import com.nimbusds.jose.crypto.ECDHDecrypter;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTParser;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.logout.LogoutSuccessHandler;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;
import org.springframework.web.util.UriComponentsBuilder;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public SecurityFilterChain securityFilterChain(
            HttpSecurity http,
            ClientRegistrationRepository clientRegistrationRepository,
            ECKey clientEcEncryptionKey
    ) throws Exception {
        http
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/", "/error", "/.well-known/jwks.json").permitAll()
                        .anyRequest().authenticated()
                )
                .oauth2Login(oauth2 -> oauth2
                        .defaultSuccessUrl("/profile", true)
                )
                .logout(logout -> logout
                        .logoutSuccessHandler(oidcLogoutSuccessHandler(clientRegistrationRepository, clientEcEncryptionKey))
                        .invalidateHttpSession(true)
                        .clearAuthentication(true)
                        .deleteCookies("SERVICE_A_SESSION")
                );

        return http.build();
    }

    private LogoutSuccessHandler oidcLogoutSuccessHandler(
            ClientRegistrationRepository clientRegistrationRepository,
            ECKey clientEcEncryptionKey
    ) {
        return (request, response, authentication) -> {
            String postLogoutRedirectUri = ServletUriComponentsBuilder.fromCurrentContextPath()
                    .path("/")
                    .build()
                    .toUriString();

            String targetUrl = postLogoutRedirectUri;
            if (authentication instanceof OAuth2AuthenticationToken oauth2Token
                    && authentication.getPrincipal() instanceof OidcUser oidcUser) {
                ClientRegistration registration = clientRegistrationRepository
                        .findByRegistrationId(oauth2Token.getAuthorizedClientRegistrationId());
                if (registration != null) {
                    Object endSessionEndpoint = registration.getProviderDetails()
                            .getConfigurationMetadata()
                            .get("end_session_endpoint");
                    if (endSessionEndpoint != null) {
                        String idTokenHint = extractSignedIdToken(
                                oidcUser.getIdToken().getTokenValue(),
                                clientEcEncryptionKey
                        );
                        UriComponentsBuilder builder = UriComponentsBuilder
                                .fromUri(URI.create(endSessionEndpoint.toString()))
                                .queryParam("post_logout_redirect_uri", postLogoutRedirectUri);
                        if (idTokenHint != null && !idTokenHint.isBlank()) {
                            builder.queryParam("id_token_hint", idTokenHint);
                        } else {
                            builder.queryParam("client_id", registration.getClientId());
                        }
                        targetUrl = builder.encode(StandardCharsets.UTF_8).build().toUriString();
                    }
                }
            }
            response.sendRedirect(targetUrl);
        };
    }

    private String extractSignedIdToken(String rawIdToken, ECKey clientEcEncryptionKey) {
        if (rawIdToken == null || rawIdToken.isBlank()) {
            return null;
        }
        try {
            JWT parsed = JWTParser.parse(rawIdToken);
            if (parsed instanceof EncryptedJWT jwe) {
                // 클라이언트 공개키로 암호화된 JWE는 Keycloak이 복호화할 수 없으므로,
                // EC 개인키로 복호화한 내부 서명 JWS를 id_token_hint로 전달
                jwe.decrypt(new ECDHDecrypter(clientEcEncryptionKey.toECPrivateKey()));
                return jwe.getPayload().toString();
            }
            return rawIdToken;
        } catch (Exception e) {
            return null;
        }
    }
}
