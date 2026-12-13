package com.example.servicea.controller;

import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.jwt.SignedJWT;
import java.text.ParseException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

@Controller
public class HomeController {

    @GetMapping("/")
    public String index(@AuthenticationPrincipal OidcUser oidcUser, Model model) {
        boolean authenticated = oidcUser != null;
        model.addAttribute("authenticated", authenticated);
        if (authenticated) {
            String username = resolveUsername(oidcUser);
            model.addAttribute("displayName", resolveName(oidcUser, username));
        }
        return "index";
    }

    @GetMapping("/profile")
    public String profile(@AuthenticationPrincipal OidcUser oidcUser, Model model) {
        String username = resolveUsername(oidcUser);
        model.addAttribute("name", resolveName(oidcUser, username));
        model.addAttribute("email", resolveEmail(oidcUser));
        model.addAttribute("username", username);
        model.addAttribute("keycloakSub", oidcUser.getSubject());
        addTokenSecurityInfo(oidcUser, model);
        return "profile";
    }

    private void addTokenSecurityInfo(OidcUser oidcUser, Model model) {
        String rawToken = oidcUser.getIdToken() != null ? oidcUser.getIdToken().getTokenValue() : null;
        if (rawToken == null || rawToken.isBlank()) {
            model.addAttribute("tokenEncrypted", false);
            model.addAttribute("tokenProtection", "확인 불가");
            return;
        }
        try {
            JWT parsed = JWTParser.parse(rawToken);
            if (parsed instanceof EncryptedJWT jwe) {
                String alg = jwe.getHeader().getAlgorithm().getName();
                String enc = jwe.getHeader().getEncryptionMethod().getName();
                String curve = "";
                if (jwe.getHeader().getEphemeralPublicKey() instanceof ECKey epk) {
                    curve = " · " + epk.getCurve().getName();
                }
                model.addAttribute("tokenEncrypted", true);
                model.addAttribute("tokenProtection", "JWE 암호화 (" + alg + curve + " + " + enc + ")");
            } else if (parsed instanceof SignedJWT jws) {
                String alg = jws.getHeader().getAlgorithm().getName();
                model.addAttribute("tokenEncrypted", false);
                model.addAttribute("tokenProtection", "JWS 서명 전용 (" + alg + ")");
            } else {
                model.addAttribute("tokenEncrypted", false);
                model.addAttribute("tokenProtection", "기타 JWT");
            }
        } catch (ParseException e) {
            model.addAttribute("tokenEncrypted", false);
            model.addAttribute("tokenProtection", "토큰 파싱 실패");
        }
    }

    private String resolveUsername(OidcUser oidcUser) {
        String preferredUsername = oidcUser.getPreferredUsername();
        return (preferredUsername != null && !preferredUsername.isBlank())
                ? preferredUsername
                : oidcUser.getSubject();
    }

    private String resolveName(OidcUser oidcUser, String fallback) {
        String fullName = oidcUser.getFullName();
        if (fullName != null && !fullName.isBlank()) {
            return fullName;
        }
        String givenName = oidcUser.getGivenName();
        String familyName = oidcUser.getFamilyName();
        String combined = ((givenName != null ? givenName : "") + " " + (familyName != null ? familyName : "")).trim();
        return combined.isBlank() ? fallback : combined;
    }

    private String resolveEmail(OidcUser oidcUser) {
        String email = oidcUser.getEmail();
        return (email != null && !email.isBlank()) ? email : "(이메일 미등록)";
    }
}
