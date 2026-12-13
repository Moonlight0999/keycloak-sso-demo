# Keycloak SSO Demo — OIDC + 타원곡선 암호(ECC) 기반 JWE ID Token 보호

Keycloak을 중앙 인증 서버(Identity Provider, IdP)로 두고, 서로 독립된 두 개의 Spring Boot 웹 서비스(`service-a`, `service-b`)에 **OIDC(OpenID Connect) 기반 SSO(Single Sign-On)** 와 **타원곡선 암호(ECC: `ECDH-ES · P-256 + A256GCM`) 기반 ID Token 암호화(JWE)** 를 적용한 멀티 모듈 프로젝트입니다.

---

## 1. 시스템 아키텍처

```mermaid
flowchart LR
    B["사용자 브라우저<br/>(KEYCLOAK_SESSION / SERVICE_A_SESSION / SERVICE_B_SESSION)"]
    A["웹 서비스 A<br/>localhost:8081<br/>client-id: service-a<br/>/.well-known/jwks.json (EC P-256)"]
    S["웹 서비스 B<br/>localhost:8082<br/>client-id: service-b<br/>/.well-known/jwks.json (EC P-256)"]
    K["Keycloak 26.0 (IdP)<br/>localhost:8080<br/>Realm: sso-realm"]

    B -->|"서비스 접근"| A
    B -->|"서비스 접근"| S
    B -.->|"로그인 1회 → SSO 세션 유지"| K
    A <-->|"OIDC (Code ↔ Nested JWE ID Token)"| K
    S <-->|"OIDC (Code ↔ Nested JWE ID Token)"| K
```

* **Keycloak (`localhost:8080`)**: 하나의 Realm(`sso-realm`)에서 사용자 계정과 SSO 세션을 중앙 관리합니다. 토큰 발급 시 각 서비스의 `/.well-known/jwks.json`에서 EC P-256 공개키를 조회해 **서명된 ID Token(JWS)을 다시 타원곡선 키 합의(`ECDH-ES`) + `AES-256-GCM`으로 암호화(Nested JWE)** 하여 전달합니다.
* **웹 서비스 A (`localhost:8081`) · 웹 서비스 B (`localhost:8082`)**: 서로 직접 통신하지 않고 각자 Keycloak을 신뢰합니다. 각 서비스는 자신만의 **EC P-256 키 쌍**을 보유하며, 수신한 Nested JWE를 개인키로 복호화하고 내부 JWS 서명을 검증한 뒤 사용자 정보를 표시합니다.

---

## 2. 기술 스택

| 구분 | 기술 |
|---|---|
| Language | Java 21 (OpenJDK) |
| Framework | Spring Boot 3.4.5 |
| Security / Auth | Spring Security, Spring Boot Starter OAuth2 Client (OIDC) |
| Cryptography (ECC / JWE) | Nimbus JOSE+JWT (`ECDH-ES`, Curve `P-256`, `A256GCM`, `RS256`/`ES256`) |
| Template Engine | Thymeleaf |
| Identity Provider | Keycloak 26.0 (Docker) |
| Build | Gradle 8.13 (Multi-Module) |

---

## 3. 프로젝트 구조

하나의 Git 저장소에서 두 개의 독립 실행 가능한 웹 서비스를 관리하기 위해 **Gradle 멀티 모듈** 구조로 설계했습니다.

```text
keycloak-sso-demo/
├── settings.gradle                                 # service-a, service-b 서브 모듈 등록
├── build.gradle                                    # 루트 공통 플러그인·Java 21·의존성 정의
├── docker-compose.yml                              # Keycloak 컨테이너 정의
├── service-a/                                      # 웹 서비스 A (Port 8081, Blue 테마)
│   ├── build.gradle
│   └── src/main/
│       ├── java/com/example/servicea/
│       │   ├── ServiceAApplication.java            # 서비스 A 진입점
│       │   ├── config/
│       │   │   ├── SecurityConfig.java             # 접근 제어, OIDC 로그인, JWE 대응 SSO 로그아웃
│       │   │   └── JweIdTokenDecoderConfig.java    # EC P-256 개인키 기반 JWE 복호화 + JWS 검증 디코더
│       │   └── controller/
│       │       ├── HomeController.java             # /, /profile 라우팅 및 ID Token 보호 상태 분석
│       │       └── JwksController.java             # /.well-known/jwks.json (EC 공개키 노출)
│       └── resources/
│           ├── application.yml                     # 포트, 세션 쿠키명, Keycloak OIDC 클라이언트 설정
│           ├── keys/
│           │   └── ec-enc-jwk.json                 # 서비스 A 전용 EC P-256 암호화 키 쌍 (use=enc, alg=ECDH-ES)
│           └── templates/
│               ├── index.html                      # 메인 페이지 (로그인 상태·로그인 버튼)
│               └── profile.html                    # 개인 페이지 (사용자 정보 + JWE 보호 방식 표시)
└── service-b/                                      # 웹 서비스 B (Port 8082, Emerald 테마, 동일 구조)
    └── ...
```

### 모듈별 역할 비교

| 항목 | `service-a` | `service-b` |
|---|---|---|
| 포트 | `8081` | `8082` |
| 세션 쿠키명 | `SERVICE_A_SESSION` | `SERVICE_B_SESSION` |
| Keycloak Client ID | `service-a` | `service-b` |
| EC 공개키 JWKS 경로 | `/.well-known/jwks.json` (`kid: service-a-ec-enc`) | `/.well-known/jwks.json` (`kid: service-b-ec-enc`) |

---

## 4. 기본 OIDC SSO 구현 방법

### 4-1. Gradle 멀티 모듈 공통 설정 (`settings.gradle`, `build.gradle`)
* `settings.gradle`에 `service-a`, `service-b` 서브 모듈을 등록하고, 루트 `build.gradle`의 `subprojects` 블록에서 공통 의존성(`web`, `thymeleaf`, `security`, `oauth2-client`)과 Java 21 툴체인을 통합 관리합니다.

### 4-2. OIDC 클라이언트 연동 및 세션 쿠키 분리 (`application.yml`)
```yaml
server:
  port: 8081
  servlet:
    session:
      cookie:
        name: SERVICE_A_SESSION

spring:
  security:
    oauth2:
      client:
        registration:
          keycloak:
            client-id: ${KEYCLOAK_CLIENT_ID:service-a}
            client-secret: ${KEYCLOAK_CLIENT_SECRET}
            authorization-grant-type: authorization_code
            redirect-uri: "{baseUrl}/login/oauth2/code/{registrationId}"
            scope: openid, profile, email
        provider:
          keycloak:
            issuer-uri: ${KEYCLOAK_ISSUER_URI:http://localhost:8080/realms/sso-realm}
```
* **OIDC Discovery (`issuer-uri`)**: Realm 주소만 지정하면 기동 시 `/.well-known/openid-configuration`을 조회해 인가·토큰·JWK·로그아웃 엔드포인트를 자동 구성합니다.
* **세션 쿠키 이름 분리 (`cookie.name`)**: 두 서비스를 동일한 `localhost` 도메인에서 포트만 다르게(`8081`, `8082`) 동시에 실행하면, 브라우저가 쿠키를 도메인 단위로 관리해 포트별 쿠키 분리가 어렵습니다. 기본값인 `JSESSIONID`를 그대로 사용하면 서로의 세션을 덮어쓰는 충돌이 발생하므로, `server.servlet.session.cookie.name`을 각각 `SERVICE_A_SESSION`, `SERVICE_B_SESSION`으로 지정해 **각 서비스가 자신이 사용하는 세션 쿠키만 참조·갱신하도록 제한**했습니다. *(실제 운영 환경에서는 서비스별 도메인을 분리하므로 브라우저 수준에서 쿠키가 격리됩니다.)*

### 4-3. 화면 설계 (`index.html`, `profile.html`)
* **`index.html` (`/`)**: 서비스 식별 배지(포트 번호), 로그인 상태, `Keycloak으로 로그인` 버튼, 상대 서비스 이동 링크로 구성했습니다.
* **`profile.html` (`/profile`)**: 로그인한 사용자의 이름, 이메일, 사용자 아이디, Keycloak `sub` ID와 함께 수신된 **ID Token 보호 방식(`JWE 암호화` 여부 및 알고리즘)** 을 실시간으로 표시합니다.

---

## 5. 타원곡선 암호(ECC) 기반 ID Token 암호화(JWE) 적용 및 구현 방법

### 5-1. 도입 배경 — 왜 JWS에 JWE를 추가했는가?
* 기본 OIDC의 `ID Token`은 **JWS(JSON Web Signature, 3-Part)** 형식으로, `Header.Payload.Signature` 중 `Payload`가 암호화가 아닌 단순 Base64URL 인코딩입니다. 따라서 서명(무결성·출처 인증)은 보장되지만 토큰 자체가 노출되면 이름·이메일 같은 정보를 누구나 디코딩할 수 있습니다.
* 이를 보완하기 위해 **Nested JWT (JWS → JWE, 5-Part)** 방식을 적용했습니다. Keycloak이 먼저 ID Token에 서명(JWS)한 뒤, 클라이언트 공개키로 한 번 더 암호화(JWE)하여 **무결성(서명)과 기밀성(암호화)을 동시에 보장**합니다.

### 5-2. 적용된 타원곡선 암호 알고리즘 (`ECDH-ES · P-256 + A256GCM`)

| 단계 | 알고리즘 | 역할 및 특징 |
|---|---|---|
| **키 합의 (Key Agreement)** | **`ECDH-ES`** (Curve **`P-256`** / `secp256r1`) | Keycloak이 매 로그인마다 일회용 타원곡선 키 쌍(`epk`)을 생성하고, 서비스의 고정 EC 공개키와 타원곡선 디피-헬만 키 합의를 수행해 매번 새로운 대칭키(CEK) 유도 (**Forward Secrecy**, 동일 128-bit 보안 강도 기준 RSA-3072 대비 짧은 256-bit 키 길이) |
| **콘텐츠 암호화 (AEAD)** | **`A256GCM`** (AES-256-GCM) | 합의된 대칭키로 내부 JWS 전체를 인증 암호화(기밀성 + 인증 태그로 암호문 변조 탐지) |
| **내부 서명 검증 (JWS)** | **`RS256` / `ES256`** | 복호화된 내부 JWS의 서명을 Keycloak 공개키(JWKS)로 검증 |

### 5-3. 서비스별 EC P-256 키 쌍 및 JWKS 공개키 엔드포인트
* 각 서비스는 `src/main/resources/keys/ec-enc-jwk.json`에 전용 EC P-256 JWK 키 쌍을 보관합니다.
* Keycloak이 클라이언트 암호화 키(KEK)를 매칭할 수 있도록 JWK에 **`"use": "enc"`** 와 **`"alg": "ECDH-ES"`** 를 명시했습니다.
* `JwksController`는 `GET /.well-known/jwks.json` 요청 시 개인키 파라미터(`d`)를 제거한 공개키(`toPublicJWK()`)만 JSON으로 반환하며, `SecurityConfig`에서 해당 경로를 비인증 허용해 Keycloak이 공개키를 조회할 수 있도록 했습니다.

```java
@GetMapping(value = "/.well-known/jwks.json", produces = MediaType.APPLICATION_JSON_VALUE)
public Map<String, Object> jwks() {
    // 개인키(d)를 제거한 공개키(EC P-256)만 Keycloak에 노출
    return new JWKSet(clientEcEncryptionKey.toPublicJWK()).toJSONObject();
}
```

### 5-4. JWE 복호화 + 내부 JWS 검증 디코더 (`JweIdTokenDecoderConfig.java`)
Spring Security의 기본 `NimbusJwtDecoder`는 서명된 JWS만 처리하므로, `JwtDecoderFactory<ClientRegistration>` 빈을 커스터마이징해 **Nested JWT(JWE → JWS)** 와 일반 JWS를 모두 처리하도록 구성했습니다.

```java
ConfigurableJWTProcessor<SecurityContext> jwtProcessor = new DefaultJWTProcessor<>();
// 1) 내부 JWS 서명 검증용 키 셀렉터 (Keycloak JWKS, RS256 / ES256 모두 지원)
jwtProcessor.setJWSKeySelector(
        new JWSVerificationKeySelector<>(ALLOWED_JWS_ALGORITHMS, remoteJwkSource)
);
// 2) 외부 JWE 복호화용 키 셀렉터 (클라이언트 EC P-256 개인키, ECDH-ES 계열만 허용)
jwtProcessor.setJWEKeySelector(jweKeySelector);

NimbusJwtDecoder decoder = new NimbusJwtDecoder(jwtProcessor);
decoder.setClaimSetConverter(OidcIdTokenDecoderFactory.createDefaultClaimTypeConverter());
decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
        new JwtTimestampValidator(),
        new OidcIdTokenValidator(clientRegistration)
));
```

1. 토큰 교환으로 5-Part JWE(`cty: "JWT"`)가 도착하면 `DefaultJWTProcessor`가 `jweKeySelector`에서 서비스의 EC P-256 개인키를 꺼내 `ECDH-ES` + `A256GCM` 복호화를 수행합니다.
2. 복호화된 Payload가 서명된 JWS임을 확인하면 자동으로 `jwsKeySelector`를 통해 Keycloak 공개키로 내부 서명을 검증합니다.
3. 마지막으로 `JwtTimestampValidator`와 `OidcIdTokenValidator`로 만료 시각, 발급자(`iss`), 대상(`aud`), `nonce` 등을 표준 검증합니다.

### 5-5. JWE 환경에서의 RP-Initiated SSO 로그아웃 처리 (`SecurityConfig.java`)
* 기본 `OidcClientInitiatedLogoutSuccessHandler`는 저장된 ID Token 문자열을 그대로 `id_token_hint` 쿼리 파라미터로 Keycloak의 `end_session_endpoint`에 전달합니다.
* 하지만 JWE 암호화가 켜져 있으면 ID Token이 **클라이언트의 EC 공개키**로 암호화되어 있어 **Keycloak 자신도 복호화할 수 없으며**, `Invalid parameter: id_token_hint` (400) 오류가 발생합니다.
* 이를 해결하기 위해 로그아웃 핸들러에서 클라이언트의 EC 개인키(`ECDHDecrypter`)로 외부 JWE를 복호화해 **내부 서명 JWS**를 꺼낸 뒤 `id_token_hint`로 전달하도록 구현했습니다.

```java
private String extractSignedIdToken(String rawIdToken, ECKey clientEcEncryptionKey) {
    JWT parsed = JWTParser.parse(rawIdToken);
    if (parsed instanceof EncryptedJWT jwe) {
        jwe.decrypt(new ECDHDecrypter(clientEcEncryptionKey.toECPrivateKey()));
        return jwe.getPayload().toString(); // Keycloak이 검증 가능한 내부 JWS
    }
    return rawIdToken;
}
```

### 5-6. 개인 페이지 실시간 암호화 상태 표시 (`HomeController.java`)
* `/profile` 진입 시 `JWTParser.parse(oidcUser.getIdToken().getTokenValue())`로 실제 수신된 ID Token 헤더를 검사합니다.
* `EncryptedJWT`인 경우 `alg`(`ECDH-ES`), 임시 공개키 `epk`의 타원곡선(`P-256`), `enc`(`A256GCM`)을 추출해 화면에 **`JWE 암호화 (ECDH-ES · P-256 + A256GCM)`** 으로 표시합니다.

### 5-7. Keycloak 측 JWE 연동 구조
* 각 Client(`service-a`, `service-b`)의 **Keys** 설정에서 `Use JWKS URL`을 활성화하고 서비스의 `/.well-known/jwks.json`을 연결합니다.
* 각 Client의 **Advanced → Fine Grain OpenID Connect Configuration**에서 `ID Token Encrypted Response Algorithm = ECDH-ES`, `Content Encryption Algorithm = A256GCM`을 지정하면 Keycloak이 자동으로 Nested JWE를 발급합니다.

---

## 6. SSO + JWE 전체 동작 흐름 요약

1. **최초 로그인 (서비스 A)**: 사용자가 서비스 A에 로그인하면 Keycloak이 `KEYCLOAK_SESSION` SSO 세션을 생성하고, 서비스 A의 `/.well-known/jwks.json`(EC P-256 공개키)으로 ID Token을 `ECDH-ES + A256GCM` 암호화해 발급합니다. 서비스 A는 EC 개인키로 복호화 및 서명 검증 후 `SERVICE_A_SESSION`을 생성합니다.
2. **SSO 접속 (서비스 B)**: 같은 브라우저에서 서비스 B의 `/profile`에 접근하면 Keycloak이 기존 SSO 세션을 확인해 로그인 화면을 생략하고, 이번에는 **서비스 B의 EC P-256 공개키**로 암호화된 새 JWE ID Token을 발급합니다. 서비스 B 역시 자신의 개인키로 복호화해 추가 로그인 없이 접속됩니다.
3. **SSO 로그아웃**: 로그아웃 클릭 시 서비스가 JWE를 복호화해 추출한 내부 JWS를 `id_token_hint`로 Keycloak `end_session_endpoint`에 전달하여 로컬 세션과 Keycloak SSO 세션을 함께 종료합니다.