package io.inji.verify.services.impl;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.inji.verify.dto.verification.TrustRegistryCheckDto;
import io.mosip.vercred.vcverifier.constants.CredentialFormat;
import org.junit.jupiter.api.Test;
import com.sun.net.httpserver.HttpServer;
import org.springframework.core.io.DefaultResourceLoader;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

class TrustRegistryServiceImplTest {

    private static final String ISSUER = "did:web:technoforte.github.io:mosip-did";

    private TrustRegistryServiceImpl service(String location, boolean failOpen) {
        return new TrustRegistryServiceImpl(true, location, 300, failOpen, new DefaultResourceLoader(), new ObjectMapper());
    }

    private String vc(String issuer, String type, String verificationMethod) {
        return "{\"issuer\":\"" + issuer + "\",\"type\":[\"VerifiableCredential\",\"" + type + "\"],"
                + "\"proof\":{\"verificationMethod\":\"" + verificationMethod + "\"}}";
    }

    @Test
    void trustsListedActiveIssuerWithAllowedType() {
        TrustRegistryCheckDto r = service("classpath:trust-registry/trusted-issuers.json", false)
                .check(vc(ISSUER, "AgriculturalProducerCredential", ISSUER + "#key-1"), CredentialFormat.LDP_VC);
        assertTrue(r.isTrusted());
        assertNotNull(r.getIssuerName());
    }

    @Test
    void rejectsUnlistedIssuer() {
        TrustRegistryCheckDto r = service("classpath:trust-registry/trusted-issuers.json", false)
                .check(vc("did:web:evil.example", "AgriculturalProducerCredential", "did:web:evil.example#k"), CredentialFormat.LDP_VC);
        assertFalse(r.isTrusted());
        assertEquals("ISSUER_NOT_TRUSTED", r.getError().getErrorCode());
    }

    @Test
    void rejectsDisallowedCredentialType() {
        TrustRegistryCheckDto r = service("classpath:trust-registry/trusted-issuers.json", false)
                .check(vc(ISSUER, "DrivingLicense", ISSUER + "#key-1"), CredentialFormat.LDP_VC);
        assertFalse(r.isTrusted());
        assertEquals("CREDENTIAL_TYPE_NOT_ALLOWED", r.getError().getErrorCode());
    }

    @Test
    void rejectsSigningKeyFromDifferentDid() {
        TrustRegistryCheckDto r = service("classpath:trust-registry/trusted-issuers.json", false)
                .check(vc(ISSUER, "AgriculturalProducerCredential", "did:web:evil.example#k"), CredentialFormat.LDP_VC);
        assertFalse(r.isTrusted());
        assertEquals("SIGNING_KEY_ISSUER_MISMATCH", r.getError().getErrorCode());
    }

    @Test
    void failsClosedWhenRegistryUnavailable() {
        TrustRegistryCheckDto r = service("file:/does/not/exist.json", false)
                .check(vc(ISSUER, "AgriculturalProducerCredential", ISSUER + "#key-1"), CredentialFormat.LDP_VC);
        assertFalse(r.isTrusted());
        assertEquals("TRUST_REGISTRY_UNAVAILABLE", r.getError().getErrorCode());
    }

    @Test
    void failOpenTrustsWhenRegistryUnavailable() {
        assertTrue(service("file:/does/not/exist.json", true)
                .check(vc(ISSUER, "AgriculturalProducerCredential", ISSUER + "#key-1"), CredentialFormat.LDP_VC).isTrusted());
    }

    // ------------------------------------------------------------ api mode

    private HttpServer startRegistryApi(int status, String body) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
        server.createContext("/v1/authorizations/check", exchange -> {
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
        return server;
    }

    private TrustRegistryServiceImpl apiService(HttpServer server, boolean failOpen) {
        return new TrustRegistryServiceImpl(true, "api", "", 300, failOpen,
                "http://localhost:" + server.getAddress().getPort(), 5, "", "", "",
                new DefaultResourceLoader(), new ObjectMapper());
    }

    @Test
    void apiModeTrustsAuthorisedIssuer() throws Exception {
        HttpServer server = startRegistryApi(200, "{\"authorised\":true}");
        try {
            assertTrue(apiService(server, false)
                    .check(vc(ISSUER, "AgriculturalProducerCredential", ISSUER + "#key-1"), CredentialFormat.LDP_VC).isTrusted());
        } finally { server.stop(0); }
    }

    @Test
    void apiModeRejectsUnauthorisedIssuer() throws Exception {
        HttpServer server = startRegistryApi(200, "{\"authorised\":false}");
        try {
            TrustRegistryCheckDto r = apiService(server, false)
                    .check(vc(ISSUER, "AgriculturalProducerCredential", ISSUER + "#key-1"), CredentialFormat.LDP_VC);
            assertFalse(r.isTrusted());
            assertEquals("ISSUER_NOT_TRUSTED", r.getError().getErrorCode());
        } finally { server.stop(0); }
    }

    @Test
    void apiModeTreatsServerErrorAsUnavailableNotAsDecision() throws Exception {
        HttpServer server = startRegistryApi(500, "{\"message\":\"boom\"}");
        try {
            TrustRegistryCheckDto r = apiService(server, false)
                    .check(vc(ISSUER, "AgriculturalProducerCredential", ISSUER + "#key-1"), CredentialFormat.LDP_VC);
            assertFalse(r.isTrusted());
            assertEquals("TRUST_REGISTRY_UNAVAILABLE", r.getError().getErrorCode());
        } finally { server.stop(0); }
    }

    // ------------------------------------------------------------ public check path and startup validation

    @Test
    void apiModeCallsOnlyThePublicCheckEndpointWithoutCredentials() throws Exception {
        AtomicReference<String> path = new AtomicReference<>();
        AtomicReference<String> query = new AtomicReference<>();
        AtomicReference<String> auth = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
        server.createContext("/", exchange -> {
            path.set(exchange.getRequestURI().getPath());
            query.set(exchange.getRequestURI().getRawQuery());
            auth.set(exchange.getRequestHeaders().getFirst("Authorization"));
            byte[] bytes = "{\"authorised\":true}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
        try {
            assertTrue(apiService(server, false)
                    .check(vc(ISSUER, "AgriculturalProducerCredential", ISSUER + "#key-1"), CredentialFormat.LDP_VC).isTrusted());
            assertEquals("/v1/authorizations/check", path.get());
            assertFalse(path.get().contains("/admin"));
            assertTrue(query.get().contains("issuerId=") && query.get().contains("credentialType=AgriculturalProducerCredential"));
            assertNull(auth.get());
        } finally { server.stop(0); }
    }

    @Test
    void apiModeTreatsResponseWithoutAuthorisedFieldAsUnavailable() throws Exception {
        HttpServer server = startRegistryApi(200, "{\"message\":\"no decision\"}");
        try {
            TrustRegistryCheckDto r = apiService(server, false)
                    .check(vc(ISSUER, "AgriculturalProducerCredential", ISSUER + "#key-1"), CredentialFormat.LDP_VC);
            assertFalse(r.isTrusted());
            assertEquals("TRUST_REGISTRY_UNAVAILABLE", r.getError().getErrorCode());
        } finally { server.stop(0); }
    }

    @Test
    void startupFailsWhenEnforcedInApiModeWithoutBaseUrl() {
        TrustRegistryServiceImpl s = new TrustRegistryServiceImpl(true, "api", "", 300, false, "", 5, "", "", "",
                new DefaultResourceLoader(), new ObjectMapper());
        assertThrows(IllegalStateException.class, s::validateConfiguration);
    }

    @Test
    void startupFailsOnUnknownMode() {
        TrustRegistryServiceImpl s = new TrustRegistryServiceImpl(true, "remote", "", 300, false, "http://x", 5, "", "", "",
                new DefaultResourceLoader(), new ObjectMapper());
        assertThrows(IllegalStateException.class, s::validateConfiguration);
    }

    @Test
    void startupAcceptsValidConfigurationAndDisabledMode() {
        assertDoesNotThrow(service("classpath:trust-registry/trusted-issuers.json", false)::validateConfiguration);
        TrustRegistryServiceImpl off = new TrustRegistryServiceImpl(false, "api", "", 300, false, "", 5, "", "", "",
                new DefaultResourceLoader(), new ObjectMapper());
        assertDoesNotThrow(off::validateConfiguration);
    }
}
