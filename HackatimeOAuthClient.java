package com.wakatime.intellij.plugin.hackatime;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class HackatimeOAuthClient {
    public static final String CLIENT_ID = "MeU8_w5kh8F8HURh98FxJ00-u7lWVSEX7hGzXmJLlXg";

    private static final URI AUTHORIZE_ENDPOINT = URI.create("https://hackatime.hackclub.com/oauth/authorize");
    private static final URI TOKEN_ENDPOINT = URI.create("https://hackatime.hackclub.com/oauth/token");
    private static final URI API_KEYS_ENDPOINT = URI
            .create("https://hackatime.hackclub.com/api/v1/authenticated/api_keys");
    private static final URI ME_ENDPOINT = URI.create("https://hackatime.hackclub.com/api/v1/authenticated/me");
    private static final String DEFAULT_SCOPE = "profile read";
    private final HttpClient httpClient;
    private final SecureRandom secureRandom;

    public HackatimeOAuthClient() {
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(20))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
        this.secureRandom = new SecureRandom();
    }

    public String newState() {
        return randomUrlSafeString(32);
    }

    public String newCodeVerifier() {
        return randomUrlSafeString(64);
    }

    public String codeChallenge(String codeVerifier) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(codeVerifier.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hashed);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to create PKCE code. Contact @Kuzu in slack :c", e);
        }
    }

    public URI buildAuthorizeUri(String redirectUri, String state, String codeChallenge) {
        String query = "client_id=" + urlEncode(CLIENT_ID)
                + "&redirect_uri=" + urlEncode(redirectUri)
                + "&response_type=code"
                + "&scope=" + urlEncode(DEFAULT_SCOPE)
                + "&state=" + urlEncode(state)
                + "&code_challenge=" + urlEncode(codeChallenge)
                + "&code_challenge_method=S256";
        return URI.create(AUTHORIZE_ENDPOINT + "?" + query);
    }

    public String exchangeCodeForToken(String code, String codeVerifier, String redirectUri)
            throws IOException, InterruptedException {
        StringBuilder form = new StringBuilder()
                .append("grant_type=authorization_code")
                .append("&client_id=").append(urlEncode(CLIENT_ID))
                .append("&code=").append(urlEncode(code))
                .append("&redirect_uri=").append(urlEncode(redirectUri))
                .append("&code_verifier=").append(urlEncode(codeVerifier));

        HttpRequest request = HttpRequest.newBuilder(TOKEN_ENDPOINT)
                .timeout(Duration.ofSeconds(25))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form.toString()))
                .build();
        HttpResponse<String> response = httpClient.send(request,
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        ensureSuccess(response, "token exchange");
        String body = response.body();
        return extractJsonString(body, "access_token", "accessToken", "token");

    }

    public String fetchApiKey(String accessToken) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(API_KEYS_ENDPOINT)
                .timeout(Duration.ofSeconds(25))
                .header("Authorization", "Bearer " + accessToken)
                .GET()
                .build();

        HttpResponse<String> response = httpClient.send(request,
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        ensureSuccess(response, "fetch api key");
        String body = response.body();
        return extractJsonString(body, "api_key", "apiKey", "key", "token", "value");
    }

    public String fetchProfile(String accessToken) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(ME_ENDPOINT)
                .timeout(Duration.ofSeconds(25))
                .header("Authorization", "Bearer " + accessToken)
                .GET()
                .build();

        HttpResponse<String> response = httpClient.send(request,
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        ensureSuccess(response, "profile fetch");
        return response.body();
    }

    private void ensureSuccess(HttpResponse<String> response, String action) {
        int status = response.statusCode();
        if (status >= 200 && status < 300) {
            return;
        }
        String body = response.body() == null ? "" : response.body().trim();
        throw new IllegalStateException(
                "Hackatime " + action + " failed with HTTP " + status + (body.isEmpty() ? "" : ": " + body));
    }

    private String extractJsonString(String json, String... keys) {
        for (String key : keys) {
            Pattern pattern = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\"([^\"]+)\"");
            Matcher matcher = pattern.matcher(json);
            if (matcher.find()) {
                return matcher.group(1);
            }
        }
        throw new IllegalStateException("Couldn't find expected value in hackatime response: " + json);
    }

    private String urlEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private String randomUrlSafeString(int length) {
        byte[] bytes = new byte[length];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).substring(0, Math.min(length, 86));
    }

}
