package com.wakatime.intellij.plugin.hackatime;

import com.intellij.ide.BrowserUtil;
import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.ui.Messages;
import com.wakatime.intellij.plugin.Heartbeat;
import com.wakatime.intellij.plugin.WakaTime;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

public class HackatimeOnboardingService {
    private static final String CALLBACK_HOST = "127.0.0.1";
    private static final int CALLBACK_PORT = 31337;
    private static final String CALLBACK_PATH = "/callback";
    private static final String REDIRECT_URI = "http://127.0.0.1:31337/callback";
    private static final String SUCCESS_TITLE = "Hackatime";
    private static final String TEST_ENTITY = "test.txt";
    private static final String TEST_LANGUAGE = "Hackatime";
    private final Project project;
    private final HackatimeOAuthClient oauthClient;
    private final HackatimeConfigWriter configWriter;

    public HackatimeOnboardingService(Project project) {
        this.project = project;
        this.oauthClient = new HackatimeOAuthClient();
        this.configWriter = new HackatimeConfigWriter();
    }

    public void start() {
        if (configWriter.isConfigured()) {
            return;
        }

        // browser flow startup confirmer:
        ApplicationManager.getApplication().invokeLater(() -> {
            int choice = Messages.showYesNoDialog(
                    project,
                    "Hackatime is not configured yet.\n\nWould you like to connect now?",
                    "Hackatime Setup",
                    "Yes, proceed.",
                    "No",
                    Messages.getQuestionIcon());

            if (choice != Messages.YES) {
                return;
            }

            ApplicationManager.getApplication().executeOnPooledThread(() -> {
                try {
                    launchBrowserLogin();
                } catch (Exception e) {
                    showError("Hackatime setup failed: " + e.getMessage());
                }
            });
        });
    }

    private void launchBrowserLogin() throws IOException, InterruptedException {
        String state = oauthClient.newState();
        String codeVerifier = oauthClient.newCodeVerifier();
        String codeChallenge = oauthClient.codeChallenge(codeVerifier);
        AtomicReference<String> authCodeRef = new AtomicReference<>();
        AtomicReference<String> stateRef = new AtomicReference<>();
        AtomicReference<String> errorRef = new AtomicReference<>();
        CountDownLatch callbackLatch = new CountDownLatch(1);

        HttpServer server = HttpServer.create(new InetSocketAddress(CALLBACK_HOST, CALLBACK_PORT), 0);
        server.createContext(CALLBACK_PATH,
                exchange -> handleCallback(exchange, authCodeRef, stateRef, errorRef, callbackLatch));
        server.setExecutor(null);
        server.start();

        try {
            URI authorizeUri = oauthClient.buildAuthorizeUri(REDIRECT_URI, state, codeChallenge);
            BrowserUtil.browse(authorizeUri);

            boolean callbackReceived = callbackLatch.await(5, TimeUnit.MINUTES);
            if (!callbackReceived) {
                throw new IllegalStateException("Timed out waiting for Hackatime authorization.");
            }

            if (errorRef.get() != null && !errorRef.get().isBlank()) {
                throw new IllegalStateException(errorRef.get());
            }

            String returnedCode = authCodeRef.get();
            if (returnedCode == null || returnedCode.isBlank()) {
                throw new IllegalStateException("Hackatime did not return an authorization code.");
            }

            if (!state.equals(stateRef.get())) {
                throw new IllegalStateException("Invalid state returned by Hackatime.");
            }

            String accessToken = oauthClient.exchangeCodeForToken(returnedCode, codeVerifier, REDIRECT_URI);
            String apiKey = oauthClient.fetchApiKey(accessToken);

            configWriter.write(apiKey);
            sendTestHeartbeat();
            showSuccess();
        } finally {
            server.stop(0);
        }
    }

    private void handleCallback(
            HttpExchange exchange,
            AtomicReference<String> authCodeRef,
            AtomicReference<String> stateRef,
            AtomicReference<String> errorRef,
            CountDownLatch callbackLatch) throws IOException {
        Map<String, String> params = parseQuery(exchange.getRequestURI().getRawQuery());
        String code = params.get("code");
        String state = params.get("state");
        String error = params.get("error");
        String errorDescription = params.get("error_description");

        String response;
        if (error != null && !error.isBlank()) {
            String message = (errorDescription != null && !errorDescription.isBlank()) ? errorDescription : error;
            errorRef.set(message);
            response = """
                    <html>
                      <body style="font-family:sans-serif;padding:24px;">
                        <h2>Hackatime authorization failed</h2>
                        <p>You can close this tab and return to IntelliJ.</p>
                      </body>
                    </html>
                    """;
        } else if (code == null || code.isBlank()) {
            errorRef.set("Hackatime did not return an authorization code.");
            response = """
                    <html>
                      <body style="font-family:sans-serif;padding:24px;">
                        <h2>Hackatime authorization failed</h2>
                        <p>No authorization code was returned.</p>
                      </body>
                    </html>
                    """;
        } else {
            authCodeRef.set(code);
            stateRef.set(state);
            response = """
                    <html>
                      <body style="font-family:sans-serif;padding:24px;">
                        <h2>Hackatime connected</h2>
                        <p>You can now close this tab and return back to JetBrains :)</p>
                      </body>
                    </html>
                    """;
        }

        byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "text/html; charset=utf-8");
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }

        callbackLatch.countDown();
    }

    private Map<String, String> parseQuery(String rawQuery) {
        if (rawQuery == null || rawQuery.isBlank()) {
            return Map.of();
        }

        return java.util.Arrays.stream(rawQuery.split("&"))
                .map(pair -> pair.split("=", 2))
                .filter(parts -> parts.length == 2)
                .collect(java.util.stream.Collectors.toMap(
                        parts -> urlDecode(parts[0]),
                        parts -> urlDecode(parts[1])));
    }

    private String urlDecode(String value) {
        return URLDecoder.decode(value, StandardCharsets.UTF_8);
    }

    // test heartbeat
    private void sendTestHeartbeat() {
        Heartbeat heartbeat = new Heartbeat();
        heartbeat.entity = TEST_ENTITY;
        heartbeat.localFile = TEST_ENTITY;
        heartbeat.timestamp = new java.math.BigDecimal(System.currentTimeMillis())
                .divide(new java.math.BigDecimal(1000));
        heartbeat.isWrite = false;
        heartbeat.isUnsavedFile = false;
        heartbeat.project = project != null ? project.getName() : SUCCESS_TITLE;
        heartbeat.language = TEST_LANGUAGE;
        heartbeat.isBuilding = false;
        heartbeat.lineCount = 0;
        heartbeat.lineNumber = 0;
        heartbeat.cursorPosition = 0;
        heartbeat.humanLineChanges = 0;

        try {
            Method sendHeartbeat = WakaTime.class.getDeclaredMethod(
                    "sendHeartbeat",
                    Heartbeat.class,
                    ArrayList.class);
            sendHeartbeat.setAccessible(true);
            sendHeartbeat.invoke(null, heartbeat, new ArrayList<Heartbeat>());
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("Failed to send test heartbeat.", e);
        }
    }

    private void showSuccess() {
        ApplicationManager.getApplication().invokeLater(
                () -> Messages.showInfoMessage(
                        project,
                        "Hackatime setup complete! Time tracking is active. Have fun building!",
                        SUCCESS_TITLE));
    }

    private void showError(String message) {
        ApplicationManager.getApplication().invokeLater(
                () -> Messages.showErrorDialog(project, message, SUCCESS_TITLE));
    }
}
