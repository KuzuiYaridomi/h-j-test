package com.wakatime.intellij.plugin.hackatime;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

public final class HackatimeConfigWriter {
    private static final String HACKATIME_API_URL = "https://hackatime.hackclub.com/api/hackatime/v1";
    private static final String CONFIG_FILE_NAME = ".wakatime.cfg";
    private final Path configPath;

    public HackatimeConfigWriter() {
        this.configPath = Path.of(System.getProperty("user.home"), CONFIG_FILE_NAME);
    }

    public boolean isConfigured() {
        if (!Files.exists(configPath)) {
            return false;
        }
        try {
            String content = Files.readString(configPath, StandardCharsets.UTF_8);
            return content.contains("api_url = " + HACKATIME_API_URL) && content.contains("api_key = ");
        } catch (IOException e) {
            return false;
        }
    }

    public void write(String apiKey) throws IOException {
        if (apiKey == null || apiKey.isBlank()) {
            throw new IllegalArgumentException("API key cant be empty TwT");
        }

        String content = """
                [settings]
                api_url = %s
                api_key = %s
                heartbeat_rate_limit_seconds = 30
                """.formatted(HACKATIME_API_URL, apiKey.trim());
        Files.writeString(configPath, content, StandardCharsets.UTF_8, StandardOpenOption.CREATE,
                StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
    }

    public Path getConfigPath() {
        return configPath;
    }
}
