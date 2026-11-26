package io.github.doctorlestrange.cryptease;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Checks GitHub Releases for newer versions of Cryptease and performs semantic version comparison.
 */
public final class UpdateChecker {

    public static final String REPOSITORY_URL = "https://github.com/DoctorLestrange/Cryptease";
    public static final String RELEASES_PAGE_URL = REPOSITORY_URL + "/releases";
    public static final String LATEST_RELEASE_API_URL =
            "https://api.github.com/repos/DoctorLestrange/Cryptease/releases/latest";

    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(10);
    private static final Pattern TAG_NAME_PATTERN =
            Pattern.compile("\"tag_name\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern HTML_URL_PATTERN =
            Pattern.compile("\"html_url\"\\s*:\\s*\"(https://github\\.com/[^\"\\s]+/releases/tag/[^\"\\s]+)\"");
    private static final Pattern VERSION_PATTERN =
            Pattern.compile("^[vV]?(\\d+(?:\\.\\d+){0,3})$");

    private UpdateChecker() {
    }

    /**
     * Outcome status of an update check.
     */
    public enum Status {
        UP_TO_DATE,
        UPDATE_AVAILABLE,
        NO_RELEASES_PUBLISHED,
        ERROR
    }

    /**
     * Result of checking for updates.
     */
    public record CheckResult(Status status, String latestVersion, String downloadUrl, String message) {
    }

    /**
     * Queries GitHub's latest release API and compares against {@code currentVersion}.
     */
    public static CheckResult checkLatestRelease(String currentVersion) {
        String safeVersion = (currentVersion == null || currentVersion.isBlank()) ? "0.0.0" : currentVersion.strip();
        try (HttpClient client = HttpClient.newBuilder()
                .connectTimeout(REQUEST_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build()) {

            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(LATEST_RELEASE_API_URL))
                    .timeout(REQUEST_TIMEOUT)
                    .header("Accept", "application/vnd.github+json")
                    .header("User-Agent", "Cryptease/" + safeVersion)
                    .GET()
                    .build();

            HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
            return evaluateResponse(response.statusCode(), response.body(), safeVersion);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new CheckResult(Status.ERROR, null, RELEASES_PAGE_URL, "Update check was cancelled.");
        } catch (IOException e) {
            String detail = e.getMessage() != null && !e.getMessage().isBlank()
                    ? e.getMessage()
                    : e.getClass().getSimpleName();
            return new CheckResult(
                    Status.ERROR,
                    null,
                    RELEASES_PAGE_URL,
                    "Unable to reach GitHub (" + detail + "). Please check your internet connection.");
        }
    }

    static CheckResult evaluateResponse(int statusCode, String responseBody, String currentVersion) {
        if (statusCode == 404) {
            return new CheckResult(
                    Status.NO_RELEASES_PUBLISHED,
                    null,
                    RELEASES_PAGE_URL,
                    "No published releases were found on GitHub yet.");
        }
        if (statusCode == 403 || statusCode == 429) {
            return new CheckResult(
                    Status.ERROR,
                    null,
                    RELEASES_PAGE_URL,
                    "GitHub API rate limit reached (HTTP " + statusCode + "). Please try again later.");
        }
        if (statusCode < 200 || statusCode >= 300) {
            return new CheckResult(
                    Status.ERROR,
                    null,
                    RELEASES_PAGE_URL,
                    "GitHub returned HTTP status " + statusCode + ".");
        }

        Optional<String> parsedTag = extractVersionTag(responseBody);
        if (parsedTag.isEmpty()) {
            return new CheckResult(
                    Status.ERROR,
                    null,
                    RELEASES_PAGE_URL,
                    "Could not parse the latest release version from GitHub.");
        }

        String latestVersion = parsedTag.get();
        String downloadUrl = extractHtmlUrl(responseBody).orElse(RELEASES_PAGE_URL);
        int comparison = compareVersions(latestVersion, currentVersion);

        if (comparison > 0) {
            return new CheckResult(
                    Status.UPDATE_AVAILABLE,
                    latestVersion,
                    downloadUrl,
                    "A new version (v" + latestVersion + ") is available!");
        }
        return new CheckResult(
                Status.UP_TO_DATE,
                latestVersion,
                downloadUrl,
                "You are running the latest version (v" + normalizeVersion(currentVersion) + ").");
    }

    static Optional<String> extractVersionTag(String jsonBody) {
        if (jsonBody == null || jsonBody.isBlank()) {
            return Optional.empty();
        }
        Matcher tagMatcher = TAG_NAME_PATTERN.matcher(jsonBody);
        if (!tagMatcher.find()) {
            return Optional.empty();
        }
        String rawTag = tagMatcher.group(1).strip();
        Matcher versionMatcher = VERSION_PATTERN.matcher(rawTag);
        if (!versionMatcher.matches()) {
            return Optional.empty();
        }
        return Optional.of(versionMatcher.group(1));
    }

    static Optional<String> extractHtmlUrl(String jsonBody) {
        if (jsonBody == null || jsonBody.isBlank()) {
            return Optional.empty();
        }
        Matcher urlMatcher = HTML_URL_PATTERN.matcher(jsonBody);
        if (urlMatcher.find()) {
            return Optional.of(urlMatcher.group(1));
        }
        return Optional.empty();
    }

    static String normalizeVersion(String version) {
        if (version == null) {
            return "0";
        }
        String stripped = version.strip();
        if (stripped.startsWith("v") || stripped.startsWith("V")) {
            return stripped.substring(1);
        }
        return stripped;
    }

    /**
     * Compares two dotted numeric versions (e.g. {@code "2.1.0"} vs {@code "2.0.0"}).
     *
     * @return positive if {@code left > right}, negative if {@code left < right}, zero if equal
     */
    public static int compareVersions(String left, String right) {
        int[] leftParts = parseVersionParts(left);
        int[] rightParts = parseVersionParts(right);
        int maxLen = Math.max(leftParts.length, rightParts.length);
        for (int i = 0; i < maxLen; i++) {
            int l = i < leftParts.length ? leftParts[i] : 0;
            int r = i < rightParts.length ? rightParts[i] : 0;
            if (l != r) {
                return Integer.compare(l, r);
            }
        }
        return 0;
    }

    private static int[] parseVersionParts(String version) {
        String normalized = normalizeVersion(version);
        Matcher m = VERSION_PATTERN.matcher(normalized);
        if (!m.matches()) {
            throw new IllegalArgumentException("Invalid version string: " + version);
        }
        String[] segments = m.group(1).split("\\.");
        int[] parts = new int[segments.length];
        for (int i = 0; i < segments.length; i++) {
            parts[i] = Integer.parseInt(segments[i]);
        }
        return parts;
    }
}
