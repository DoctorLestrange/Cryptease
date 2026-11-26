package io.github.doctorlestrange.cryptease;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.doctorlestrange.cryptease.UpdateChecker.CheckResult;
import io.github.doctorlestrange.cryptease.UpdateChecker.Status;
import org.junit.jupiter.api.Test;

class UpdateCheckerTest {

    @Test
    void comparesSemanticVersionsCorrectly() {
        assertEquals(0, UpdateChecker.compareVersions("2.0.0", "v2.0.0"));
        assertEquals(0, UpdateChecker.compareVersions("2.0", "2.0.0"));
        assertTrue(UpdateChecker.compareVersions("2.1.0", "2.0.0") > 0);
        assertTrue(UpdateChecker.compareVersions("2.10.0", "2.2.0") > 0);
        assertTrue(UpdateChecker.compareVersions("1.9.9", "2.0.0") < 0);
        assertThrows(IllegalArgumentException.class, () -> UpdateChecker.compareVersions("2.0-beta", "2.0.0"));
    }

    @Test
    void detectsNewerReleaseFromGithubJson() {
        String json = """
                {
                  "html_url": "https://github.com/DoctorLestrange/Cryptease/releases/tag/v2.1.0",
                  "tag_name": "v2.1.0",
                  "author": {
                    "html_url": "https://github.com/DoctorLestrange"
                  }
                }
                """;
        CheckResult result = UpdateChecker.evaluateResponse(200, json, "2.0.0");
        assertEquals(Status.UPDATE_AVAILABLE, result.status());
        assertEquals("2.1.0", result.latestVersion());
        assertEquals("https://github.com/DoctorLestrange/Cryptease/releases/tag/v2.1.0", result.downloadUrl());
    }

    @Test
    void reportsUpToDateWhenRemoteMatchesOrIsOlder() {
        String sameJson = "{\"tag_name\": \"v2.0.0\"}";
        assertEquals(Status.UP_TO_DATE, UpdateChecker.evaluateResponse(200, sameJson, "2.0.0").status());

        String olderJson = "{\"tag_name\": \"v1.5.0\"}";
        assertEquals(Status.UP_TO_DATE, UpdateChecker.evaluateResponse(200, olderJson, "2.0.0").status());
    }

    @Test
    void handles404RateLimitAndInvalidResponsesSafely() {
        assertEquals(Status.NO_RELEASES_PUBLISHED,
                UpdateChecker.evaluateResponse(404, "{\"message\":\"Not Found\"}", "2.0.0").status());
        CheckResult rateLimited = UpdateChecker.evaluateResponse(403, "{\"message\":\"rate limit\"}", "2.0.0");
        assertEquals(Status.ERROR, rateLimited.status());
        assertTrue(rateLimited.message().contains("rate limit"));
        assertEquals(Status.ERROR,
                UpdateChecker.evaluateResponse(503, "Service Unavailable", "2.0.0").status());
        assertEquals(Status.ERROR,
                UpdateChecker.evaluateResponse(200, "{\"tag_name\":\"invalid-tag\"}", "2.0.0").status());
    }
}
