package pqh.honeypot;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import pqh.research.DetectionProperties;

class RulesEngineTest {
  private static final List<String> INJECTION_PATTERNS = List.of(
      "(?i)union\\s+select",
      "(?i)un\\s+ion\\s+select",
      "(?i)<script",
      "\\.\\./",
      "(?i);\\s*(cat|ls|wget|curl)\\s",
      "(?i)'\\s*or\\s+'?1'?='?1");

  @Test
  void detectsEncodedIndicatorsWithoutFlaggingBenignEncodedQueries() {
    List<String> positive = List.of(
        "probe=union%20select%20local_test",
        "probe=%3Cscript%3E",
        "probe=..%2Fetc%2Fpasswd",
        "probe=%3B%20cat%20/etc/passwd",
        "probe=%27%20OR%20%271%27%3D%271");
    List<String> benign = List.of(
        "username=alice&city=summer%20weather",
        "q=select%20something",
        "redirect=%2Fhome%2Fprofile",
        "value=100%25",
        "message=one%20two");

    long detected = positive.stream().filter(this::matchesInjection).count();
    long decodedOnly = positive.stream().filter(this::hasDecodedOnlyEvidence).count();
    long falsePositives = benign.stream().filter(this::matchesInjection).count();

    assertEquals(positive.size(), detected);
    assertEquals(positive.size(), decodedOnly);
    assertEquals(0, falsePositives);
  }

  @Test
  void malformedEncodingDoesNotSuppressRawInjectionMatch() {
    var result = evaluate("probe=../safe%ZZ");
    assertTrue(result.hits().contains("R5"));
    assertFalse(result.hits().contains("R5D"));
  }

  @Test
  void rawAndDecodedMatchesHaveEqualRiskButDifferentProvenance() {
    var encoded = evaluate("probe=union%20select%20local_test");
    var raw = evaluate("probe=union select local_test");

    assertEquals(encoded.score(), raw.score());
    assertTrue(encoded.hits().contains("R5D"));
    assertFalse(raw.hits().contains("R5D"));
  }

  @Test
  void repeatedDecodingAndCommentNormalizationAreBoundedAndRecorded() {
    var doubleEncoded = evaluate("probe=union%2520select%2520local_test");
    var commentObfuscated = evaluate("probe=UN/**/ION/**/SELECT");

    assertTrue(doubleEncoded.hits().contains("R5D"));
    assertTrue(doubleEncoded.hits().contains("R5N=2"));
    assertTrue(commentObfuscated.hits().contains("R5D"));
    assertTrue(commentObfuscated.hits().contains("R5V=comments-spaced"));
  }

  @Test
  void dashboardSampleScenariosHaveExpectedRiskAndSignals() {
    RulesEngine engine = new RulesEngine(new RulesProps(
        60, 5, 300, 10, 10, 30, 30, 60,
        Map.of("R1", 40, "R2", 30, "R3", 20, "R4", 20, "R5", 30, "R5D", 0, "R6", 15, "R7", 50),
        List.of("sqlmap", "nikto", "nmap", "hydra", "masscan"),
        INJECTION_PATTERNS,
        List.of("/.env", "/admin", "/phpmyadmin", "/.git"),
        List.of("admin:Passw0rd!", "root:toor")),
        new DetectionProperties(3));

    var benign = engine.evaluate("192.0.2.10", null, null, "/health", "Mozilla/5.0", null, false, 1L);
    var scanner = engine.evaluate("192.0.2.11", null, null, "/health", "sqlmap/1.7", null, false, 1L);
    var injection = engine.evaluate("192.0.2.12", null, null, "/.env", "sqlmap/1.7",
        "id=1' OR '1'='1", false, 1L);

    assertEquals(0, benign.score());
    assertEquals("LOW", benign.level());
    assertTrue(benign.hits().isEmpty());
    assertEquals(20, scanner.score());
    assertEquals("LOW", scanner.level());
    assertEquals(List.of("R4"), scanner.hits());
    assertEquals(65, injection.score());
    assertEquals("HIGH", injection.level());
    assertTrue(injection.hits().containsAll(List.of("R4", "R5", "R6")));
  }

  @Test
  void detectsPasswordSprayingAtTenDistinctFailedUsernames() {
    RulesEngine engine = engine();
    long now = 1L;
    for (int i = 1; i < 10; i++) {
      assertFalse(engine.evaluate("192.0.2.30", "user-" + i, "pw", "/login", "Mozilla/5.0",
          null, true, now + i).hits().contains("R2"));
    }
    assertTrue(engine.evaluate("192.0.2.30", "user-10", "pw", "/login", "Mozilla/5.0",
        null, true, now + 10).hits().contains("R2"));
  }

  @Test
  void detectsRateLimitOnlyAfterConfiguredMaximum() {
    RulesEngine engine = engine();
    long now = 1L;
    for (int i = 1; i <= 30; i++) {
      assertFalse(engine.evaluate("192.0.2.31", null, null, "/health", "Mozilla/5.0",
          null, false, now + i).hits().contains("R3"));
    }
    assertTrue(engine.evaluate("192.0.2.31", null, null, "/health", "Mozilla/5.0",
        null, false, now + 31).hits().contains("R3"));
  }

  private boolean matchesInjection(String payload) {
    return evaluate(payload).hits().contains("R5");
  }

  private boolean hasDecodedOnlyEvidence(String payload) {
    return evaluate(payload).hits().contains("R5D");
  }

  private RulesEngine.Result evaluate(String payload) {
    return engine().evaluate("192.0.2.1", null, null, "/search", "Mozilla/5.0", payload, false, 1L);
  }

  private RulesEngine engine() {
    RulesProps props = new RulesProps(
        60, 5, 300, 10, 10, 30, 30, 60,
        Map.of("R1", 40, "R2", 30, "R3", 20, "R4", 20, "R5", 30, "R5D", 0, "R6", 15, "R7", 50),
        List.of("sqlmap", "nikto", "nmap", "hydra", "masscan"),
        INJECTION_PATTERNS,
        List.of("/.env", "/admin", "/phpmyadmin", "/.git"),
        List.of("admin:Passw0rd!", "root:toor"));
    return new RulesEngine(props, new DetectionProperties(3));
  }
}
