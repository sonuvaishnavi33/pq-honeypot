package pqh.honeypot;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import pqh.crypto.CryptoService;
import pqh.research.DetectionProperties;

class SelfTestServiceTest {
  @Test
  void validationSuitePassesAndCoversEveryDetectionRule() {
    RulesProps props = new RulesProps(
        60, 5, 300, 10, 10, 30, 30, 60,
        Map.of("R1", 40, "R2", 30, "R3", 20, "R4", 20, "R5", 30, "R5D", 0, "R6", 15, "R7", 50),
        List.of("sqlmap", "nikto", "nmap", "hydra", "masscan"),
        List.of("(?i)union\\s+select", "(?i)<script", "\\.\\./"),
        List.of("/.env", "/admin", "/phpmyadmin", "/.git"),
        List.of("admin:Passw0rd!", "root:toor"));
    var results = new SelfTestService(new CryptoService(), props, new DetectionProperties(3)).runAll();

    Set<String> names = results.stream().map(SelfTestService.Result::name).collect(java.util.stream.Collectors.toSet());
    assertTrue(names.containsAll(Set.of(
        "Rule R1 fires at threshold, not below",
        "Rule R2 fires at distinct-username threshold, not below",
        "Rule R3 fires above rate threshold, not at it",
        "Rule R4 detects configured scanner user-agent",
        "Rule R5 detects raw injection pattern",
        "Rule R6 detects configured sensitive path",
        "Rule R7 detects configured demo honeytoken")));
    assertTrue(results.stream().allMatch(SelfTestService.Result::pass),
        () -> results.stream().filter(result -> !result.pass()).toList().toString());
  }
}
