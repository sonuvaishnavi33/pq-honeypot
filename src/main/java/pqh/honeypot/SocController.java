package pqh.honeypot;
import java.util.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

/** API behind the Attack Monitor page (soc.html). Everything is read live from MySQL. */
@RestController @RequestMapping("/internal/soc") @Profile("honeypot")
public class SocController {
  private final JdbcTemplate db; private final AttackSimulator sim; private final RulesProps rules; private final boolean demo;
  public SocController(JdbcTemplate db, AttackSimulator sim, RulesProps rules, @Value("${app.demo-mode}") boolean demo) {
    this.db = db; this.sim = sim; this.rules = rules; this.demo = demo;
  }

  /** The real detection rules, built live from application.yml - nothing about them is hardcoded in the dashboard. */
  @GetMapping("/rules")
  public Map<String, Object> rules() {
    List<Map<String, Object>> list = new ArrayList<>();
    list.add(rule("R1", "Brute force - " + rules.bruteThreshold() + "+ failed logins from one IP within " + rules.bruteWindowSec() + " seconds"));
    list.add(rule("R2", "Credential stuffing / spray - " + rules.stuffingUsers() + "+ different usernames from one IP within " + (rules.stuffingWindowSec() / 60) + " minutes"));
    list.add(rule("R3", "Request flood - more than " + rules.rateMax() + " requests from one IP in " + rules.rateWindowSec() + " seconds"));
    list.add(rule("R4", "Automated tool - a known scanner (" + String.join(", ", rules.scanners()) + ") named in the User-Agent"));
    list.add(rule("R5", "Malicious payload - a SQL-injection, XSS, command-injection or path-traversal pattern in the request (also flagged if it was only visible after base64/URL decoding)"));
    list.add(rule("R6", "Sensitive path - a request to a decoy such as " + String.join(", ", rules.sensitivePaths())));
    list.add(rule("R7", "Honeytoken - a login with one of the " + rules.honeytokens().size() + " trap credentials planted as bait"));
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("rules", list); m.put("mediumFrom", rules.mediumFrom()); m.put("highFrom", rules.highFrom());
    return m;
  }
  private Map<String, Object> rule(String id, String what) {
    Map<String, Object> r = new LinkedHashMap<>();
    r.put("id", id); r.put("what", what); r.put("score", rules.weights().getOrDefault(id, 0));
    return r;
  }

  @GetMapping("/summary")
  public Map<String, Object> summary() {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("totalEvents", one("SELECT COUNT(*) FROM security_event"));
    m.put("highRisk", one("SELECT COUNT(*) FROM security_event WHERE risk_level='HIGH'"));
    m.put("attackerIps", one("SELECT COUNT(DISTINCT source_ip) FROM v_attack_feed WHERE attack_type NOT IN ('Normal traffic','Legitimate login','Failed login')"));
    m.put("legitLogins", one("SELECT COUNT(*) FROM login_attempt WHERE outcome='SUCCESS'"));
    m.put("lockouts", one("SELECT COUNT(*) FROM login_attempt WHERE outcome='LOCKED'"));
    m.put("honeytokenHits", one("SELECT COUNT(*) FROM login_attempt WHERE outcome='HONEYTOKEN'"));
    m.put("byType", db.queryForList("SELECT attack_type type, COUNT(*) n FROM v_attack_feed GROUP BY attack_type ORDER BY n DESC"));
    m.put("topIps", db.queryForList("SELECT source_ip ip, COUNT(*) n, MAX(risk_score) maxScore, MIN(event_time) firstSeen, MAX(event_time) lastSeen, GROUP_CONCAT(DISTINCT attack_type SEPARATOR ', ') techniques FROM v_attack_feed "
        + "WHERE attack_type NOT IN ('Normal traffic','Legitimate login') GROUP BY source_ip ORDER BY n DESC LIMIT 20"));
    m.put("feed", db.queryForList("SELECT seq_no,event_time,source_ip,username,endpoint,http_method,user_agent,risk_score,risk_level,rules_hit,attack_type "
        + "FROM v_attack_feed ORDER BY seq_no DESC LIMIT 200"));
    m.put("logins", db.queryForList("SELECT id,attempt_time,source_ip,username,outcome FROM login_attempt ORDER BY id DESC LIMIT 100"));
    Map<String, Object> tables = new LinkedHashMap<>();
    for (String t : List.of("security_event", "login_attempt", "portal_user", "integrity_epoch")) tables.put(t, one("SELECT COUNT(*) FROM " + t));
    m.put("tables", tables);
    m.put("demoMode", demo);
    return m;
  }

  @PostMapping("/attack/{kind}")
  public AttackSimulator.Report attack(@PathVariable String kind) {
    if (!demo) throw new ResponseStatusException(HttpStatus.FORBIDDEN, "attack simulation requires demo mode");
    if (!AttackSimulator.kinds().contains(kind)) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "unknown attack type");
    return sim.run(kind);
  }

  private Long one(String sql) { return db.queryForObject(sql, Long.class); }
}
