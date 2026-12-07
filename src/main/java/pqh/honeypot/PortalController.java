package pqh.honeypot;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.net.URI;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.context.annotation.Profile;
import org.springframework.http.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import pqh.crypto.Ev;

/**
 * "Northwind Employee Portal": the login page real employees and attackers both see.
 * Real employees reach their home page. Attackers get failures, an IP lockout, or - if they
 * use a honeytoken credential - a fake admin console. Every request is recorded and scored.
 */
@RestController @Profile("honeypot")
public class PortalController {
  public static final String LOGIN_PATH = "/portal/login";
  private final EventService events; private final PortalUserService users; private final JdbcTemplate db;
  private final ClientIp clientIp; private final RulesProps rules;
  private final Map<String, Long> lockedUntil = new ConcurrentHashMap<>();

  public PortalController(EventService events, PortalUserService users, JdbcTemplate db, ClientIp clientIp, RulesProps rules) {
    this.events = events; this.users = users; this.db = db; this.clientIp = clientIp; this.rules = rules;
  }

  @GetMapping("/portal")
  public ResponseEntity<Void> portal() { return redirect("/portal.html"); }

  @GetMapping("/dashboard")
  public ResponseEntity<Void> dashboard() { return redirect("/soc.html"); }

  @PostMapping(LOGIN_PATH)
  public ResponseEntity<Void> login(HttpServletRequest r, HttpSession session,
                                   @RequestParam(defaultValue = "") String username, @RequestParam(defaultValue = "") String password) {
    String ip = clientIp.of(r); String ua = r.getHeader("User-Agent");
    String user = username.length() > 128 ? username.substring(0, 128) : username;
    long now = System.currentTimeMillis();
    boolean locked = lockedUntil.getOrDefault(ip, 0L) > now;
    boolean ok = !locked && users.verify(user, password);
    Ev ev = events.record(ip, user, password, LOGIN_PATH, "POST", ua, "username=" + user, !ok);
    Set<String> hits = new HashSet<>(Arrays.asList(ev.rules().split(",")));

    String outcome;
    if (ok) outcome = "SUCCESS";
    else if (hits.contains("R8")) outcome = "HONEYTOKEN";
    else if (locked || hits.contains("R1")) outcome = "LOCKED";
    else outcome = "FAILED";
    if (outcome.equals("LOCKED")) lockedUntil.put(ip, now + rules.bruteWindowSec() * 1000L);
    db.update("INSERT INTO login_attempt(source_ip,username,outcome,user_agent,event_seq) VALUES(?,?,?,?,?)", ip, user, outcome, trim(ua, 512), ev.seq());

    switch (outcome) {
      case "SUCCESS" -> { session.setAttribute("portalUser", user); return redirect("/portal/home"); }
      case "HONEYTOKEN" -> { session.setAttribute("decoyUser", user); return redirect("/portal/admin"); }
      case "LOCKED" -> { return redirect("/portal.html?e=locked"); }
      default -> { return redirect("/portal.html?e=invalid"); }
    }
  }

  @PostMapping("/portal/logout")
  public ResponseEntity<Void> logout(HttpSession session) { session.invalidate(); return redirect("/portal.html?e=bye"); }

  /** The real employee home page. */
  @GetMapping(value = "/portal/home", produces = MediaType.TEXT_HTML_VALUE)
  public ResponseEntity<String> home(HttpSession session) {
    Object u = session.getAttribute("portalUser");
    if (u == null) return ResponseEntity.status(HttpStatus.FOUND).location(URI.create("/portal.html")).build();
    String user = u.toString();
    Map<String, Object> p = users.profile(user);
    List<Map<String, Object>> recent = db.queryForList(
        "SELECT attempt_time,source_ip,outcome FROM login_attempt WHERE username=? ORDER BY id DESC LIMIT 6", user);
    Long failed = db.queryForObject("SELECT COUNT(*) FROM login_attempt WHERE username=? AND outcome<>'SUCCESS' AND id > "
        + "COALESCE((SELECT MAX(id) FROM (SELECT id FROM login_attempt WHERE username=? AND outcome='SUCCESS' ORDER BY id DESC LIMIT 1 OFFSET 1) x),0)",
        Long.class, user, user);
    StringBuilder rows = new StringBuilder();
    for (var row : recent) {
      String o = String.valueOf(row.get("outcome"));
      rows.append("<tr><td>").append(esc(String.valueOf(row.get("attempt_time")))).append("</td><td>")
          .append(esc(String.valueOf(row.get("source_ip")))).append("</td><td><span class='pill ").append(o.equals("SUCCESS") ? "ok" : "bad")
          .append("'>").append(esc(o)).append("</span></td></tr>");
    }
    String warn = failed != null && failed > 0
        ? "<div class='notice bad'><b>" + failed + " failed sign-in attempt(s)</b> on your account since your last visit. If this wasn't you, contact IT security.</div>"
        : "<div class='notice ok'>No failed sign-in attempts on your account since your last visit.</div>";
    String body = "<header class='top'><div class='logo'>N</div><b>Northwind Employee Portal</b><form method='post' action='/portal/logout'><button>Sign out</button></form></header>"
        + "<main class='wrap'><h1>Welcome back, " + esc(String.valueOf(p.get("full_name"))) + "</h1><p class='muted'>" + esc(String.valueOf(p.get("department")))
        + " - signed in as <code>" + esc(user) + "</code></p>" + warn
        + "<div class='grid'><div class='card'><h3>Payslips</h3><p>November 2026 payslip is available.</p></div><div class='card'><h3>Leave balance</h3><p>14 days annual leave remaining.</p></div>"
        + "<div class='card'><h3>IT notices</h3><p>Passwords are stored with salted PBKDF2 - never share yours.</p></div></div>"
        + "<h2>Recent sign-in activity for your account</h2><table><tr><th>Time</th><th>Source IP</th><th>Result</th></tr>" + rows + "</table></main>";
    return html("Northwind - Home", body, LIGHT_CSS);
  }

  /** Fake admin console shown to anyone who logs in with a honeytoken credential. Looks real, holds nothing real. */
  @GetMapping(value = "/portal/admin", produces = MediaType.TEXT_HTML_VALUE)
  public ResponseEntity<String> decoyAdmin(HttpServletRequest r, HttpSession session) {
    Object u = session.getAttribute("decoyUser");
    events.record(clientIp.of(r), u == null ? null : u.toString(), null, "/portal/admin", "GET", r.getHeader("User-Agent"), r.getQueryString(), false);
    if (u == null) return ResponseEntity.status(HttpStatus.FOUND).location(URI.create("/portal.html")).build();
    String body = "<header class='top'><div class='logo'>N</div><b>Northwind Admin Console</b><span class='muted'>root access</span></header>"
        + "<main class='wrap'><h1>System administration</h1><p class='muted'>Signed in as <code>" + esc(u.toString()) + "</code></p>"
        + "<div class='grid'><div class='card'><h3>Database backups</h3><p><a href='/backup/users.sql'>users.sql</a> - 2.1 MB - nightly</p></div>"
        + "<div class='card'><h3>Payroll export</h3><p>payroll_2026_q4.xlsx (pending approval)</p></div><div class='card'><h3>VPN keys</h3><p>3 active keys - rotate in 12 days</p></div></div></main>";
    return html("Admin Console", body, LIGHT_CSS);
  }

  /** Decoy "leaked" database dump. Hashes are unsalted MD5 of the honeytoken passwords, so they are crackable on purpose. */
  @GetMapping(value = "/backup/users.sql", produces = MediaType.TEXT_PLAIN_VALUE)
  public String dump(HttpServletRequest r) {
    events.record(clientIp.of(r), null, null, "/backup/users.sql", "GET", r.getHeader("User-Agent"), r.getQueryString(), false);
    StringBuilder sb = new StringBuilder("-- MySQL dump 10.13  Distrib 5.7.42 (legacy-auth)\n-- Host: db-legacy-02    Database: corp_auth\n\n"
        + "CREATE TABLE `users` (`username` varchar(64), `password_md5` char(32), `role` varchar(16));\nINSERT INTO `users` VALUES\n");
    List<String> lines = new ArrayList<>();
    for (String t : rules.honeytokens()) {
      int i = t.indexOf(':');
      lines.add("('" + t.substring(0, i) + "','" + PortalUserService.md5(t.substring(i + 1)) + "','admin')");
    }
    lines.add("('svc_report','" + PortalUserService.md5("q7#Vb!x9-unguessable-" + rules.honeytokens().size()) + "','service')");
    sb.append(String.join(",\n", lines)).append(";\n");
    return sb.toString();
  }

  /** Decoy file download: path traversal bait. */
  @GetMapping("/portal/download")
  public ResponseEntity<String> download(HttpServletRequest r) {
    events.record(clientIp.of(r), null, null, "/portal/download", "GET", r.getHeader("User-Agent"), r.getQueryString(), false);
    return ResponseEntity.status(HttpStatus.NOT_FOUND).body("File not found");
  }

  /** Decoy employee directory search: SQL injection bait. */
  @GetMapping("/portal/search")
  public Map<String, Object> search(HttpServletRequest r) {
    events.record(clientIp.of(r), null, null, "/portal/search", "GET", r.getHeader("User-Agent"), r.getQueryString(), false);
    return Map.of("results", List.of());
  }

  /** Decoy feedback box: cross-site scripting (XSS) bait. Input is never reflected or stored. */
  @GetMapping("/portal/feedback")
  public Map<String, Object> feedback(HttpServletRequest r) {
    events.record(clientIp.of(r), null, null, "/portal/feedback", "GET", r.getHeader("User-Agent"), r.getQueryString(), false);
    return Map.of("status", "received");
  }

  /** Decoy "network diagnostic" tool: command-injection bait. Nothing is ever executed. */
  @GetMapping("/portal/ping")
  public Map<String, Object> ping(HttpServletRequest r) {
    events.record(clientIp.of(r), null, null, "/portal/ping", "GET", r.getHeader("User-Agent"), r.getQueryString(), false);
    return Map.of("reachable", false);
  }

  /** Decoy password-reset lookup: username-enumeration bait. Always gives the same answer. */
  @GetMapping("/portal/reset")
  public Map<String, Object> reset(HttpServletRequest r) {
    events.record(clientIp.of(r), null, null, "/portal/reset", "GET", r.getHeader("User-Agent"), r.getQueryString(), false);
    return Map.of("message", "If that account exists, a reset link has been sent.");
  }

  /** Cheap status endpoint, recorded so request floods are visible. */
  @GetMapping("/portal/status")
  public Map<String, String> status(HttpServletRequest r) {
    events.record(clientIp.of(r), null, null, "/portal/status", "GET", r.getHeader("User-Agent"), r.getQueryString(), false);
    return Map.of("status", "ok");
  }

  private static ResponseEntity<Void> redirect(String to) { return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(to)).build(); }
  private static String trim(String s, int n) { return s == null ? null : s.length() > n ? s.substring(0, n) : s; }
  static String esc(String s) {
    return s == null ? "" : s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
  }
  private static ResponseEntity<String> html(String title, String body, String css) {
    return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body("<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>"
        + esc(title) + "</title><style>" + css + "</style></head><body>" + body + "</body></html>");
  }
  private static final String LIGHT_CSS = "body{margin:0;font:15px/1.5 'Segoe UI',system-ui,sans-serif;background:#f4f6fa;color:#1b2533}"
      + ".top{display:flex;align-items:center;gap:12px;padding:14px 28px;background:#fff;border-bottom:1px solid #e2e7ef}.top form{margin-left:auto}"
      + ".top button{border:1px solid #c9d2df;background:#fff;border-radius:8px;padding:7px 14px;cursor:pointer}.top .muted{margin-left:auto}"
      + ".logo{width:32px;height:32px;border-radius:8px;background:#1f5eff;color:#fff;display:grid;place-items:center;font-weight:700}"
      + ".wrap{max-width:960px;margin:0 auto;padding:28px}.muted{color:#667487}h1{margin:0 0 4px}h2{margin-top:30px;font-size:17px}"
      + ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin-top:18px}.card{background:#fff;border:1px solid #e2e7ef;border-radius:12px;padding:16px}"
      + ".card h3{margin:0 0 6px;font-size:15px}.notice{margin-top:18px;padding:12px 16px;border-radius:10px}.notice.bad{background:#fff1f0;border:1px solid #ffc9c4;color:#9b1c13}"
      + ".notice.ok{background:#eefbf4;border:1px solid #bfe9d2;color:#14653d}table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e2e7ef;border-radius:12px;overflow:hidden}"
      + "th,td{text-align:left;padding:9px 14px;border-bottom:1px solid #eef1f6;font-size:14px}th{background:#f8fafc;color:#667487;font-weight:600}"
      + ".pill{padding:2px 9px;border-radius:99px;font-size:12px;font-weight:600}.pill.ok{background:#e3f7ec;color:#14653d}.pill.bad{background:#ffe7e5;color:#9b1c13}code{background:#eef1f6;padding:1px 6px;border-radius:5px}";
}
