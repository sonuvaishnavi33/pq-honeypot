package pqh.honeypot;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.annotation.Profile;
import org.springframework.context.event.EventListener;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * Real employee accounts of the demo portal. Passwords are stored as salted PBKDF2-HMAC-SHA256
 * (120,000 iterations), so a stolen copy of this table cannot be cracked with rainbow tables.
 */
@Service @Profile("honeypot")
public class PortalUserService {
  public static final int ITERATIONS = 120_000;
  /** Demo accounts: username, full name, department, password. Documented in DEMO-GUIDE.md. */
  static final List<String[]> DEMO_USERS = List.of(
      new String[]{"alice", "Alice Fernandes", "Finance", "Sunrise#2026"},
      new String[]{"bob", "Bob Mensah", "Engineering", "Blue-Falcon-77"},
      new String[]{"priya", "Priya Nair", "Human Resources", "Lotus!Garden8"});
  private static final SecureRandom RNG = new SecureRandom();
  private final JdbcTemplate db;
  private final String dummyHash = hash("not-a-real-password");
  public PortalUserService(JdbcTemplate db) { this.db = db; }

  @EventListener(ApplicationReadyEvent.class)
  public void seed() {
    for (String[] u : DEMO_USERS) {
      db.update("INSERT IGNORE INTO portal_user(username,full_name,department,password_hash) VALUES(?,?,?,?)", u[0], u[1], u[2], hash(u[3]));
    }
  }

  /** Checks a password. Unknown users still cost one hash, so timing does not reveal which usernames exist. */
  public boolean verify(String username, String password) {
    List<String> rows = db.queryForList("SELECT password_hash FROM portal_user WHERE username=?", String.class, username);
    String stored = rows.isEmpty() ? dummyHash : rows.get(0);
    boolean ok = matches(password, stored);
    return ok && !rows.isEmpty();
  }

  public Map<String, Object> profile(String username) {
    return db.queryForMap("SELECT username,full_name,department FROM portal_user WHERE username=?", username);
  }

  public static String hash(String password) {
    byte[] salt = new byte[16]; RNG.nextBytes(salt);
    return "pbkdf2$" + ITERATIONS + "$" + b64(salt) + "$" + b64(pbkdf2(password, salt, ITERATIONS));
  }
  public static boolean matches(String password, String stored) {
    String[] p = stored.split("\\$");
    if (p.length != 4 || !p[0].equals("pbkdf2")) return false;
    byte[] salt = Base64.getDecoder().decode(p[2]);
    byte[] expect = Base64.getDecoder().decode(p[3]);
    return MessageDigest.isEqual(expect, pbkdf2(password == null ? "" : password, salt, Integer.parseInt(p[1])));
  }
  private static byte[] pbkdf2(String password, byte[] salt, int iterations) {
    try {
      var spec = new PBEKeySpec(password.toCharArray(), salt, iterations, 256);
      return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
    } catch (Exception e) { throw new IllegalStateException(e); }
  }
  private static String b64(byte[] b) { return Base64.getEncoder().encodeToString(b); }

  /** Unsalted MD5, used only to build the fake leaked dump that attackers can "crack". */
  public static String md5(String s) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("MD5").digest(s.getBytes(StandardCharsets.UTF_8)));
    } catch (Exception e) { throw new IllegalStateException(e); }
  }
}
