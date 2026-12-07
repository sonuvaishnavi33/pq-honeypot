package pqh.honeypot;
import jakarta.servlet.http.HttpServletRequest;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * Resolves the source IP of a request. In demo mode only, a request that comes from this
 * machine (loopback) may name a simulated attacker IP in X-Demo-Attacker-IP, so the built-in
 * attack simulator can play several distinct attackers. Remote clients can never set it.
 */
@Component @Profile("honeypot")
public class ClientIp {
  public static final String HEADER = "X-Demo-Attacker-IP";
  private static final Pattern IPV4 = Pattern.compile("^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$");
  private final boolean demo;
  public ClientIp(@Value("${app.demo-mode}") boolean demo) { this.demo = demo; }

  public String of(HttpServletRequest r) {
    String remote = r.getRemoteAddr();
    String sim = r.getHeader(HEADER);
    if (demo && sim != null && isLoopback(remote) && IPV4.matcher(sim).matches()) return sim;
    return remote;
  }
  static boolean isLoopback(String ip) {
    return ip != null && (ip.startsWith("127.") || ip.equals("0:0:0:0:0:0:0:1") || ip.equals("::1"));
  }
}
