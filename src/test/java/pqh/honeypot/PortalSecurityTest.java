package pqh.honeypot;
import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

class PortalSecurityTest {
  @Test void pbkdf2HashesAreSaltedAndVerify() {
    String a = PortalUserService.hash("Sunrise#2026"), b = PortalUserService.hash("Sunrise#2026");
    assertNotEquals(a, b, "same password must produce different salted hashes");
    assertTrue(a.startsWith("pbkdf2$" + PortalUserService.ITERATIONS + "$"));
    assertTrue(PortalUserService.matches("Sunrise#2026", a));
    assertFalse(PortalUserService.matches("Sunrise#2025", a));
    assertFalse(PortalUserService.matches("x", "garbage"));
  }

  @Test void md5MatchesKnownVector() {
    assertEquals("5f4dcc3b5aa765d61d8327deb882cf99", PortalUserService.md5("password"));
  }

  @Test void rainbowWordlistCracksTheHoneytokens() {
    assertTrue(AttackSimulator.COMMON_PASSWORDS.contains("Passw0rd!"));
    assertTrue(AttackSimulator.COMMON_PASSWORDS.contains("toor"));
  }

  @Test void demoAttackerIpOnlyHonouredFromLoopbackInDemoMode() {
    var local = new MockHttpServletRequest(); local.setRemoteAddr("127.0.0.1"); local.addHeader(ClientIp.HEADER, "203.0.113.9");
    assertEquals("203.0.113.9", new ClientIp(true).of(local));
    assertEquals("127.0.0.1", new ClientIp(false).of(local));

    var remote = new MockHttpServletRequest(); remote.setRemoteAddr("192.168.1.50"); remote.addHeader(ClientIp.HEADER, "203.0.113.9");
    assertEquals("192.168.1.50", new ClientIp(true).of(remote));

    var bogus = new MockHttpServletRequest(); bogus.setRemoteAddr("127.0.0.1"); bogus.addHeader(ClientIp.HEADER, "evil.example.com");
    assertEquals("127.0.0.1", new ClientIp(true).of(bogus));
  }

  @Test void htmlEscaping() {
    assertEquals("&lt;script&gt;x&#39;&quot;", PortalController.esc("<script>x'\""));
  }
}
