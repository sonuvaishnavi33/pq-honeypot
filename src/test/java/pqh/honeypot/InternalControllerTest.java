package pqh.honeypot;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.HashSet;
import org.mockito.ArgumentCaptor;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import pqh.crypto.Ev;

class InternalControllerTest {
  @Test
  void stuffingSimulationCreatesTenDistinctFailedUsersFromOneIp() {
    EventService events = mock(EventService.class);
    String result = controller(events, true).simulate("stuffing");
    ArgumentCaptor<String> ips = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<String> users = ArgumentCaptor.forClass(String.class);

    verify(events, times(10)).record(ips.capture(), users.capture(), isNull(),
        eq("/login"), eq("POST"), eq("Mozilla/5.0"), isNull(), eq(true));
    assertEquals("simulated stuffing from " + ips.getValue(), result);
    assertEquals(1, new HashSet<>(ips.getAllValues()).size());
    assertEquals(10, new HashSet<>(users.getAllValues()).size());
  }

  @Test
  void rateSimulationCreatesThirtyOneRequestsFromOneIp() {
    EventService events = mock(EventService.class);
    String result = controller(events, true).simulate("rate");
    ArgumentCaptor<String> ips = ArgumentCaptor.forClass(String.class);

    verify(events, times(31)).record(ips.capture(), isNull(), isNull(),
        eq("/health"), eq("GET"), eq("Mozilla/5.0"), isNull(), eq(false));
    assertEquals("simulated rate from " + ips.getValue(), result);
    assertEquals(1, new HashSet<>(ips.getAllValues()).size());
  }

  @Test
  void customSimulationRecordsValidatedInputAsOneEvent() {
    EventService events = mock(EventService.class);
    Ev expected = new Ev(12, "2026-11-17T00:00:00Z", "203.0.113.42", null,
        "/login", "POST", "dashboard-simulator/1.0", 30, "MEDIUM", "R4");
    when(events.record("203.0.113.42", null, null, "/login", "POST",
        "dashboard-simulator/1.0", "probe=sample", true)).thenReturn(expected);
    InternalController controller = controller(events, true);

    Ev result = controller.simulateCustom(new InternalController.CustomSimulationRequest(
        "203.0.113.42", " ", "/login", "post", "dashboard-simulator/1.0", "probe=sample", true));

    assertEquals(expected, result);
    verify(events).record("203.0.113.42", null, null, "/login", "POST",
        "dashboard-simulator/1.0", "probe=sample", true);
  }

  @Test
  void customSimulationRejectsInvalidEndpointAndNonDemoMode() {
    EventService events = mock(EventService.class);
    InternalController demoController = controller(events, true);
    ResponseStatusException invalidEndpoint = assertThrows(ResponseStatusException.class, () ->
        demoController.simulateCustom(new InternalController.CustomSimulationRequest(
            "203.0.113.42", null, "https://example.test", "GET", null, null, false)));
    assertEquals(HttpStatus.BAD_REQUEST, invalidEndpoint.getStatusCode());

    ResponseStatusException invalidIp = assertThrows(ResponseStatusException.class, () ->
        demoController.simulateCustom(new InternalController.CustomSimulationRequest(
            "999.1.1.1", null, "/login", "GET", null, null, false)));
    assertEquals(HttpStatus.BAD_REQUEST, invalidIp.getStatusCode());

    ResponseStatusException disabledDemo = assertThrows(ResponseStatusException.class, () ->
        controller(events, false).simulateCustom(new InternalController.CustomSimulationRequest(
            "203.0.113.42", null, "/login", "GET", null, null, false)));
    assertEquals(HttpStatus.FORBIDDEN, disabledDemo.getStatusCode());
    verifyNoInteractions(events);
  }

  private InternalController controller(EventService events, boolean demo) {
    return new InternalController(events, mock(ForwardService.class), mock(SelfTestService.class), demo);
  }
}
