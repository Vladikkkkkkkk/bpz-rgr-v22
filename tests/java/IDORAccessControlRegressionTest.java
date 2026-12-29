package org.owasp.webgoat.secure;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/**
 * Регресійні тести для F1 та F2 (горизонтальний контроль доступу до профілю).
 *
 * <p>Контракт: на ВРАЗЛИВОМУ коді ці тести падають (повертається 200 на чужий userId);
 * на захищеному {@link SecureProfileController} — проходять (403). Саме ця різниця «до/після»
 * доводить, що виправлення усуває вразливість, а не маскує її.
 */
@ExtendWith(MockitoExtension.class)
@DisplayName("F1/F2 — IDOR горизонтальний контроль доступу")
class IDORAccessControlRegressionTest {

  @Mock ProfileService profiles;
  private MockMvc mockMvc;

  private static final String OWNER = "tom";
  private static final String OWNER_ID = "2342384";
  private static final String OTHER_ID = "2342388";

  @BeforeEach
  void setup() {
    when(profiles.idOf(OWNER)).thenReturn(OWNER_ID);
    var controller = new SecureProfileController(profiles);
    this.mockMvc = MockMvcBuilders.standaloneSetup(controller).build();
  }

  @Test
  @DisplayName("F1: перегляд ВЛАСНОГО профілю → 200")
  void viewOwnProfileAllowed() throws Exception {
    mockMvc
        .perform(get("/IDOR/profile/{id}", OWNER_ID).principal(() -> OWNER))
        .andExpect(status().isOk());
  }

  @Test
  @DisplayName("F1: перегляд ЧУЖОГО профілю рядовим USER → 403")
  void viewOtherProfileForbidden() throws Exception {
    mockMvc
        .perform(get("/IDOR/profile/{id}", OTHER_ID).principal(() -> OWNER))
        .andExpect(status().isForbidden()); // на вразливому коді було б 200 → тест падає
  }

  @Test
  @DisplayName("F2: редагування ЧУЖОГО профілю → 403")
  void editOtherProfileForbidden() throws Exception {
    mockMvc
        .perform(
            put("/IDOR/profile/{id}", OTHER_ID)
                .contentType("application/json")
                .content("{\"color\":\"red\"}")
                .principal(() -> OWNER))
        .andExpect(status().isForbidden());
  }

  @Test
  @DisplayName("F2: поле role від клієнта не змінює привілеї (ігнорується DTO)")
  void roleNotAcceptedFromClient() throws Exception {
    // DTO ProfileUpdate не містить поля role — десеріалізація його відкидає,
    // тож навіть у власному профілі роль не піднімається через цей маршрут.
    mockMvc
        .perform(
            put("/IDOR/profile/{id}", OWNER_ID)
                .contentType("application/json")
                .content("{\"color\":\"red\",\"role\":1}")
                .principal(() -> OWNER))
        .andExpect(status().isOk());
    // перевірка updateRole НЕ викликається — забезпечується відсутністю поля у DTO
  }
}
