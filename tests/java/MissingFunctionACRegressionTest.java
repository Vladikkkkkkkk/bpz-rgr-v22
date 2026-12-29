package org.owasp.webgoat.secure;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.test.context.support.WithMockUser;

/**
 * Регресійні тести для F3/F4 — контроль доступу рівня функції на /access-control/**.
 *
 * <p>Виконуються проти захищеної конфігурації {@link SecurityConfig} (повний контекст із
 * увімкненою Spring Security). USER отримує 403, ADMIN — 200/204.
 */
@DisplayName("F3/F4 — Missing Function-Level Access Control")
class MissingFunctionACRegressionTest extends AbstractSecurityIT {

  @Test
  @WithMockUser(username = "tom", roles = "USER")
  @DisplayName("F3: USER на access-control/users → 403")
  void userForbiddenOnUsers() throws Exception {
    mockMvc
        .perform(get("/access-control/users").contentType("application/json"))
        .andExpect(status().isForbidden());
  }

  @Test
  @WithMockUser(username = "admin", roles = "ADMIN")
  @DisplayName("F3: ADMIN на access-control/users → 200")
  void adminAllowedOnUsers() throws Exception {
    mockMvc
        .perform(get("/access-control/users").contentType("application/json"))
        .andExpect(status().isOk());
  }

  @Test
  @WithMockUser(username = "tom", roles = "USER")
  @DisplayName("F3: USER створює користувача (POST) → 403")
  void userForbiddenToCreate() throws Exception {
    mockMvc
        .perform(
            post("/access-control/users")
                .contentType("application/json")
                .content("{\"username\":\"mallory\",\"admin\":true}"))
        .andExpect(status().isForbidden());
  }

  @Test
  @WithMockUser(username = "tom", roles = "USER")
  @DisplayName("F4: USER на приховану адмін-функцію → 403")
  void userForbiddenOnHiddenMenu() throws Exception {
    mockMvc
        .perform(
            post("/access-control/hidden-menu")
                .param("hiddenMenu1", "Users")
                .param("hiddenMenu2", "Config"))
        .andExpect(status().isForbidden());
  }
}
