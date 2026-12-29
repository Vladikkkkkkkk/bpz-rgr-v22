package org.owasp.webgoat.secure;

import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/**
 * Базовий клас інтеграційних тестів безпеки: піднімає контекст застосунку з увімкненою
 * Spring Security (SecurityConfig) і налаштовує MockMvc із підтримкою springSecurity().
 */
@SpringBootTest
@AutoConfigureMockMvc
abstract class AbstractSecurityIT {

  @Autowired protected WebApplicationContext context;
  protected MockMvc mockMvc;

  @BeforeEach
  void initMockMvc() {
    this.mockMvc =
        MockMvcBuilders.webAppContextSetup(context)
            .apply(SecurityMockMvcConfigurers.springSecurity())
            .build();
  }
}
