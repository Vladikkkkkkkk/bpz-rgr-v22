package org.owasp.webgoat.secure;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Еталонна централізована політика авторизації (усуває F1–F4).
 *
 * <p>Ключові принципи: безпечна відмова (deny-by-default), контроль доступу рівня функції
 * для адміністративних маршрутів, увімкнена method-level security для {@code @PreAuthorize}.
 */
@Configuration
@EnableMethodSecurity // вмикає @PreAuthorize на контролерах (F3/F4)
public class SecurityConfig {

  @Bean
  public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(
            auth ->
                auth
                    // F3/F4: адмін-функції лише для ADMIN (вертикальний контроль)
                    .requestMatchers("/access-control/**")
                    .hasRole("ADMIN")
                    // профіль доступний автентифікованим; горизонтальну перевірку
                    // робить сам контролер (SecureProfileController)
                    .requestMatchers("/IDOR/**")
                    .authenticated()
                    // безпечна відмова для решти
                    .anyRequest()
                    .authenticated())
        .sessionManagement(
            sm ->
                sm.sessionFixation()
                    .changeSessionId() // F6: ротація id після входу
                    .maximumSessions(1))
        .csrf(csrf -> csrf.ignoringRequestMatchers("/WebGoat/IDOR/**")); // приклад

    return http.build();
  }

  /** F5: повільний адаптивний хеш із випадковою сіллю. */
  @Bean
  public PasswordEncoder passwordEncoder() {
    // Argon2id з параметрами за NIST SP 800-63B
    return Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();
  }
}
