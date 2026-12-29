package org.owasp.webgoat.secure;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.HashSet;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** Регресійні тести для F5 (хешування) та F6 (ідентифікатор сесії). */
class SecureHashAndSessionRegressionTest {

  // ── F5 ──
  @Test
  @DisplayName("F5: два хеші одного пароля РІЗНІ (випадкова сіль)")
  void hashIsNonDeterministic() {
    var h = new SecureUserHash();
    String a = h.hash("password1");
    String b = h.hash("password1");
    assertThat(a).isNotEqualTo(b); // на вразливому SHA-256 зі статичною сіллю були б рівні
    assertThat(h.verify("password1", a)).isTrue();
    assertThat(h.verify("wrong", a)).isFalse();
  }

  // ── F6 ──
  @Test
  @DisplayName("F6: згенеровані ідентифікатори унікальні та достатньої довжини")
  void sessionIdsAreUnpredictable() {
    Set<String> ids = new HashSet<>();
    for (int i = 0; i < 10_000; i++) {
      ids.add(SecureSessionIdGenerator.newSessionId());
    }
    assertThat(ids).hasSize(10_000); // жодних колізій → висока ентропія
    assertThat(ids.iterator().next().length()).isGreaterThanOrEqualTo(22); // ~128 біт base64url
  }
}
