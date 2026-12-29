package org.owasp.webgoat.secure;

import java.security.SecureRandom;
import java.util.Base64;

/**
 * Еталон генерації ідентифікатора сесії (усуває F6).
 *
 * <p>128 біт ентропії з CSPRNG {@link SecureRandom}; значення непередбачуване, тож
 * екстраполяція сусідніх сеансів неможлива (на відміну від передбачуваної схеми уроку
 * HijackSession). У бойовій системі перевагу слід віддати ідентифікатору сесії контейнера
 * ({@code HttpSession}) з ротацією після входу.
 */
public final class SecureSessionIdGenerator {

  private static final SecureRandom RNG = new SecureRandom();
  private static final int ENTROPY_BYTES = 16; // 128 біт

  private SecureSessionIdGenerator() {}

  public static String newSessionId() {
    byte[] buf = new byte[ENTROPY_BYTES];
    RNG.nextBytes(buf);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(buf);
  }
}
