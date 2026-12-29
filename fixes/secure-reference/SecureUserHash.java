package org.owasp.webgoat.secure;

import java.security.SecureRandom;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Еталон безпечного хешування (усуває F5).
 *
 * <p>Відмінності від вразливого {@code DisplayUser#genUserHash}:
 * <ul>
 *   <li>випадкова сіль на кожного користувача (через {@link SecureRandom}/вбудовану у KDF);
 *   <li>повільна адаптивна KDF (Argon2id) замість одноразового SHA-256;
 *   <li>результат недетермінований: два хеші одного пароля РІЗНІ (перевірка через matches).
 * </ul>
 */
public class SecureUserHash {

  private final PasswordEncoder encoder = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();

  /** Створити похідну пароля з унікальною випадковою сіллю. */
  public String hash(String password) {
    return encoder.encode(password); // сіль генерується і вбудовується в результат
  }

  /** Перевірити пароль проти збереженої похідної (стала за часом усередині encoder). */
  public boolean verify(String password, String stored) {
    return encoder.matches(password, stored);
  }
}
