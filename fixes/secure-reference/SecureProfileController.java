package org.owasp.webgoat.secure;

import java.security.Principal;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

/**
 * Еталонний ЗАХИЩЕНИЙ контролер профілю — усуває F1 (перегляд) і F2 (редагування + ескалація).
 *
 * <p>Відмінності від вразливого {@code IDORViewOtherProfile}/{@code IDOREditOtherProfile}:
 * <ul>
 *   <li>ідентифікатор власника береться з {@link Principal}, а не з {@code @PathVariable};
 *   <li>доступ до чужого {@code userId} дозволено лише ролі ADMIN (горизонтальний контроль);
 *   <li>поле {@code role} НЕ приймається від клієнта (захист від mass assignment);
 *   <li>зміна ролі — окремий ендпоінт з {@code @PreAuthorize("hasRole('ADMIN')")}.
 * </ul>
 */
@RestController
@RequestMapping("/IDOR")
public class SecureProfileController {

  private final ProfileService profiles; // доступ до сховища профілів

  public SecureProfileController(ProfileService profiles) {
    this.profiles = profiles;
  }

  // ── F1: перегляд ──
  @GetMapping(path = "/profile/{userId}", produces = "application/json")
  public ResponseEntity<ProfileView> view(
      @PathVariable String userId, Principal principal, @AuthUser boolean isAdmin) {
    String ownerId = profiles.idOf(principal.getName());
    // горизонтальна перевірка: лише власник або адміністратор
    if (!userId.equals(ownerId) && !isAdmin) {
      return ResponseEntity.status(HttpStatus.FORBIDDEN).build(); // 403
    }
    return ResponseEntity.ok(profiles.view(userId));
  }

  // ── F2: редагування (без прийняття role від клієнта) ──
  @PutMapping(path = "/profile/{userId}", consumes = "application/json")
  public ResponseEntity<ProfileView> edit(
      @PathVariable String userId,
      @RequestBody ProfileUpdate update, // DTO БЕЗ поля role
      Principal principal,
      @AuthUser boolean isAdmin) {
    String ownerId = profiles.idOf(principal.getName());
    if (!userId.equals(ownerId) && !isAdmin) {
      return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
    }
    // оновлюються лише дозволені поля (color); role ігнорується
    profiles.updateColor(userId, update.color());
    return ResponseEntity.ok(profiles.view(userId));
  }

  // ── Зміна ролі — лише адміністратор, окремий маршрут ──
  @PreAuthorize("hasRole('ADMIN')")
  @PostMapping("/profile/{userId}/role")
  public ResponseEntity<Void> changeRole(@PathVariable String userId, @RequestParam int role) {
    profiles.updateRole(userId, role);
    return ResponseEntity.noContent().build();
  }

  // DTO без поля role — модель не дозволяє клієнту задати привілеї
  public record ProfileUpdate(String color) {}
}
