// Careful version: only signed tokens are read, with a key from the environment.
package shop.auth;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import javax.crypto.SecretKey;

public class CarefulTokens {
  private final SecretKey key = Keys.hmacShaKeyFor(System.getenv("JWT_SECRET").getBytes());

  public Jws<Claims> read(String token) {
    return Jwts.parser().verifyWith(key).build().parseSignedClaims(token);
  }

  public String issue(String user) {
    return Jwts.builder().subject(user).signWith(key).compact();
  }
}
