// Sample for the own-java-jwt rules: jjwt's parse() also takes a token with no signature,
// and a short secret written in the code can be guessed.
package shop.auth;

import io.jsonwebtoken.Jwt;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;

public class Tokens {
  private static final String SECRET = "shop-secret";

  public Jwt read(String token, byte[] key) {
    return Jwts.parser().setSigningKey(key).parse(token); // expect: own-java-jwt-noverify
  }

  public String issue(String user) {
    return Jwts.builder()
        .setSubject(user)
        .signWith(SignatureAlgorithm.HS256, SECRET) // expect: own-java-jwt-secret
        .compact();
  }
}
