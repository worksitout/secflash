// Careful version: bcrypt for sign-in; MD5 only for a file's checksum.
package shop.auth;

import java.security.MessageDigest;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

public class CarefulSignIn {
  private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();

  public String protect(String secretText) {
    return encoder.encode(secretText);
  }

  public byte[] checksum(byte[] file) throws Exception {
    MessageDigest digest = MessageDigest.getInstance("MD5");
    return digest.digest(file);
  }
}
