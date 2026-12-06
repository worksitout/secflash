// Sample for own-java-pwhash: a password hashed with MD5 or SHA-1.
package shop.auth;

import java.security.MessageDigest;
import org.apache.commons.codec.digest.DigestUtils;

public class Passwords {
  public byte[] hash(String password) throws Exception {
    MessageDigest digest = MessageDigest.getInstance("MD5"); // expect: own-java-pwhash
    return digest.digest(password.getBytes());
  }

  public String legacy(String passwd) {
    return DigestUtils.sha1Hex(passwd); // expect: own-java-pwhash
  }
}
