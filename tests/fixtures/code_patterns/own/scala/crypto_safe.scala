// Sample for own-scala-pwhash: must not be caught. MD5 of a file's bytes for a cache key, and
// SHA-256 for a password.
package auth

import java.security.MessageDigest

object Hashes {
  def etag(bytes: Array[Byte]): Array[Byte] = MessageDigest.getInstance("MD5").digest(bytes)

  def hash(password: String): Array[Byte] =
    MessageDigest.getInstance("SHA-256").digest(password.getBytes("UTF-8"))
}
