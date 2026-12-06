// Sample for own-scala-pwhash (java.security.MessageDigest): must be caught on the marked
// line. A password kept as its MD5 hash.
package auth

import java.security.MessageDigest

object Passwords {
  def hash(password: String): Array[Byte] =
    MessageDigest.getInstance("MD5").digest(password.getBytes("UTF-8")) // expect: own-scala-pwhash

  // The password is named only on the line after the digest is made.
  def store(form: Signup): String = {
    val md5 = MessageDigest.getInstance("MD5") // expect: own-scala-pwhash
    md5.digest(form.password.getBytes).map("%02x".format(_)).mkString
  }
}
