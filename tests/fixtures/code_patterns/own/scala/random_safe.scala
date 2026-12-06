// Sample for own-scala-random: must not be caught. SecureRandom for a token, and Random for a
// game's dice and a shuffled list.
package auth

import java.security.SecureRandom

import scala.util.Random

object Tokens {
  private val secure = new SecureRandom()

  def sessionToken(): String = {
    val bytes = new Array[Byte](32)
    secure.nextBytes(bytes)
    bytes.map("%02x".format(_)).mkString
  }

  def dice(): Int = Random.nextInt(6) + 1

  def shuffled(cards: List[String]): List[String] = Random.shuffle(cards)
}
