// Sample for own-scala-random (scala.util.Random): must be caught on the marked lines. A
// guessable generator makes a session token and a reset code.
package auth

import scala.util.Random

object Tokens {
  def sessionToken(): String = Random.alphanumeric.take(32).mkString // expect: own-scala-random

  def resetCode(): String = {
    val resetCode = new Random().nextInt(1000000) // expect: own-scala-random
    f"$resetCode%06d"
  }
}
