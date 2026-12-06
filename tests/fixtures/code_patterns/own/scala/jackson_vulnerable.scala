// Sample for own-scala-jackson: must be caught on the marked lines. Jackson told to build
// whatever class the JSON names.
package services

import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.databind.jsontype.impl.LaissezFaireSubTypeValidator

object Codec {
  val legacy = new ObjectMapper()
  legacy.enableDefaultTyping // expect: own-scala-jackson

  val open = new ObjectMapper()
  open.activateDefaultTyping(LaissezFaireSubTypeValidator.instance) // expect: own-scala-jackson

  def read(json: String): AnyRef = legacy.readValue(json, classOf[AnyRef])
}
