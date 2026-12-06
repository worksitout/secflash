// Sample for own-scala-jackson: must not be caught. Typing limited to the app's own classes.
package services

import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.databind.jsontype.BasicPolymorphicTypeValidator

object Codec {
  private val allowed = BasicPolymorphicTypeValidator.builder().allowIfSubType("shop.model.").build()
  val mapper = new ObjectMapper()
  mapper.activateDefaultTyping(allowed)

  def read(json: String): AnyRef = mapper.readValue(json, classOf[AnyRef])
}
