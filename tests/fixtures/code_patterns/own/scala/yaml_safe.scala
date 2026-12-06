// Sample for own-scala-yaml: must not be caught. SafeConstructor builds only plain values.
package config

import org.yaml.snakeyaml.{LoaderOptions, Yaml}
import org.yaml.snakeyaml.constructor.SafeConstructor

object Settings {
  def read(text: String): AnyRef = {
    val yaml = new Yaml(new SafeConstructor(new LoaderOptions()))
    yaml.load[AnyRef](text)
  }
}
