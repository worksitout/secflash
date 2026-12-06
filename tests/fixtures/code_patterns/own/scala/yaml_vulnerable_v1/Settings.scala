// Sample for own-scala-yaml: must be caught on the marked line. SnakeYAML's full constructor
// reading a document a client sent.
package config

import org.yaml.snakeyaml.Yaml

object Settings {
  def read(text: String): AnyRef = {
    val yaml = new Yaml() // expect: own-scala-yaml
    yaml.load[AnyRef](text)
  }
}
