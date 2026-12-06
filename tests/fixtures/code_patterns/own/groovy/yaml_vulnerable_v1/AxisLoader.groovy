// Sample for own-groovy-yaml: must be caught on the marked line. A repository's YAML read with
// SnakeYAML's full constructor.
import org.yaml.snakeyaml.Yaml

class AxisLoader {
    def load(String text) {
        Yaml yaml = new Yaml() // expect: own-groovy-yaml
        yaml.load(text)
    }
}
