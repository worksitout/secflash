// Sample for own-groovy-yaml with SnakeYAML 2 (build.gradle beside it): must not be caught.
import org.yaml.snakeyaml.Yaml

class AxisLoader {
    def load(String text) {
        new Yaml().load(text)
    }
}
