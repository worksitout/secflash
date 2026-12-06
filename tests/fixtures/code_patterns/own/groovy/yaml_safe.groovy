// Sample for own-groovy-yaml: must not be caught. SafeConstructor builds only plain values.
import org.yaml.snakeyaml.LoaderOptions
import org.yaml.snakeyaml.Yaml
import org.yaml.snakeyaml.constructor.SafeConstructor

class SafeAxisLoader {
    def load(String text) {
        new Yaml(new SafeConstructor(new LoaderOptions())).load(text)
    }
}
