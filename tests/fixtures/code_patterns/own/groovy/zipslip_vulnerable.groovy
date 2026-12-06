// Sample for own-groovy-zipslip: must be caught on the marked line. Entries written under the
// name the archive gives them.
import java.util.zip.ZipFile

class ArchiveService {
    def unpack(File archive, File folder) {
        def zip = new ZipFile(archive)
        zip.entries().each { entry ->
            def target = new File(folder, entry.getName()) // expect: own-groovy-zipslip
            target.bytes = zip.getInputStream(entry).bytes
        }
    }
}
