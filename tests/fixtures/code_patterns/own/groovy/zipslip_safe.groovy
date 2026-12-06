// Sample for own-groovy-zipslip: must not be caught. The canonical path is checked to stay inside
// the folder first.
import java.util.zip.ZipFile

class SafeArchiveService {
    def unpack(File archive, File folder) {
        def zip = new ZipFile(archive)
        zip.entries().each { entry ->
            def target = new File(folder, entry.getName())
            if (!target.canonicalPath.startsWith(folder.canonicalPath + File.separator)) {
                throw new SecurityException("entry outside the folder")
            }
            target.bytes = zip.getInputStream(entry).bytes
        }
    }
}
