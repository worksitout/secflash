// Sample for own-scala-zipslip: must be caught on the marked lines. Entries written under the
// name the archive gives them ("../../x" included).
package bundles

import java.io.{File, FileOutputStream}
import java.nio.file.{Files, Path}
import java.util.zip.ZipInputStream

object Unpack {
  def toPath(in: ZipInputStream, dest: Path): Unit = {
    var entry = in.getNextEntry
    while (entry != null) {
      val target = dest.resolve(entry.getName) // expect: own-scala-zipslip
      Files.copy(in, target)
      entry = in.getNextEntry
    }
  }

  def toFolder(in: ZipInputStream, folder: File): Unit = {
    val entry = in.getNextEntry
    val name = entry.getName
    val out = new FileOutputStream(new File(folder, name)) // expect: own-scala-zipslip
    out.close()
  }
}
