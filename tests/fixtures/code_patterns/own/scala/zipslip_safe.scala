// Sample for own-scala-zipslip: must not be caught. The resolved path is checked to stay inside
// the target folder before anything is written.
package bundles

import java.nio.file.{Files, Path}
import java.util.zip.ZipInputStream

object SafeUnpack {
  def toPath(in: ZipInputStream, dest: Path): Unit = {
    var entry = in.getNextEntry
    while (entry != null) {
      val target = dest.resolve(entry.getName).normalize()
      if (!target.startsWith(dest)) throw new SecurityException("entry outside the folder")
      Files.copy(in, target)
      entry = in.getNextEntry
    }
  }

  // Only the last part of the entry's name is kept; a folder's own files are copied by name.
  def flat(in: ZipInputStream, dest: java.io.File): Unit = {
    val entry = in.getNextEntry
    val name = dest.toPath.resolve(entry.getName).getFileName.toString
    Files.copy(in, new java.io.File(dest, name).toPath)
  }

  def copyTree(source: java.io.File, dest: java.io.File): Unit =
    source.listFiles().foreach(f => copyTree(f, new java.io.File(dest, f.getName)))
}
