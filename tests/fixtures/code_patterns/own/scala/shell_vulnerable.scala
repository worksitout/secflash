// Sample for own-scala-shell (scala.sys.process, java.lang.Runtime): must be caught on the
// marked lines. A command line built from a value.
package tools

import scala.sys.process._

object Backup {
  def zip(name: String): Int = Seq("sh", "-c", s"zip -r backup.zip $name").! // expect: own-scala-shell

  def lookup(domain: String): String = s"nslookup $domain".!! // expect: own-scala-shell

  def convert(file: String): Int = ("magick " + file + " out.png").! // expect: own-scala-shell

  def legacy(name: String): Process = Runtime.getRuntime.exec("tar -czf backup.tgz " + name) // expect: own-scala-shell
}
