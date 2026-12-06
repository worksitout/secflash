// Sample for own-scala-shell: must not be caught. The value as one argument with no shell, a
// fixed line, a number, and the shell's text written by the app.
package tools

import scala.sys.process._

object Backup {
  def zip(name: String): Int = Seq("zip", "-r", "backup.zip", name).!

  def status(): String = "git status --short".!!

  def wait(seconds: Int): Int = Seq("sh", "-c", s"sleep $seconds").!

  def count(): String = Seq("sh", "-c", "ls -la | wc -l").!!
}
