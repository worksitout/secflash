// Sample for own-scala-xxe with scala-xml 1.x (build.sbt beside it): must be caught on the
// marked line. XML a client posted, read with XML.loadString.
package feeds

import scala.xml.XML

object Feeds {
  def titles(body: String): Seq[String] = {
    val doc = XML.loadString(body) // expect: own-scala-xxe
    (doc \\ "title").map(_.text)
  }

  val defaults = XML.loadString("<feeds><feed>news</feed></feeds>")
}
