// Sample for own-scala-xxe with scala-xml 2.x (build.sbt beside it): must not be caught.
package feeds

import scala.xml.XML

object Feeds {
  def titles(body: String): Seq[String] = {
    val doc = XML.loadString(body)
    (doc \\ "title").map(_.text)
  }
}
