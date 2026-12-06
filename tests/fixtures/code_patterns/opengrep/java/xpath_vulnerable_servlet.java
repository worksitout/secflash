// Sample for sf-java-xpath: request data reaches the text of an XPath query. The marked line must
// be caught.
package shop.web;

import java.io.IOException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathExpressionException;
import javax.xml.xpath.XPathFactory;
import org.w3c.dom.Document;

public class CatalogServlet extends HttpServlet {
    private Document catalog;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        XPath xp = XPathFactory.newInstance().newXPath();
        String sku = request.getParameter("sku");
        try {
            String price = xp.evaluate("/catalog/item[@sku='" + sku + "']/price", catalog); // expect: sf-java-xpath
            response.getWriter().write(price.isEmpty() ? "none" : "found");
        } catch (XPathExpressionException e) {
            throw new IOException(e);
        }
    }
}
