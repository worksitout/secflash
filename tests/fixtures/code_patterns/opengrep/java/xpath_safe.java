// Sample for sf-java-xpath: must not be caught. A fixed query with the value given as an XPath
// variable, and a number.
package shop.web;

import java.io.IOException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.xml.namespace.QName;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathExpressionException;
import javax.xml.xpath.XPathFactory;
import org.w3c.dom.Document;

public class SafeCatalogServlet extends HttpServlet {
    private Document catalog;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        XPath xp = XPathFactory.newInstance().newXPath();
        String sku = request.getParameter("sku");
        xp.setXPathVariableResolver(name -> new QName("sku").equals(name) ? sku : null);
        int n = Integer.parseInt(request.getParameter("n"));
        try {
            String price = xp.evaluate("/catalog/item[@sku=$sku]/price", catalog);
            String nth = xp.evaluate("/catalog/item[" + n + "]/price", catalog);
            response.getWriter().write(price + nth);
        } catch (XPathExpressionException e) {
            throw new IOException(e);
        }
    }
}
