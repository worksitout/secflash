// Sample for sf-go-xss: Echo's c.HTML and a beego controller's typed response with request
// data in the page.
package samples

import (
	"github.com/labstack/echo/v4"

	beego "github.com/beego/beego/v2/server/web"
)

func SearchPage(c echo.Context) error {
	q := c.QueryParam("q")
	return c.HTML(200, "<p>No results for "+q+"</p>") // expect: sf-go-xss
}

type GreetController struct {
	beego.Controller
}

func (c *GreetController) Get() {
	who := c.GetString("who", "world")
	c.Ctx.ResponseWriter.Header().Set("Content-Type", "text/html")
	c.Ctx.ResponseWriter.Write([]byte("<b>Hi " + who + "</b>")) // expect: sf-go-xss
}
