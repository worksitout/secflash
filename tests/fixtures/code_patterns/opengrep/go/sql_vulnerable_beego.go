// Sample for sf-go-sql: a beego controller that reads a value with its own GetString and puts
// it into SQL text.
package samples

import (
	"database/sql"
	"fmt"

	beego "github.com/beego/beego/v2/server/web"
)

var bdb *sql.DB

type OrderController struct {
	beego.Controller
}

func (c *OrderController) Get() {
	status := c.GetString("status")
	query := fmt.Sprintf("SELECT * FROM orders WHERE status = \"%s\"", status)
	rows, _ := bdb.Query(query) // expect: sf-go-sql
	defer rows.Close()
	c.ServeJSON()
}
