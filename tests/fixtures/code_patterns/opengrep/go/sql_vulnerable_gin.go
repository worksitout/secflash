// Sample for sf-go-sql: gin handlers with gorm and sqlx, where request data becomes part of a
// condition, an ORDER BY or the query text.
package samples

import (
	"fmt"

	"github.com/gin-gonic/gin"
	"github.com/jmoiron/sqlx"
	"gorm.io/gorm"
)

var gdb *gorm.DB
var xdb *sqlx.DB

type User struct {
	ID   int
	Name string
	Role string
}

func UsersByRole(c *gin.Context) {
	role := c.Query("role")
	var users []User
	gdb.Where(fmt.Sprintf("role = '%s'", role)).Find(&users) // expect: sf-go-sql
	gdb.Order(c.DefaultQuery("sort", "id")).Find(&users)       // expect: sf-go-sql
	c.JSON(200, users)
}

func FindUsers(c *gin.Context) {
	var in struct {
		Name string `json:"name"`
	}
	if err := c.ShouldBindJSON(&in); err != nil {
		return
	}
	var out []User
	xdb.Select(&out, "SELECT * FROM users WHERE name LIKE '%"+in.Name+"%'") // expect: sf-go-sql
	c.JSON(200, out)
}

func RawReport(c *gin.Context) {
	table := c.Param("table")
	var n int64
	gdb.Raw("SELECT count(*) FROM " + table).Scan(&n) // expect: sf-go-sql
	c.JSON(200, n)
}
